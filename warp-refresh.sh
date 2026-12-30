#!/usr/bin/env bash
# mack-a-warp-refresh 1.0.0
# Keep the Python payload inside a complete function so truncated downloads fail closed.
run_warp6() {
    command -v python3 >/dev/null || { echo '请安装 python3 (>=3.8)' >&2; return 1; }
    python3 -I -X utf8 - "$@" <<'PYTHON'
import argparse
import base64
import copy
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path('/etc/v2ray-agent')
STATE = Path('/var/lib/mack-a-warp-refresh')
REG = Path('warp/config')
XR = Path('xray/conf/wireguard_out_IPv6.json')
SB = Path('sing-box/conf/config/wireguard_endpoints_IPv6.json')
MERGED = Path('sing-box/conf/config.json')
FILES = {'xray': [XR], 'sing-box': [SB, MERGED]}
TAGS = {'xray': 'wireguard_out_IPv6', 'sing-box': 'wireguard_endpoints_IPv6'}
PENDING = 'pending'
GOOGLE = 'www.google.com'
TRACE = 'www.cloudflare.com'


class Error(Exception):
    pass


def require(ok, msg):
    if not ok:
        raise Error(msg)


def data(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode()


def registration(raw):
    fields = {}
    for line in raw.decode().splitlines():
        k, _, v = line.partition(':')
        if k in ('private_key', 'public_key', 'reserved', 'v6'):
            require(k not in fields, '注册字段重复')
            fields[k] = v.strip()
    try:
        priv, pub = fields['private_key'], fields['public_key']
        for k in (priv, pub):
            b = base64.b64decode(k, validate=True)
            require(len(b) == 32 and any(b), 'WireGuard 密钥无效')
        addr = ipaddress.IPv6Address(fields['v6'])
        r = json.loads(fields['reserved'])
        require(addr.is_global and isinstance(r, list) and len(r) == 3 and
                all(type(x) is int and 0 <= x <= 255 for x in r), '注册地址或 reserved 无效')
        return priv, pub, str(addr) + '/128', r
    except (KeyError, ValueError):
        raise Error('无法解析 warp-reg 注册结果') from None


def node(doc, core):
    x = core == 'xray'
    matches = [o for o in doc['outbounds' if x else 'endpoints'] if o.get('tag') == TAGS[core]]
    require(len(matches) == 1, core + ' 缺少唯一的 WARP IPv6 出站')
    n = matches[0]
    require(n.get('protocol' if x else 'type') == 'wireguard', '出站类型不匹配')
    w = n['settings'] if x else n
    peers = w.get('peers')
    require(isinstance(peers, list), 'peers 应为数组')
    require(len(peers) == 1, f'需要单个 WireGuard 对端，实际有 {len(peers)} 个')
    require(isinstance(peers[0], dict), 'peers[0] 应为对象')
    addresses = w.get('address')
    if isinstance(addresses, str):
        addresses = w['address'] = [addresses]
    require(isinstance(addresses, list), 'address 应为地址或地址数组')
    try:
        versions = [ipaddress.ip_interface(a).version for a in addresses if isinstance(a, str)]
    except ValueError:
        raise Error('address 中存在无效 IP 或前缀') from None
    require(len(versions) == len(addresses), 'address 中存在非字符串地址')
    v4, v6 = versions.count(4), versions.count(6)
    require(v6 == 1 and v4 <= 1, f'需要一个 IPv6 地址，最多附带一个 IPv4 地址，实际 IPv6={v6}，IPv4={v4}')
    require(not w.get('system') and not w.get('kernelMode'), '不支持系统级 WireGuard 接口')
    return n


def patch(doc, core, keys):
    out = copy.deepcopy(doc)
    n = node(out, core)
    priv, pub, addr, reserved = keys
    w = n['settings'] if core == 'xray' else n
    w['address'] = [addr if ipaddress.ip_interface(a).version == 6 else a for a in w['address']]
    if core == 'xray':
        w.update(secretKey=priv, reserved=reserved)
        w['peers'][0]['publicKey'] = pub
    else:
        n['private_key'] = priv
        n['peers'][0].update(public_key=pub, reserved=reserved)
    return out


def trial_config(core, n, port):
    ib = {'listen': '127.0.0.1', 'tag': 'probe'}
    if core == 'xray':
        ib.update(protocol='socks', port=port, settings={'auth': 'noauth', 'udp': False})
        return {'inbounds': [ib], 'outbounds': [n]}
    ib.update(type='socks', listen_port=port)
    return {'inbounds': [ib], 'endpoints': [n], 'route': {'final': TAGS[core]}}


def read_exact(sock, size):
    buf = b''
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        require(chunk, 'SOCKS5 连接中断')
        buf += chunk
    return buf


def fetch(port, host, path):
    # Pass an IPv6 literal to SOCKS5 (ATYP 04). Keep the real hostname for TLS and HTTP.
    candidates = socket.getaddrinfo(host, 443, socket.AF_INET6, socket.SOCK_STREAM)
    for item in candidates[:2]:
        try:
            addr = socket.inet_pton(socket.AF_INET6, item[4][0])
            with socket.create_connection(('127.0.0.1', port), 12) as s:
                s.sendall(b'\x05\x01\x00')
                require(read_exact(s, 2) == b'\x05\x00', 'SOCKS5 握手失败')
                s.sendall(b'\x05\x01\x00\x04' + addr + b'\x01\xbb')
                header = read_exact(s, 4)
                require(header[:2] == b'\x05\x00', 'SOCKS5 IPv6 连接失败')
                length = {1: 4, 4: 16}.get(header[3])
                if header[3] == 3:
                    length = read_exact(s, 1)[0]
                require(length, 'SOCKS5 响应格式错误')
                read_exact(s, length + 2)
                with ssl.create_default_context().wrap_socket(s, server_hostname=host) as tls:
                    tls.sendall(('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5.0\r\n'
                                 'Accept: */*\r\nConnection: close\r\n\r\n' % (path, host)).encode())
                    response = http.client.HTTPResponse(tls)
                    response.begin()
                    return response.status, response.getheader('Location', ''), response.read(65536)
        except (Error, OSError, http.client.HTTPException):
            continue
    raise Error(host + ' IPv6 请求失败，检查 AAAA、UDP 隧道与 TLS')


def verdict(code, url, body):
    dest = urlsplit(url.lower())
    if code == 429 or '/sorry/' in dest.path or b'/sorry/index' in body:
        return 'limited'
    if 300 <= code < 400 and ('hkredirect' in url.lower() or
            any(dest.hostname == h or (dest.hostname or '').endswith('.' + h)
                for h in ('google.com.hk', 'google.cn'))):
        return 'hk'
    if code == 200 and body.strip():
        return 'ok'
    return 'unknown'


def probe(core, doc):
    with tempfile.TemporaryDirectory(dir=STATE) as folder:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        cfg = Path(folder) / 'test.json'
        cfg.write_bytes(data(trial_config(core, node(doc, core), port)))
        with sp.Popen([str(ROOT/core/core), 'run', '-c', str(cfg)], cwd=folder,
                      stdout=sp.DEVNULL, stderr=sp.DEVNULL, stdin=sp.DEVNULL) as proc:
            try:
                for _ in range(60):
                    require(proc.poll() is None, core + ' 临时核心退出，检查版本和 WireGuard 支持')
                    try:
                        with socket.create_connection(('127.0.0.1', port), .2):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise Error('临时代理启动超时')
                status, _, body = fetch(port, TRACE, '/cdn-cgi/trace')
                values = dict(line.split('=', 1) for line in body.decode().splitlines() if '=' in line)
                require(status == 200 and values.get('warp') in ('on', 'plus') and
                        ipaddress.ip_address(values.get('ip', '0.0.0.0')).version == 6,
                        '未确认 WARP IPv6，停止')
                ip = values['ip']
                code, url, body = fetch(port, GOOGLE, '/')
                result = verdict(code, url, body)
                label = {'ok': '未发现地区跳转', 'hk': '检测到香港/中国地区跳转',
                         'limited': '人机验证或限流', 'unknown': '结果不确定'}[result]
                require(proc.poll() is None, '临时核心异常退出')
                print(f'{core} | Trace IPv6 {ip} | Google HTTP {code} | {label}', flush=True)
                return result, ip
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(4)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait()

def run(args, timeout=45, capture=False):
    p = sp.run([str(a) for a in args], timeout=timeout, stdin=sp.DEVNULL,
               stdout=sp.PIPE if capture else sp.DEVNULL, stderr=sp.DEVNULL)
    require(p.returncode == 0, '命令失败：' + str(args[0]) + ' ' + ' '.join(map(str, args[1:3])))
    return p.stdout


def discover():
    cores = [c for c, files in FILES.items() if (ROOT/files[0]).exists()]
    require(cores, '未发现 mack-a WARP IPv6 出站，请先使用 vasma 添加 IPv6 分流')
    for c in cores:
        require(os.access(ROOT/c/c, os.X_OK), c + ' 核心不可执行')
    return cores


def paths(cores):
    return [REG] + [f for c in cores for f in FILES[c]]


def snapshot(cores):
    result = {}
    for name in paths(cores):
        file = ROOT/name
        require(file.is_file() and file.resolve() == file, '配置缺失或使用软链接：' + str(name))
        result[name] = file.read_bytes()
    return result


def protect_ipv4():
    for f in (XR, SB):
        require(not (ROOT/str(f).replace('IPv6', 'IPv4')).exists(), '检测到共享注册的 IPv4 出站，拒绝覆盖')
    if (ROOT/MERGED).exists():
        doc = json.loads((ROOT/MERGED).read_bytes())
        require(not any(o.get('tag') == 'wireguard_endpoints_IPv4'
                        for o in doc.get('endpoints', [])), '运行配置含 IPv4 WARP，停止')


def atomic(file, content):
    # All generated and backed-up files are private. Keep current service ownership.
    st = file.stat() if file.exists() else None
    fd, temp = tempfile.mkstemp(dir=file.parent, prefix='.warp6-')
    try:
        with os.fdopen(fd, 'wb') as f:
            if st and hasattr(os, 'fchown'):
                os.fchown(fd, st.st_uid, st.st_gid)
                os.fchmod(fd, st.st_mode & 0o777 if file.name != 'config' else 0o600)
            f.write(content)
            f.flush()
            os.fsync(fd)
        os.replace(temp, file)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def check_config(cores):
    for c in cores:
        exe = ROOT/c/c
        if c == 'xray':
            run([exe, 'run', '-test', '-confdir', ROOT/'xray/conf'])
        else:
            run([exe, 'check', '-c', ROOT/MERGED, '-D', ROOT/MERGED.parent])


def active(cores):
    for c in cores:
        run(['systemctl', 'is-active', '--quiet', c + '.service'])


def restart(cores):
    run(['systemctl', 'restart'] + [c + '.service' for c in cores], timeout=120)
    time.sleep(3)
    active(cores)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def restore(folder, cores):
    for name in paths(cores):
        atomic(ROOT/name, (folder/name).read_bytes())
    check_config(cores)
    restart(cores)


def rollback(manual):
    pointer = STATE/('latest' if manual else PENDING)
    require(pointer.exists(), '未找到可恢复的备份')
    folder = STATE/pointer.read_text().strip()
    require(folder.resolve().parent == STATE and folder.name.startswith('backup-'), '备份路径异常')
    meta = json.loads((folder/'manifest').read_bytes())
    cores = meta['cores']
    require(cores == discover(), '核心布局已变化，请手动恢复 ' + str(folder))
    current = snapshot(cores)
    for name, raw in current.items():
        old, new = meta['files'][str(name)]
        require(digest((folder/name).read_bytes()) == old, '备份校验失败')
        require(digest(raw) in (old, new), '文件已被其他程序修改，请手动检查 ' + str(name))
    if manual:
        atomic(STATE/PENDING, folder.name.encode())
    print('正在恢复：' + str(folder), flush=True)
    restore(folder, cores)
    latest = STATE/'latest'
    if latest.exists() and latest.read_text() == folder.name:
        latest.unlink()
    (STATE/PENDING).unlink()
    print('已恢复刷新前的文件并重启相关服务。')


def commit(cores, old, new):
    folder = Path(tempfile.mkdtemp(dir=STATE, prefix='backup-'))
    table = {}
    for name, raw in old.items():
        (folder/name).parent.mkdir(parents=True, exist_ok=True)
        (folder/name).write_bytes(raw)
        table[str(name)] = [digest(raw), digest(new[name])]
    (folder/'manifest').write_bytes(data({'cores': cores, 'files': table}))
    print('备份：' + str(folder), flush=True)
    require(old == snapshot(cores), '检测期间配置发生变化，未写入')
    protect_ipv4()
    active(cores)
    atomic(STATE/PENDING, folder.name.encode())
    try:
        for name in paths(cores):
            atomic(ROOT/name, new[name])
        check_config(cores)
        restart(cores)
        verify = snapshot(cores)
        require(new == verify, '重启后文件发生变化')
        for c in cores:
            require(probe(c, json.loads(verify[FILES[c][-1]]))[0] == 'ok', '重启后复检未通过')
        active(cores)
        atomic(STATE/'latest', folder.name.encode())
        (STATE/PENDING).unlink()
    except BaseException:
        print('提交失败，尝试自动回滚。', file=sys.stderr)
        if (STATE/PENDING).exists():
            rollback(False)
        raise


def refresh(args):
    cores = discover()
    old = snapshot(cores)
    docs = {f: json.loads(raw) for f, raw in old.items() if f != REG}
    for c in cores:
        for name in FILES[c]:
            try:
                node(docs[name], c)
            except Error as e:
                raise Error(f'{ROOT/name}：{e}') from None
    seen = {}
    need = False
    for c in cores:
        result, ip = probe(c, docs[FILES[c][-1]])
        seen[c] = ip
        require(result in ('ok', 'hk'), '非地区跳转或结果不确定，停止刷新')
        need |= result == 'hk'
    if args.check:
        return 2 if need else 0
    if not need and not args.force:
        print('检测通过，未修改配置。')
        return 0
    protect_ipv4()
    active(cores)
    check_config(cores)
    exe = ROOT/'warp/warp-reg'
    require(exe.is_file() and os.access(exe, os.X_OK), '找不到可执行的 mack-a warp-reg')
    for i in range(args.attempts):
        if i:
            time.sleep(5)
        print(f'验证新注册 {i+1}/{args.attempts}', flush=True)
        raw = run([exe], timeout=40, capture=True)
        keys = registration(raw)
        candidate = {REG: raw}
        for c in cores:
            for name in FILES[c]:
                candidate[name] = data(patch(docs[name], c, keys))
        good = True
        for c in cores:
            result, ip = probe(c, json.loads(candidate[FILES[c][-1]]))
            require(result in ('ok', 'hk'), '候选出口检测不确定，未写入')
            if ip == seen[c]:
                print(c + ' Trace 出口没有变化，跳过')
            good &= result == 'ok' and ip != seen[c]
        if good:
            commit(cores, old, candidate)
            print('已更新，分流规则保持不变。请用实际节点复测。')
            return 0
    raise Error('未获得通过检测且 Trace 地址有变化的出口，原配置未修改')


def main():
    parser = argparse.ArgumentParser(description='mack-a WARP IPv6 检测和刷新')
    parser.add_argument('attempts', type=int, nargs='?', default=3, help='最多注册次数 1-10，默认 3')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true', help='仅检查')
    modes.add_argument('--force', action='store_true', help='即使未出现地区跳转也尝试获取新出口')
    modes.add_argument('--rollback', action='store_true', help='恢复最近一次备份或未完成的事务')
    args = parser.parse_args()
    require(sys.platform.startswith('linux') and sys.version_info >= (3, 8), '需要 Linux 和 Python 3.8+')
    import fcntl
    require(1 <= args.attempts <= 10, '尝试次数范围为 1 至 10')
    require(os.geteuid() == 0, '请使用 root')
    os.umask(0o077)
    os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    STATE.mkdir(mode=0o700, exist_ok=True)
    require(STATE.resolve() == STATE and STATE.stat().st_uid == 0 and
            not STATE.stat().st_mode & 0o077, '备份目录须为 root 所有且权限 700')
    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    with (STATE/'lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Error('另一个刷新任务正在运行')
        pending = (STATE/PENDING).exists()
        if args.rollback:
            rollback(not pending)
            return 0
        require(not pending, '发现未完成的操作，请先运行 --rollback')
        return refresh(args)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (KeyboardInterrupt, Exception) as e:
        if isinstance(e, (Error, OSError)):
            print('停止：', e, file=sys.stderr)
        else:
            print('停止：', type(e).__name__, '，请检查环境和 mack-a 配置。', file=sys.stderr)
        if (STATE/PENDING).exists():
            print('有未完成的写入，请执行 --rollback 或检查备份目录。', file=sys.stderr)
        sys.exit(1)
PYTHON
}
run_warp6 "$@"
