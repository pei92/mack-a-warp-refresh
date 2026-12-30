#!/usr/bin/env bash
# mack-a-warp-refresh 1.2.0
# Keep the Python payload inside a complete function so truncated downloads fail closed.
run_warp6() {
    command -v python3 >/dev/null || { echo '请安装 python3 (>=3.8)' >&2; return 1; }
    python3 -I -X utf8 - "$@" <<'PYTHON'
import argparse
import base64
import copy
import hashlib
import http.client
from html.parser import HTMLParser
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
SEARCH = '/search?q=weather&hl=zh-CN&pws=0'
REFRESH_REGIONS = {'中国', '中国大陆', '中国内地', '香港', '中国香港', '香港特别行政区',
                   '中国香港特别行政区', 'China', 'Hong Kong', 'Hong Kong SAR China'}
# Simplified Chinese region names from Intl.DisplayNames, plus common short forms.
OTHER_REGIONS = set("""
阿森松岛 安道尔 阿拉伯联合酋长国 阿富汗 安提瓜和巴布达 安圭拉 阿尔巴尼亚 亚美尼亚 库拉索
安哥拉 南极洲 阿根廷 美属萨摩亚 奥地利 澳大利亚 阿鲁巴 奥兰群岛 阿塞拜疆
波斯尼亚和黑塞哥维那 巴巴多斯 孟加拉国 比利时 布基纳法索 保加利亚 巴林 布隆迪 贝宁
圣巴泰勒米 百慕大 文莱 玻利维亚 荷属加勒比区 巴西 巴哈马 不丹 缅甸 布韦岛 博茨瓦纳
白俄罗斯 伯利兹 加拿大 科科斯（基林）群岛 刚果（金） 中非共和国 刚果（布） 瑞士 科特迪瓦
库克群岛 智利 喀麦隆 哥伦比亚 克利珀顿岛 萨克岛 哥斯达黎加 塞尔维亚 古巴 佛得角 圣诞岛
塞浦路斯 捷克 德国 迪戈加西亚岛 吉布提 丹麦 多米尼克 多米尼加共和国 阿尔及利亚
休达及梅利利亚 厄瓜多尔 爱沙尼亚 埃及 西撒哈拉 厄立特里亚 西班牙 埃塞俄比亚 芬兰 斐济
福克兰群岛 密克罗尼西亚 法罗群岛 法国 加蓬 英国 格林纳达 格鲁吉亚 法属圭亚那 根西岛
加纳 直布罗陀 格陵兰 冈比亚 几内亚 瓜德罗普 赤道几内亚 希腊 南乔治亚和南桑威奇群岛
危地马拉 关岛 几内亚比绍 圭亚那 赫德岛和麦克唐纳群岛 洪都拉斯 克罗地亚 海地 匈牙利
加纳利群岛 印度尼西亚 爱尔兰 以色列 马恩岛 印度 英属印度洋领地 伊拉克 伊朗 冰岛 意大利
泽西岛 牙买加 约旦 日本 肯尼亚 吉尔吉斯斯坦 柬埔寨 基里巴斯 科摩罗 圣基茨和尼维斯 朝鲜
韩国 科威特 开曼群岛 哈萨克斯坦 老挝 黎巴嫩 圣卢西亚 列支敦士登 斯里兰卡 利比里亚
莱索托 立陶宛 卢森堡 拉脱维亚 利比亚 摩洛哥 摩纳哥 摩尔多瓦 黑山 法属圣马丁 马达加斯加
马绍尔群岛 北马其顿 马里 蒙古 中国澳门特别行政区 北马里亚纳群岛 马提尼克 毛里塔尼亚
蒙特塞拉特 马耳他 毛里求斯 马尔代夫 马拉维 墨西哥 马来西亚 莫桑比克 纳米比亚
新喀里多尼亚 尼日尔 诺福克岛 尼日利亚 瓦努阿图 尼加拉瓜 荷兰 挪威 尼泊尔 瑙鲁 纽埃
新西兰 阿曼 巴拿马 秘鲁 法属波利尼西亚 巴布亚新几内亚 菲律宾 巴基斯坦 波兰
圣皮埃尔和密克隆群岛 皮特凯恩群岛 波多黎各 巴勒斯坦领土 葡萄牙 帕劳 巴拉圭 卡塔尔
大洋洲边远群岛 留尼汪 津巴布韦 罗马尼亚 俄罗斯 卢旺达 沙特阿拉伯 所罗门群岛 塞舌尔 苏丹
瑞典 新加坡 圣赫勒拿 斯洛文尼亚 斯瓦尔巴和扬马延 斯洛伐克 塞拉利昂 圣马力诺 塞内加尔
索马里 苏里南 南苏丹 圣多美和普林西比 萨尔瓦多 荷属圣马丁 叙利亚 斯威士兰
特里斯坦-达库尼亚群岛 特克斯和凯科斯群岛 乍得 法属南部领地 多哥 泰国 塔吉克斯坦 托克劳
东帝汶 土库曼斯坦 突尼斯 汤加 土耳其 特立尼达和多巴哥 图瓦卢 台湾 坦桑尼亚 乌克兰
乌干达 美国本土外小岛屿 美国 乌拉圭 乌兹别克斯坦 梵蒂冈 圣文森特和格林纳丁斯 越南
委内瑞拉 英属维尔京群岛 美属维尔京群岛 瓦利斯和富图纳 萨摩亚 科索沃 也门 马约特 南非
赞比亚
阿联酋 澳门 中国澳门 中国台湾
""".split()) | {'United States', 'United Kingdom', 'Japan', 'Singapore', 'Taiwan', 'Canada'}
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
                    limit = 4 * 1024 * 1024 if path == SEARCH else 65536
                    body = response.read(limit + 1)
                    require(len(body) <= limit, '响应过大')
                    return response.status, response.getheader('Location', ''), body
        except (Error, OSError, http.client.HTTPException):
            continue
    raise Error(host + ' IPv6 请求失败，检查 AAAA、UDP 隧道与 TLS')


class SearchFooter(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if (self.stack or tag == 'footer' or a.get('role') == 'contentinfo' or
                a.get('id') in ('foot', 'footer', 'fbar', 'sfooter')):
            if tag not in ('br', 'img', 'input', 'hr', 'link', 'meta', 'wbr', 'source'):
                self.stack.append(tag)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()

    def handle_data(self, data):
        if self.stack and not any(t in self.stack for t in ('script', 'style', 'noscript', 'template')):
            text = ' '.join(data.split())
            if text:
                self.parts.append(text)


def search_region(body):
    footer = SearchFooter()
    footer.feed(body.decode('utf-8', 'replace'))
    footer.close()
    text = ''.join(footer.parts).lower().replace(' ', '')
    if not any(s in text for s in ('根据您的ip地址', '根据你的ip地址', '来自您的ip地址',
                                   'fromyouripaddress', 'basedonyouripaddress')):
        return None
    regions = {part.split('·')[0].strip() for part in footer.parts}
    matches = regions & (REFRESH_REGIONS | OTHER_REGIONS)
    return matches.pop() if len(matches) == 1 else None


def verdict(code, url, body):
    dest = urlsplit(url.lower())
    if code == 429 or '/sorry/' in dest.path or b'/sorry/index' in body or b'id="captcha-form"' in body:
        return 'limited'
    if 300 <= code < 400 and ('hkredirect' in url.lower() or
            any(dest.hostname == h or (dest.hostname or '').endswith('.' + h)
                for h in ('google.com.hk', 'google.cn'))):
        return 'hk'
    return 'unknown'


def google_check(port):
    code, url, body = fetch(port, GOOGLE, SEARCH)
    result = verdict(code, url, body)
    stage = f'搜索页 HTTP {code}'
    if 300 <= code < 400 and url:
        dest = urlsplit(url)
        target = (dest.hostname or GOOGLE) + (dest.path or '/')
        stage += ' | 跳转至 ' + ascii(target[:160])[1:-1]
    if code == 200 and result != 'limited':
        region = search_region(body)
        if region:
            return ('hk' if region in REFRESH_REGIONS else 'ok'), f'{stage} | IP 地区：{region}'
        if b'/httpservice/retry/enablejs' in body or b'please enable javascript' in body.lower():
            return 'unknown', f'{stage} | Google 要求启用 JavaScript，无法确认 IP 地区'
    label = {'hk': '检测到香港/中国地区跳转', 'limited': '人机验证或限流',
             'unknown': '无法确认 IP 地区'}[result]
    return result, f'{stage} | {label}'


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
                result, label = google_check(port)
                require(proc.poll() is None, '临时核心异常退出')
                print(f'{core} | Trace IPv6 {ip} | Google {label}', flush=True)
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
        if result == 'limited':
            require(args.force, '当前出口遇到人机验证或限流，仅 --force 可尝试更换出口')
        else:
            require(result in ('ok', 'hk'), '无法确认 Google 地区，停止刷新')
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
            try:
                result, ip = probe(c, json.loads(candidate[FILES[c][-1]]))
            except (Error, OSError) as e:
                print(f'{c} 候选出口探测失败，跳过：{e}')
                good = False
                break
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
    modes.add_argument('--force', action='store_true', help='当前地区通过或遇到人机验证、限流时也尝试更换出口')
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
