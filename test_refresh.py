"""Offline tests. No real credentials, WARP registrations or service operations."""
import base64
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import Mock
from argparse import Namespace

source = Path(__file__).with_name('warp-refresh.sh').read_text(encoding='utf8')
code = source.split("<<'PYTHON'\n")[1].split('\nPYTHON\n')[0]


def fixture():
    m = types.ModuleType('refresh')
    exec(compile(code, 'warp-refresh.sh', 'exec'), m.__dict__)
    return m


def reg(v):
    key = base64.b64encode(bytes([v]) * 32).decode()
    pub = base64.b64encode(bytes([v+1]) * 32).decode()
    return (f'private_key: {key}\npublic_key: {pub}\nreserved: [ 1, 2, 3 ]\n'
            f'v6: 2606:4700:110::{v}\n').encode()


def docs(m, version=1):
    x = {'outbounds': [{'tag': m.TAGS['xray'], 'protocol': 'wireguard',
                        'settings': {'address': ['2606:4700:110::1/128'], 'mtu': 1280,
                                     'peers': [{'endpoint': '192.0.2.1:2408',
                                                'allowedIPs': ['::/0', '0.0.0.0/0']}]}}]}
    s = {'endpoints': [{'tag': m.TAGS['sing-box'], 'type': 'wireguard',
                        'address': ['2606:4700:110::1/128'],
                        'peers': [{'address': '192.0.2.1', 'port': 2408,
                                   'allowed_ips': ['::/0', '0.0.0.0/0']}]}]}
    keys = m.registration(reg(version))
    return m.patch(x, 'xray', keys), m.patch(s, 'sing-box', keys)


class TestRefresh(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        m = self.m = fixture()
        m.ROOT = Path(temp.name).resolve()
        m.STATE = m.ROOT/'state'
        m.STATE.mkdir()
        x, s = docs(m)
        self.cores = list(m.FILES)
        combined = dict(s, route={'rules': [{'domain_suffix': ['google.com'],
                                              'outbound': m.TAGS['sing-box']}]})
        for path, raw in {m.XR: m.data(x), m.SB: m.data(s), m.MERGED: m.data(combined),
                          m.REG: reg(1)}.items():
            (m.ROOT/path).parent.mkdir(parents=True, exist_ok=True)
            (m.ROOT/path).write_bytes(raw)
        for exe in ['warp/warp-reg', 'xray/xray', 'sing-box/sing-box']:
            (m.ROOT/exe).touch()
            (m.ROOT/exe).chmod(0o700)
        m.run = Mock(return_value=reg(3))
        m.restart = Mock()
        m.check_config = Mock()
        m.active = Mock()
        self.old = m.snapshot(self.cores)
        self.args = Namespace(attempts=1, force=False, check=False)

    def simulate(self, *results):
        self.m.probe = Mock(side_effect=[(r, ip) for r, ip in results for _ in self.cores])
        return self.m.refresh(self.args)

    def test_address_formats(self):
        m = self.m
        keys = m.registration(reg(3))
        for core, doc in zip(('xray', 'sing-box'), docs(m)):
            n = m.node(doc, core)
            w = n.get('settings', n)
            old = w['address'][0]
            v4 = '172.16.0.2/32'
            for addresses, expected in [(old, [keys[2]]), ([v4, old], [v4, keys[2]]),
                                        ([old, v4], [keys[2], v4])]:
                w['address'] = addresses
                new = m.node(m.patch(doc, core, keys), core)
                self.assertEqual(new.get('settings', new)['address'], expected)
                self.assertEqual(w['address'], addresses)
            for addresses in [[], [v4], [old, old], ['invalid']]:
                w['address'] = addresses
                with self.assertRaises(m.Error):
                    m.patch(doc, core, keys)
            w['address'] = [old]
            w['peers'] *= 2
            with self.assertRaisesRegex(m.Error, '2 个'):
                m.patch(doc, core, keys)

    def test_success_and_restore(self):
        m = self.m
        self.assertEqual(self.simulate(('hk','a'), ('ok','b'), ('ok','b')), 0)
        new = m.snapshot(self.cores)
        self.assertEqual(json.loads(new[m.MERGED])['route'], json.loads(self.old[m.MERGED])['route'])
        for key, doc in zip([m.XR, m.SB], docs(m, 3)):
            self.assertEqual(json.loads(new[key]), doc)
        m.rollback(True)
        self.assertEqual(m.snapshot(self.cores), self.old)

    def test_no_changes(self):
        m = self.m
        self.assertEqual(self.simulate(('ok','a')), 0)
        self.args.check = True
        self.assertEqual(self.simulate(('hk','a')), 2)
        m.run.assert_not_called()
        self.assertEqual(m.snapshot(self.cores), self.old)

    def test_reject(self):
        for outcomes in [[('hk','a'), ('ok','a')], [('hk','a'), ('hk','b')],
                         [('limited','a')], [('unknown','a')], [('hk','a'), ('unknown','b')]]:
            with self.assertRaises(self.m.Error):
                self.simulate(*outcomes)
            self.assertEqual(self.m.snapshot(self.cores), self.old)
            self.m.restart.assert_not_called()

    def test_restart_failure(self):
        m = self.m
        m.restart.side_effect = [m.Error('restart failed'), None]
        with self.assertRaises(m.Error):
            self.simulate(('hk','a'), ('ok','b'))
        self.assertEqual(m.snapshot(self.cores), self.old)
        self.assertEqual(m.restart.call_count, 2)

    def test_retry(self):
        self.args.attempts = 2
        self.m.time = Mock()
        self.assertEqual(self.simulate(('hk','a'), ('hk','b'), ('ok','c'), ('ok','c')), 0)
        self.assertEqual(self.m.run.call_count, 2)

    def test_force(self):
        self.args.force = True
        self.assertEqual(self.simulate(('ok','a'), ('ok','b'), ('ok','b')), 0)
        self.m.restart.assert_called_once()

    def test_force_limited(self):
        self.args.force = True
        self.args.attempts = 3
        self.m.time = Mock()
        self.assertEqual(self.simulate(('limited','a'), ('limited','b'), ('unknown','c'),
                                       ('ok','d'), ('ok','d')), 0)
        self.assertEqual(self.m.run.call_count, 3)
        self.m.restart.assert_called_once()

    def test_force_limits(self):
        m = self.m
        self.args.check = True
        with self.assertRaises(m.Error):
            self.simulate(('limited','a'))
        self.args.check = False
        self.args.force = True
        with self.assertRaises(m.Error):
            self.simulate(('unknown','a'))
        m.run.assert_not_called()
        with self.assertRaises(m.Error):
            self.simulate(('limited','a'), ('limited','b'))
        m.restart.assert_not_called()
        self.assertEqual(m.snapshot(self.cores), self.old)

    def test_candidate_tunnel_failure(self):
        m = self.m
        m.time = Mock()
        self.args.attempts = 2
        m.probe = Mock(side_effect=[('hk','a')] * len(self.cores) + [m.Error('隧道失败')] +
                       [('ok','b')] * (2 * len(self.cores)))
        self.assertEqual(m.refresh(self.args), 0)
        self.assertEqual(m.run.call_count, 2)

    def test_manual_rollback_protects_edits(self):
        m = self.m
        self.simulate(('hk','a'), ('ok','b'), ('ok','b'))
        (m.ROOT/m.MERGED).write_bytes(b'{}')
        with self.assertRaises(m.Error):
            m.rollback(True)
        self.assertEqual((m.ROOT/m.MERGED).read_bytes(), b'{}')

    def test_failed_recheck(self):
        with self.assertRaises(self.m.Error):
            self.simulate(('hk','a'), ('ok','b'), ('hk','b'))
        self.assertEqual(self.m.snapshot(self.cores), self.old)

    def test_shared_ipv4(self):
        m = self.m
        (m.ROOT/str(m.XR).replace('IPv6','IPv4')).touch()
        with self.assertRaises(m.Error):
            self.simulate(('hk','a'))
        m.run.assert_not_called()

    def test_invalid(self):
        with self.assertRaises(self.m.Error):
            self.m.registration(b'bad response')

    def test_redirect(self):
        v = self.m.verdict
        self.assertEqual(v(302,'https://www.google.com.hk/url?pref=hkredirect',b''), 'hk')
        self.assertEqual(v(302,'https://consent.google.com/',b''), 'unknown')
        self.assertEqual(v(429,'',b''), 'limited')
        self.assertEqual(v(200,'',b'<html>ok</html>'), 'unknown')

    def test_google_search(self):
        m = self.m
        for footer, expected in [
                ('中国 · 根据您的 IP 地址', 'hk'),
                ('<span>中国香港特别行政区</span><b>根据您的 IP 地址</b>', 'hk'),
                ('<div>美国</div><span>加州</span>根据您的&nbsp;<b>IP</b> 地址', 'ok'),
                ('<div>Japan</div>From your IP address', 'ok'),
                ('<div>美国</div>根据您的设备位置', 'unknown'),
                ('<div>美国</div><div>中国</div>根据您的 IP 地址', 'unknown'),
                ('未知地区 · 根据您的 IP 地址', 'unknown'),
                ('<script>中国 · 根据您的 IP 地址</script>', 'unknown'),
                ('', 'unknown')]:
            with self.subTest(footer=footer):
                body = f'<main>中国 · 根据您的 IP 地址</main><div id="fbar">{footer}</div>'
                m.fetch = Mock(return_value=(200, '', body.encode()))
                self.assertEqual(m.google_check(123)[0], expected)
                m.fetch.assert_called_once_with(123, m.GOOGLE, m.SEARCH)

    def test_google_blocks(self):
        m = self.m
        m.fetch = Mock(return_value=(302, 'https://www.google.cn/', b''))
        self.assertEqual(m.google_check(123)[0], 'hk')
        m.fetch.assert_called_once_with(123, m.GOOGLE, m.SEARCH)
        m.fetch = Mock(return_value=(302, '/sorry/index?continue=secret#token', b''))
        result, label = m.google_check(123)
        self.assertEqual(result, 'limited')
        self.assertIn('www.google.com/sorry/index', label)
        self.assertNotIn('secret', label)
        self.assertNotIn('token', label)
        for response, expected in [((429, '', b''), 'limited'),
                                   ((200, '', b'<form id="captcha-form">'), 'limited'),
                                   ((200, '', b'Enable JavaScript'), 'unknown'),
                                   ((302, 'https://consent.google.com/', b''), 'unknown')]:
            m.fetch = Mock(return_value=response)
            self.assertEqual(m.google_check(123)[0], expected)


if __name__ == '__main__':
    unittest.main()
