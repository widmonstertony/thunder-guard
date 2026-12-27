from functools import lru_cache
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / 'P2PGuard/Store'
APP = ROOT / 'P2PGuard/App'
TESTS = ROOT / 'Tests'
CLANG = ['clang', '-fobjc-arc', '-Wall', '-Wextra', '-Werror']


class StoreTests(unittest.TestCase):
    def test_close_comparison_keeps_wire_identical(self):
        from unittest.mock import MagicMock, patch
        from live_store_traffic import transfer
        for wait in (False, True):
            order = []
            server, conn, child = MagicMock(), MagicMock(), MagicMock()
            server.getsockname.return_value = ('127.0.0.1', 45678)
            server.accept.return_value = conn, ('127.0.0.1', 54321)
            conn.recv.return_value = bytes(16384)
            conn.sendall.side_effect = lambda data: order.append('send')
            conn.__exit__.side_effect = lambda *args: order.append('close')
            child.wait.side_effect = lambda **kw: order.append('verified') or 0
            with patch('live_store_traffic.subprocess.Popen') as spawn:
                spawn.return_value.__enter__.return_value = child
                transfer(server, 'probe', wait_for_client=wait)
                spawn.assert_called_once_with(['probe', '--sample', '45678'])
            conn.sendall.assert_called_once_with(bytes([42]) * 65536)
            self.assertEqual(order, ['send', 'verified', 'close'] if wait else ['send', 'close', 'verified'])

    def test_peer_requirements(self):
        with tempfile.TemporaryDirectory() as temp:
            exe = Path(temp) / 'signing'
            for debug in (0, 1):
                subprocess.run([*CLANG, f'-DDEBUG={debug}', TESTS / 'test_store_signing.m',
                                '-framework', 'Foundation', '-framework', 'Security', '-o', exe], check=True)
                subprocess.run([exe], check=True)

    @staticmethod
    @lru_cache(maxsize=6)
    def provider_snapshot(*flags):
        with tempfile.TemporaryDirectory() as temp:
            exe = Path(temp) / 'observation'
            folder = ROOT / 'P2PGuard/Filter'
            subprocess.run([*CLANG, '-Wno-deprecated-declarations', '-DPG_STORE=1',
                            TESTS / 'test_store_observation.m', STORE / 'StoreFeed.m',
                            folder / 'EndpointPolicy.c', folder / 'PeerClassifier.c',
                            ROOT / 'Integration/ThunderPeerWire.c', '-framework', 'Foundation',
                            '-framework', 'NetworkExtension', '-framework', 'Network',
                            '-framework', 'Security', '-lbsm', '-o', exe], check=True)
            return subprocess.check_output([exe, *flags])

    def test_delegated_flow_uses_source_owner_and_preserves_system_process(self):
        snapshot = json.loads(self.provider_snapshot())
        flow, = snapshot['flows']
        self.assertEqual(flow['app'], 'org.thunderguard.qa.peer-app')
        self.assertEqual(flow['name'], 'mDNSResponder')
        self.assertTrue(flow['isDelegated'])
        self.assertGreaterEqual(snapshot['sampledAt'], flow['startedAt'])

    def test_store_tcp_burst_preserves_individual_counters_after_zero_closes(self):
        snap = json.loads(self.provider_snapshot('--burst'))
        flows = snap['flows']
        self.assertEqual(len(flows), 24)
        self.assertEqual(len({row['id'] for row in flows}), 24)
        self.assertEqual(sum(bool(row.get('counterRegressed')) for row in flows), 3)
        for row in flows:
            self.assertIs(row['closed'], True)
            self.assertEqual((row['received'], row['sent']), (65536, 16384))
            self.assertEqual(row['proto'], 'TCP')
            self.assertEqual(row['app'], 'org.thunderguard.qa.peer-app')

    def test_store_zero_only_cohorts_require_measured_bytes(self):
        rows = json.loads(self.provider_snapshot('--meter'))['flows']
        self.assertEqual(len(rows), 144)
        self.assertEqual(len({r['id'] for r in rows}), 144)
        for i, lost in enumerate([1, 4, 2, 2, 3, 12]):
            cohort = [r for r in rows if r['port'] == str(53000 + i)]
            self.assertEqual(len(cohort), 24)
            self.assertEqual(sum(r.get('supplemented') is True for r in cohort), lost)
            for row in cohort:
                self.assertIs(row['closed'], True)
                self.assertEqual((row['received'], row['sent']), (65536, 16384))
                trace = row['trace']
                self.assertTrue(1 <= len(trace) <= 3)
                self.assertTrue(all(len(e) == 11 and all(type(v) is int for v in e) for e in trace))
                self.assertEqual(len({e[0] for e in trace}), 1)
                self.assertEqual([e[1] for e in trace], list(range(1, len(trace) + 1)))
                close = trace[-1]
                self.assertEqual(close[2], 1)
                self.assertEqual(close[3:5], [0, 0] if row.get('supplemented') else [65536, 16384])
                self.assertEqual(close[5:7], [65536, 16384])
                self.assertEqual(close[9:], [65536, 16384])

    @unittest.skipUnless(os.environ.get('PG_STORE_LOOPBACK') == '1', 'opt in to local TCP connections')
    def test_store_tcp_loopback_with_injected_zero_reports(self):
        rows = json.loads(self.provider_snapshot('--loopback'))['flows']
        self.assertEqual(len(rows), 144)
        self.assertEqual(len({r['id'] for r in rows}), 144)
        self.assertEqual(sum(r.get('supplemented') is True for r in rows), 24)
        for row in rows:
            self.assertIs(row['closed'], True)
            self.assertEqual((row['received'], row['sent']), (65536, 16384))

    def test_store_ordinary_https_and_non_target_traffic_pass_immediately(self):
        self.assertEqual(self.provider_snapshot('--direct'), b'')

    def test_same_user_closed_reverse_tuple_corrects_missing_tail(self):
        self.assertEqual(self.provider_snapshot('--peer-close'), b'')

    def test_store_single_burst_followed_by_two_zero_closes(self):
        self.assertEqual(self.provider_snapshot('--close-burst'), b'')

    def test_store_callback_offsets_and_limits_never_overflow(self):
        self.assertEqual(self.provider_snapshot('--offsets'), b'')

    def test_store_idle_half_close_overlap_late_stats_policy_and_limits(self):
        self.assertEqual(self.provider_snapshot('--edges'), b'')

    def test_mixed_snapshot_uses_real_json_booleans(self):
        snapshot = json.loads(self.provider_snapshot('--mixed'))
        flows = snapshot['flows']
        self.assertEqual(len(flows), 25)
        active, = [row for row in flows if row['port'] == '63243']
        # In Python 0 == False. Identity checks catch numeric JSON flags.
        self.assertIs(active['closed'], False)
        self.assertEqual(sum(row['closed'] is True for row in flows), 24)
        self.assertEqual(sum(row.get('counterRegressed') is True for row in flows), 3)
        self.assertCountEqual([event['direction'] for event in snapshot['blocks']], ['upload', 'download'])

    def test_client_status_and_recovery(self):
        with tempfile.TemporaryDirectory() as temp:
            exe = Path(temp) / 'client'
            obj = Path(temp) / 'client.o'
            subprocess.run([*CLANG, '-c', STORE / 'StoreFeedClient.m', '-o', obj], check=True)
            subprocess.run(['swiftc', '-parse-as-library', '-D', 'PG_STORE', '-module-cache-path',
                            Path(temp) / 'Modules', '-import-objc-header', STORE / 'StoreFeedClient.h',
                            APP / 'GuardPolicy.swift', APP / 'NetworkMeter.swift', APP / 'Activity.swift',
                            STORE / 'StoreFeed.swift', STORE / 'StoreAppIdentityResolver.swift',
                            TESTS / 'test_store_client.swift', obj, '-o', exe], check=True)
            subprocess.run([exe, '--snapshot'], input=self.provider_snapshot(), check=True)
            subprocess.run([exe, '--burst'], input=self.provider_snapshot('--burst'), check=True)
            subprocess.run([exe, '--meter'], input=self.provider_snapshot('--meter'), check=True)
            if os.environ.get('PG_STORE_LOOPBACK') == '1':
                subprocess.run([exe, '--meter'], input=self.provider_snapshot('--loopback'), check=True)
            mixed = self.provider_snapshot('--mixed')
            subprocess.run([exe, '--mixed'], input=mixed, check=True)
            legacy = json.loads(mixed)
            for row in legacy['flows']:
                row['closed'] = int(row['closed'])
            subprocess.run([exe, '--mixed'], input=json.dumps(legacy).encode(), check=True)

    def test_window_reader_compiles(self):
        with tempfile.TemporaryDirectory() as temp:
            subprocess.run(['swiftc', '-module-cache-path', Path(temp) / 'Modules',
                            TESTS / 'fixtures/store_window.swift', '-o', Path(temp) / 'reader'], check=True)

    def test_store_acceptance_needs_both_wire_and_fresh_matching_ui(self):
        from live_store_acceptance import check
        for direction, title, client, seed in [('upload', '上传', 69, 70), ('download', '下载', 70, 69)]:
            row = dict(remote_port='50001', direction=direction, metadata=True, file_received=False,
                       statuses={'client': client, 'seed': seed}, peer_result=['no file bytes'])
            text = f'TonTonPeerProbe 已拦截 BT {title} BitTorrent 文件数据块 127.0.0.1:50001'
            window = dict(build='37', snapshot=103, rows=[dict(timestamp=101, text=text)])

            def passed(**changes):
                check([row], 'block', {**window, **changes}, '37', 100, 102)
                return row['passed']

            self.assertTrue(passed())
            self.assertFalse(passed(build='36'))
            self.assertFalse(passed(snapshot=0))
            self.assertFalse(passed(snapshot=101))
            self.assertFalse(passed(rows=[]))
            self.assertFalse(passed(rows=[dict(timestamp=99, text=text)]))
            for bad in ('50001', title, '文件数据块', 'TonTonPeerProbe', '127.0.0.1'):
                self.assertFalse(passed(rows=[dict(timestamp=101, text=text.replace(bad, 'other'))]))
            row['metadata'] = False
            self.assertFalse(passed())
            row.update(metadata=True, file_received=True, statuses={'client': 0, 'seed': 0})
            self.assertFalse(passed())
            check([row], 'allow', window, '37', 100, 102)
            self.assertFalse(row['passed'])
            check([row], 'allow', {**window, 'rows': []}, '37', 100, 102)
            self.assertTrue(row['passed'])
