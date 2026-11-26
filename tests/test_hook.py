"""Post-switch webhook and host receiver tests without live DNS or Tailscale writes."""
import argparse
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
import hashlib
import hmac
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from guard.common import DOMAIN, INTERVAL, IPS, MONITOR_ID, PORT
from guard.engine import Engine
from guard.notify import Notifier

from test_guard import DNS


SCRIPT = Path(__file__).resolve().parents[1] / 'deploy/controller/tailscale-hook.py'
spec = spec_from_file_location('tailscale_hook', SCRIPT)
receiver = module_from_spec(spec)
spec.loader.exec_module(receiver)
SECRET = 'a' * 32
URL = 'http://127.0.0.1:8766/hook?key=private-url'
NOW = 1800000000.25
HOOK_ENV = dict(SWITCH_HOOK_URL=URL, SWITCH_HOOK_SECRET=SECRET)


class WebhookTest(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        temp = contexts.enter_context(tempfile.TemporaryDirectory())
        self.path = Path(temp) / 'guard.db'
        self.log = contexts.enter_context(redirect_stdout(io.StringIO()))
        self.dns, self.now, self.wake = DNS(), NOW, Mock()

    def setup_engine(self, dry=False, **env):
        with patch.dict(os.environ, dict(HOOK_ENV, **env), clear=True):
            self.notifier = Notifier()
        self.engine = Engine(self.path, self.dns, dry, self.notifier.channels,
                             clock=lambda: self.now, hook_events=self.notifier.hook_events, on_notify=self.wake)
        self.addCleanup(self.engine.db.close)
        self.engine.sync_dns()
        self.wake.assert_not_called()

    def hook_rows(self):
        return self.engine.db.execute('''SELECT e.id,e.kind,e.payload,o.delivered,o.attempts,o.next_at
            FROM outbox o JOIN events e ON e.id=o.event_id
            WHERE o.channel='switch_hook' ORDER BY e.id''').fetchall()

    def switch(self):
        for _ in range(3):
            self.now += INTERVAL
            result = self.engine.report(dict(agent=MONITOR_ID, observed_at=self.now, internet_ok=True,
                direct_ok=True, samples={ip: dict(up=i != 0, port=PORT, success_ratio=float(i != 0),
                                                 latency_ms=100 if i else None) for i, ip in enumerate(IPS)}))
        return result

    def external_change(self, target):
        self.now += 1
        self.dns.ip = target
        self.engine.sync_dns()

    def test_confirmed_switch_payload_signature_and_success(self):
        self.setup_engine()
        self.assertEqual(self.switch(), 'switch_confirmed')
        self.wake.assert_called_once_with()
        [(event_id, kind, payload, delivered, attempts, _)] = self.hook_rows()
        expected = dict(event='dns_switch', domain=DOMAIN, from_ip=IPS[0], to_ip=IPS[1], ts=self.now)
        self.assertEqual((kind, json.loads(payload), delivered, attempts), ('dns_switch', expected, 0, 0))
        response = Mock(status=204)
        delivery_time = self.now + 10
        with patch('guard.notify.http_opener') as opener, patch('guard.notify.time.time', return_value=delivery_time):
            opener.return_value.open.return_value.__enter__.return_value = response
            self.notifier.drain(self.engine)
        call = opener.return_value.open.call_args
        request = call.args[0]
        self.assertEqual(call.kwargs, {'timeout': 20})
        body = json.dumps(dict(expected, event_id=event_id), sort_keys=True, separators=(',', ':')).encode()
        timestamp = str(int(delivery_time))
        signed = hmac.new(SECRET.encode(), (timestamp + '.').encode() + body, hashlib.sha256).hexdigest()
        self.assertEqual((request.get_method(), request.full_url, request.data), ('POST', URL, body))
        headers = {k.lower(): v for k, v in request.header_items()}
        self.assertEqual(headers, {'content-type': 'application/json', 'x-guard-timestamp': timestamp,
                                   'x-guard-signature': 'sha256=' + signed})
        response.read.assert_not_called()
        self.assertEqual(self.hook_rows()[0][3:5], (1, 1))

    def test_non_2xx_retries_independently_and_never_logs_url(self):
        self.setup_engine(TELEGRAM_BOT_TOKEN='example', TELEGRAM_CHAT_ID='1',
                          FEISHU_WEBHOOK='https://open.feishu.cn/open-apis/bot/v2/hook/example')
        self.external_change(IPS[1])
        with patch('guard.notify.time.time', return_value=NOW) as clock, \
                patch.object(self.notifier, 'send') as send, patch('guard.notify.http_opener') as opener:
            open_request = opener.return_value.open
            open_request.side_effect = [HTTPError(URL, 503, SECRET, {}, None), OSError(URL + SECRET)]
            self.notifier.drain(self.engine)
            self.assertEqual(send.call_count, 2)
            self.assertEqual(self.hook_rows()[0][3:], (0, 1, NOW + 30))
            self.assertEqual(dict(self.engine.db.execute('SELECT channel,delivered FROM outbox')),
                             {'feishu': 1, 'telegram': 1, 'switch_hook': 0})
            clock.return_value = NOW + 29
            self.notifier.drain(self.engine)
            self.assertEqual(open_request.call_count, 1)
            clock.return_value = NOW + 30
            self.notifier.drain(self.engine)
            self.assertEqual(self.hook_rows()[0][3:], (0, 2, NOW + 90))
        for metric in ('configured', 'pending', 'retry_attempts'):
            value = 2 if metric == 'retry_attempts' else 1
            self.assertIn(f'oci_guard_notification_{metric}{{channel="switch_hook"}} {value}\n',
                          self.engine.metrics())
        self.assertNotIn(URL, self.log.getvalue())
        self.assertNotIn(SECRET, self.log.getvalue())

    def test_external_change_is_independent_of_simulated_switch_plans(self):
        self.setup_engine(dry=True)
        self.assertEqual(self.switch(), 'dry_run')
        self.assertEqual(self.hook_rows(), [])
        self.external_change(IPS[1])
        [(_, kind, payload, *rest)] = self.hook_rows()
        self.assertEqual(kind, 'external_dns_change')
        self.assertEqual(json.loads(payload), dict(event=kind, domain=DOMAIN, from_ip=IPS[0],
                                                   to_ip=IPS[1], ts=self.now))
        self.wake.assert_called_once_with()

    def test_filter_only_queues_confirmed_switch(self):
        self.setup_engine(SWITCH_HOOK_EVENTS='dns_switch, dns_switch')
        self.assertEqual(self.notifier.hook_events, {'dns_switch'})
        self.external_change(IPS[1])
        self.assertEqual(self.hook_rows(), [])
        self.wake.assert_not_called()
        self.external_change(IPS[0])
        self.now += 1000
        self.assertEqual(self.switch(), 'switch_confirmed')
        self.assertEqual([row[1] for row in self.hook_rows()], ['dns_switch'])

    def test_pending_and_failed_switch_do_not_queue_until_confirmed(self):
        self.setup_engine()
        self.assertEqual(self.engine.manual(IPS[1]), 'inhibited')
        self.dns.uncertain = True
        self.assertEqual(self.switch(), 'pending_reconciliation')
        kinds = {row[0] for row in self.engine.db.execute('SELECT kind FROM events')}
        self.assertTrue({'switch_blocked', 'dns_write_failed', 'uncertain_dns_write'} <= kinds)
        self.engine.alarm('probe_error', True, 'failed')
        self.engine.event('notification_test', 'test')
        self.engine.event('dns_switch', 'missing confirmation payload')
        self.assertEqual(self.hook_rows(), [])
        self.wake.assert_not_called()
        self.external_change(IPS[1])
        self.assertEqual([row[1] for row in self.hook_rows()], ['dns_switch'])

    def test_suppressed_in_flight_hook_cannot_requeue_itself(self):
        self.setup_engine()
        self.external_change(IPS[1])
        def fail_during_switch(*args):
            self.external_change(IPS[2])
            raise OSError('old request failed')
        with patch.object(self.notifier, 'send_hook', side_effect=fail_during_switch):
            self.notifier.drain(self.engine)
        stale, current = self.hook_rows()
        self.assertEqual(stale[3:5], (1, 0))
        self.assertEqual(current[3:5], (0, 0))
        with patch.object(self.notifier, 'send_hook') as send:
            self.notifier.drain(self.engine)
        send.assert_called_once_with(current[0], json.loads(current[2]))

    def test_new_hook_suppresses_scheduled_retry_only_for_hook_channel(self):
        self.setup_engine(TELEGRAM_BOT_TOKEN='example', TELEGRAM_CHAT_ID='1')
        self.external_change(IPS[1])
        with patch.object(self.notifier, 'send_hook', side_effect=OSError):
            self.notifier.drain(self.engine, ('switch_hook',))
        self.external_change(IPS[2])
        stale, current = self.hook_rows()
        self.assertEqual(stale[3:5], (1, 1))
        self.assertEqual(current[3:5], (0, 0))
        self.assertEqual(self.engine.db.execute(
            "SELECT delivered FROM outbox WHERE channel='telegram' ORDER BY event_id").fetchall(), [(0,), (0,)])

    def test_legacy_events_table_is_migrated_in_place(self):
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL, kind TEXT, message TEXT)')
            db.execute("INSERT INTO events VALUES (7, 1, 'legacy', 'keep me')")
        db.close()
        self.setup_engine()
        self.external_change(IPS[1])
        self.assertEqual(self.engine.db.execute('SELECT message,payload FROM events WHERE id=7').fetchone(),
                         ('keep me', None))
        self.assertEqual(self.hook_rows()[0][0], 8)

    def test_failed_outbox_insert_leaves_dns_change_for_next_readback(self):
        self.setup_engine()
        self.engine.db.executescript('''CREATE TRIGGER fail_hook BEFORE INSERT ON outbox
            WHEN NEW.channel='switch_hook' BEGIN SELECT RAISE(ABORT, 'injected failure'); END;''')
        self.external_change(IPS[1])
        self.assertEqual(self.engine.s['current'], IPS[0])
        self.assertEqual(self.hook_rows(), [])
        self.wake.assert_not_called()
        self.engine.db.execute('DROP TRIGGER fail_hook')
        self.engine.sync_dns()
        self.assertEqual(self.engine.s['current'], IPS[1])
        self.assertEqual([row[1] for row in self.hook_rows()], ['external_dns_change'])
        self.wake.assert_called_once_with()

    def test_optional_and_invalid_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertNotIn('switch_hook', Notifier().channels)
        for url in ('https://example.org/hook', 'http://localhost/hook', 'http://127.0.0.2',
                    'http://10.0.0.2', 'http://172.31.1.2', 'http://192.168.1.2', 'http://100.127.1.2'):
            with self.subTest(url=url), patch.dict(os.environ, dict(HOOK_ENV, SWITCH_HOOK_URL=url), clear=True):
                self.assertIn('switch_hook', Notifier().channels)
        for field, bad_values in {
            'SWITCH_HOOK_URL': ('http://8.8.8.8', 'http://192.0.2.1', 'http://100.128.0.1',
                                'http://local.example', 'http://0.0.0.0', 'http://[::1]',
                                'ftp://localhost', 'https://', 'https://example.org:65536',
                                'http://localhost@8.8.8.8', 'http://127.0.0.1\\@8.8.8.8'),
            'SWITCH_HOOK_SECRET': ('', 'too-short', 'replace-' + SECRET),
            'SWITCH_HOOK_EVENTS': ('dry_run_switch', 'startup', 'dns_switch,', 'dns_switch,unknown'),
        }.items():
            for value in bad_values:
                with self.subTest(field=field, value=value), patch.dict(os.environ, dict(HOOK_ENV, **{field: value}),
                                                                       clear=True):
                    with self.assertRaisesRegex(ValueError, field):
                        Notifier()


class MemorySocket:
    def __init__(self, request):
        self.input = io.BytesIO(request)
        self.output = b''

    def makefile(self, *args):
        return self.input

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        self.output += data


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        self.directory = Path(contexts.enter_context(tempfile.TemporaryDirectory()))
        self.config = self.directory / 'static-endpoints.json'
        self.original = dict(version='alpha0', locked=True, hostname='internal',
                             staticEndpoints=['8.8.8.8:41641', '9.9.9.9:12345'], other={'retained': True})
        self.config.write_text(json.dumps(self.original))
        self.config.chmod(0o640)
        self.args = argparse.Namespace(config=self.config, allowed_ips=None, env_file=None, endpoint_port=None,
                                       dry_run=False, no_fallback_restart=False, route_table=None, route_pref=5000,
                                       route_dev=None, route_gateway=None)
        self.log = contexts.enter_context(redirect_stdout(io.StringIO()))
        contexts.enter_context(patch.object(receiver.time, 'time', return_value=NOW))
        contexts.enter_context(patch.object(receiver, 'VERIFY_SECONDS', 0))
        self.run_command = contexts.enter_context(patch.object(receiver.subprocess, 'run'))

    def exchange(self, ip='1.1.1.1', *, ts=NOW, event_id=1, event='dns_switch', secret=SECRET, body=None,
                 header_ts=None, path='/hook', method='POST'):
        if body is None:
            body = json.dumps(dict(event_id=event_id, event=event, domain=DOMAIN,
                                   from_ip='8.8.8.8', to_ip=ip, ts=ts)).encode()
        timestamp = str(int(NOW) if header_ts is None else header_ts)
        signature = hmac.new(secret.encode(), (timestamp + '.').encode() + body, hashlib.sha256).hexdigest()
        return self.request(method, path, body, {
            'X-Guard-Timestamp': timestamp,
            'X-Guard-Signature': 'sha256=' + signature,
        })

    def request(self, method, path, body, headers):
        request = f'{method} {path} HTTP/1.0\r\nContent-Length: {len(body)}\r\n'
        request += ''.join(f'{name}: {value}\r\n' for name, value in headers.items())
        sock = MemorySocket((request + '\r\n').encode() + body)
        receiver.handler_for(self.args, SECRET.encode())(sock, ('127.0.0.1', 0), None)
        headers, data = sock.output.split(b'\r\n\r\n', 1)
        return int(headers.split()[1]), json.loads(data)

    def outcome(self, *responses):
        self.run_command.side_effect = [Mock(returncode=code, stdout=out) for code, out in responses]

    def commands(self):
        return [command.args[0] for command in self.run_command.call_args_list]

    def test_guardrails_and_health(self):
        self.assertEqual(self.exchange(path='/healthz', method='GET'), (200, {'healthy': True}))
        self.assertEqual(self.exchange(path='/other')[0], 404)
        self.assertEqual(self.exchange(body=b'x' * 4097)[0], 413)
        self.assertEqual(self.exchange(secret='b' * 32)[0], 401)
        self.assertEqual(self.exchange(header_ts=int(NOW) - 301)[0], 401)
        self.assertEqual(self.exchange(header_ts=int(NOW) + 301)[0], 401)
        self.assertEqual(self.exchange(ts=NOW + 301), (400, {'status': 'invalid_event'}))
        self.assertEqual(self.exchange(event='dry_run_switch')[0], 400)
        self.assertEqual(self.exchange(event_id=True)[0], 400)
        for bad in ('127.0.0.1', '100.64.0.2', '224.0.0.1', '192.0.2.1', '2001:4860::1'):
            with self.subTest(ip=bad):
                self.assertEqual(self.exchange(bad)[0], 400)
        self.assertEqual(json.loads(self.config.read_text()), self.original)
        self.run_command.assert_not_called()

    def test_outbox_retry_resigns_600_second_old_event_and_updates_receiver(self):
        event_time = NOW - 600
        url = 'http://127.0.0.1:8766/hook'
        with patch.dict(os.environ, dict(HOOK_ENV, SWITCH_HOOK_URL=url), clear=True):
            notifier = Notifier()
        engine = Engine(self.directory / 'guard.db', DNS(), channels=notifier.channels, clock=lambda: event_time)
        self.addCleanup(engine.db.close)
        engine.event('dns_switch', 'DNS confirmed', dict(event='dns_switch', domain=DOMAIN, ts=event_time,
                                                         from_ip='8.8.8.8', to_ip='1.1.1.1'))
        responses = []

        def deliver(request, timeout):
            status, result = self.request(request.get_method(), request.selector, request.data, request.headers)
            responses.append((status, result))
            return nullcontext(Mock(status=status))

        self.outcome((0, b''), (0, b'{"Self":{"Addrs":["1.1.1.1:41641"]}}'))
        with patch('guard.notify.http_opener') as opener, patch.object(receiver.time, 'time') as clock:
            open_request = opener.return_value.open
            clock.return_value = event_time
            open_request.side_effect = TimeoutError
            notifier.drain(engine)
            self.assertEqual(engine.db.execute('SELECT delivered,attempts FROM outbox').fetchone(), (0, 1))

            clock.return_value = NOW
            open_request.side_effect = deliver
            notifier.drain(engine)

        first, retry = [call.args[0] for call in open_request.call_args_list]
        first_headers = {key.lower(): value for key, value in first.header_items()}
        retry_headers = {key.lower(): value for key, value in retry.header_items()}
        self.assertEqual(first_headers['x-guard-timestamp'], str(int(event_time)))
        self.assertEqual(retry_headers['x-guard-timestamp'], str(int(NOW)))
        self.assertNotEqual(first_headers['x-guard-signature'], retry_headers['x-guard-signature'])
        self.assertEqual(first.data, retry.data)
        self.assertEqual(json.loads(retry.data)['ts'], event_time)
        self.assertEqual(responses, [(200, {'status': 'updated', 'endpoint': '1.1.1.1:41641'})])
        self.assertEqual(json.loads(self.config.read_text())['staticEndpoints'][0], '1.1.1.1:41641')
        self.assertEqual(engine.db.execute('SELECT delivered,attempts FROM outbox').fetchone(), (1, 2))

    def test_explicit_and_env_allowlists_fail_closed(self):
        self.args.allowed_ips = '8.8.8.8, 9.9.9.9'
        self.assertEqual(self.exchange()[0], 403)
        self.assertEqual(self.exchange('8.8.8.8')[1]['status'], 'already_current')
        self.args.allowed_ips = None
        self.args.env_file = self.directory / 'controller.env'
        self.args.env_file.write_text("ENTRY_IPS='9.9.9.9,8.8.8.8'\n")
        self.assertEqual(self.exchange(event_id=2)[0], 403)
        self.args.env_file.write_text('ENTRY_IPS="1.1.1.1" # updated by operator\n')
        self.args.dry_run = True
        self.assertEqual(self.exchange(event_id=2)[1]['status'], 'dry_run')
        self.args.env_file.write_text('ENTRY_IPS=\n')
        self.assertEqual(self.exchange(event_id=2)[0], 500)
        self.run_command.assert_not_called()

    def test_reload_preserves_fields_port_permissions_and_idempotency(self):
        self.outcome((0, b''), (0, b'{"Self":{"Endpoints":["1.1.1.1:41641"]}}'))
        with patch.object(receiver.os, 'replace', wraps=os.replace) as replace:
            self.assertEqual(self.exchange(), (200, {'status': 'updated', 'endpoint': '1.1.1.1:41641'}))
        originals = [call.args for call in replace.call_args_list if call.args[1] == self.config]
        self.assertEqual(len(originals), 1)
        self.assertEqual(originals[0][0].parent, self.config.parent)
        expected = dict(self.original, staticEndpoints=['1.1.1.1:41641', '9.9.9.9:12345'])
        self.assertEqual(json.loads(self.config.read_text()), expected)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o640)
        self.assertEqual(self.commands(), [('tailscale', 'debug', 'reload-config'), ('tailscale', 'status', '--json')])
        self.run_command.reset_mock()
        self.assertEqual(self.exchange()[1]['status'], 'already_current')
        self.assertEqual(self.exchange(event_id=2)[1]['status'], 'already_current')
        self.assertEqual(self.exchange('8.8.8.8', event_id=1)[1]['status'], 'ignored_stale')
        self.assertEqual(self.exchange('8.8.8.8', event_id=100, ts=NOW - 1)[1]['status'], 'ignored_stale')
        self.run_command.assert_not_called()

    def test_async_upstream_addrs_refresh_does_not_restart(self):
        self.outcome((0, b''), (0, b'{"Self":{"Addrs":[]}}'), (0, b'{"Self":{"Addrs":["1.1.1.1:41641"]}}'))
        with patch.object(receiver, 'VERIFY_SECONDS', 5), patch.object(receiver.time, 'sleep') as sleep:
            self.assertEqual(self.exchange()[1]['status'], 'updated')
        sleep.assert_called_once()
        self.assertNotIn(('systemctl', 'restart', 'tailscaled'), self.commands())

    def test_restart_fallback_on_failed_verification(self):
        self.outcome((0, b''), (0, b'{"Self":{"Addrs":[]}}'), (0, b''),
                     (0, b'{"Self":{"Addrs":["1.1.1.1:41641"]}}'))
        self.assertEqual(self.exchange()[1]['status'], 'updated')
        self.assertEqual(self.commands(), [('tailscale', 'debug', 'reload-config'), ('tailscale', 'status', '--json'),
                                          ('systemctl', 'restart', 'tailscaled'), ('tailscale', 'status', '--json')])

    def test_restart_fallback_on_failed_reload_and_failed_readback_returns_500(self):
        self.outcome((1, b''), (1, b''), (0, b''), (0, b'{"Self":{"Addrs":[]}}'))
        self.assertEqual(self.exchange(), (500, {'status': 'verification_failed'}))
        self.assertIn(('systemctl', 'restart', 'tailscaled'), self.commands())

    def test_retry_after_unverified_write_is_not_treated_as_already_current(self):
        self.args.no_fallback_restart = True
        self.outcome((0, b''), (0, b'{"Self":{"Addrs":[]}}'))
        self.assertEqual(self.exchange(event_id=2)[0], 500)
        self.assertNotIn(('systemctl', 'restart', 'tailscaled'), self.commands())
        self.assertEqual(self.exchange('8.8.8.8')[1]['status'], 'ignored_stale')
        self.outcome((0, b''), (0, b'{"Self":{"Addrs":["1.1.1.1:41641"]}}'))
        self.assertEqual(self.exchange(event_id=2)[1]['status'], 'updated')

    def test_invalid_or_missing_config_returns_500(self):
        for content in ('{invalid', '{"staticEndpoints":["1.1.1.1:41641"],"other":NaN}'):
            self.config.write_text(content)
            self.assertEqual(self.exchange()[0], 500)
        self.config.unlink()
        self.assertEqual(self.exchange()[0], 500)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.run_command.assert_not_called()

    def test_dry_run_accepts_override_and_never_writes(self):
        self.args.dry_run = True
        self.args.endpoint_port = 4444
        self.assertEqual(self.exchange(event='external_dns_change'),
                         (200, {'status': 'dry_run', 'from_endpoint': '8.8.8.8:41641', 'endpoint': '1.1.1.1:4444'}))
        self.assertEqual(list(self.directory.iterdir()), [self.config])
        self.assertEqual(json.loads(self.config.read_text()), self.original)
        self.run_command.assert_not_called()

    def test_cli_bind_and_secret_options(self):
        secret_file = self.directory / 'secret'
        secret_file.write_text(SECRET + '\n')
        for cli, environment in ((['--secret-file', str(secret_file)], {}), ([], {'SWITCH_HOOK_SECRET': SECRET})):
            with patch('sys.argv', [str(SCRIPT), *cli]), patch.dict(os.environ, environment, clear=True), \
                    patch.object(receiver, 'HTTPServer') as server:
                receiver.main()
            self.assertEqual(server.call_args.args[0], ('127.0.0.1', 8766))
        for address in ('0.0.0.0', '1.1.1.1', '::1'):
            with patch('sys.argv', [str(SCRIPT), '--bind', address]), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    receiver.main()

    def enable_routing(self):
        self.args.route_table = 200
        self.args.route_dev = 'ens3'
        self.args.route_gateway = '10.0.0.1'
        self.args.env_file = self.directory / 'controller.env'
        self.args.env_file.write_text("ENTRY_IPS='8.8.8.8,1.1.1.1'\nSOURCE_IPS=10.0.0.8,10.0.0.11\n"
                                      'FIXED_EGRESS_PRIVATE_IP=10.0.0.2\n')

    def receiver_cli(self, *options):
        with patch('sys.argv', [str(SCRIPT), '--config', str(self.config), *options]), \
                patch.dict(os.environ, {'SWITCH_HOOK_SECRET': SECRET}, clear=True), \
                patch.object(receiver, 'HTTPServer') as server, redirect_stderr(io.StringIO()):
            receiver.main()
            return server

    def route_replace(self, source, gateway='10.0.0.1', device='ens3'):
        return ('ip', '-4', 'route', 'replace', 'default', 'via', gateway, 'dev', device,
                'src', source, 'table', '200')

    def rule_command(self, action, udp_port='41641', proto='udp'):
        return ('ip', '-4', 'rule', action, 'pref', '5000', 'ipproto', proto,
                'sport', udp_port, 'lookup', '200')

    def route_verified(self):
        state = self.config.with_name('.' + self.config.name + '.hook-state')
        return json.loads(state.read_text())['verified']

    def test_route_cli_validation(self):
        self.enable_routing()
        env_file = ('--env-file', str(self.args.env_file))
        for options in [
            *(('--route-table', value, *env_file) for value in ('0', '52', '253', '255')),
            ('--route-table', '200'),
            ('--route-table', '200', '--allowed-ips', '8.8.8.8'),
            (*env_file, '--route-table', '200', '--route-pref', '0'),
            (*env_file, '--route-table', '200', '--route-pref', '32766'),
            (*env_file, '--route-table', '200', '--route-dev', '../ens3'),
            (*env_file, '--route-table', '200', '--route-gateway', '::1'),
        ]:
            with self.subTest(options=options), self.assertRaises(SystemExit) as error:
                self.receiver_cli(*options)
            self.assertNotEqual(error.exception.code, 0)
        for table, priority in (('1', '1'), ('252', '32765')):
            server = self.receiver_cli(*env_file, '--route-table', table, '--route-pref', priority, '--dry-run')
            server.return_value.__enter__.return_value.serve_forever.assert_called_once()
        self.run_command.assert_not_called()

    def test_invalid_address_mappings_fail_closed(self):
        self.enable_routing()
        for entries, sources, fixed in [
            ('8.8.8.8,1.1.1.1', '10.0.0.8', ''),
            ('8.8.8.8,8.8.8.8', '10.0.0.8,10.0.0.11', ''),
            ('8.8.8.8,1.1.1.1', '10.0.0.8,10.0.0.8', ''),
            ('8.8.8.8,192.0.2.1', '10.0.0.8,10.0.0.11', ''),
            ('8.8.8.8,1.1.1.1', '10.0.0.8,10.0.0.11', '10.0.0.11'),
            ('8.8.8.8,1.1.1.1', '10.0.0.8,127.0.0.1', ''),
            ('8.8.8.8,1.1.1.1', '10.0.0.8,9.9.9.9', ''),
            ('8.8.8.8,1.1.1.1', '10.0.0.8,0.0.0.0', ''),
        ]:
            with self.subTest(entries=entries, sources=sources, fixed=fixed):
                self.args.env_file.write_text(f'ENTRY_IPS={entries}\nSOURCE_IPS={sources}\nFIXED_EGRESS_PRIVATE_IP={fixed}\n')
                with self.assertRaises(SystemExit) as error:
                    self.receiver_cli('--route-table', '200', '--env-file', str(self.args.env_file))
                self.assertNotEqual(error.exception.code, 0)
                self.assertEqual(self.exchange()[0], 500)
        self.run_command.assert_not_called()

    def test_startup_restores_route_before_listening(self):
        self.enable_routing()
        defaults = [{'gateway': '10.0.0.99', 'dev': 'ens4', 'metric': 100}, {'gateway': '10.0.0.1', 'dev': 'ens3'}]
        expected = [('ip', '-4', '-j', 'route', 'show', 'default'), self.route_replace('10.0.0.8'),
                    ('ip', '-4', '-j', 'rule', 'show'), self.rule_command('add', '4444')]
        self.outcome((0, json.dumps(defaults).encode()), (0, b''), (0, b'[]'), (0, b''))
        with patch('sys.argv', [str(SCRIPT), '--config', str(self.config), '--route-table', '200',
                               '--env-file', str(self.args.env_file), '--endpoint-port', '4444']), \
                patch.dict(os.environ, {'SWITCH_HOOK_SECRET': SECRET}, clear=True), \
                patch.object(receiver, 'HTTPServer') as server:
            def listen(*args):
                self.assertEqual(self.commands(), expected)
                return server.return_value
            server.side_effect = listen
            receiver.main()
            server.return_value.__enter__.return_value.serve_forever.assert_called_once()
        self.assertIn('tailscale_hook_route_restored table=200', self.log.getvalue())
        self.assertEqual(json.loads(self.config.read_text()), self.original)

    def test_startup_route_failure_exits_before_http_server(self):
        self.enable_routing()
        self.outcome((1, b'private-output'))
        with patch('sys.argv', [str(SCRIPT), '--config', str(self.config), '--route-table', '200',
                               '--env-file', str(self.args.env_file)]), \
                patch.dict(os.environ, {'SWITCH_HOOK_SECRET': SECRET}, clear=True), \
                patch.object(receiver, 'HTTPServer') as server, self.assertRaises(SystemExit) as error:
            receiver.main()
        self.assertNotEqual(error.exception.code, 0)
        server.assert_not_called()
        self.assertIn('stage=route_restore type=RouteCommandError', self.log.getvalue())
        self.assertNotIn('private-output', self.log.getvalue())

    def test_startup_rejects_invalid_or_ambiguous_discovered_routes(self):
        self.enable_routing()
        for defaults in (
            [],
            [{'gateway': '::1', 'dev': 'ens3'}],
            [{'gateway': '10.0.0.1', 'dev': 'ens 3'}],
            [{'gateway': '10.0.0.1', 'dev': 'ens3'}, {'gateway': '10.0.0.2', 'dev': 'ens3'}],
        ):
            with self.subTest(defaults=defaults):
                self.run_command.reset_mock()
                self.outcome((0, json.dumps(defaults).encode()))
                with self.assertRaises(SystemExit) as error:
                    self.receiver_cli('--route-table', '200', '--env-file', str(self.args.env_file))
                self.assertNotEqual(error.exception.code, 0)
                self.assertEqual(self.commands(), [('ip', '-4', '-j', 'route', 'show', 'default')])

    def test_startup_existing_rule_is_idempotent(self):
        self.enable_routing()
        rules = [{'priority': 5000, 'table': 200, 'src': 'all', 'ipproto': 'udp', 'sport_start': '41641', 'sport_end': 41641}]
        self.outcome((0, b''), (0, json.dumps(rules).encode()))
        self.receiver_cli('--route-table', '200', '--env-file', str(self.args.env_file),
                          '--route-dev', 'ens3', '--route-gateway', '10.0.0.1')
        self.assertEqual(self.commands(), [self.route_replace('10.0.0.8'), ('ip', '-4', '-j', 'rule', 'show')])

    def test_startup_replaces_old_ports_without_touching_other_rules(self):
        self.enable_routing()
        rules = [{'priority': 5000, 'table': '200', 'ipproto': 'udp', 'sport': '41640'},
                 {'priority': 5000, 'table': 200, 'ipproto': 'udp', 'sport_start': 4000, 'sport_end': 4009},
                 {'priority': 5000, 'table': '52', 'ipproto': 'udp', 'sport': 41640},
                 {'priority': 5001, 'table': 200, 'ipproto': 'udp', 'sport': 41640}]
        self.outcome((0, b''), (0, json.dumps(rules).encode()), (0, b''), (0, b''), (0, b''))
        self.receiver_cli('--route-table', '200', '--env-file', str(self.args.env_file),
                          '--route-dev', 'ens3', '--route-gateway', '10.0.0.1')
        self.assertEqual(self.commands(), [self.route_replace('10.0.0.8'), ('ip', '-4', '-j', 'rule', 'show'),
                                          self.rule_command('del', '41640'), self.rule_command('del', '4000-4009'),
                                          self.rule_command('add')])

    def test_route_keeps_correct_rule_when_removing_extra_rule_in_named_table(self):
        self.enable_routing()
        rules = [{'priority': 5000, 'table': '200', 'ipproto': 'udp', 'sport': 41641},
                 {'priority': 5000, 'table': '200', 'ipproto': 'tcp', 'sport': 41641}]
        named = [dict(row, table='tailscale_entry') for row in rules]
        self.outcome((0, b''), (0, json.dumps(named).encode()), (0, json.dumps(rules).encode()), (0, b''))
        self.assertEqual(self.exchange('8.8.8.8')[1]['status'], 'already_current')
        self.assertEqual(self.commands(), [self.route_replace('10.0.0.8'), ('ip', '-4', '-j', 'rule', 'show'),
                                          ('ip', '-4', '-j', '-N', 'rule', 'show'),
                                          self.rule_command('del', proto='tcp')])

    def test_route_removes_exact_rule_before_broad_legacy_rule_then_rebuilds(self):
        self.enable_routing()
        rules = [{'priority': 5000, 'table': 200},
                 {'priority': 5000, 'table': 200, 'ipproto': 'udp', 'sport': 41641}]
        self.outcome((0, b''), (0, json.dumps(rules).encode()), (0, b''), (0, b''), (0, b''))
        self.assertEqual(self.exchange('8.8.8.8')[1]['status'], 'already_current')
        self.assertEqual(self.commands()[2:], [
            self.rule_command('del'), ('ip', '-4', 'rule', 'del', 'pref', '5000', 'lookup', '200'),
            self.rule_command('add'),
        ])

    def test_route_never_deletes_unrecognized_rule_selectors(self):
        self.enable_routing()
        rules = [{'priority': 5000, 'table': 200, 'ipproto': 'udp', 'sport': 41640, 'fwmark': '0x1'}]
        self.outcome((0, b''), (0, json.dumps(rules).encode()))
        self.assertEqual(self.exchange()[0], 500)
        self.assertEqual(self.commands(), [self.route_replace('10.0.0.11'), ('ip', '-4', '-j', 'rule', 'show')])
        self.assertFalse(self.route_verified())

    def test_switch_updates_route_and_rule_before_writing_config_and_reloading(self):
        self.enable_routing()
        self.args.endpoint_port = 4444
        events = []
        expected = [self.route_replace('10.0.0.11'), ('ip', '-4', '-j', 'rule', 'show'),
                    self.rule_command('add', '4444'), 'write_config',
                    ('tailscale', 'debug', 'reload-config'), ('tailscale', 'status', '--json')]
        outputs = [b'', b'[]', b'', b'', b'{"Self":{"Addrs":["1.1.1.1:4444"]}}']
        real_write = receiver.write_json

        def run(cmd, **kwargs):
            events.append(cmd)
            return Mock(returncode=0, stdout=outputs.pop(0))

        def write(path, *args):
            if path == self.config:
                events.append('write_config')
            real_write(path, *args)

        self.run_command.side_effect = run
        with patch.object(receiver, 'write_json', side_effect=write):
            self.assertEqual(self.exchange(), (200, {'status': 'updated', 'endpoint': '1.1.1.1:4444'}))
        self.assertEqual(events, expected)
        self.assertTrue(self.route_verified())

    def test_route_failures_leave_event_unverified_for_retry(self):
        self.enable_routing()
        for responses in [
            [(1, b'')],
            [(0, b''), (1, b'')],
            [(0, b''), (0, b'[]'), (1, b'')],
            [(0, b''), (0, b'[{"priority":5000,"table":200,"ipproto":"udp","sport":41640}]'), (1, b'')],
        ]:
            with self.subTest(responses=responses):
                self.run_command.reset_mock()
                self.outcome(*responses)
                self.assertEqual(self.exchange()[0], 500)
                self.assertFalse(self.route_verified())
                self.assertEqual(json.loads(self.config.read_text()), self.original)
                self.assertTrue(all(cmd[:2] == ('ip', '-4') for cmd in self.commands()))
        self.outcome((0, b''), (0, b'[]'), (0, b''), (0, b''), (0, b'{"Self":{"Addrs":["1.1.1.1:41641"]}}'))
        self.assertEqual(self.exchange()[1]['status'], 'updated')
        self.assertTrue(self.route_verified())

    def test_already_current_retries_failed_route_without_reloading(self):
        self.enable_routing()
        self.outcome((1, b''))
        self.assertEqual(self.exchange('8.8.8.8')[0], 500)
        self.assertFalse(self.route_verified())
        self.run_command.reset_mock()
        self.outcome((0, b''), (0, b'[]'), (0, b''))
        self.assertEqual(self.exchange('8.8.8.8')[1]['status'], 'already_current')
        self.assertEqual(self.commands(), [self.route_replace('10.0.0.8'),
                                          ('ip', '-4', '-j', 'rule', 'show'), self.rule_command('add')])
        self.assertTrue(self.route_verified())

    def test_dry_run_previews_route_without_commands_or_writes(self):
        self.enable_routing()
        self.args.dry_run = True
        self.assertEqual(self.exchange(), (200, {
            'status': 'dry_run', 'from_endpoint': '8.8.8.8:41641', 'endpoint': '1.1.1.1:41641',
            'route_table': 200, 'route_source_ip': '10.0.0.11',
        }))
        self.assertEqual(json.loads(self.config.read_text()), self.original)
        self.assertEqual(set(self.directory.iterdir()), {self.args.env_file, self.config})
        self.run_command.assert_not_called()

    def test_unit_allows_netlink_and_waits_for_network_online(self):
        unit = (SCRIPT.parent / 'systemd/oci-ip-guard-tailscale-hook.service').read_text()
        settings = dict(line.split('=', 1) for line in unit.splitlines() if line and not line.startswith(('#', '[')))
        self.assertIn('network-online.target', settings['After'].split())
        self.assertIn('tailscaled.service', settings['After'].split())
        self.assertIn('network-online.target', settings['Wants'].split())
        self.assertIn('AF_NETLINK', settings['RestrictAddressFamilies'].split())
        self.assertEqual(settings['Restart'], 'on-failure')


if __name__ == '__main__':
    unittest.main()
