import base64
import hashlib
import hmac
import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfoNotFoundError

import test_guard as fixtures
from guard.common import DOMAIN, FRESH, IPS
from guard.engine import Engine
from guard.notify import (Code, Notification, Notifier, build_notification, format_event_time,
                          render_feishu, render_telegram, resolve_timezone)


TS = datetime(2026, 11, 26, 11, 25, tzinfo=timezone.utc).timestamp()
TZ = resolve_timezone({'NOTIFY_TIMEZONE': '+08:00'})
OLD, NEW = IPS[:2]
MOVE = {'from_ip': OLD, 'to_ip': NEW}
CHAT_ENV = {
    'FEISHU_WEBHOOK': 'https://open.feishu.cn/open-apis/bot/v2/hook/dummy-feishu-endpoint',
    'FEISHU_SIGNING_SECRET': 'dummy-feishu-secret',
    'TELEGRAM_BOT_TOKEN': 'dummy-telegram-token',
    'TELEGRAM_CHAT_ID': '42',
    'NOTIFY_TIMEZONE': '+08:00',
}


def make_notifier(**env):
    with patch.dict(os.environ, dict(CHAT_ENV, **env), clear=True):
        return Notifier()


class NotificationTextTest(unittest.TestCase):
    def notice(self, kind, meta=None, payload=None, message='旧内容'):
        return build_notification(kind, message, 42, TS, meta=meta, payload=payload)

    def test_event_titles_fields_and_tones_in_both_channels(self):
        cases = [
            ('dns_switch', None, MOVE, '✅ DNS 已自动切换', 'green', '确认', 'Cloudflare 读回已确认'),
            ('external_dns_change', None, MOVE, '🔄 检测到外部修改 DNS', 'orange', '保护', '已进入冷却期'),
            ('dry_run_switch', MOVE, None, '🧪 达到切换条件（模拟模式）', 'orange', '实际变更', '无，仅模拟观察'),
            ('dns_write_failed', dict(MOVE, error_type='TimeoutError'), None,
             '🚨 DNS 切换失败', 'red', '异常类型', 'TimeoutError'),
            ('uncertain_dns_write', dict(MOVE, actual=OLD), None,
             '🚨 DNS 写入结果待确认', 'red', '当前记录', OLD),
            ('switch_blocked', dict(current=OLD, reasons=['cooldown']), None,
             '⛔ 自动切换已拦截', 'orange', '拦截原因', '切换冷却期未结束'),
            ('ip_' + OLD, dict(current=OLD, success_ratio=0, failures=3, failure_ratio=0.5), None,
             '⚠️ 入口线路异常', 'orange', '探测结果', '成功率 0%（连续 3 轮低于 50%）'),
            ('all_down', {'current': OLD}, None, '🚨 全部入口异常', 'red', '备用入口', '无可用健康备用'),
            ('dns_error', {'error_type': 'OSError'}, None, '🚨 Cloudflare 读取失败', 'red', '异常类型', 'OSError'),
            ('monitor_offline', {}, None, '🚨 本地探测心跳中断', 'red', '状态', '超过阈值未收到新探测样本'),
            ('monitor_internet', {}, None, '⚠️ 默认出口网络异常', 'orange', '状态', '外网对照探测失败'),
            ('unsafe_route', {}, None, '⚠️ 源 IP 映射校验失败', 'orange', '状态', '公网与私网源地址绑定未通过核验'),
            ('probe_error', {'error_type': 'OSError'}, None,
             '🚨 本地探测执行异常', 'red', '异常类型', 'OSError'),
            ('startup', dict(mode='live', channels=['feishu', 'telegram', 'switch_hook']), None,
             '🚀 服务已启动', 'blue', '通知渠道', '飞书、Telegram、切换后 Hook'),
            ('manual_request', dict(target=NEW, result='cooldown'), None,
             '🛠️ 手动切换结果', 'orange', '执行结果', '冷却期未结束'),
            ('reconcile', {'current': NEW}, None, '✅ 已确认当前 DNS 状态', 'green',
             '后续动作', '已解除写入锁，重新采样并进入冷却'),
            ('notification_test', {'mode': 'simulate'}, None,
             '🔔 通知测试', 'blue', '当前入口', '未就绪'),
            ('legacy_event', None, None, 'ℹ️ 系统通知', 'blue', '内容', '旧内容'),
        ]
        footer = 'OCI IP Guard · #42 · 2026-11-26 19:25:00 (+08:00)'
        for kind, meta, payload, title, color, field, value in cases:
            with self.subTest(kind=kind):
                notification = self.notice(kind, meta, payload)
                card = render_feishu(notification, TZ)['card']
                telegram = render_telegram(notification, TZ)
                icon, title_body = title.split(' ', 1)
                self.assertEqual(card['header']['title']['content'], title)
                self.assertEqual(card['header']['template'], color)
                self.assertIn(f'{icon} <b>{title_body}</b>', telegram)
                feishu_fields = card['elements'][0]['text']['content']
                for line in (feishu_fields, telegram):
                    self.assertIn(DOMAIN, line)
                    self.assertIn(field, line)
                    self.assertIn(value, line)
                self.assertEqual(card['elements'][-1]['elements'][0]['content'], footer)
                self.assertTrue(telegram.endswith(f'<i>{footer}</i>'))
                self.assertEqual('💡' in telegram, kind not in {'dns_switch', 'dry_run_switch', 'startup',
                                                                  'manual_request', 'reconcile', 'legacy_event'})

    def test_all_recoveries_are_translated(self):
        cases = {
            'ip_' + OLD: f'入口 <code>{OLD}</code>',
            'dns_error': 'Cloudflare 读取',
            'monitor_offline': '本地探测心跳',
            'monitor_internet': '默认出口网络',
            'unsafe_route': '源 IP 映射校验',
            'all_down': '入口整体可用性',
            'probe_error': '本地探测',
            'uncertain_dns_write': 'DNS 写入状态',
        }
        for name, label in cases.items():
            with self.subTest(alarm=name):
                notification = self.notice('recovery', {'alarm': name})
                self.assertEqual(notification.level, 'good')
                self.assertIn(f'<b>恢复项</b>：{label}', render_telegram(notification, TZ))
                self.assertNotIn(name, render_telegram(notification, TZ))

    def test_all_manual_results_are_translated(self):
        cases = {
            'switch_confirmed': ('good', '切换成功'),
            'already_current': ('info', '目标入口已生效'),
            'cooldown': ('warn', '冷却期未结束'),
            'no_healthy_backup': ('warn', '目标入口尚未连续健康'),
            'inhibited': ('warn', '切换已拦截'),
            'dry_run': ('info', 'DNS 未修改'),
            'pending_reconciliation': ('warn', '写入结果待确认'),
        }
        for result, (level, label) in cases.items():
            with self.subTest(result=result):
                notification = self.notice('manual_request', dict(target=NEW, result=result))
                self.assertEqual(notification.level, level)
                self.assertIn(label, render_telegram(notification, TZ))
                self.assertNotIn(result, render_telegram(notification, TZ))

    def test_all_block_reasons_are_translated(self):
        reasons = {
            'configuration': '运行模式未配置或未确认',
            'cooldown': '切换冷却期未结束',
            'healthy_backup': '暂无连续健康的备用 IP',
            'target_health': '目标入口尚未连续健康',
            'source_mapping': '源 IP 映射未通过校验',
            'internet': '默认出口外网探测失败',
            'sample_stale': '探测样本未就绪或已过期',
            'dns_read': 'Cloudflare 记录读取失败',
            'dns_record': 'DNS 记录无效或未通过校验',
            'pending_write': '存在待确认的 DNS 写入',
            'prewrite': '写入前检查未通过',
        }
        notification = self.notice('switch_blocked', dict(reasons=list(reasons), current=OLD, target=NEW))
        text = render_telegram(notification, TZ)
        for code, label in reasons.items():
            with self.subTest(reason=code):
                self.assertIn(label, text)
                self.assertNotIn(code, text)
        self.assertNotIn('本次未发起', text)
        self.assertIn('<code>./ip-guard status</code>', text)

    def test_ip_role_controls_guidance_and_reconcile_command_is_inline(self):
        meta = dict(current=OLD, success_ratio=0, failures=3, failure_ratio=0.5)
        current = self.notice('ip_' + OLD, meta)
        self.assertIn('（当前生效）', render_telegram(current, TZ))
        self.assertEqual(current.note, '正在检查备用入口状态')
        backup = self.notice('ip_' + NEW, meta)
        self.assertIn('（备用）', render_telegram(backup, TZ))
        self.assertFalse(backup.note)
        simulated = self.notice('ip_' + NEW, dict(meta, dry_run=True))
        self.assertEqual(simulated.note, '模拟模式，不会自动切换 DNS')
        for kind in ('uncertain_dns_write', 'dns_write_failed'):
            text = render_telegram(self.notice(kind, {}), TZ)
            self.assertIn('<code>./ip-guard reconcile</code>', text)
        self.assertNotIn('原计划', render_telegram(self.notice('uncertain_dns_write', {}), TZ))

    def test_startup_mode_and_optional_configuration_hint(self):
        for mode, label in (('live', '真实自动切换'), ('simulate', '模拟观察（不改 DNS）'),
                            ('unconfigured', '未配置（禁止切换）')):
            with self.subTest(mode=mode):
                text = render_telegram(self.notice('startup', {'mode': mode}), TZ)
                self.assertIn(f'<b>运行模式</b>：{label}', text)
                self.assertIn('<b>通知渠道</b>：无', text)
                self.assertNotIn('配置提示', text)
        text = render_telegram(self.notice('startup', {'config_hint': '请明确设置 RUN_MODE'}), TZ)
        self.assertIn('<b>配置提示</b>：请明确设置 RUN_MODE', text)

    def test_legacy_messages_use_system_notice_without_debug_copy(self):
        cases = {
            'startup': '自动切换不可用（见 reasons）; legacy_config=False; notification_channels=[]',
            'recovery': 'dns_error recovered',
            'notification_test': 'Operator requested notification test',
            'switch_blocked': '自动切换受保护条件阻止；本次未发起新的 DNS 写入（如有 pending，实际记录仍需核对）',
        }
        for kind, message in cases.items():
            with self.subTest(kind=kind):
                notification = self.notice(kind, message=message)
                self.assertEqual(notification.title, '系统通知')
                text = render_telegram(notification, TZ)
                for phrase in ('legacy_config', '见 reasons', 'notification_channels=', 'recovered',
                               'Operator requested', '本次未发起'):
                    self.assertNotIn(phrase, text)

    def test_feishu_formats_literal_code_and_identifiers(self):
        notification = Notification('代码示例', fields=(('值', Code('a&<b>')), ('多行值', Code('a`\r\nb'))))
        fields = render_feishu(notification, TZ)['card']['elements'][0]['text']['content']
        self.assertEqual(fields, '**值**：`a&<b>`\n**多行值**：`a｀ b`')
        self.assertIn('<code>a&amp;&lt;b&gt;</code>', render_telegram(notification, TZ))

        unsafe = render_feishu(self.notice('unsafe_route', {}), TZ)['card']
        self.assertIn('`ENTRY_IPS` 与 `SOURCE_IPS`', unsafe['elements'][1]['text']['content'])
        legacy = render_feishu(self.notice('legacy_event'), TZ)['card']
        self.assertIn('**事件类型**：`legacy_event`', legacy['elements'][0]['text']['content'])


class TimezoneTest(unittest.TestCase):
    def test_precedence_and_offset_formatting(self):
        for env, expected in (
            ({}, '19:25:00 (+08:00)'),
            ({'TZ': 'Asia/Tokyo'}, '20:25:00 (+09:00)'),
            ({'TZ': 'UTC', 'NOTIFY_TIMEZONE': 'Asia/Shanghai'}, '19:25:00 (+08:00)'),
            ({'NOTIFY_TIMEZONE': 'UTC+8'}, '19:25:00 (+08:00)'),
            ({'NOTIFY_TIMEZONE': '+05:30'}, '16:55:00 (+05:30)'),
            ({'NOTIFY_TIMEZONE': '-05:00'}, '06:25:00 (-05:00)'),
            ({'NOTIFY_TIMEZONE': 'UTC'}, '11:25:00 (+00:00)'),
            ({'TZ': 'ignored/invalid'}, '19:25:00 (+08:00)'),
        ):
            with self.subTest(env=env):
                self.assertEqual(format_event_time(TS, resolve_timezone(env)), f'2026-11-26 {expected}')

    def test_uses_zoneinfo_when_available(self):
        with patch('guard.notify.ZoneInfo', return_value=timezone.utc) as lookup:
            self.assertIs(resolve_timezone({'NOTIFY_TIMEZONE': 'Asia/Shanghai'}), timezone.utc)
        lookup.assert_called_once_with('Asia/Shanghai')

    def test_fallback_when_system_tzdata_is_missing(self):
        with patch('guard.notify.ZoneInfo', side_effect=ZoneInfoNotFoundError):
            for name in ('Asia/Shanghai', 'Asia/Hong_Kong', 'Asia/Taipei', 'Asia/Singapore', 'CST', 'PRC'):
                with self.subTest(name=name):
                    self.assertTrue(format_event_time(TS, resolve_timezone({'TZ': name})).endswith('(+08:00)'))
            self.assertTrue(format_event_time(TS, resolve_timezone({'TZ': 'Asia/Tokyo'})).endswith('(+09:00)'))
            for name in ('GMT', 'UTC'):
                self.assertTrue(format_event_time(TS, resolve_timezone({'TZ': name})).endswith('(+00:00)'))

    def test_explicit_invalid_timezone_is_rejected(self):
        for name in ('Invalid/Private_ZZZ', '+24:00', 'UTC+08:60', '../UTC'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'NOTIFY_TIMEZONE') as raised:
                make_notifier(NOTIFY_TIMEZONE=name, TZ='UTC')
            self.assertNotIn('Private_ZZZ', str(raised.exception))

    def test_empty_notification_timezone_falls_back_to_tz_then_shanghai(self):
        for env, expected in (
            ({'NOTIFY_TIMEZONE': '', 'TZ': 'Asia/Tokyo'}, '20:25:00 (+09:00)'),
            ({'NOTIFY_TIMEZONE': ''}, '19:25:00 (+08:00)'),
            ({'NOTIFY_TIMEZONE': '  ', 'TZ': 'UTC'}, '11:25:00 (+00:00)'),
            ({'NOTIFY_TIMEZONE': '', 'TZ': ''}, '19:25:00 (+08:00)'),
            ({'NOTIFY_TIMEZONE': '', 'TZ': 'ignored/invalid'}, '19:25:00 (+08:00)'),
        ):
            with self.subTest(env=env):
                self.assertEqual(format_event_time(TS, make_notifier(**env).timezone), f'2026-11-26 {expected}')


class DeliveryTest(unittest.TestCase):
    def test_feishu_card_and_signed_request(self):
        notifier = make_notifier()
        notification = build_notification('dns_switch', '旧内容', 42, TS, payload=MOVE)
        with patch('guard.notify.time.time', return_value=TS), patch('guard.notify.request', return_value={'code': 0}) as send:
            notifier.send('feishu', notification)
        url, payload = send.call_args.args
        self.assertEqual(url, CHAT_ENV['FEISHU_WEBHOOK'])
        self.assertEqual(payload['msg_type'], 'interactive')
        timestamp = str(int(TS))
        key = (timestamp + '\n' + CHAT_ENV['FEISHU_SIGNING_SECRET']).encode()
        self.assertEqual(payload['timestamp'], timestamp)
        self.assertEqual(payload['sign'], base64.b64encode(hmac.new(key, b'', hashlib.sha256).digest()).decode())
        card = payload['card']
        self.assertEqual(card['config'], {'wide_screen_mode': True})
        self.assertEqual([e['tag'] for e in card['elements']], ['div', 'hr', 'note'])
        self.assertIn('**切换**：`' + OLD + '` → `' + NEW + '`', card['elements'][0]['text']['content'])

    def test_channel_response_checks_and_plain_string_compatibility(self):
        notifier = make_notifier(FEISHU_SIGNING_SECRET='')
        text = '普通通知 <&>'
        with patch('guard.notify.request', side_effect=[{'StatusCode': 0}, {'ok': True}, {'code': 1}, {'ok': False}]) as send:
            notifier.send('feishu', text)
            notifier.send('telegram', text)
            with self.assertRaisesRegex(RuntimeError, 'Feishu rejected'):
                notifier.send('feishu', text)
            with self.assertRaisesRegex(RuntimeError, 'Telegram rejected'):
                notifier.send('telegram', text)
        feishu, telegram = (call.args[1] for call in send.call_args_list[:2])
        self.assertNotIn('timestamp', feishu)
        self.assertNotIn('sign', feishu)
        self.assertIn('普通通知', feishu['card']['elements'][0]['text']['content'])
        self.assertIn('普通通知 &lt;&amp;&gt;', telegram['text'])

    def test_telegram_escapes_every_dynamic_part_and_disables_preview(self):
        content = '<b>&"'
        escaped = '&lt;b&gt;&amp;"'
        notification = Notification(content, icon=content, fields=((content, (Code(content), content)),),
                                    note=content, event_id=42, ts=TS)
        with patch('guard.notify.request', return_value={'ok': True}) as send:
            make_notifier().send('telegram', notification)
        url, payload = send.call_args.args
        self.assertTrue(url.endswith('/sendMessage'))
        self.assertEqual(payload['parse_mode'], 'HTML')
        self.assertIs(payload['disable_web_page_preview'], True)
        self.assertEqual(payload['chat_id'], '42')
        self.assertIn(f'{escaped} <b>{escaped}</b>', payload['text'])
        self.assertIn(f'<b>{escaped}</b>：<code>{escaped}</code>{escaped}', payload['text'])
        self.assertIn(f'💡 {escaped}', payload['text'])

    def test_legacy_events_migrate_in_place_and_send(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'state.db')
            db = sqlite3.connect(path)
            with db:
                db.execute('CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL, kind TEXT, message TEXT, payload TEXT)')
                db.execute('INSERT INTO events VALUES (42, ?, ?, ?, NULL)', (TS, 'legacy_event', '历史事件'))
                db.execute('CREATE TABLE outbox (event_id, channel, attempts DEFAULT 0, next_at DEFAULT 0, delivered DEFAULT 0)')
                db.execute("INSERT INTO outbox(event_id,channel) VALUES (42,'telegram')")
            db.close()
            engine = Engine(path, Mock())
            try:
                self.assertIn('meta', {column[1] for column in engine.db.execute('PRAGMA table_info(events)')})
                self.assertEqual(engine.db.execute('SELECT payload,meta FROM events WHERE id=42').fetchone(), (None, None))
                with patch('guard.notify.request', return_value={'ok': True}) as send:
                    make_notifier().drain(engine)
                text = send.call_args.args[1]['text']
                self.assertIn('<b>系统通知</b>', text)
                self.assertIn('legacy_event', text)
                self.assertIn('历史事件', text)
                self.assertIn('#42', text)
                self.assertEqual(engine.db.execute('SELECT delivered FROM outbox').fetchone(), (1,))
            finally:
                engine.db.close()

    def test_switch_hook_has_identical_body_and_signature_with_or_without_meta(self):
        secret = 'dummy-switch-key-' * 3
        notifier = make_notifier(SWITCH_HOOK_URL='https://example.invalid/switch', SWITCH_HOOK_SECRET=secret)
        for kind in ('dns_switch', 'external_dns_change'):
            payload = dict(MOVE, event=kind, domain=DOMAIN, ts=TS)
            deliveries = []
            for meta in (None, {'to_ip': 'wrong', 'status': 'chat only'}):
                engine = Engine(':memory:', Mock(), channels=('switch_hook',))
                try:
                    with redirect_stdout(io.StringIO()):
                        engine.event(kind, '切换', payload, meta)
                    with patch('guard.notify.time.time', return_value=TS), patch('guard.notify.http_opener') as opener:
                        network = opener.return_value.open
                        network.return_value.__enter__.return_value = Mock(status=204)
                        notifier.drain(engine, ('switch_hook',))
                    request = network.call_args.args[0]
                    deliveries.append((request.data, dict(request.header_items())))
                    self.assertEqual(json.loads(request.data), dict(payload, event_id=1))
                finally:
                    engine.db.close()
            self.assertEqual(*deliveries)
            body, headers = deliveries[0]
            signed = hmac.new(secret.encode(), f'{int(TS)}.'.encode() + body, hashlib.sha256).hexdigest()
            self.assertEqual(headers['X-guard-signature'], 'sha256=' + signed)

    def test_credentials_are_redacted_in_event_log_and_chat_content(self):
        env = dict(CHAT_ENV, CF_API_TOKEN='dummy-cloudflare-token', ADMIN_TOKEN='dummy-operator-token',
                   SWITCH_HOOK_URL='https://example.invalid/switch', SWITCH_HOOK_SECRET='dummy-hook-secret-' * 3)
        secrets = [value for key, value in env.items() if key not in ('TELEGRAM_CHAT_ID', 'NOTIFY_TIMEZONE')]
        secrets.extend(('https://example.invalid/old-unconfigured-hook', '123456:abcdefghijklmnopqrstuvwxyz_12345'))
        raw = '；'.join(secrets)
        engine = Engine(':memory:', Mock(), channels=('feishu', 'telegram'))
        try:
            log = io.StringIO()
            with patch.dict(os.environ, env, clear=True), redirect_stdout(log), \
                    patch('guard.notify.request', side_effect=[{'code': 0}, {'ok': True}]) as send:
                engine.event('legacy_event', raw)
                notifier = Notifier()
                notifier.drain(engine)
            notification = build_notification('startup', '', meta={'config_hint': raw})
            with patch('guard.notify.request', side_effect=[{'code': 0}, {'ok': True}]) as send_structured:
                notifier.send('feishu', notification)
                notifier.send('telegram', notification)
            feishu, telegram = (call.args[1] for call in send.call_args_list)
            card, message = (call.args[1] for call in send_structured.call_args_list)
            out = (log.getvalue() + feishu['card']['elements'][0]['text']['content'] + telegram['text'] +
                   card['card']['elements'][0]['text']['content'] + message['text'])
            self.assertIn('已隐藏', out)
            for value in secrets:
                self.assertNotIn(value, out)
        finally:
            engine.db.close()

    def test_short_credentials_preserve_domain_text_and_event_name(self):
        env = dict(CHAT_ENV, TELEGRAM_BOT_TOKEN='test', CF_API_TOKEN='t')
        log = io.StringIO()
        body = 'test endpoint at test.example.org'
        engine = Engine(':memory:', Mock())
        try:
            with patch.dict(os.environ, env, clear=True), redirect_stdout(log):
                engine.event('notification_test', body)
                notifier = Notifier()
            notification = build_notification('notification_test', body, domain='test.example.org')
            with patch('guard.notify.request', side_effect=[{'code': 0}, {'ok': True}]) as send:
                notifier.send('feishu', notification)
                notifier.send('telegram', notification)
            feishu, telegram = (call.args[1] for call in send.call_args_list)
            for text in (log.getvalue(), feishu['card']['elements'][0]['text']['content'], telegram['text']):
                self.assertIn('test.example.org', text)
                self.assertIn('notification_test', text)
                self.assertIn(body, text)
                self.assertNotIn('已隐藏', text)
        finally:
            engine.db.close()


class EngineEventTest(unittest.TestCase):
    setUp = fixtures.GuardTest.setUp
    tearDown = fixtures.GuardTest.tearDown
    sample = fixtures.GuardTest.sample
    step = fixtures.GuardTest.step
    three = fixtures.GuardTest.three
    exchange = fixtures.HttpBoundaryTest.exchange

    def event(self, kind):
        message, meta = self.e.db.execute('SELECT message,meta FROM events WHERE kind=? ORDER BY id DESC',
                                          (kind,)).fetchone()
        return message, json.loads(meta) if meta is not None else None

    def test_engine_records_event_time_context_for_failure_and_recovery(self):
        self.e.sync_dns()
        self.dns.uncertain = True
        self.assertEqual(self.three()[-1], 'pending_reconciliation')
        self.assertEqual(self.event('dns_write_failed')[1], dict(MOVE, error_type='TimeoutError'))
        self.assertEqual(self.event('uncertain_dns_write')[1], dict(MOVE, actual=OLD))
        self.assertEqual(self.event('ip_' + OLD)[1]['current'], OLD)
        self.assertEqual(self.e.reconcile(), 'reconciled')
        self.assertEqual(self.event('recovery'), ('DNS 写入状态已恢复', {'alarm': 'uncertain_dns_write'}))
        self.assertEqual(self.event('reconcile')[1], {'current': OLD})
        self.assertEqual(self.e.manual(NEW), 'inhibited')
        self.assertEqual(self.event('manual_request')[1], {'target': NEW, 'result': 'inhibited'})
        self.assertNotIn('inhibited', self.event('manual_request')[0])
        self.assertIn('sample_stale', self.event('switch_blocked')[1]['reasons'])

    def test_static_alarms_and_notification_test_capture_context(self):
        self.now += FRESH + 1
        self.e.tick()
        self.assertEqual(self.event('monitor_offline')[1], {})
        self.step(internet=False, direct=False)
        self.assertEqual(self.event('monitor_internet')[1], {})
        self.assertEqual(self.event('unsafe_route')[1], {})
        self.assertEqual(self.exchange('/test-notification', b'{}', {'Authorization': 'Bearer ' + 'a' * 32}), 200)
        self.assertEqual(self.event('notification_test'), ('已请求发送通知测试', {'current': OLD, 'mode': 'live'}))

    def test_startup_and_repeated_probe_failures_keep_event_and_logs(self):
        from guard.server import main

        env = dict(CHAT_ENV, RUN_MODE='live', ADMIN_TOKEN='dummy-admin-secret-' * 3, NOTIFY_TIMEZONE='')
        with patch.dict(os.environ, env, clear=True), patch('guard.server.Prober') as prober, \
                patch('guard.server.Cloudflare'), patch('guard.server.Engine', return_value=self.e), \
                patch('guard.server.threading.Thread') as thread, patch('guard.server.HTTPServer'):
            main()
            message, meta = self.event('startup')
            self.assertEqual(message, '服务已启动，未配置（禁止切换）')
            self.assertEqual(meta['channels'], ['feishu', 'telegram'])
            self.assertEqual(meta['mode'], 'unconfigured')
            self.assertIn('ENABLE_DNS_WRITES', meta['config_hint'])
            prober.return_value.cycle.side_effect = OSError('sensitive exception text')
            probe_worker = thread.call_args_list[-1].kwargs['target']
            log = io.StringIO()
            with redirect_stdout(log), patch('guard.server.time.sleep', side_effect=[None, StopIteration]), \
                    self.assertRaises(StopIteration):
                probe_worker()
        self.assertEqual(self.event('probe_error'), ('本地探测执行异常：OSError', {'error_type': 'OSError'}))
        self.assertEqual(self.e.db.execute("SELECT COUNT(*) FROM events WHERE kind='probe_error'").fetchone(), (1,))
        self.assertEqual(log.getvalue().splitlines().count('probe_error type=OSError'), 2)
        self.assertNotIn('sensitive exception text', log.getvalue())


if __name__ == '__main__':
    unittest.main()
