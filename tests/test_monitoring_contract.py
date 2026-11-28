"""Static deployment/monitoring contracts. Never connects to Cloudflare."""
import json
from pathlib import Path
import re
import unittest

try:
    import yaml
except ModuleNotFoundError:
    yaml = None

ROOT = Path(__file__).resolve().parent.parent


class MonitoringContractTest(unittest.TestCase):
    def read_alert_rules(self):
        source = (ROOT / 'monitoring/alerts.yaml').read_text()
        if yaml is not None:
            groups = yaml.safe_load(source)['groups']
            self.assertEqual([group['name'] for group in groups], ['oci-ip-guard'])
            return groups[0]['rules']

        # Recognize the file's YAML subset when PyYAML is unavailable.
        header, *blocks = source.rstrip('\n').split('\n      - alert: ')
        self.assertEqual(header, 'groups:\n  - name: oci-ip-guard\n    rules:')
        rule_pattern = re.compile(
            r'(?P<alert>OciGuard\w+)\n'
            r'        expr: (?P<expr>[a-z][^\n]*)\n'
            r'(?:        for: (?P<duration>\d+m)\n)?'
            r'        labels: \{severity: (?P<severity>critical|warning|info)\}\n'
            r'        annotations:\n'
            r"          summary: '(?P<summary>(?:[^'\n]|'')+)'\n"
            r"          description: '(?P<description>(?:[^'\n]|'')+)'"
        )
        rules = []
        for block in blocks:
            match = rule_pattern.fullmatch(block)
            self.assertIsNotNone(match, f'Invalid alert rule: {block}')
            values = match.groupdict()
            self.assertNotRegex(values['expr'], r':\s|\s#|\s$')
            rule = {'alert': values['alert'], 'expr': values['expr'],
                    'labels': {'severity': values['severity']},
                    'annotations': {key: values[key].replace("''", "'")
                                    for key in ('summary', 'description')}}
            if values['duration'] is not None:
                rule['for'] = values['duration']
            rules.append(rule)
        return rules

    def test_example_requires_explicit_mode(self):
        values = {}
        for line in (ROOT / 'deploy/controller/.env.example').read_text().splitlines():
            if line and not line.startswith('#'):
                key, value = line.split('=', 1)
                values[key] = value
        self.assertEqual(values['RUN_MODE'], '')
        self.assertEqual(values['ENABLE_DNS_WRITES'], '')
        self.assertNotIn('DRY_RUN', values)

    def test_compose_does_not_override_mode_or_confirmation(self):
        compose = (ROOT / 'deploy/controller/compose.yaml').read_text()
        self.assertIn('env_file: .env', compose)
        self.assertNotIn('RUN_MODE', compose)
        self.assertNotIn('DRY_RUN', compose)
        self.assertNotIn('ENABLE_DNS_WRITES', compose)

    def test_dashboard_prioritizes_actual_availability(self):
        dashboard = json.loads((ROOT / 'monitoring/dashboard.json').read_text())
        panels = dashboard['panels']
        first = panels[0]
        self.assertEqual(first['gridPos']['y'], 0)
        self.assertIn('oci_guard_auto_switch_available', first['targets'][0]['expr'])
        self.assertIn('oci_guard_mode_simulate', first['targets'][0]['expr'])
        self.assertTrue(first['targets'][0]['instant'])
        labels = first['fieldConfig']['defaults']['mappings'][0]['options']
        self.assertEqual(labels['0']['text'], '暂不可用')
        self.assertEqual(labels['1']['text'], '仅观察 · 不改 DNS')
        self.assertEqual(labels['2']['text'], '已就绪')
        self.assertIn('无当前数据', first['fieldConfig']['defaults']['noValue'])
        all_panels = panels + [child for p in panels for child in p.get('panels', [])]
        expressions = ' '.join(t['expr'] for p in all_panels for t in p.get('targets', []))
        for metric in ('oci_guard_worker_healthy', 'oci_guard_sample_valid',
                       'oci_guard_dns_record_ready', 'oci_guard_auto_switch_blocked'):
            self.assertIn(metric, expressions)
        self.assertEqual(len({p['id'] for p in all_panels}), len(all_panels))

    def test_alerts_distinguish_simulation_success_and_failure(self):
        rules = self.read_alert_rules()
        alerts = {rule['alert']: rule for rule in rules}
        self.assertEqual(len(alerts), len(rules))
        self.assertEqual(alerts.keys(), {'OciGuard' + suffix for suffix in (
            'ControllerDown', 'LocalProbeOffline', 'UnsafeProbe', 'NotificationFailure',
            'DnsError', 'SimulationMode', 'AutoSwitchUnavailable', 'SwitchProtection',
            'SimulatedFailover', 'DnsSwitchConfirmed', 'DnsWriteFailed', 'FailoverBlocked',
            'EntryIpFault',
        )})
        for suffix in ('SimulationMode', 'SimulatedFailover'):
            self.assertIn('DNS 未修改', alerts['OciGuard' + suffix]['annotations']['summary'])
        for suffix, kind in (('SimulatedFailover', 'dry_run_switch'),
                             ('DnsSwitchConfirmed', 'dns_switch'),
                             ('DnsWriteFailed', 'dns_write_failed'),
                             ('FailoverBlocked', 'switch_blocked')):
            self.assertIn(f'kind="{kind}"', alerts['OciGuard' + suffix]['expr'])
        entry = alerts['OciGuardEntryIpFault']
        self.assertEqual(entry['expr'], 'oci_guard_ip_fault == 1')
        self.assertEqual(entry['for'], '0m')
        self.assertEqual(entry['labels'], {'severity': 'warning'})
        self.assertIn('{{ $labels.ip }}', entry['annotations']['summary'])

    def test_alert_annotations_use_concise_chinese(self):
        old_phrases = (
            'OCI IP Guard controller unavailable', 'Local probe heartbeat expired',
            'Source-IP mapping or default-egress controls failed', 'Notification delivery is retrying',
            'DNS read failed or write requires reconciliation', '本次未发起新的 DNS 写入',
            '保护条件不会因告警送达而解除', '普通故障告警不是切换成功通知',
        )
        for rule in self.read_alert_rules():
            annotations = rule['annotations']
            self.assertEqual(annotations.keys(), {'summary', 'description'})
            for key, value in annotations.items():
                with self.subTest(alert=rule['alert'], annotation=key):
                    self.assertRegex(value, r'[\u4e00-\u9fff]')
                    self.assertNotIn('\n', value)
                    for phrase in old_phrases:
                        self.assertNotIn(phrase, value)

    def test_telegram_template_formats_and_escapes_alerts(self):
        template = (ROOT / 'monitoring/grafana-telegram-template.tmpl').read_text()
        self.assertNotRegex(re.sub(r'\{\{[^{}]*\}\}', '', template), r'\{\{|\}\}')
        for fragment in (
            'eq .Status "firing"', 'eq .Status "resolved"',
            'eq .Labels.severity "info"', 'eq .Labels.severity "warning"',
            '✅ <b>事件通知</b>', '⚠️ <b>监控提醒</b>', '🚨 <b>监控告警</b>', '✅ <b>已恢复正常</b>',
            '.Labels.alertname | html', 'ne .Annotations.summary .Labels.alertname',
            '.Annotations.summary | html', '.Annotations.description | html',
            'with .Labels.ip', '<b>入口 IP</b>：<code>%s</code>" $notice (. | html)',
            'with .Labels.reason', '$reason | html', 'with .Labels.channel', '$channel | html',
            '.StartsAt', '.EndsAt', 'tz "Asia/Shanghai"', 'date "2006-01-02 15:04:05 (-07:00)" | html',
            '.Annotations.dashboard_url', '.DashboardURL', '查看监控看板', '$dashboard | html',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, template)

    def test_telegram_template_translates_protection_reasons_and_channels(self):
        template = (ROOT / 'monitoring/grafana-telegram-template.tmpl').read_text()
        for variable, translations in (
            ('reason', {
                'configuration': '运行模式未配置或未确认', 'dns_read': 'Cloudflare 记录读取失败',
                'dns_record': 'DNS 记录未通过校验', 'pending_write': '存在待确认的 DNS 写入',
                'sample_stale': '探测样本未就绪或已过期', 'source_mapping': '源 IP 映射未通过校验',
                'internet': '默认出口外网探测失败', 'cooldown': '切换冷却期未结束',
                'healthy_backup': '暂无连续健康的备用 IP',
            }),
            ('channel', {'feishu': '飞书', 'telegram': 'Telegram', 'switch_hook': '切换后 Hook'}),
        ):
            self.assertIn(f'${variable} := .', template)
            for code, label in translations.items():
                with self.subTest(code=code):
                    self.assertRegex(template, rf'eq \. "{code}"\s*-\}}\}}\s*'
                                               rf'\{{\{{-\s*\${variable} = "{label}"')


if __name__ == '__main__':
    unittest.main()
