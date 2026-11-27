import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html import escape
from urllib.parse import urlsplit
from urllib.request import Request
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from .common import (DOMAIN, SWITCH_EVENTS, configured_credentials, http_opener,
                     redact_credentials, request, secret, signature)


SHANGHAI = 'Asia/Shanghai'
FIXED_ZONES = dict.fromkeys((SHANGHAI, 'Asia/Hong_Kong', 'Asia/Taipei', 'Asia/Singapore', 'CST', 'PRC'), 8)
FIXED_ZONES.update({'Asia/Tokyo': 9, 'UTC': 0, 'GMT': 0})
FEISHU_COLORS = {'good': 'green', 'warn': 'orange', 'bad': 'red', 'info': 'blue'}
CHANNEL_LABELS = {'feishu': '飞书', 'telegram': 'Telegram', 'switch_hook': '切换后 Hook'}
MODE_LABELS = {'live': '真实自动切换', 'simulate': '模拟观察（不改 DNS）', 'unconfigured': '未配置（禁止切换）'}
BLOCK_REASONS = {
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
MANUAL_RESULTS = {
    'switch_confirmed': '切换成功，Cloudflare 读回已确认',
    'already_current': '目标入口已生效',
    'cooldown': '冷却期未结束',
    'no_healthy_backup': '目标入口尚未连续健康',
    'inhibited': '保护条件未满足，切换已拦截',
    'dry_run': '模拟完成，DNS 未修改',
    'pending_reconciliation': '写入结果待确认，已暂停重试',
}
RECOVERY_LABELS = {
    'dns_error': 'Cloudflare 读取',
    'monitor_offline': '本地探测心跳',
    'monitor_internet': '默认出口网络',
    'nas_offline': '本地探测心跳',
    'nas_internet': '默认出口网络',
    'unsafe_route': '源 IP 映射校验',
    'all_down': '入口整体可用性',
    'probe_error': '本地探测',
    'uncertain_dns_write': 'DNS 写入状态',
}


class Code(str):
    """A value to render as inline code."""


STATUS_ALARMS = {
    'monitor_offline': ('🚨', '本地探测心跳中断', 'bad', '超过阈值未收到新探测样本',
                        '自动切换已暂停，请检查容器与探测日志'),
    'monitor_internet': ('⚠️', '默认出口网络异常', 'warn', '外网对照探测失败',
                         '已暂停自动切换，请检查主机外网'),
    'unsafe_route': ('⚠️', '源 IP 映射校验失败', 'warn', '公网与私网源地址绑定未通过核验',
                     ('已暂停自动切换，请检查 ', Code('ENTRY_IPS'), ' 与 ', Code('SOURCE_IPS'), ' 顺序')),
}

Inline = str | tuple[str, ...]
RECONCILE = Code('./ip-guard reconcile')


@dataclass(frozen=True)
class Notification:
    title: str
    level: str = 'info'
    icon: str = 'ℹ️'
    fields: tuple[tuple[str, Inline], ...] = ()
    note: Inline = ''
    event_id: int | None = None
    ts: float | None = None


def parse_timezone(name):
    if name:
        try:
            return ZoneInfo(name)
        except (ValueError, ZoneInfoNotFoundError):
            pass
    if name in FIXED_ZONES:
        return timezone(timedelta(hours=FIXED_ZONES[name]))
    match = re.fullmatch(r'(?:UTC)?([+-])([0-9]{1,2})(?::([0-9]{2}))?', name)
    if match:
        sign, hours, minutes = match.groups()
        hours, minutes = int(hours), int(minutes or 0)
        if hours < 24 and minutes < 60:
            offset = timedelta(hours=hours, minutes=minutes)
            return timezone(offset if sign == '+' else -offset)
    raise ValueError('NOTIFY_TIMEZONE 必须是有效的时区名称或 UTC 偏移')


def resolve_timezone(env):
    name = env.get('NOTIFY_TIMEZONE', '').strip()
    if name:
        return parse_timezone(name)
    try:
        return parse_timezone(env.get('TZ', '').strip() or SHANGHAI)
    except ValueError:
        return parse_timezone(SHANGHAI)


def format_event_time(ts, tz):
    date = datetime.fromtimestamp(ts, tz=tz)
    offset = date.strftime('%z')
    return f'{date:%Y-%m-%d %H:%M:%S} ({offset[:3]}:{offset[3:5]})'


def code_value(value):
    return Code(value) if value else '未就绪'


def recovery_label(name):
    if name.startswith('ip_'):
        return '入口 ' + name[3:]
    return RECOVERY_LABELS.get(name, '系统状态')


def manual_result_label(result):
    return MANUAL_RESULTS.get(result, '结果待核对')


def block_reason_labels(codes):
    return list(dict.fromkeys(BLOCK_REASONS.get(code, '保护条件未满足') for code in codes))


def legacy_content(kind, message):
    if kind == 'startup' and ('legacy_config=' in message or '见 reasons' in message):
        return '服务已启动'
    if kind == 'notification_test' and message == 'Operator requested notification test':
        return '已请求发送通知测试'
    if kind == 'recovery' and message.endswith(' recovered'):
        return recovery_label(message.removesuffix(' recovered')) + '已恢复'
    if kind == 'reconcile' and message.startswith('Operator accepted current DNS'):
        return '已确认当前 DNS，重新采样并进入冷却'
    if kind == 'manual_request':
        target, _, result = message.partition(': ')
        if result in MANUAL_RESULTS:
            return f'{target}：{manual_result_label(result)}'
    if kind == 'external_dns_change' and message.endswith('; cooldown started'):
        return '检测到外部 DNS 变更，已进入冷却：' + message.removesuffix('; cooldown started').replace(' -> ', ' → ')
    if kind == 'switch_blocked' and message.startswith('自动切换受保护条件阻止；'):
        _, _, explanation = message.partition('）：')
        return f'自动切换已拦截：{explanation}' if explanation else '自动切换已拦截'
    if kind == 'probe_error' and message.startswith('Local probe failed: '):
        return '本地探测执行异常：' + message.removeprefix('Local probe failed: ')
    return message


def build_notification(kind, message, event_id=None, ts=None, *, payload=None, meta=None, domain=DOMAIN):
    kind = kind or '未知'
    message = '' if message is None else str(message)
    data = {**(meta or {}), **(payload or {})}
    domain_field = ('域名', code_value(data.get('domain') or domain))

    def notice(icon, title, level, fields=(), note=''):
        return Notification(title, level, icon, (domain_field, *fields), note, event_id, ts)

    def transition(label):
        return (label, (code_value(data.get('from_ip')), ' → ', code_value(data.get('to_ip'))))

    if meta is not None or payload:
        if kind == 'dns_switch':
            return notice('✅', 'DNS 已自动切换', 'good',
                          (transition('切换'), ('确认', 'Cloudflare 读回已确认')))
        if kind == 'external_dns_change':
            return notice('🔄', '检测到外部修改 DNS', 'warn',
                          (transition('变更'), ('保护', '已进入冷却期')),
                          '如非本人操作，请检查 Cloudflare DNS 记录')
        if kind == 'dry_run_switch':
            return notice('🧪', '达到切换条件（模拟模式）', 'warn',
                          (transition('建议切换'), ('实际变更', '无，仅模拟观察')))
        if kind == 'dns_write_failed':
            return notice('🚨', 'DNS 切换失败', 'bad',
                          (transition('目标切换'), ('异常类型', data.get('error_type') or '未知')),
                          ('写入结果未确认，已暂停重试。请核对 Cloudflare 后执行 ', RECONCILE))
        if kind == 'uncertain_dns_write':
            fields = []
            if data.get('from_ip') or data.get('to_ip'):
                fields.append(transition('原计划'))
            if data.get('actual'):
                fields.append(('当前记录', code_value(data['actual'])))
            return notice('🚨', 'DNS 写入结果待确认', 'bad', fields,
                          ('已锁定自动切换，请核对实际 DNS 后执行 ', RECONCILE))
        if kind == 'switch_blocked':
            fields = []
            if data.get('current'):
                fields.append(('当前入口', code_value(data['current'])))
            if data.get('target'):
                fields.append(('目标入口', code_value(data['target'])))
            fields.append(('拦截原因', '、'.join(block_reason_labels(data.get('reasons', ()))) or '保护条件未满足'))
            return notice('⛔', '自动切换已拦截', 'warn', fields,
                          ('可执行 ', Code('./ip-guard status'), ' 查看完整状态'))
        if kind.startswith('ip_') and {'success_ratio', 'failures', 'failure_ratio'} <= data.keys():
            ip = kind[3:]
            current = data.get('current')
            role = ('（当前生效）' if ip == current else '（备用）') if current else ''
            note = '正在检查备用入口状态' if ip == current else ''
            if data.get('dry_run'):
                note = '模拟模式，不会自动切换 DNS'
            ratio, rounds, threshold = data['success_ratio'], data['failures'], data['failure_ratio']
            return notice('⚠️', '入口线路异常', 'warn', (
                ('异常入口', (Code(ip), role)),
                ('探测结果', f'成功率 {ratio:.0%}（连续 {rounds} 轮低于 {threshold:.0%}）')), note)
        if kind == 'all_down':
            return notice('🚨', '全部入口异常', 'bad',
                          (('当前入口', code_value(data.get('current'))), ('备用入口', '无可用健康备用')),
                          '无法自动切换，请排查主机网络或机房线路')
        if kind in STATUS_ALARMS:
            icon, title, level, status, note = STATUS_ALARMS[kind]
            return notice(icon, title, level, (('状态', status),), note)
        if kind == 'dns_error':
            return notice('🚨', 'Cloudflare 读取失败', 'bad', (('异常类型', data.get('error_type') or '未知'),),
                          '自动切换已暂停，请检查 Cloudflare 凭据、记录配置或网络')
        if kind == 'probe_error':
            return notice('🚨', '本地探测执行异常', 'bad', (('异常类型', data.get('error_type') or '未知'),),
                          ('请运行 ', Code('./ip-guard logs'), ' 排查原因'))
        if kind == 'recovery':
            name = data.get('alarm', '')
            if name.startswith('ip_'):
                return notice('✅', '入口线路已恢复', 'good', (('恢复项', ('入口 ', Code(name[3:]))),))
            return notice('✅', '异常已恢复', 'good', (('恢复项', recovery_label(name)),))
        if kind == 'startup':
            channels = '、'.join(CHANNEL_LABELS[c] for c in data.get('channels', ()) if c in CHANNEL_LABELS)
            fields = [('运行模式', MODE_LABELS.get(data.get('mode'), MODE_LABELS['unconfigured'])),
                      ('通知渠道', channels or '无')]
            if data.get('config_hint'):
                fields.append(('配置提示', data['config_hint']))
            return notice('🚀', '服务已启动', 'info', fields)
        if kind == 'manual_request':
            result = data.get('result')
            level = {'switch_confirmed': 'good', 'already_current': 'info', 'dry_run': 'info'}.get(result, 'warn')
            return notice('🛠️', '手动切换结果', level, (
                ('目标入口', code_value(data.get('target'))), ('执行结果', manual_result_label(result))))
        if kind == 'reconcile':
            return notice('✅', '已确认当前 DNS 状态', 'good',
                          (('当前入口', code_value(data.get('current'))), ('后续动作', '已解除写入锁，重新采样并进入冷却')))
        if kind == 'notification_test':
            return notice('🔔', '通知测试', 'info', (('当前入口', code_value(data.get('current'))),
                          ('运行模式', MODE_LABELS.get(data.get('mode'), MODE_LABELS['unconfigured']))),
                          '通知通道工作正常')
    return notice('ℹ️', '系统通知', 'info', (('事件类型', Code(kind)), ('内容', legacy_content(kind, message))))


def footer(notification, tz):
    parts = ['OCI IP Guard']
    if notification.event_id is not None:
        parts.append(f'#{notification.event_id}')
    if notification.ts is not None:
        parts.append(format_event_time(notification.ts, tz))
    return ' · '.join(parts)


def inline_text(value, render):
    parts = value if isinstance(value, tuple) else (value,)
    return ''.join(render(part) for part in parts)


def render_feishu(notification, tz, credentials=()):
    def markdown(value):
        clean = redact_credentials(value, credentials)
        if isinstance(value, Code):
            code = ' '.join(clean.replace('`', '｀').splitlines())
            return f'`{code}`'
        return re.sub(r'([\\`*_~\[\]])', r'\\\1', escape(clean, quote=False))

    def div(content):
        return {'tag': 'div', 'text': {'tag': 'lark_md', 'content': content}}

    elements = [div('\n'.join(f'**{markdown(label)}**：{inline_text(value, markdown)}'
                              for label, value in notification.fields))] if notification.fields else []
    if notification.note:
        elements.append(div('💡 ' + inline_text(notification.note, markdown)))
    elements.extend([
        {'tag': 'hr'},
        {'tag': 'note', 'elements': [{'tag': 'plain_text', 'content': footer(notification, tz)}]},
    ])
    return {'msg_type': 'interactive', 'card': {
        'config': {'wide_screen_mode': True},
        'header': {'template': FEISHU_COLORS[notification.level], 'title': {
            'tag': 'plain_text',
            'content': redact_credentials(f'{notification.icon} {notification.title}', credentials)}},
        'elements': elements,
    }}


def render_telegram(notification, tz, credentials=()):
    def html(value):
        clean = escape(redact_credentials(value, credentials), quote=False)
        return f'<code>{clean}</code>' if isinstance(value, Code) else clean

    blocks = [f'{html(notification.icon)} <b>{html(notification.title)}</b>']
    if notification.fields:
        blocks.append('\n'.join(f'<b>{html(label)}</b>：{inline_text(value, html)}'
                                for label, value in notification.fields))
    if notification.note:
        blocks.append('💡 ' + inline_text(notification.note, html))
    blocks.append(f'<i>{html(footer(notification, tz))}</i>')
    return '\n\n'.join(blocks)


def decode_context(value):
    try:
        data = json.loads(value) if value is not None else None
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


LOCAL_NETWORKS = tuple(ipaddress.IPv4Network(net) for net in (
    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'))
HOOK_TIMEOUT = 20


def validate_hook_url(url):
    try:
        parsed = urlsplit(url)
        if (any(ord(char) <= 32 or ord(char) == 127 for char in url) or
                '\\' in url or '#' in url or not parsed.hostname or
                parsed.username is not None or parsed.port == 0):
            raise ValueError
        if parsed.scheme == 'https':
            return
        if parsed.scheme == 'http':
            if parsed.hostname == 'localhost':
                return
            address = ipaddress.IPv4Address(parsed.hostname)
            if any(address in net for net in LOCAL_NETWORKS):
                return
    except ValueError:
        pass
    raise ValueError('SWITCH_HOOK_URL requires HTTPS or HTTP to localhost or a permitted private IPv4') from None


class Notifier:
    def __init__(self):
        self.feishu = os.environ.get('FEISHU_WEBHOOK', '')
        self.signing = os.environ.get('FEISHU_SIGNING_SECRET', '')
        self.telegram = os.environ.get('TELEGRAM_BOT_TOKEN', '')
        self.chat = os.environ.get('TELEGRAM_CHAT_ID', '')
        self.hook_url = os.environ.get('SWITCH_HOOK_URL', '')
        events = os.environ.get('SWITCH_HOOK_EVENTS', '').strip()
        self.hook_events = frozenset(item.strip() for item in events.split(',')) if events else SWITCH_EVENTS
        if not self.hook_events <= SWITCH_EVENTS:
            raise ValueError('SWITCH_HOOK_EVENTS accepts only dns_switch and external_dns_change')
        if self.hook_url:
            validate_hook_url(self.hook_url)
            self.hook_secret = secret('SWITCH_HOOK_SECRET')
        self.channels = tuple(c for c, enabled in [('feishu', self.feishu),
                            ('telegram', self.telegram and self.chat), ('switch_hook', self.hook_url)] if enabled)
        if self.feishu and not self.feishu.startswith('https://open.feishu.cn/open-apis/bot/v2/hook/'):
            raise ValueError('Unexpected Feishu webhook origin')
        self.timezone = resolve_timezone(os.environ)
        self.credentials = configured_credentials()

    def send(self, channel, message):
        if isinstance(message, str):
            message = Notification('系统通知', fields=(('内容', message),))
        if channel == 'feishu':
            payload = render_feishu(message, self.timezone, self.credentials)
            if self.signing:
                ts = str(int(time.time()))
                payload.update(timestamp=ts, sign=base64.b64encode(hmac.new(
                    (ts+'\n'+self.signing).encode(), b'', hashlib.sha256).digest()).decode())
            result = request(self.feishu, payload)
            if result.get('code', result.get('StatusCode')) != 0:
                raise RuntimeError('Feishu rejected notification')
        elif channel == 'telegram':
            result = request('https://api.telegram.org/bot'+self.telegram+'/sendMessage',
                             {'chat_id': self.chat, 'text': render_telegram(message, self.timezone, self.credentials),
                              'parse_mode': 'HTML', 'disable_web_page_preview': True})
            if result.get('ok') is not True:
                raise RuntimeError('Telegram rejected notification')

    def send_hook(self, event_id, payload):
        body = json.dumps(dict(payload, event_id=event_id), sort_keys=True, separators=(',', ':')).encode()
        timestamp = str(int(time.time()))
        req = Request(self.hook_url, data=body, method='POST', headers={
            'Content-Type': 'application/json',
            'X-Guard-Timestamp': timestamp,
            'X-Guard-Signature': 'sha256=' + signature(self.hook_secret, (timestamp + '.').encode() + body),
        })
        with http_opener().open(req, timeout=HOOK_TIMEOUT) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError('Switch hook rejected notification')

    def drain(self, engine, channels=None):
        channels = self.channels if channels is None else channels
        if not channels:
            return
        placeholders = ','.join('?' for _ in channels)
        with engine.lock:
            rows = engine.db.execute(f'''SELECT o.event_id,o.channel,o.attempts,e.ts,e.kind,e.message,e.payload,e.meta
                FROM outbox o JOIN events e ON o.event_id=e.id
                WHERE delivered=0 AND next_at<=? AND channel IN ({placeholders})
                ORDER BY event_id LIMIT 4''', (time.time(), *channels)).fetchall()
        for event_id, channel, attempts, ts, kind, message, payload, meta in rows:
            try:
                if channel == 'switch_hook':
                    with engine.lock:
                        pending = engine.db.execute('SELECT 1 FROM outbox WHERE event_id=? AND channel=? AND delivered=0',
                                                    (event_id, channel)).fetchone()
                    if not pending:
                        continue
                    self.send_hook(event_id, json.loads(payload))
                else:
                    self.send(channel, build_notification(kind, message, event_id, ts,
                              payload=decode_context(payload), meta=decode_context(meta)))
                delivered = 1
            except Exception as error:
                # Never print exception text: HTTP exceptions can contain webhook/token URLs.
                print(f'notification_error channel={channel} type={type(error).__name__}', flush=True)
                delivered = 0
            with engine.lock:
                engine.db.execute('UPDATE outbox SET delivered=?,attempts=attempts+1,next_at=? WHERE event_id=? AND channel=? AND delivered=0',
                    (delivered, time.time()+min(3600,30*2**min(attempts,7)),event_id,channel))
                engine.db.commit()
