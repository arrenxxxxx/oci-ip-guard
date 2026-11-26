import base64
import hashlib
import hmac
import ipaddress
import json
import os
import time
from urllib.parse import urlsplit
from urllib.request import Request
from .common import http_opener, request, secret, signature
from .engine import SWITCH_EVENTS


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

    def send(self, channel, message):
        if channel == 'feishu':
            payload = {'msg_type':'text','content':{'text':message}}
            if self.signing:
                ts = str(int(time.time()))
                payload.update(timestamp=ts, sign=base64.b64encode(hmac.new(
                    (ts+'\n'+self.signing).encode(), b'', hashlib.sha256).digest()).decode())
            result = request(self.feishu, payload)
            if result.get('code', result.get('StatusCode')) != 0:
                raise RuntimeError('Feishu rejected notification')
        elif channel == 'telegram':
            result = request('https://api.telegram.org/bot'+self.telegram+'/sendMessage',
                             {'chat_id':self.chat,'text':message})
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
            rows = engine.db.execute(f'''SELECT o.event_id,o.channel,o.attempts,e.ts,e.kind,e.message,e.payload
                FROM outbox o JOIN events e ON o.event_id=e.id
                WHERE delivered=0 AND next_at<=? AND channel IN ({placeholders})
                ORDER BY event_id LIMIT 4''', (time.time(), *channels)).fetchall()
        for event_id, channel, attempts, ts, kind, message, payload in rows:
            try:
                if channel == 'switch_hook':
                    with engine.lock:
                        pending = engine.db.execute('SELECT 1 FROM outbox WHERE event_id=? AND channel=? AND delivered=0',
                                                    (event_id, channel)).fetchone()
                    if not pending:
                        continue
                    self.send_hook(event_id, json.loads(payload))
                else:
                    self.send(channel, f'[OCI IP Guard] #{event_id} {kind}\n{message}\nUTC {time.strftime("%Y-%m-%d %H:%M:%S",time.gmtime(ts))}')
                delivered = 1
            except Exception as error:
                # Never print exception text: HTTP exceptions can contain webhook/token URLs.
                print(f'notification_error channel={channel} type={type(error).__name__}', flush=True)
                delivered = 0
            with engine.lock:
                engine.db.execute('UPDATE outbox SET delivered=?,attempts=attempts+1,next_at=? WHERE event_id=? AND channel=? AND delivered=0',
                    (delivered, time.time()+min(3600,30*2**min(attempts,7)),event_id,channel))
                engine.db.commit()
