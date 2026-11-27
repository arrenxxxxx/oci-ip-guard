import hashlib
import hmac
import ipaddress
import json
import os
import re
import urllib.request

SWITCH_EVENTS = frozenset(('dns_switch', 'external_dns_change'))
CREDENTIAL_NAMES = ('ADMIN_TOKEN', 'CF_API_TOKEN', 'FEISHU_WEBHOOK', 'FEISHU_SIGNING_SECRET',
                    'TELEGRAM_BOT_TOKEN', 'SWITCH_HOOK_URL', 'SWITCH_HOOK_SECRET')
CREDENTIAL_TEXT = re.compile(r'https?://[^\s<>"\'`，。；、！）】]+|\b[0-9]{5,}:[A-Za-z0-9_-]{20,}\b', re.I)


def configured_credentials():
    return tuple(value for name in CREDENTIAL_NAMES if len(value := os.environ.get(name, '')) >= 8)


def redact_credentials(text, credentials):
    text = '' if text is None else str(text)
    if not credentials:
        return CREDENTIAL_TEXT.sub('[已隐藏]', text)
    patterns = [f'(?i:{CREDENTIAL_TEXT.pattern})',
                *(re.escape(value) for value in sorted(credentials, key=len, reverse=True))]
    return re.sub('|'.join(patterns), '[已隐藏]', text)


def integer(name, default, minimum=1, maximum=86400):
    value = int(os.environ.get(name, str(default)))
    if not minimum <= value <= maximum:
        raise ValueError(name + ' outside allowed range')
    return value


# Documentation-only addresses make the example safe to distribute.
IPS = [str(ipaddress.IPv4Address(ip.strip())) for ip in os.environ.get(
    'ENTRY_IPS', '192.0.2.10,198.51.100.20,203.0.113.30').split(',')]
if len(IPS) < 2 or len(set(IPS)) != len(IPS):
    raise ValueError('ENTRY_IPS requires at least two unique IPv4 addresses')
EGRESS_PUBLIC_IP = os.environ.get('FIXED_EGRESS_PUBLIC_IP', '').strip()
EGRESS_PRIVATE_IP = os.environ.get('FIXED_EGRESS_PRIVATE_IP', '').strip()
if bool(EGRESS_PUBLIC_IP) != bool(EGRESS_PRIVATE_IP):
    raise ValueError('Configure both FIXED_EGRESS_PUBLIC_IP and FIXED_EGRESS_PRIVATE_IP')
if EGRESS_PUBLIC_IP:
    EGRESS_PUBLIC_IP = str(ipaddress.IPv4Address(EGRESS_PUBLIC_IP))
    EGRESS_PRIVATE_IP = str(ipaddress.IPv4Address(EGRESS_PRIVATE_IP))
    if EGRESS_PUBLIC_IP in IPS:
        raise ValueError('Fixed egress public IP cannot be an entry IP')
DOMAIN = os.environ.get('DNS_NAME', 'edge.example.com').strip().lower().rstrip('.')
if not DOMAIN or '/' in DOMAIN or any(c.isspace() for c in DOMAIN):
    raise ValueError('Invalid DNS_NAME')
PORT = integer('PROBE_PORT', 443, maximum=65535)
MONITOR_ID = os.environ.get('MONITOR_ID', 'monitor-main')
INTERVAL = integer('PROBE_INTERVAL_SECONDS', 60, minimum=20, maximum=3600)
FRESH = integer('STALE_AFTER_SECONDS', 150)
MAX_SAMPLE_AGE = integer('MAX_SAMPLE_AGE_SECONDS', 90)
FAILURE_THRESHOLD = integer('FAILURE_THRESHOLD', 3, maximum=100)
HEALTHY_THRESHOLD = integer('HEALTHY_THRESHOLD', 3, maximum=100)
COOLDOWN = integer('COOLDOWN_SECONDS', 900)
PROBE_TIMEOUT = integer('PROBE_TIMEOUT_SECONDS', 4, maximum=30)
if not PROBE_TIMEOUT < INTERVAL or not MAX_SAMPLE_AGE <= FRESH or FRESH <= INTERVAL:
    raise ValueError('Require probe timeout < interval < stale limit and max age <= stale limit')


def signature(secret, body):
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def http_opener():
    # Never inherit HTTP(S)_PROXY, and never forward credentials on redirects.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def request(url, payload=None, headers=None, method=None):
    body = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    if body is not None:
        req.add_header('Content-Type', 'application/json')
    with http_opener().open(req, timeout=8) as response:
        return json.load(response)


def secret(name):
    value = os.environ.get(name, '')
    if len(value) < 32 or value.startswith('replace-'):
        raise ValueError(name + ' must contain at least 32 characters')
    return value

FAILURE_RATIO = float(os.environ.get('FAILURE_RATIO', '0.5'))
HEALTHY_RATIO = float(os.environ.get('HEALTHY_RATIO', '0.8'))
if not 0 < FAILURE_RATIO < HEALTHY_RATIO <= 1:
    raise ValueError('Require 0 < FAILURE_RATIO < HEALTHY_RATIO <= 1')
