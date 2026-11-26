#!/usr/bin/env python3
"""Optional host-side receiver for IP Guard's signed post-switch events."""
import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time


EVENTS = ('dns_switch', 'external_dns_change')
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(net) for net in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
LOCAL_NETWORKS = PRIVATE_NETWORKS + (ipaddress.IPv4Network('127.0.0.0/8'),
                                     ipaddress.IPv4Network('100.64.0.0/10'))
MAX_BODY = 4096
MAX_SKEW = 300
VERIFY_SECONDS = 5


class RouteCommandError(OSError):
    pass


def private_bind(value):
    try:
        address = ipaddress.IPv4Address(value)
        if any(address in net for net in LOCAL_NETWORKS):
            return str(address)
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected a loopback or private IPv4 address')


def port(value):
    try:
        number = int(value)
        if value.isascii() and value.isdecimal() and 1 <= number <= 65535:
            return number
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected a port from 1 to 65535')


def public_ip(value):
    if not isinstance(value, str):
        raise ValueError('expected a public IPv4 address')
    address = ipaddress.IPv4Address(value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError('expected a public IPv4 address')
    return str(address)


def env_settings(path, keys):
    values = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        key, _, raw = line.partition('=')
        key = key.strip().removeprefix('export ')
        if key not in keys:
            continue
        if key in values:
            raise ValueError('duplicate entry address setting')
        value = raw.split(' #', 1)[0].strip()
        if value[:1] in ('"', "'") and value.endswith(value[0]):
            value = value[1:-1]
        values[key] = value
    return values


def allowed_ips(args):
    value = args.allowed_ips
    if args.env_file is not None:
        value = env_settings(args.env_file, ('ENTRY_IPS',)).get('ENTRY_IPS', '')
    return None if value is None else {public_ip(item.strip()) for item in value.split(',')}


def route_sources(args):
    if args.env_file is None:
        raise ValueError('route synchronization requires --env-file')
    values = env_settings(args.env_file, ('ENTRY_IPS', 'SOURCE_IPS', 'FIXED_EGRESS_PRIVATE_IP'))
    entries = [public_ip(item.strip()) for item in values.get('ENTRY_IPS', '').split(',')]
    sources = [ipaddress.IPv4Address(item.strip()) for item in values.get('SOURCE_IPS', '').split(',')]
    if len(entries) != len(sources) or len(set(entries)) != len(entries) or len(set(sources)) != len(sources):
        raise ValueError('ENTRY_IPS and SOURCE_IPS require a unique one-to-one mapping')
    if any(not any(source in network for network in PRIVATE_NETWORKS) for source in sources):
        raise ValueError('SOURCE_IPS must contain private IPv4 addresses')
    fixed = values.get('FIXED_EGRESS_PRIVATE_IP', '').strip()
    if fixed and ipaddress.IPv4Address(fixed) in sources:
        raise ValueError('SOURCE_IPS cannot include FIXED_EGRESS_PRIVATE_IP')
    return dict(zip(entries, map(str, sources)))


def route_source(sources, ip):
    if ip not in sources:
        raise ValueError('endpoint IPv4 has no configured route source')
    return sources[ip]


def route_gateway(value):
    if isinstance(value, str):
        try:
            address = ipaddress.IPv4Address(value)
            if not (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved):
                return str(address)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError('expected a unicast IPv4 gateway')


def route_device(value):
    if (isinstance(value, str) and 0 < len(value.encode()) < 16 and value not in ('.', '..') and
            all(char.isprintable() and not char.isspace() and char not in '/:' for char in value)):
        return value
    raise argparse.ArgumentTypeError('expected a valid interface name')


def reject_json_constant(value):
    raise ValueError('expected standard JSON')


def read_json(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError('expected a regular JSON file')
    value = json.loads(path.read_text(encoding='utf-8'), parse_constant=reject_json_constant)
    if not isinstance(value, dict):
        raise ValueError('expected a JSON object')
    return value, metadata


def write_json(path, value, metadata=None):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            if metadata is not None:
                owner = os.fstat(stream.fileno())
                if (owner.st_uid, owner.st_gid) != (metadata.st_uid, metadata.st_gid):
                    os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(metadata.st_mode))
            json.dump(value, stream, indent=2, allow_nan=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def run_command(*args):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        if result.returncode == 0:
            return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def ip_command(*args):
    output = run_command('ip', '-4', *args)
    if output is None:
        raise RouteCommandError('ip command failed')
    return output


def ip_rows(*args):
    rows = json.loads(ip_command('-j', *args), parse_constant=reject_json_constant)
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError('invalid ip command output')
    return rows


def route_link(args):
    if args.route_gateway is not None and args.route_dev is not None:
        return args.route_gateway, args.route_dev
    defaults = ip_rows('route', 'show', 'default')
    if not defaults:
        raise ValueError('no main-table default route')
    best_metric = min(int(row.get('metric', 0)) for row in defaults)
    links = {(args.route_gateway or route_gateway(row.get('gateway')),
              args.route_dev or route_device(row.get('dev')))
             for row in defaults if int(row.get('metric', 0)) == best_metric}
    if len(links) != 1:
        raise ValueError('ambiguous main-table default route')
    return links.pop()


def rule_selectors(rule):
    # Refuse selectors this receiver cannot reproduce in an exact deletion.
    fields = {'priority', 'table', 'src', 'dst', 'ipproto', 'protocol',
              'sport', 'sport_start', 'sport_end', 'sport_mask'}
    if set(rule) - fields or any(rule.get(key, 'all') not in ('all', '0.0.0.0/0') for key in ('src', 'dst')):
        raise ValueError('unexpected rule selectors in managed table and priority')
    proto = str(rule.get('ipproto', ''))
    if proto == '17':
        proto = 'udp'
    if proto and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', proto):
        raise ValueError('invalid rule IP protocol')
    selectors = ('ipproto', proto) if proto else ()
    if 'sport' in rule:
        low, separator, high = str(rule['sport']).partition('-')
        low, high = port(low), port(high if separator else low)
    elif 'sport_start' in rule or 'sport_end' in rule:
        low, high = port(str(rule['sport_start'])), port(str(rule['sport_end']))
    else:
        if 'sport_mask' in rule:
            raise ValueError('source port mask requires a source port')
        return selectors
    if low > high or ('sport_mask' in rule and int(str(rule['sport_mask']), 0) != 65535):
        raise ValueError('unsupported rule source port range or mask')
    return selectors + ('sport', str(low) if low == high else f'{low}-{high}')


def sync_route(args, ip, udp_port, sources):
    source = route_source(sources, ip)
    gateway, device = route_link(args)
    table, pref = str(args.route_table), str(args.route_pref)
    ip_command('route', 'replace', 'default', 'via', gateway, 'dev', device, 'src', source, 'table', table)
    rules = [row for row in ip_rows('rule', 'show') if str(row.get('priority')) == pref]
    # iproute2 can print named aliases instead of table IDs.
    if any(not str(row['table']).isdecimal() and row['table'] not in ('local', 'main', 'default', 'unspec')
           for row in rules if 'table' in row):
        rules = [row for row in ip_rows('-N', 'rule', 'show') if str(row.get('priority')) == pref]
    old = [rule_selectors(row) for row in rules if str(row.get('table')) == table]
    target = ('ipproto', 'udp', 'sport', str(udp_port))
    keep = target in old and all(len(selectors) == len(target) for selectors in old)
    if keep:
        old.remove(target)
    # An omitted selector is a wildcard for deletion. Remove specific rules
    # first so a broad legacy rule can only remove another broad legacy rule.
    for selectors in sorted(old, key=len, reverse=True):
        ip_command('rule', 'del', 'pref', pref, *selectors, 'lookup', table)
    if not keep:
        ip_command('rule', 'add', 'pref', pref, *target, 'lookup', table)


def endpoint_active(endpoint):
    output = run_command('tailscale', 'status', '--json')
    try:
        self_status = json.loads(output)['Self']
        # Current upstream releases expose the local endpoint list as Addrs.
        endpoints = self_status.get('Endpoints', self_status.get('Addrs'))
        return isinstance(endpoints, list) and endpoint in endpoints
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def wait_for_endpoint(endpoint, seconds):
    # Tailscale refreshes its advertised endpoints asynchronously after reload.
    deadline = time.monotonic() + seconds
    while not endpoint_active(endpoint):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)
    return True


def event_order(ts, event_id):
    if type(ts) not in (int, float) or not 0 <= ts < float('inf') or type(event_id) is not int or event_id < 1:
        raise ValueError('invalid event order')
    return ts, event_id


def configured_endpoint(config):
    endpoints = config['staticEndpoints']
    if not isinstance(endpoints, list) or not endpoints or not isinstance(endpoints[0], str):
        raise ValueError('expected a configured static endpoint')
    endpoint = endpoints[0]
    host, _, udp_port = endpoint.rpartition(':')
    address = ipaddress.ip_address(host.removeprefix('[').removesuffix(']'))
    return endpoint, str(address), port(udp_port)


def apply_switch(args, order, ip, sources=None):
    # HTTPServer serializes requests. Persist the newest accepted event before
    # writing config so a crash or failed reload cannot let an older event win.
    path = args.config
    state_path = path.with_name('.' + path.name + '.hook-state')
    try:
        previous, _ = read_json(state_path)
    except FileNotFoundError:
        previous = None
    if previous is not None:
        previous_order = event_order(previous['ts'], previous['event_id'])
        if (type(previous['verified']) is not bool or type(previous.get('route_only', False)) is not bool or
                public_ip(previous['ip']) != previous['ip']):
            raise ValueError('invalid hook state')
        if order < previous_order or (order == previous_order and ip != previous['ip']):
            return 200, {'status': 'ignored_stale'}

    config, metadata = read_json(path)
    old_endpoint, _, old_port = configured_endpoint(config)
    target_port = args.endpoint_port or old_port
    endpoint = f'{ip}:{target_port}'
    if args.dry_run:
        plan = {'status': 'dry_run', 'from_endpoint': old_endpoint, 'endpoint': endpoint}
        if sources is not None:
            plan.update(route_table=args.route_table, route_source_ip=route_source(sources, ip))
        return 200, plan

    # A prior write may have landed before a failed or interrupted verification.
    verify = endpoint != old_endpoint or (previous is not None and not previous['verified']
                                          and not previous.get('route_only', False))
    state = dict(ts=order[0], event_id=order[1], ip=ip, verified=not verify and sources is None)
    if sources is not None and not verify:
        state['route_only'] = True
    if state != previous:
        write_json(state_path, state)
    if sources is not None:
        sync_route(args, ip, target_port, sources)
    if not verify:
        if sources is not None:
            state.pop('route_only')
            state['verified'] = True
            write_json(state_path, state)
        return 200, {'status': 'already_current', 'endpoint': endpoint}
    if endpoint != old_endpoint:
        config['staticEndpoints'][0] = endpoint
        write_json(path, config, metadata)

    reloaded = run_command('tailscale', 'debug', 'reload-config') is not None
    active = wait_for_endpoint(endpoint, VERIFY_SECONDS if reloaded else 0)
    if (not reloaded or not active) and not args.no_fallback_restart:
        reloaded = run_command('systemctl', 'restart', 'tailscaled') is not None
        active = wait_for_endpoint(endpoint, VERIFY_SECONDS if reloaded else 0)
    if not reloaded or not active:
        print('tailscale_hook_error stage=verification', flush=True)
        return 500, {'status': 'verification_failed'}

    state['verified'] = True
    write_json(state_path, state)
    return 200, {'status': 'updated', 'endpoint': endpoint}


def handler_for(args, secret):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *args):
            pass

        def respond(self, status, value):
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == '/healthz':
                self.respond(200, {'healthy': True})
            else:
                self.respond(404, {'status': 'not_found'})

        def do_POST(self):
            if self.path != '/hook':
                self.respond(404, {'status': 'not_found'})
                return
            status, result = self.receive()
            self.respond(status, result)

        def receive(self):
            lengths = self.headers.get_all('Content-Length', [])
            try:
                size = int(lengths[0]) if len(lengths) == 1 else 0
            except ValueError:
                size = 0
            if not 0 < size <= MAX_BODY or self.headers.get('Transfer-Encoding') is not None:
                return 413, {'status': 'invalid_body_size'}

            timestamps = self.headers.get_all('X-Guard-Timestamp', [])
            signatures = self.headers.get_all('X-Guard-Signature', [])
            try:
                timestamp = int(timestamps[0])
                if len(timestamps) != 1 or str(timestamp) != timestamps[0] or abs(timestamp - int(time.time())) > MAX_SKEW:
                    raise ValueError
                if len(signatures) != 1:
                    raise ValueError
                supplied = signatures[0].encode('ascii')
            except (ValueError, IndexError):
                return 401, {'status': 'invalid_signature_or_timestamp'}
            body = self.rfile.read(size)
            if len(body) != size:
                return 400, {'status': 'incomplete_body'}
            expected = b'sha256=' + hmac.new(secret, (timestamps[0] + '.').encode() + body, hashlib.sha256).hexdigest().encode()
            if not hmac.compare_digest(supplied, expected):
                return 401, {'status': 'invalid_signature_or_timestamp'}
            try:
                payload = json.loads(body, parse_constant=reject_json_constant)
                if payload['event'] not in EVENTS:
                    raise ValueError
                order = event_order(payload['ts'], payload['event_id'])
                if order[0] > time.time() + MAX_SKEW:
                    raise ValueError
                ip = public_ip(payload['to_ip'])
            except (ValueError, TypeError, KeyError, RecursionError):
                return 400, {'status': 'invalid_event'}

            try:
                sources = route_sources(args) if getattr(args, 'route_table', None) is not None else None
                permitted = sources if sources is not None else allowed_ips(args)
                if permitted is not None and ip not in permitted:
                    return 403, {'status': 'ip_not_allowed'}
                return apply_switch(args, order, ip, sources)
            except (OSError, ValueError, TypeError, KeyError, RecursionError, argparse.ArgumentTypeError) as error:
                print('tailscale_hook_error type=' + type(error).__name__, flush=True)
                return 500, {'status': 'configuration_error'}
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bind', type=private_bind, default='127.0.0.1')
    parser.add_argument('--port', type=port, default=8766)
    parser.add_argument('--config', type=Path, default=Path('/etc/tailscale/static-endpoints.json'))
    parser.add_argument('--secret-file', type=Path)
    allow = parser.add_mutually_exclusive_group()
    allow.add_argument('--allowed-ips', help='comma-separated public IPv4 addresses')
    allow.add_argument('--env-file', type=Path, help='read ENTRY_IPS from this file for each event')
    parser.add_argument('--endpoint-port', type=port, help='override the port of the first configured endpoint')
    parser.add_argument('--route-table', type=int, help='synchronize this dedicated IPv4 routing table')
    parser.add_argument('--route-pref', type=int, default=5000, help='priority of the UDP source port rule')
    parser.add_argument('--route-dev', type=route_device, help='override the main default route interface')
    parser.add_argument('--route-gateway', type=route_gateway, help='override the main default route gateway')
    parser.add_argument('--no-fallback-restart', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.route_table is not None:
        if not 1 <= args.route_table <= 252 or args.route_table == 52:
            parser.error('--route-table requires a table from 1 to 252 other than 52')
        if args.env_file is None:
            parser.error('--route-table requires --env-file')
    if not 1 <= args.route_pref <= 32765:
        parser.error('--route-pref must be from 1 to 32765')
    try:
        secret = (args.secret_file.read_text(encoding='utf-8').rstrip('\r\n') if args.secret_file is not None
                  else os.environ.get('SWITCH_HOOK_SECRET', ''))
        if args.route_table is None:
            allowed_ips(args)
    except (ValueError, OSError):
        parser.error('cannot read secret or validate allowed IPs')
    if len(secret) < 32 or secret.startswith('replace-'):
        parser.error('hook secret must contain at least 32 characters and cannot start with replace-')
    if args.route_table is not None:
        try:
            sources = route_sources(args)
            if not args.dry_run:
                config, _ = read_json(args.config)
                _, ip, udp_port = configured_endpoint(config)
                sync_route(args, public_ip(ip), args.endpoint_port or udp_port, sources)
                print(f'tailscale_hook_route_restored table={args.route_table} pref={args.route_pref}', flush=True)
        except (OSError, ValueError, TypeError, KeyError, RecursionError, argparse.ArgumentTypeError) as error:
            print('tailscale_hook_error stage=route_restore type=' + type(error).__name__, flush=True)
            raise SystemExit(1) from None
    with HTTPServer((args.bind, args.port), handler_for(args, secret.encode())) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
