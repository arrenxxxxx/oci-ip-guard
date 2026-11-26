#!/usr/bin/env python3
"""Synchronize approved source addresses with their OCI VNIC bindings."""
import argparse
import copy
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import ProxyHandler, Request, build_opener


class SyncError(Exception):
    pass


def run(*args, input_text=None, timeout=60):
    try:
        result = subprocess.run(args, input=input_text, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise SyncError(f'{args[0]} {args[1]} timed out') from None
    if result.returncode:
        # Docker diagnostics can include .env values. Never copy them to the journal.
        raise SyncError(f'{args[0]} {args[1]} exited with status {result.returncode}')
    return result.stdout.strip()


def ipv4_list(value):
    addresses = [str(ipaddress.IPv4Address(ip.strip())) for ip in value.split(',')]
    if len(addresses) < 2 or len(set(addresses)) != len(addresses):
        raise SyncError('Expected at least two unique IPv4 addresses')
    return addresses


def oci_bindings(sources):
    try:
        import oci
    except ImportError:
        raise SyncError('Install the optional Oracle OCI Python SDK in the synchronization environment') from None

    request = Request('http://169.254.169.254/opc/v2/vnics/', headers={'Authorization': 'Bearer Oracle'})
    with build_opener(ProxyHandler({})).open(request, timeout=4) as response:
        vnics = json.load(response)

    operation = 'Instance Principal authentication'
    try:
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        client = oci.core.VirtualNetworkClient({'region': signer.region}, signer=signer,
                                               timeout=(4, 8), retry_strategy=oci.retry.NoneRetryStrategy())
        private_ips = {}
        operation = 'ListPrivateIps'
        for vnic in vnics:
            records = oci.pagination.list_call_get_all_results(client.list_private_ips, vnic_id=vnic['vnicId']).data
            for record in records:
                if record.ip_address in sources:
                    if record.ip_address in private_ips:
                        raise SyncError(f'Ambiguous OCI private address {record.ip_address}')
                    private_ips[record.ip_address] = record.id

        bindings = {}
        for source in sources:
            if source not in private_ips:
                raise SyncError(f'Approved source {source} is absent from the attached VNICs')
            operation = f'GetPublicIpByPrivateIpId for {source}'
            private_id = private_ips[source]
            details = oci.core.models.GetPublicIpByPrivateIpIdDetails(private_ip_id=private_id)
            public = client.get_public_ip_by_private_ip_id(details).data
            if public.lifecycle_state != 'ASSIGNED' or (public.assigned_entity_id or public.private_ip_id) != private_id:
                raise SyncError(f'OCI binding for {source} is not fully assigned')
            address = ipaddress.IPv4Address(public.ip_address)
            if not address.is_global:
                raise SyncError(f'OCI binding for {source} is not a global IPv4 address')
            bindings[source] = str(address)
        return bindings
    except oci.exceptions.ServiceError as error:
        raise SyncError(f'{operation} returned HTTP {error.status} ({error.code})') from None


def replace_entries(contents, previous, proposed):
    old = re.escape(previous.encode())
    pattern = rb'''(?m)^(ENTRY_IPS=['"]?)''' + old + rb'''(?=['"]?\r?$)'''
    revised, count = re.subn(pattern, lambda match: match[1] + proposed.encode(), contents)
    if count != 1:
        raise SyncError('ENTRY_IPS in .env does not match the running controller')
    return revised


def write_env(path, contents, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.oci-ip-sync-', delete=False) as output:
        temporary = Path(output.name)
        os.fchmod(output.fileno(), mode)
        output.write(contents)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


PROBE = '''
import json, sys
from guard.cloudflare import Cloudflare
from guard.probe import Prober
prober = Prober()
prober.sources = json.load(sys.stdin)
current = Cloudflare(False).current()
report = prober.cycle()
print(json.dumps({'current': current, 'mapping_ok': report['direct_ok'],
                  'internet_ok': report['internet_ok'], 'samples': report['samples']}))
'''


def sync(compose_file, apply):
    env_file = compose_file.parent / '.env'
    previous_env = env_file.read_bytes()
    compose = ('docker', 'compose', '--env-file', str(env_file), '-f', str(compose_file))
    config = json.loads(run(*compose, 'config', '--format', 'json'))
    controller = config['services']['controller']
    if 'build' in controller or not controller.get('image'):
        raise SyncError('OCI synchronization requires an image-based controller deployment')

    container_ids = run(*compose, 'ps', '-q', 'controller').splitlines()
    if len(container_ids) != 1:
        raise SyncError('Expected exactly one running controller')
    container_id = container_ids[0]
    before = json.loads(run('docker', 'inspect', container_id))[0]
    env = dict(item.split('=', 1) for item in before['Config']['Env'])
    entries = ipv4_list(env['ENTRY_IPS'])
    sources = ipv4_list(env['SOURCE_IPS'])
    if len(entries) != len(sources) or any(controller['environment'].get(key) != env[key]
                                          for key in ('ENTRY_IPS', 'SOURCE_IPS')):
        raise SyncError('Compose and the running controller must agree on the configured IP pairs')
    if env.get('FIXED_EGRESS_PRIVATE_IP') in sources:
        raise SyncError('The fixed egress address cannot be part of the approved source list')

    bindings = oci_bindings(sources)
    proposed = [bindings[source] for source in sources]
    if len(set(proposed)) != len(proposed) or env.get('FIXED_EGRESS_PUBLIC_IP') in proposed:
        raise SyncError('OCI bindings contain a duplicate or the fixed public egress IP')
    if proposed == entries:
        print(json.dumps({'status': 'in_sync', 'entries': len(entries)}), flush=True)
        return

    changes = {source: {'old': old, 'new': new} for source, old, new in zip(sources, entries, proposed) if old != new}
    print(json.dumps({'status': 'change_detected', 'changes': changes}), flush=True)
    status = json.loads(run('docker', 'exec', container_id, 'python', '-m', 'guard.admin', 'status'))
    if status['pending'] is not None or status['blocked_pending']:
        raise SyncError('The controller has an unresolved DNS write')
    probe = json.loads(run('docker', 'exec', '-i', container_id, 'python', '-c', PROBE,
                           input_text=json.dumps(dict(zip(proposed, sources)))))
    current = probe['current']
    if current != status['current'] or current not in entries or proposed[entries.index(current)] != current:
        raise SyncError('The active DNS entry changed or lost its OCI binding. Review it before synchronizing.')
    checked_ips = {change['new'] for change in changes.values()} | {current}
    if not (probe['mapping_ok'] and probe['internet_ok'] and all(
            probe['samples'][ip]['up'] and probe['samples'][ip]['mapping_status'] == 'verified' for ip in checked_ips)):
        raise SyncError('The active entry and replacement entries must pass the existing probe checks')
    if not apply:
        print(json.dumps({'status': 'validated', 'active': current}), flush=True)
        return

    # Re-read after probing so a second console edit cannot apply a superseded mapping.
    if oci_bindings(sources) != bindings or env_file.read_bytes() != previous_env:
        raise SyncError('OCI bindings or local configuration changed during verification')
    latest = json.loads(run('docker', 'exec', container_id, 'python', '-m', 'guard.admin', 'status'))
    actual = run('docker', 'exec', container_id, 'python', '-c',
                 'from guard.cloudflare import Cloudflare; print(Cloudflare(False).current())')
    if actual != current or latest['current'] != current or latest['pending'] is not None or latest['blocked_pending']:
        raise SyncError('DNS state changed during verification')
    new_entries = ','.join(proposed)
    revised_env = replace_entries(previous_env, env['ENTRY_IPS'], new_entries)
    expected = copy.deepcopy(config)
    expected['services']['controller']['environment']['ENTRY_IPS'] = new_entries
    mode = env_file.stat().st_mode & 0o777
    start = ('up', '-d', '--no-deps', '--no-build', '--pull', 'never', '--wait', '--wait-timeout', '90', 'controller')
    write_env(env_file, revised_env, mode)
    restarted = False
    try:
        if json.loads(run(*compose, 'config', '--format', 'json')) != expected:
            raise SyncError('The generated configuration changes more than ENTRY_IPS')
        restarted = True
        run(*compose, *start, timeout=110)
    except Exception:
        if env_file.read_bytes() == revised_env:
            write_env(env_file, previous_env, mode)
            if restarted:
                run(*compose, *start, timeout=110)
        raise
    print(json.dumps({'status': 'applied', 'active': current, 'changes': changes}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', default=Path(__file__).with_name('compose.yaml'), type=Path)
    parser.add_argument('--apply', action='store_true', help='apply validated changes and recreate the controller')
    args = parser.parse_args()
    try:
        if args.apply:
            with args.compose.with_name('.oci-ip-sync.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                sync(args.compose, apply=True)
        else:
            sync(args.compose, apply=False)
    except SyncError as error:
        print(json.dumps({'status': 'blocked', 'reason': str(error)}), file=sys.stderr, flush=True)
        return 1
    except Exception as error:
        print(json.dumps({'status': 'error', 'type': type(error).__name__}), file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
