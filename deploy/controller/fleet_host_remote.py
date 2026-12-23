"""Fixed host commands sent over customer-authenticated SSH."""
import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from urllib.error import HTTPError, URLError
import uuid
import zipfile

ROOT = Path('/var/lib/paperplanes-bootstrap/fleet-handoff')
RUNTIME = ROOT.parent
BOOTSTRAP_CONFIG = Path('/etc/paperplanes-bootstrap.json')
SERVER_ENV = Path('/etc/paperplanes/server.env')
PILOT_CONFIG = Path('/etc/pilot/pilot.toml')
PILOT_ENROLLMENT = 'hosted-enrollment.json'
READ_ONLY_OPS = {'runtime.health', 'runtime.sandboxes.list', 'runtime.sandboxes.get', 'runtime.profiles.list', 'pilot.info'}
PROBE_FILES = Path('/run/paperplanes-fleet-readiness')
ENDPOINT_CHECK_SECONDS = 30


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def command(*args, env=None):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, env=env, text=True)


def write(path, contents, *, preserve=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(contents.encode())
        if preserve is not None:
            os.fchown(stream.fileno(), preserve.st_uid, preserve.st_gid)
            os.fchmod(stream.fileno(), preserve.st_mode & 0o777)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify_installed_ceiling(slots, fresh_enrollment, expected_identity, trust_sha256):
    raw = PILOT_CONFIG.read_text()
    config = tomllib.loads(raw)
    policy = config['policy']
    installed_slots = policy.get('max_concurrent_sandboxes', 0)
    if type(installed_slots) is int and installed_slots == slots:
        return
    # The published alpha.7 ignores suggested limits in read-only setup. Repair
    # only a fresh installation that this operation started with no config.
    if (not fresh_enrollment or type(installed_slots) is not int or installed_slots != 0
            or config.get('identity') != expected_identity
            or config.get('hosted_enrollment') != PILOT_ENROLLMENT
            or set(policy.get('allowed_ops', [])) != READ_ONLY_OPS or policy.get('allowed_profiles')
            or hashlib.sha256(PILOT_CONFIG.with_name(PILOT_ENROLLMENT).read_bytes()).hexdigest() != trust_sha256):
        raise ValueError('installed Pilot sandbox limit differs from the reviewed trust')
    prefix, header, section = raw.partition('[policy]\n')
    if not header:
        raise ValueError('installed Pilot policy is not in the expected setup format')
    if 'max_concurrent_sandboxes' in policy:
        section, replacements = re.subn(r'^max_concurrent_sandboxes[ \t]*=[ \t]*0[ \t]*$',
                                        f'max_concurrent_sandboxes = {slots}', section, count=1, flags=re.MULTILINE)
        if replacements != 1:
            raise ValueError('installed Pilot ceiling is not in the expected setup format')
    else:
        section = f'max_concurrent_sandboxes = {slots}\n' + section
    rendered = prefix + header + section
    policy['max_concurrent_sandboxes'] = slots
    if tomllib.loads(rendered) != config or PILOT_CONFIG.read_text() != raw:
        raise ValueError('installed Pilot config changed during guided setup')
    write(PILOT_CONFIG, rendered, preserve=PILOT_CONFIG.stat())
    command('systemctl', 'restart', 'pilot.service')


def enroll(document):
    if (ROOT / 'installed').exists():
        if (ROOT / 'installed').read_text() != document['operation_id']:
            raise ValueError('host already belongs to a different fleet operation')
        return
    slots = json.loads(document['trust'])['max_sandboxes']
    deployment_slots = json.loads(BOOTSTRAP_CONFIG.read_text())['max_sandboxes']
    pilot = tomllib.loads(document['pilot_toml'])
    pilot_slots = pilot['policy']['max_concurrent_sandboxes']
    runtime_slots = [line for line in SERVER_ENV.read_text().splitlines() if line.startswith('MAX_SANDBOXES=')]
    if (type(slots) is not int or slots < 1 or type(deployment_slots) is not int or type(pilot_slots) is not int
            or not slots == deployment_slots == pilot_slots or runtime_slots != [f'MAX_SANDBOXES={slots}']):
        raise ValueError('sandbox limit differs between the trust, deployment, Pilot and runtime')
    pending = ROOT / 'pilot-config-pending'
    provenance = json.dumps([document['operation_id'], document['trust_sha256']])
    if not pending.exists() and not PILOT_CONFIG.exists() and not PILOT_CONFIG.with_name(PILOT_ENROLLMENT).exists():
        write(pending, provenance)
    fresh_enrollment = pending.exists() and pending.read_text() == provenance
    with tempfile.TemporaryDirectory(dir=ROOT) as staging:
        stage = Path(staging)
        manifest = document['enrollment']
        with zipfile.ZipFile(stage / 'pilot.zip', 'w') as bundle:
            bundle.writestr('pilot.toml', document['pilot_toml'])
            bundle.writestr('pilot-client.pem', manifest['certificate'] + manifest['client_ca'])
            bundle.writestr('pilot-client-ca.pem', manifest['client_ca'])
            bundle.write(ROOT / 'client.key', 'pilot-client.key')
            if document.get('console_ca'):
                bundle.writestr('console-ca.pem', document['console_ca'])
        write(stage / 'trust.json', document['trust'])
        args = ['/usr/bin/timeout', '--kill-after=5s', '120s', '/usr/local/sbin/paperplanes-enroll',
                str(stage / 'pilot.zip'), str(stage / 'trust.json'), document['trust_sha256']]
        console_ca = stage / 'console-ca.pem'
        if document.get('console_ca'):
            write(console_ca, document['console_ca'])
        if document.get('tls'):
            write(stage / 'tls.pem', document['tls']['certificate'])
            write(stage / 'tls.key', document['tls']['key'])
            args.extend([str(stage / 'tls.pem'), str(stage / 'tls.key')])
        # R1 calls the installed Pilot with a fixed argument list. Supply its separately pinned host key.
        script = stage / 'pilot'
        script.write_text('#!/bin/sh\nif [ "$1" = setup ]; then\n'
                          '  set -- "$@" --hosted-authority-key "$PPR_FLEET_HOST_KEY" --console-url "$PPR_FLEET_GATEWAY"\n'
                          '  if [ -f "$PPR_FLEET_GATEWAY_CA" ]; then set -- "$@" --console-ca "$PPR_FLEET_GATEWAY_CA"; fi\n'
                          'elif [ "$1" = status ]; then\n'
                          '  /usr/local/bin/pilot check-config && systemctl is-active --quiet pilot.service\n'
                          '  exit $?\n'
                          'fi\nexec /usr/local/bin/pilot "$@"\n')
        script.chmod(0o700)
        command(*args, env={**os.environ, 'PATH': f'{stage}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                            'PPR_FLEET_HOST_KEY': str(ROOT / 'authority.der'), 'PPR_FLEET_GATEWAY': document['gateway'],
                            'PPR_FLEET_GATEWAY_CA': str(console_ca)})
    verify_installed_ceiling(slots, fresh_enrollment, pilot.get('identity'), document['trust_sha256'])
    write(ROOT / 'installed', document['operation_id'])
    if fresh_enrollment:
        pending.unlink(missing_ok=True)


def runtime(method, path, purpose='admin', payload=None, **headers):
    token = (RUNTIME / purpose).read_text().strip()
    request = Request('http://127.0.0.1:8080/v0/' + path, method=method,
                      data=json.dumps(payload).encode() if payload is not None else None,
                      headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', **headers})
    with build_opener(NoRedirects(), ProxyHandler({})).open(request, timeout=90) as response:
        return json.load(response) if response.status != 204 else None


def check_public_endpoint(document, opener):
    # A fresh value served by this host's nginx proves the public route reaches
    # the host running the probe. Leave the file in place only during the request.
    runtime('GET', 'healthz')
    PROBE_FILES.mkdir(exist_ok=True)
    PROBE_FILES.chmod(0o755)
    expected = secrets.token_hex(32).encode('ascii')
    origin = document['data_origin']
    with tempfile.NamedTemporaryFile(dir=PROBE_FILES) as probe:
        probe.write(expected)
        probe.flush()
        os.fchmod(probe.fileno(), 0o644)
        with opener.open(f"{origin}/data/v1/fleet-readiness/{Path(probe.name).name}", timeout=5) as response:
            if response.status != 200 or response.read(len(expected) + 1) != expected:
                raise ValueError('public data endpoint did not reach this runtime')
    probe_id = uuid.UUID(document['operation_id'])
    try:
        with opener.open(f"{origin}/data/v1/sandboxes/{probe_id}/files", timeout=5):
            raise ValueError('public data endpoint did not require authentication')
    except HTTPError as error:
        with error:
            if error.code != 401 or error.headers.get('WWW-Authenticate') != 'DPoP error="invalid_token"':
                raise


def retryable_endpoint_error(error):
    if isinstance(error, HTTPError):
        error.close()
        return error.code in {502, 503, 504}
    if isinstance(error, URLError):
        error = error.reason
    if isinstance(error, socket.gaierror):
        return error.errno in {socket.EAI_AGAIN, socket.EAI_NONAME}
    return (isinstance(error, (ConnectionError, TimeoutError)) or
            isinstance(error, OSError) and error.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH})


def check_endpoint(document):
    context = ssl.create_default_context(cadata=document.get('trust_ca'))
    opener = build_opener(NoRedirects(), ProxyHandler({}), HTTPSHandler(context=context))
    deadline = time.monotonic() + ENDPOINT_CHECK_SECONDS

    def timed_out(*_):
        raise TimeoutError('runtime endpoint readiness timed out')

    # A socket timeout alone does not bound system DNS resolution.
    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.setitimer(signal.ITIMER_REAL, ENDPOINT_CHECK_SECONDS)
    try:
        while True:
            try:
                if document['endpoint_mode'] == 'public':
                    check_public_endpoint(document, opener)
                else:
                    with opener.open(document['data_origin'] + '/healthz', timeout=5) as response:
                        if response.status != 200:
                            raise ValueError('private health check failed')
                return
            except OSError as error:
                if not retryable_endpoint_error(error):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out()
                time.sleep(min(2, remaining))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


FENCE_LEASE_MS = 120_000


def retained_inventory(items):
    for item in items:
        if 'ppr.ignore' in item.get('labels', {}) or item.get('state') not in {'deleted', 'terminated'}:
            raise ValueError('host still has protected or retained sandboxes')


def teardown_fence_release(fence_token):
    runtime('DELETE', 'admission/teardown-fence', 'admin',
            {'fence_token': fence_token, 'lease_ms': FENCE_LEASE_MS})


def teardown_fence_view(operation_id):
    view = runtime('POST', 'admission/teardown-fence', 'admin',
                   {'operation_id': operation_id, 'lease_ms': FENCE_LEASE_MS})
    try:
        retained_inventory(view['inventory']['items'])
    except ValueError:
        if not view.get('destroy_started'):
            teardown_fence_release(view['fence_token'])
        raise
    return view


def begin_teardown_fence(document):
    try:
        view = runtime('POST', 'admission/teardown-fence/destroy-started', 'admin',
                       {'fence_token': document['fence_token'], 'lease_ms': FENCE_LEASE_MS})
    except HTTPError as error:
        if error.code != 409:
            raise
        try:
            detail = json.load(error)
        except ValueError:
            raise error
        # Runtime uses this conflict for an inactive fence or a stale token. Acquire is scoped
        # to the operation and refuses to replace a live fence owned by another operation.
        fault = detail.get('error') if isinstance(detail, dict) else None
        if not isinstance(fault, dict) or fault.get('code') != 'teardown_draining':
            raise
        return {'verified': False, 'reacquire': True}
    return {'verified': True, 'fence': view}


def imds_token():
    request = Request('http://169.254.169.254/latest/api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'})
    with build_opener(NoRedirects(), ProxyHandler({})).open(request, timeout=2) as response:
        return response.read().decode()


def imds_get(path, token):
    request = Request('http://169.254.169.254' + path, headers={'X-aws-ec2-metadata-token': token})
    with build_opener(NoRedirects(), ProxyHandler({})).open(request, timeout=2) as response:
        return response.read().decode()


def enrollment_attestation(binding):
    token = imds_token()
    document = imds_get('/latest/dynamic/instance-identity/document', token)
    identity_signature = imds_get('/latest/dynamic/instance-identity/signature', token).strip()
    public_hex = subprocess.check_output(['openssl', 'pkey', '-inform', 'DER', '-in', str(ROOT / 'authority.der'),
                                          '-pubout', '-outform', 'DER'], stderr=subprocess.DEVNULL)[-32:].hex()
    fields = ['paperplanes.fleet.host-enrollment.v1', document, identity_signature, public_hex,
              binding['account_id'], binding['attempt_id'], binding['operation_id'], binding['manifest_sha256'],
              binding['nonce']]
    message = '\n'.join(fields).encode()
    with tempfile.NamedTemporaryFile('wb', delete=False) as raw:
        raw.write(message)
        raw_path = raw.name
    try:
        authority_signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-inkey', str(ROOT / 'authority.der'),
                                                       '-keyform', 'DER', '-rawin', '-in', raw_path], stderr=subprocess.DEVNULL)
    finally:
        Path(raw_path).unlink(missing_ok=True)
    return {
        'format': 'paperplanes.fleet.host-enrollment.v1',
        'identity_document': document,
        'identity_signature': identity_signature,
        'authority_public_key': public_hex,
        'authority_signature': base64.urlsafe_b64encode(authority_signature).decode().rstrip('='),
    }


def activation_sign(document):
    message = document['message'].encode()
    key_path = ROOT / 'authority.der'
    with tempfile.NamedTemporaryFile('wb', delete=False) as raw:
        raw.write(message)
        raw_path = raw.name
    try:
        signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-inkey', str(key_path),
                                             '-keyform', 'DER', '-rawin', '-in', raw_path], stderr=subprocess.DEVNULL)
    finally:
        Path(raw_path).unlink(missing_ok=True)
    return {'signature': base64.urlsafe_b64encode(signature).decode().rstrip('=')}


def smoke(document):
    operation = str(uuid.UUID(document['operation_id']))
    check_endpoint(document)
    marker = ROOT / 'probe.json'
    if marker.exists():
        outcome = json.loads(marker.read_text())
        if outcome['operation_id'] != operation:
            raise ValueError('sandbox probe belongs to a different operation')
    else:
        started = time.monotonic()
        created = runtime('POST', 'sandboxes', 'operate',
                          {'profile_id': 'agent', 'labels': {'ppr.fleet-canary': operation}},
                          **{'Idempotency-Key': 'fleet-canary-' + operation})
        sandbox = str(uuid.UUID(created['id']))
        result = runtime('POST', f'sandboxes/{sandbox}/exec', 'operate',
                         {'argv': ['printf', 'paperplanes-fleet-ready'], 'timeout_ms': 5000})
        if result['exit_code'] != 0 or result['stdout'] != 'paperplanes-fleet-ready':
            raise ValueError('sandbox command did not return the expected output')
        outcome = {'operation_id': operation, 'sandbox_id': sandbox,
                   'seconds': round(time.monotonic() - started, 3), 'cleaned': False}
        write(marker, json.dumps(outcome))
    if not outcome['cleaned']:
        sandbox = str(uuid.UUID(outcome['sandbox_id']))
        try:
            existing = runtime('GET', f'sandboxes/{sandbox}')
        except HTTPError as error:
            if error.code != 404:
                raise
        else:
            labels = existing.get('labels', {})
            if 'ppr.ignore' in labels or labels.get('ppr.fleet-canary') != operation:
                raise ValueError('probe cleanup would touch a different or protected sandbox')
            runtime('DELETE', f'sandboxes/{sandbox}')
        outcome['cleaned'] = True
        write(marker, json.dumps(outcome))
    return outcome['seconds']


def main():
    os.umask(0o077)
    action = sys.argv[1]
    document = json.loads(sys.stdin.read(196_609))
    if action == 'enroll':
        enroll(document)
    elif action == 'probe':
        print(json.dumps({'verified': True, 'seconds': smoke(document)}))
        return
    elif action == 'verify':
        check_endpoint(document)
        result = json.loads((ROOT / 'probe.json').read_text())
        if result['operation_id'] != document['operation_id'] or not result['cleaned']:
            raise ValueError('sandbox probe is unfinished')
    elif action == 'drain':
        view = teardown_fence_view(document['operation_id'])
        print(json.dumps({'verified': True, 'fence': view}))
        return
    elif action == 'teardown-fence-renew':
        view = runtime('PUT', 'admission/teardown-fence', 'admin',
                       {'fence_token': document['fence_token'], 'lease_ms': FENCE_LEASE_MS})
        print(json.dumps({'verified': True, 'fence': view}))
        return
    elif action == 'teardown-fence-release':
        runtime('DELETE', 'admission/teardown-fence', 'admin',
                {'fence_token': document['fence_token'], 'lease_ms': FENCE_LEASE_MS})
    elif action == 'teardown-fence-begin':
        print(json.dumps(begin_teardown_fence(document)))
        return
    elif action == 'activation-sign':
        print(json.dumps(activation_sign(document)))
        return
    elif action == 'enrollment-attestation':
        print(json.dumps(enrollment_attestation(document)))
        return
    else:
        raise ValueError('unknown host operation')
    print('{"verified":true}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit('Fleet host check failed')
