"""Fixed host commands sent over customer-authenticated SSH."""
import base64
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from urllib.error import HTTPError
import uuid
import zipfile

ROOT = Path('/var/lib/paperplanes-bootstrap/fleet-handoff')
RUNTIME = ROOT.parent


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def command(*args, env=None):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, env=env, text=True)


def write(path, contents):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(contents.encode())
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)


def enroll(document):
    if (ROOT / 'installed').exists():
        if (ROOT / 'installed').read_text() != document['operation_id']:
            raise ValueError('host already belongs to a different fleet operation')
        return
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
    write(ROOT / 'installed', document['operation_id'])


def runtime(method, path, purpose='admin', payload=None, **headers):
    token = (RUNTIME / purpose).read_text().strip()
    request = Request('http://127.0.0.1:8080/v0/' + path, method=method,
                      data=json.dumps(payload).encode() if payload is not None else None,
                      headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', **headers})
    with build_opener(NoRedirects(), ProxyHandler({})).open(request, timeout=90) as response:
        return json.load(response) if response.status != 204 else None


def check_endpoint(document):
    context = ssl.create_default_context(cadata=document.get('trust_ca'))
    opener = build_opener(NoRedirects(), ProxyHandler({}), HTTPSHandler(context=context))
    if document['endpoint_mode'] == 'public':
        # The public ALB only forwards the data API. Check local health, then
        # require the runtime's authentication challenge through the listener.
        runtime('GET', 'healthz')
        probe_id = uuid.UUID(document['operation_id'])
        try:
            with opener.open(f"{document['data_origin']}/data/v1/sandboxes/{probe_id}/files", timeout=10):
                raise ValueError('public data endpoint did not require authentication')
        except HTTPError as error:
            with error:
                if error.code != 401 or error.headers.get('WWW-Authenticate') != 'DPoP error="invalid_token"':
                    raise
        return
    with opener.open(document['data_origin'] + '/healthz', timeout=10) as response:
        if response.status != 200:
            raise ValueError('private health check failed')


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
