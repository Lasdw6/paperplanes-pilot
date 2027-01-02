"""Fixed host commands sent over customer-authenticated SSH."""
import base64
import errno
import hashlib
import hmac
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
from urllib.parse import quote
import uuid
import zipfile

ROOT = Path('/var/lib/paperplanes-bootstrap/fleet-handoff')
RUNTIME = ROOT.parent
BOOTSTRAP_CONFIG = Path('/etc/paperplanes-bootstrap.json')
SERVER_ENV = Path('/etc/paperplanes/server.env')
BACKUP_ENV = Path('/etc/paperplanes/pilot-backup.env')
PILOT_CONFIG = Path('/etc/pilot/pilot.toml')
HOSTED_CONFIG = Path('/etc/paperplanes/hosted.json')
LIFECYCLE = Path('/etc/pilot/hosted-lifecycle.token')
HOSTED_MANAGEMENT = 'http://127.0.0.1:8081/hosted/v1/'
PILOT_BINARY = Path('/usr/local/bin/pilot')
HOST_OPS = '/usr/local/sbin/paperplanes-host-ops'
PILOT_VERSION = '0.1.0-alpha.18'
PROBE_FILES = Path('/run/paperplanes-fleet-readiness')
ENDPOINT_CHECK_SECONDS = 30
CANARY_MAX_AGE_SECONDS = 120
SANDBOX_INTERNET_FAILURE = 'sandbox_internet_check_failed'
# These commands run inside the canary. Connecting to literal IPs tests TCP
# independently of DNS and never sends an HTTP request to metadata.
CANARY_NETWORK_PROBE = '''
import os
import socket
import sys
import time

os.environ["RES_OPTIONS"] = "attempts:1 timeout:1"
internet = sys.argv[1] == "internet"


def connects(address, port):
    try:
        with socket.create_connection((address, port), timeout=1):
            return True
    except ConnectionRefusedError:
        if address == "169.254.169.254":
            return True
    except OSError:
        pass
    return False


def resolves(host):
    try:
        return bool(socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM))
    except socket.gaierror:
        return False


if connects("169.254.169.254", 80):
    sys.exit("Instance metadata was reachable from the sandbox")
for attempt in range(3):
    dns = any(resolves(host) for host in ("one.one.one.one", "dns.google"))
    tcp = any(connects(address, 443) for address in ("1.1.1.1", "8.8.8.8"))
    if internet and dns and tcp:
        break
    if not internet and (dns or tcp):
        sys.exit("Public DNS or TCP worked with sandbox internet off")
    if attempt < 2:
        time.sleep(0.5)
else:
    if internet:
        sys.exit("Public DNS and TCP did not both work with sandbox internet on")
print("paperplanes-fleet-ready")
'''


class HostOperationsSetupError(ValueError):
    pass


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


def check_host_pilot_version(version=PILOT_VERSION):
    if command(str(PILOT_BINARY), 'version').strip() != f'pilot {version}':
        raise ValueError('runtime host Pilot version does not match the reviewed release')


def verify_installed_ceiling(slots):
    try:
        policy = tomllib.loads(PILOT_CONFIG.read_text()).get('policy')
        installed_slots = policy.get('max_concurrent_sandboxes', 'missing') if isinstance(policy, dict) else 'missing'
    except FileNotFoundError:
        installed_slots = 'missing'
    except tomllib.TOMLDecodeError:
        installed_slots = 'invalid TOML'
    if type(installed_slots) is not int or installed_slots != slots:
        raise ValueError(f'installed Pilot sandbox limit differs from the reviewed trust '
                         f'(expected {slots}, found {installed_slots!r})')


def enroll(document):
    if (ROOT / 'installed').exists():
        if (ROOT / 'installed').read_text() != document['operation_id']:
            raise ValueError('host already belongs to a different fleet operation')
        return
    slots = json.loads(document['trust'])['max_sandboxes']
    deployment_slots = json.loads(BOOTSTRAP_CONFIG.read_text())['max_sandboxes']
    pilot_slots = tomllib.loads(document['pilot_toml'])['policy']['max_concurrent_sandboxes']
    runtime_slots = [line for line in SERVER_ENV.read_text().splitlines() if line.startswith('MAX_SANDBOXES=')]
    if (type(slots) is not int or slots < 1 or type(deployment_slots) is not int or type(pilot_slots) is not int
            or not slots == deployment_slots == pilot_slots or runtime_slots != [f'MAX_SANDBOXES={slots}']):
        raise ValueError(f'sandbox limit differs between the trust, deployment, Pilot and runtime '
                         f'(expected {slots!r} from trust, found deployment {deployment_slots!r}, '
                         f'Pilot {pilot_slots!r}, runtime {runtime_slots!r})')
    if PILOT_CONFIG.exists():
        verify_installed_ceiling(slots)
    if 'host_operations' in document:
        try:
            check_host_pilot_version(document['host_operations']['releases']['pilot']['tag'][1:])
        except (ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            raise HostOperationsSetupError("Host upgrades require the exact pinned Pilot release.") from error
    else:
        check_host_pilot_version()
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
                            'PPR_FLEET_GATEWAY_CA': str(console_ca), 'PP_GUIDED_RELEASE_FINISHED_DISKS': '1'})
    verify_installed_ceiling(slots)
    if 'host_operations' in document:
        try:
            subprocess.run([HOST_OPS, '--enable', '--guided'], input=json.dumps(document['host_operations']),
                           text=True, check=True, timeout=120, capture_output=True)
        except (OSError, subprocess.SubprocessError) as error:
            # The payload uses the authenticated setup channel. Never print its contents.
            raise HostOperationsSetupError('Host upgrades could not be enabled. Check the pinned releases, '
                                           'owner passkey, release keys and installed host operations units.') from error
    write(ROOT / 'installed', document['operation_id'])


def runtime(method, path, purpose='admin', payload=None, *, timeout=90, **headers):
    token = (RUNTIME / purpose).read_text().strip()
    request = Request('http://127.0.0.1:8080/v0/' + path, method=method,
                      data=json.dumps(payload).encode() if payload is not None else None,
                      headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', **headers})
    with build_opener(NoRedirects(), ProxyHandler({})).open(request, timeout=timeout) as response:
        return json.load(response) if response.status != 204 else None


def check_public_endpoint(document, opener):
    # A fresh value served by this host's nginx proves the public route reaches
    # the host running the probe. Leave the file in place only during the request.
    runtime('GET', 'healthz')
    PROBE_FILES.mkdir(exist_ok=True)
    PROBE_FILES.chmod(0o755)
    expected = secrets.token_hex(32).encode('ascii')
    with tempfile.NamedTemporaryFile(dir=PROBE_FILES) as probe:
        probe.write(expected)
        probe.flush()
        os.fchmod(probe.fileno(), 0o644)
        check_public_response(document, opener, Path(probe.name).name, expected)


def check_public_response(document, opener, name, expected):
    origin = document['data_origin']
    with opener.open(f"{origin}/data/v1/fleet-readiness/{name}", timeout=5) as response:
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


def check_endpoint(document, *, challenge=None):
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
                if challenge is not None:
                    name = public_probe_path(challenge).name
                    expected = challenge['expected']
                    if len(expected) != 64 or any(ch not in '0123456789abcdef' for ch in expected):
                        raise ValueError('invalid public readiness challenge')
                    check_public_response(document, opener, name, expected.encode('ascii'))
                elif document['endpoint_mode'] == 'public':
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


def released_sandboxes():
    """IDs of finished sandboxes whose files the runtime has already deleted."""
    enrollment = json.loads(HOSTED_CONFIG.read_text())['enrollment']
    page = {'account_id': enrollment['account_id'], 'host_id': enrollment['host_id'], 'limit': 100}
    headers = {'Authorization': 'Bearer ' + LIFECYCLE.read_text().strip(), 'Content-Type': 'application/json'}
    opener = build_opener(NoRedirects(), ProxyHandler({}))
    released = set()
    while True:
        request = Request('http://127.0.0.1:8081/hosted/v1/sandboxes/list?disk_released=1', method='POST',
                          data=json.dumps(page).encode(), headers=headers)
        with opener.open(request, timeout=30) as response:
            result = json.load(response)
        released.update(item['target']['sandbox_id'] for item in result['items']
                        if item.get('disk_released') is True and item['state'] in {'expired', 'stopped'}
                        and 'ppr.ignore' not in item.get('metadata', {}))
        cursor = result.get('next_cursor')
        if cursor is None:
            return released
        if cursor == page.get('cursor'):
            raise ValueError('runtime sandbox list did not advance')
        page['cursor'] = cursor


def retained_inventory(items):
    remaining = [item for item in items if item.get('state') not in {'deleted', 'terminated'}]
    if (any('ppr.ignore' in item.get('labels', {}) for item in items)
            or any(item.get('state') != 'dead' for item in remaining)
            or remaining and not {item['id'] for item in remaining} <= released_sandboxes()):
        raise ValueError('host still has protected or retained sandboxes')


def fence_document(view):
    # The controller sends this back on every renewal. Leave out the checked
    # sandbox list, which grows with the server's history.
    return {**view, 'inventory': {'items': []}}


def teardown_fence_release(fence_token):
    runtime('DELETE', 'admission/teardown-fence', 'admin',
            {'fence_token': fence_token, 'lease_ms': FENCE_LEASE_MS})


def teardown_fence_view(operation_id):
    view = runtime('POST', 'admission/teardown-fence', 'admin',
                   {'operation_id': operation_id, 'lease_ms': FENCE_LEASE_MS})
    try:
        retained_inventory(view['inventory']['items'])
    except (KeyError, OSError, ValueError):
        if not view.get('destroy_started'):
            teardown_fence_release(view['fence_token'])
        raise
    return fence_document(view)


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
    return {'verified': True, 'fence': fence_document(view)}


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


def receipt_key():
    """The public half of the key that signs this runtime's receipts. The private half stays here."""
    config = json.loads(HOSTED_CONFIG.read_text())
    point = subprocess.check_output(['openssl', 'pkey', '-inform', 'DER', '-in',
                                     str(HOSTED_CONFIG.with_name(config['session_key_file'])),
                                     '-pubout', '-outform', 'DER'], stderr=subprocess.DEVNULL)[-64:]
    x, y = (base64.urlsafe_b64encode(half).decode().rstrip('=') for half in (point[:32], point[32:]))
    return {'issuer': config['session_issuer'], 'key': {'kid': config['session_kid'], 'x': x, 'y': y}}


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


def public_probe_path(document):
    return PROBE_FILES / str(uuid.UUID(document['name']))


def start_public_probe():
    runtime('GET', 'healthz')
    PROBE_FILES.mkdir(exist_ok=True)
    PROBE_FILES.chmod(0o755)
    challenge = {'name': str(uuid.uuid4()), 'expected': secrets.token_hex(32)}
    path = public_probe_path(challenge)
    with path.open('x', encoding='ascii') as probe:
        probe.write(challenge['expected'])
        os.fchmod(probe.fileno(), 0o644)
    return challenge


def canary_current(outcome, mode, manifest):
    checked = outcome.get('network_checked_at')
    return (bool(manifest) and outcome.get('manifest_sha256') == manifest and outcome.get('network_mode') == mode
            and type(checked) in (int, float) and 0 <= time.time() - checked <= CANARY_MAX_AGE_SECONDS)


def smoke(document):
    operation = str(uuid.UUID(document['operation_id']))
    mode = document.get('guest_egress', 'runtime-profile')
    if mode not in {'internet', 'runtime-profile'}:
        raise ValueError('unsupported sandbox internet mode')
    if document.get('public_probe_verified') is not True:
        check_endpoint(document)
    marker = ROOT / (f'guest-access-{operation}.json' if document.get('managed_guest_egress') else 'probe.json')
    outcome = json.loads(marker.read_text()) if marker.exists() else None
    if outcome and outcome['operation_id'] != operation:
        raise ValueError('sandbox probe belongs to a different operation')
    manifest = document['manifest_sha256']
    if not outcome or (outcome['cleaned'] and not canary_current(outcome, mode, manifest)):
        generation = outcome.get('generation', 0) + 1 if outcome else 0
        outcome = {'operation_id': operation, 'generation': generation, 'cleaned': False}
        write(marker, json.dumps(outcome))
    started = time.monotonic()
    if not outcome['cleaned'] and 'sandbox_id' not in outcome:
        key = 'fleet-canary-' + operation
        if outcome['generation']:
            key += '-' + str(outcome['generation'])
        created = runtime('POST', 'sandboxes', 'operate',
                          {'profile_id': 'agent', 'labels': {'ppr.fleet-canary': operation}},
                          **{'Idempotency-Key': key})
        outcome['sandbox_id'] = str(uuid.UUID(created['id']))
        write(marker, json.dumps(outcome))
    if not outcome['cleaned']:
        sandbox = str(uuid.UUID(outcome['sandbox_id']))
        try:
            existing = runtime('GET', f'sandboxes/{sandbox}')
        except HTTPError as error:
            if error.code != 404:
                raise
            # The sandbox already expired or a previous cleanup finished.
            # A later retry can create a fresh generation if verification is needed.
            outcome['cleaned'] = True
            write(marker, json.dumps(outcome))
        else:
            labels = existing.get('labels', {})
            if 'ppr.ignore' in labels or labels.get('ppr.fleet-canary') != operation:
                raise ValueError('probe cleanup would touch a different or protected sandbox')
            if not canary_current(outcome, mode, manifest):
                outcome.pop('network_checked_at', None)
                write(marker, json.dumps(outcome))
                try:
                    result = runtime('POST', f'sandboxes/{sandbox}/exec', 'operate',
                                     {'argv': ['python3', '-c', CANARY_NETWORK_PROBE, mode], 'timeout_ms': 24000})
                except HTTPError as error:
                    if error.code != 504:
                        raise
                else:
                    if result['exit_code'] == 0 and result['stdout'].strip() == 'paperplanes-fleet-ready':
                        outcome['network_mode'] = mode
                        outcome['manifest_sha256'] = manifest
                        outcome['network_checked_at'] = time.time()
                        outcome['seconds'] = round(time.monotonic() - started, 3)
                        write(marker, json.dumps(outcome))
            runtime('DELETE', f'sandboxes/{sandbox}')
            outcome['cleaned'] = True
            write(marker, json.dumps(outcome))
    if not canary_current(outcome, mode, manifest):
        return {'verified': False, 'code': SANDBOX_INTERNET_FAILURE}
    return {'verified': True, 'seconds': outcome['seconds']}


def backup_probe():
    steps = build_opener(NoRedirects(), ProxyHandler({}))

    def management(method, route, timeout=5):
        token = LIFECYCLE.read_text().strip()
        request = Request(HOSTED_MANAGEMENT + route, method=method, headers={'Authorization': 'Bearer ' + token})
        with steps.open(request, timeout=timeout) as response:
            return json.loads(response.read(8192))

    try:
        features = management('GET', 'features')
    except (OSError, ValueError):
        # Older runtimes return 404. No self-test ran if discovery failed.
        return {'backup_check': 'not_checked'}
    capabilities = features.get('capabilities') if isinstance(features, dict) else None
    if not isinstance(capabilities, list) or 'backup_self_test' not in capabilities:
        return {'backup_check': 'not_checked'}
    try:
        result = management('POST', 'backup-self-test', timeout=95)
    except (OSError, ValueError):
        return {'backup_check': 'failed'}
    if isinstance(result, dict):
        if result.get('status') == 'passed':
            return {'backup_check': 'passed'}
        reason = result.get('reason')
        if result.get('status') == 'busy' or result.get('status') == 'failed' and reason == 'busy':
            return {'backup_check': 'not_checked'}
        if result.get('status') == 'failed' and reason in (
                'not_configured', 'storage_unreachable', 'access_denied', 'local_io', 'restore_mismatch', 'timeout'):
            return {'backup_check': 'failed', 'backup_reason': reason}
    return {'backup_check': 'failed'}


def s3_refuses(method, settings, key, credentials, extra):
    """Sends one signed request for a name that doesn't exist. True if S3 refuses it."""
    bucket, region = settings['PP_BACKUP_BUCKET'], settings['PP_BACKUP_REGION']
    host, path = f'{bucket}.s3.{region}.amazonaws.com', '/' + quote(key)
    now, empty = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()), hashlib.sha256(b'').hexdigest()
    headers = {'host': host, 'x-amz-content-sha256': empty, 'x-amz-date': now,
               'x-amz-security-token': credentials['Token'], **extra}
    names = ';'.join(sorted(headers))
    canonical = '\n'.join([method, path, '', *(f'{name}:{headers[name]}' for name in sorted(headers)), '', names, empty])
    scope = f'{now[:8]}/{region}/s3/aws4_request'
    message = '\n'.join(['AWS4-HMAC-SHA256', now, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    signing = ('AWS4' + credentials['SecretAccessKey']).encode()
    for part in (*scope.split('/'), message):
        signing = hmac.new(signing, part.encode(), 'sha256').digest()
    headers['authorization'] = (f'AWS4-HMAC-SHA256 Credential={credentials["AccessKeyId"]}/{scope}, '
                                f'SignedHeaders={names}, Signature={signing.hex()}')
    request = Request(f'https://{host}{path}', method=method, headers=headers, data=b'' if method == 'PUT' else None)
    try:
        with build_opener(NoRedirects(), ProxyHandler({})).open(request, timeout=15):
            return False
    except HTTPError as error:
        answer = error.read(8192).decode('utf-8', 'replace')
        if error.code == 403:
            # S3 hides that a name doesn't exist from a role that may not list the whole bucket. Then the request itself was allowed.
            return not re.search(r'not authorized to perform:? s3:ListBucket\b', answer)
        if error.code == 412 or error.code == 404 and 'NoSuchBucket' not in answer:
            return False
        raise


def sleep_storage_probe():
    """Whether this server's own role may read and write the folder of sleeping sandboxes.

    Cleanup stops at a file that it doesn't know, and a server can't delete. So the write may only replace a file that
    doesn't exist, and S3 answers that it is missing. The name has the form of a real one, so cleanup would remove it.
    """
    try:
        settings = dict(line.split('=', 1) for line in BACKUP_ENV.read_text().splitlines() if line)
        roles, token = '/latest/meta-data/iam/security-credentials/', imds_token()
        credentials = json.loads(imds_get(roles + imds_get(roles, token).strip(), token))
        key = (f'{settings["PP_BACKUP_PREFIX"]}/hosted/{settings["PP_BACKUP_HOSTED_ACCOUNT"]}/v1/'
               f'sleep/{uuid.uuid4()}/1/{uuid.uuid4()}/state')
    except (OSError, ValueError, KeyError):
        return {'sleep_storage_check': 'not_checked'}
    write_only_over = {'if-match': '"' + '0' * 32 + '"', 'x-amz-server-side-encryption': 'AES256'}
    try:
        refused = [s3_refuses('GET', settings, key, credentials, {}), s3_refuses('PUT', settings, key, credentials, write_only_over)]
    except (OSError, ValueError, KeyError):
        return {'sleep_storage_check': 'failed', 'sleep_storage_reason': 'storage_unreachable'}
    return ({'sleep_storage_check': 'failed', 'sleep_storage_reason': 'access_denied'} if any(refused)
            else {'sleep_storage_check': 'passed'})


INTERNET_CONTROL = '/usr/local/sbin/paperplanes-sandbox-internet'
INTERNET_LOCK = Path('/run/paperplanes-internet-operation.lock')
INTERNET_VOLATILE = Path('/run/paperplanes-internet-operation.json')
INTERNET_RECEIPT = ROOT / 'internet-operation.json'
INTERNET_MODE = ROOT.parent / 'sandbox-internet'
INTERNET_OFF_NOT_SAVED = 'sandbox_internet_off_not_saved'
INTERNET_OFF_NOT_PERSISTED = 'sandbox_internet_off_not_persisted'
# The runtime returns 3 only after it has verified kernel Off with a stale On record.
INTERNET_OFF_NOT_PERSISTED_EXIT = 3


def close_internet():
    try:
        command(INTERNET_CONTROL, 'close')
    except subprocess.CalledProcessError as error:
        if error.returncode == INTERNET_OFF_NOT_PERSISTED_EXIT:
            return {'verified': False, 'code': INTERNET_OFF_NOT_PERSISTED}
        if error.returncode != 1:
            raise
        command(INTERNET_CONTROL, 'confirm', 'off')
        try:
            mode = INTERNET_MODE.read_text().strip()
        except FileNotFoundError:
            mode = 'off'
        if mode != 'off':
            raise
        return {'verified': False, 'code': INTERNET_OFF_NOT_SAVED}
    return {'verified': True}


def internet_receipt():
    receipts = []
    for path in (INTERNET_RECEIPT, INTERNET_VOLATILE):
        try:
            receipts.append(json.loads(path.read_text()))
        except FileNotFoundError:
            pass
    # A terminal receipt wins over a pending receipt of the same generation.
    # A volatile close can be newer than a durable confirmation.
    states = {'pending': 0, 'confirmed': 1, 'closed': 2}
    return max(receipts, key=lambda receipt: (receipt['generation'], states[receipt['state']]), default=None)


def record_internet(intent, state, *, durable=False):
    content = json.dumps({**intent, 'state': state})
    if state != 'confirmed':
        write(INTERNET_VOLATILE, content)
    if durable:
        write(INTERNET_RECEIPT, content)
        fd = os.open(INTERNET_RECEIPT.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)



def internet_requirements(document):
    # The extra host-level policy can only expose the managed Internet
    # profile. The runtime still owns and installs its per-guest policy.
    profile = json.loads(Path('/etc/paperplanes/profiles/agent.json').read_text())
    if profile.get('egress') != {'mode': 'internet', 'allowlist': []}:
        raise ValueError('managed sandbox internet profile unavailable')
    command('systemctl', 'is-active', 'paperplanes-node.service')
    command('nft', 'list', 'chain', 'inet', 'paperplanes_host', 'forward')
    command(INTERNET_CONTROL, 'confirm', 'guard')
    if document['endpoint_mode'] == 'public':
        opener = build_opener(NoRedirects(), ProxyHandler({}))
        try:
            opener.open(document['data_origin'] + '/data/v1/fleet-readiness/managed-egress', timeout=5).close()
        except HTTPError as error:
            with error:
                if error.code == 403:
                    return
            raise
        raise ValueError('public endpoint guard is not active')


def change_internet(document, intent=None):
    target = {'internet': 'on', 'runtime-profile': 'off'}[document['guest_egress']]
    if document.get('managed_guest_egress') is not True:
        raise ValueError('managed sandbox internet unavailable')
    if target == 'off':
        closed = close_internet()
        if intent is not None:
            record_internet(intent, 'closed', durable=closed['verified'])
        return smoke(document) if closed['verified'] else closed

    expires = document.get('expires_at_ms')
    deadline = '' if expires is None else str(expires)
    committed = False
    result = {'verified': False, 'code': SANDBOX_INTERNET_FAILURE}
    try:
        if expires is None or type(expires) is int and expires > time.time() * 1000:
            if intent is not None:
                record_internet(intent, 'pending', durable=True)
            internet_requirements(document)
            command(INTERNET_CONTROL, 'trial', deadline)
            result = smoke(document)
            if result.get('verified') is True:
                command(INTERNET_CONTROL, 'commit', 'on', deadline)
                command(INTERNET_CONTROL, 'confirm', 'on')
                if intent is not None:
                    record_internet(intent, 'confirmed', durable=True)
                committed = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        result = {'verified': False, 'code': SANDBOX_INTERNET_FAILURE}
    finally:
        if not committed:
            closed = close_internet()
            if intent is not None:
                record_internet(intent, 'closed', durable=closed['verified'])
            if not closed['verified']:
                result = closed
    return result


def locked_internet_action(action, document):
    import fcntl

    if document.get('managed_guest_egress') is not True or (action == 'internet-close'
            and document.get('guest_egress') != 'runtime-profile'):
        raise ValueError('expected a managed internet operation')
    generation = document.get('generation')
    intent = None
    if generation is not None:
        if type(generation) is not int or generation < 1:
            raise ValueError('invalid internet operation generation')
        intent = {'generation': generation, 'operation_id': str(uuid.UUID(document['operation_id']))}

    with INTERNET_LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        latest = internet_receipt()
        if latest is not None and (intent is None or generation < latest['generation']):
            return {'verified': False, 'superseded': True}
        same = latest is not None and generation == latest['generation']
        if same and intent['operation_id'] != latest['operation_id']:
            raise ValueError('internet generation belongs to another operation')
        if same and latest['state'] == 'confirmed':
            # The receipt protects a confirmed approval from rollback. The
            # live firewall still has to agree before reporting On again.
            command(INTERNET_CONTROL, 'confirm', 'on')
            return {'verified': True, 'confirmed_on': True}
        if action == 'internet-close' or same and latest['state'] == 'closed':
            result = close_internet()
            if intent is not None:
                record_internet(intent, 'closed', durable=result['verified'])
            if action == 'internet-apply' and result['verified']:
                return {'verified': False, 'code': SANDBOX_INTERNET_FAILURE}
            return result
        return change_internet(document, intent)


def main():
    os.umask(0o077)
    action = sys.argv[1]
    document = json.loads(sys.stdin.read(196_609))
    if action == 'enroll':
        enroll(document)
    elif action == 'public-probe-start':
        print(json.dumps(start_public_probe()))
        return
    elif action == 'public-probe-stop':
        public_probe_path(document).unlink(missing_ok=True)
    elif action in {'internet-close', 'internet-apply'}:
        print(json.dumps(locked_internet_action(action, document)))
        return
    elif action == 'probe':
        print(json.dumps(smoke(document)))
        return
    elif action == 'backup-probe':
        print(json.dumps(backup_probe()))
        return
    elif action == 'sleep-storage-probe':
        print(json.dumps(sleep_storage_probe()))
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
        print(json.dumps({'verified': True, 'fence': fence_document(view)}))
        return
    elif action == 'teardown-fence-release':
        runtime('DELETE', 'admission/teardown-fence', 'admin',
                {'fence_token': document['fence_token'], 'lease_ms': FENCE_LEASE_MS})
    elif action == 'teardown-fence-begin':
        print(json.dumps(begin_teardown_fence(document)))
        return
    elif action == 'receipt-key':
        print(json.dumps(receipt_key()))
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
    except HostOperationsSetupError as error:
        print(json.dumps({'verified': False, 'error': str(error)}))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit('Fleet host check failed')
