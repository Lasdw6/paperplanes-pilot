#!/usr/bin/env python3
"""Receipt-bound installation, smoke test, and drain for a managed runtime host."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from fleet_gate import CONFIG, PILOT, STATE, digest, read, run, write
from managed_dns import check_delegation, zone_report

HOST_CONFIG = Path('/etc/pilot/fleet-host.json')
REMOTE = Path(__file__).with_name('fleet_host_remote.py')
BOOTSTRAP = Path(__file__).with_name('fleet_host_bootstrap.sh')
INSTANCE_ID = re.compile(r'i-[a-f0-9]{8,17}\Z')
HOST_KEYS = '/var/lib/paperplanes-bootstrap/fleet-handoff'
PUBLIC_KEYS = f'''set -eu
umask 077
install -d -m 0700 {HOST_KEYS}
cd {HOST_KEYS}
if [ ! -s client.key ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
fi
if [ ! -s client.csr ]; then
  openssl req -new -key client.key -subj '/CN=Paperplanes managed runtime' -out client.csr
fi
if [ ! -s authority.der ]; then
  openssl genpkey -algorithm Ed25519 -outform DER -out authority.der
fi
cat client.csr
openssl pkey -inform DER -in authority.der -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \\n'
printf '\\n'
cat /etc/ssh/ssh_host_ed25519_key.pub
'''


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def protected(path, limit=131_072, *, secret=False):
    target = Path(path)
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        metadata = os.fstat(stream.fileno())
        if (not target.is_absolute() or not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                or metadata.st_mode & (0o077 if secret else 0o022)):
            raise ValueError('local host enrollment material must be root protected')
        result = stream.read(limit + 1)
    if len(result.encode()) > limit:
        raise ValueError('host enrollment file too large')
    return result


class Host:
    def __init__(self, gate, config):
        self.gate = gate
        self.config = config
        self.deployment = gate['deployment']
        self.account = self.deployment['account_id']
        self.region = self.deployment['region']
        self.name = self.deployment['name']
        self.aws_args = ['aws', '--profile', config['profile'], '--region', self.region]
        aws_files = Path(gate['aws_home']) / '.aws'
        self.env = {'HOME': str(aws_files.parent), 'AWS_MAX_ATTEMPTS': '2', 'PATH': '/usr/local/bin:/usr/bin:/bin', 'AWS_CONFIG_FILE': str(aws_files / 'config'),
                    'AWS_SHARED_CREDENTIALS_FILE': str(aws_files / 'credentials'), 'AWS_PAGER': ''}
        self.cache = STATE / 'private/host-enrollment.json'
        identity = self.aws('sts', 'get-caller-identity')
        if identity['Account'] != self.account or not identity['Arn'].startswith(config['session_arn_prefix'] + '/'):
            raise ValueError('incorrect customer host runner')

    def aws(self, *args):
        return json.loads(run(*self.aws_args, *args, '--output', 'json', env=self.env, timeout=8))

    def instance(self, instance_id):
        if not instance_id or not INSTANCE_ID.fullmatch(instance_id):
            raise ValueError('invalid receipt instance id')
        reservations = self.aws('ec2', 'describe-instances', '--instance-ids', instance_id)['Reservations']
        instance, = [instance for reservation in reservations if reservation['OwnerId'] == self.account
                     for instance in reservation['Instances']]
        tags = {tag['Key']: tag['Value'] for tag in instance['Tags']}
        if (tags.get('Name') != self.name or tags.get('PaperplanesDeployment') != self.name
                or tags.get('ppr.owner') != self.deployment['owner']):
            raise ValueError('instance does not belong to the reviewed installation')
        return instance

    def preflight(self, document):
        if document['deployment'] != self.deployment:
            raise ValueError('preflight does not match independently pinned deployment')
        if self.deployment["endpoint"].get("managed_public_zone"):
            check_delegation(zone_report(self), run)
        self.check_offerings()
        self.check_quota()
        self.trust()

    def check_offerings(self):
        kind = self.deployment['instance_type']
        zones = self.deployment['availability_zones']
        available = self.aws('ec2', 'describe-availability-zones', '--zone-names', *zones,
                             '--filters', 'Name=state,Values=available')['AvailabilityZones']
        if len(set(zones)) != len(zones) or set(zones) != {row['ZoneName'] for row in available}:
            raise ValueError('the reviewed zones are not distinct and available')
        offering = self.aws('ec2', 'describe-instance-type-offerings', '--location-type', 'availability-zone',
                            '--filters', 'Name=instance-type,Values=' + kind)['InstanceTypeOfferings']
        if not set(zones).issubset(row['Location'] for row in offering):
            raise ValueError('reviewed instance type unavailable in a selected zone')
        market = self.deployment['purchase']
        if market == 'spot':
            now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            for zone in zones:
                prices = self.aws('ec2', 'describe-spot-price-history', '--instance-types', kind,
                                  '--product-descriptions', 'Linux/UNIX', '--availability-zone', zone,
                                  '--start-time', now, '--end-time', now)['SpotPriceHistory']
                if not prices or float(prices[0]['SpotPrice']) > self.config['spot_ceiling_hourly_usd']:
                    raise ValueError('Spot exceeds the independently approved hourly ceiling')

    def check_quota(self):
        kind = self.deployment['instance_type']
        selected, = self.aws('ec2', 'describe-instance-types', '--instance-types', kind)['InstanceTypes']
        market = self.deployment['purchase']
        if market not in selected['SupportedUsageClasses']:
            raise ValueError('instance does not support the approved purchase option')
        standard = re.compile(r'^[acdhimrtz][0-9][a-z0-9-]*\.')
        if not standard.match(kind):
            raise ValueError('instance type is not in the standard EC2 quota group')
        quota_code = 'L-34B43A08' if market == 'spot' else 'L-1216C47A'
        quota = self.aws('service-quotas', 'get-service-quota', '--service-code', 'ec2', '--quota-code', quota_code)['Quota']['Value']
        inventory = self.aws('ec2', 'describe-instances', '--filters', 'Name=instance-state-name,Values=pending,running')['Reservations']
        used = sum(item['CpuOptions']['CoreCount'] * item['CpuOptions']['ThreadsPerCore']
                   for reservation in inventory for item in reservation['Instances']
                   if standard.match(item['InstanceType']) and (item.get('InstanceLifecycle') == 'spot') == (market == 'spot'))
        needed = selected['VCpuInfo']['DefaultVCpus']
        if used + needed > quota:
            raise ValueError('insufficient EC2 vCPU quota')
        return f"{needed} vCPUs required, {quota - used:g} available"

    def trust(self):
        raw = protected(self.config['trust_file'])
        if hashlib.sha256(raw.encode()).hexdigest() != self.config['trust_sha256']:
            raise ValueError('host trust document changed')
        if self.gate.get('bundled_module'):
            run(PILOT, 'check-hosted-enrollment', '--trust', self.config['trust_file'], '--account-id',
                self.gate['account_id'], '--sha256', self.config['trust_sha256'], timeout=5)
        trust = json.loads(raw)
        endpoint = self.deployment['endpoint']
        # Terraform pins a digest. The hosted runtime requires its revision identifier without a colon.
        profile_revision = self.deployment['profile_revision'].replace('sha256:', 'sha256-', 1)
        if (trust['account_id'] != self.gate['account_id'] or trust['host_id'] != self.gate['host_id']
                or trust['data_origin'] != 'https://' + endpoint['hostname']
                or trust['max_sandboxes'] != self.deployment['max_sandboxes']
                or trust['placement']['region'] != self.region
                or (self.gate.get('bundled_module') and trust['placement']['zone'] != self.deployment['availability_zones'][0])
                or trust['profiles'][0]['profile_revision'] != profile_revision):
            raise ValueError('host trust is outside the installation scope')
        starter = self.gate.get('starter_profile')
        if starter and (len(trust['profiles']) != 1
                        or trust['profiles'][0]['profile_id'] != starter['profile_id']
                        or trust['profiles'][0]['resources'] != starter['resources']):
            raise ValueError('host trust profile differs from the release profile')
        if endpoint['mode'] == 'private':
            tls = self.config['private_tls']
            run('openssl', 'x509', '-in', tls['certificate'], '-noout', '-checkhost', endpoint['hostname'], env=self.env, timeout=5)
            return raw, {key: protected(tls[key], secret=key == 'key') for key in ('certificate', 'key', 'trust_ca')}
        return raw, None

    def api(self, action, context, **fields):
        url = urlsplit(self.config['gateway_url'])
        if url.scheme != 'https' or not url.hostname or url.username or url.path not in {'', '/'} or url.query or url.fragment:
            raise ValueError('expected an independently pinned gateway origin')
        ca = self.config.get('gateway_ca')
        tls = ssl.create_default_context(cafile=ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(self.config['controller_cert'], self.config['controller_key'])
        opener = build_opener(NoRedirects(), ProxyHandler({}), HTTPSHandler(context=tls))
        body = {key: context[key] for key in ('operation_id', 'manifest_sha256', 'instance_id')}
        request = Request(url.geturl().rstrip('/') + '/v0/fleet/host', method='POST',
                          data=json.dumps(dict(body, action=action, **fields)).encode(),
                          headers={'Content-Type': 'application/json'})
        with opener.open(request, timeout=8) as response:
            return json.loads(response.read(16_385))

    def ssm(self, instance_id, script, seconds=120):
        parameters = json.dumps({'commands': [script], 'executionTimeout': [str(seconds)]})
        command = self.aws('ssm', 'send-command', '--instance-ids', instance_id, '--document-name', 'AWS-RunShellScript',
                           '--parameters', parameters)['Command']['CommandId']
        started = time.monotonic()
        while time.monotonic() - started < seconds + 10:
            try:
                result = self.aws('ssm', 'get-command-invocation', '--command-id', command, '--instance-id', instance_id)
            except subprocess.CalledProcessError:
                time.sleep(2)
                continue
            if result['Status'] == 'Success':
                return result['StandardOutputContent']
            if result['Status'] == 'Failed' and result.get('ResponseCode') == 75:
                return False
            if result['Status'] not in {'Pending', 'InProgress', 'Delayed'}:
                raise ValueError('host SSM setup did not succeed')
            time.sleep(2)
        raise TimeoutError('host SSM setup timed out')

    def remote(self, instance_id, action, host_key, payload=None):
        if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]{40,120}', host_key):
            raise ValueError('invalid host SSH key')
        proxy = shlex.join([*self.aws_args, 'ssm', 'start-session', '--target', '%h', '--document-name',
                           'AWS-StartSSHSession', '--parameters', 'portNumber=%p'])
        remote = shlex.join(['sudo', '-n', '/usr/bin/python3', '-c', protected(str(REMOTE)), action])
        with tempfile.NamedTemporaryFile(mode='w', dir=STATE / 'private') as known:
            known.write(instance_id + ' ' + host_key + '\n')
            known.flush()
            return json.loads(run('ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                                  '-o', 'IdentitiesOnly=yes', '-o', 'HostKeyAlgorithms=ssh-ed25519',
                                  '-o', 'UserKnownHostsFile=' + known.name, '-o', 'ProxyCommand=' + proxy,
                                  '-i', self.config['ssh_key'], 'ubuntu@' + instance_id, remote,
                                  env=self.env, data=json.dumps(payload or {}), timeout=300))

    def retry(self, request, seconds=160):
        deadline = time.monotonic() + seconds
        while True:
            try:
                response = request()
                if response is not False:
                    return response
            except HTTPError as error:
                if error.code != 409:
                    raise
            except subprocess.CalledProcessError:
                pass
            if time.monotonic() >= deadline:
                raise TimeoutError('host did not reach the required state')
            time.sleep(3)

    def enroll(self, handoff, verify_only=False):
        instance_id = handoff['host']['instance_id']
        instance = self.instance(instance_id)
        market = 'spot' if instance.get('InstanceLifecycle') == 'spot' else 'on-demand'
        if (handoff['account_id'] != self.account or handoff['region'] != self.region or handoff['installation'] != self.name
                or handoff['pilot_host_id'] != self.gate['host_id'] or instance['InstanceType'] != self.deployment['instance_type']
                or market != self.deployment['purchase']
                or handoff['endpoint']['mode'] != self.deployment['endpoint']['mode']
                or handoff['enrollment']['build_digest'] != self.deployment['build_digest']):
            raise ValueError('host handoff differs from the reviewed installation')
        trust, tls = self.trust()
        origin = json.loads(trust)['data_origin']
        if handoff['endpoint']['data_origin'] != origin or json.loads(trust)['placement']['zone'] != instance['Placement']['AvailabilityZone']:
            raise ValueError('host origin or zone differs from the pinned enrollment')
        context = {**handoff, 'instance_id': instance_id, 'data_origin': origin}
        probe = {'operation_id': handoff['operation_id'], 'data_origin': origin, 'trust_ca': tls and tls['trust_ca']}
        started = time.monotonic()
        if verify_only:
            previous = read(self.cache)
            if previous['instance_id'] != instance_id or previous['operation_id'] != handoff['operation_id']:
                raise ValueError('no matching host installation to verify')
            key = previous['host_key']
        else:
            if not re.fullmatch(r'[a-z]{2}-[a-z]+-[0-9]+', self.region):
                raise ValueError('invalid commercial AWS region')
            bootstrap = shlex.join(['sh', '-c', protected(str(BOOTSTRAP)), 'fleet-bootstrap', self.region])
            output = self.retry(lambda: self.ssm(instance_id, 'set -e\n' + bootstrap + '\n' + PUBLIC_KEYS, 400), seconds=600)
            csr, footer, keys = output.partition('-----END CERTIFICATE REQUEST-----\n')
            authority, ssh_key = keys.splitlines()
            key = ' '.join(ssh_key.split()[:2])
            enrollment = self.retry(lambda: self.api('enroll', context, authority_key=authority, csr_pem=csr + footer,
                                                     enrollment_sha256=digest(trust)))
            write(self.cache, {key_name: context[key_name] for key_name in ('operation_id', 'manifest_sha256', 'instance_id')} | {'host_key': key})
            options = self.install_options(enrollment)
            bundle = {**probe, **options, 'enrollment': enrollment, 'trust': trust, 'trust_sha256': digest(trust), 'tls': tls}
            self.retry(lambda: self.remote(instance_id, 'enroll', key, bundle), seconds=300)
        self.retry(lambda: self.api('status', context)['verified'])
        result = self.remote(instance_id, 'verify' if verify_only else 'probe', key, probe)
        if result.get('verified') is not True:
            raise ValueError('host readiness check failed')
        if not verify_only:
            return {'handoff_seconds': round(time.monotonic() - started, 3), 'first_sandbox_seconds': result['seconds']}

    def install_options(self, enrollment):
        gateway = 'wss://' + urlsplit(self.config['gateway_url']).netloc + '/pilot'
        ca = self.config.get('gateway_ca')
        if not ca:
            return {'gateway': gateway, 'pilot_toml': self.pilot_config(enrollment['pilot_id'], gateway, '')}
        return {'gateway': gateway, 'pilot_toml': self.pilot_config(enrollment['pilot_id'], gateway, 'ca_cert = "console-ca.pem"\n'),
                'console_ca': protected(ca)}

    def pilot_config(self, pilot_id, gateway, ca):
        return f'''[identity]
account_id = {json.dumps(self.gate['account_id'])}
pilot_id = {json.dumps(pilot_id)}
[console]
url = {json.dumps(gateway)}
{ca}client_cert = "pilot-client.pem"
client_key = "pilot-client.key"
client_ca_cert = "pilot-client-ca.pem"
renewed_credentials = "/var/lib/pilot/client-credentials.pem"
[runtime]
url = "http://127.0.0.1:8080"
operate_token_env = "PILOT_RUNTIME_OPERATE_TOKEN"
admin_token_env = "PILOT_RUNTIME_ADMIN_TOKEN"
[policy]
allowed_ops = ["runtime.health", "runtime.sandboxes.list", "runtime.sandboxes.get", "runtime.sandboxes.create", "runtime.profiles.list", "pilot.info"]
allowed_profiles = [{json.dumps(self.gate.get("profile_ref", "agent@1").split("@")[0])}]
max_concurrent_sandboxes = {self.deployment["max_sandboxes"]}
requests_per_minute = 60
'''

    def matching_enrollment(self, instance_id):
        try:
            context = read(self.cache)
        except FileNotFoundError:
            return None
        return context if context['instance_id'] == instance_id else None

    def instance_host_key(self, instance_id):
        return ' '.join(self.ssm(instance_id, 'cat /etc/ssh/ssh_host_ed25519_key.pub').split()[:2])

    def drain(self, receipt_path):
        receipt = read(Path(receipt_path))
        operation = Path(receipt_path).parent
        if (receipt['account_id'], receipt['region'], receipt['name']) != (self.account, self.region, self.name):
            raise ValueError('receipt is for a different installation')
        instance_id = receipt['instance_id']
        self.instance(instance_id)
        document = {**receipt, 'operation_id': operation.name}
        context = self.matching_enrollment(instance_id)
        if context:
            if not self.api('drain', context)['verified']:
                raise ValueError('console still holds protected or retained sandboxes')
            key = context['host_key']
        else:
            key = self.instance_host_key(instance_id)
        result = self.remote(instance_id, 'drain', key, document)
        if result.get('verified') is not True or 'fence' not in result:
            raise ValueError('host runtime inventory is not empty')
        write(operation / 'teardown-fence.json', result['fence'])

    def teardown_fence(self, action, fence_path):
        fence_path = Path(fence_path)
        fence = read(fence_path)
        receipt = read(fence_path.parent / 'receipt.json')
        instance_id = receipt['instance_id']
        self.instance(instance_id)
        document = {**fence, 'operation_id': fence_path.parent.name}
        context = self.matching_enrollment(instance_id)
        key = context['host_key'] if context else self.instance_host_key(instance_id)
        if action == 'teardown-fence-begin':
            write(fence_path, {**fence, 'destroy_started_pending': True, 'operation_id': fence_path.parent.name})
        result = self.remote(instance_id, action, key, document)
        if action == 'teardown-fence-begin' and result.get('reacquire') is True:
            self.drain(fence_path.parent / 'receipt.json')
            replacement = read(fence_path)
            if replacement['operation_id'] != fence_path.parent.name:
                raise ValueError('replacement fence belongs to another operation')
            if replacement['destroy_started']:
                return
            write(fence_path, {**replacement, 'destroy_started_pending': True})
            result = self.remote(instance_id, action, key, replacement)
        if result.get('verified') is not True:
            raise ValueError('teardown fence operation failed')
        if action in {'teardown-fence-renew', 'teardown-fence-begin'}:
            write(fence_path, result['fence'])

    def complete_teardown(self, document, revoke):
        action = 'revoke' if revoke else 'revoked'
        if not self.retry(lambda: self.api(action, document)['verified']):
            raise ValueError('managed host certificate is still active')
        if revoke:
            self.cache.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    action, path = sys.argv[1:]
    host = Host(json.loads(protected(str(CONFIG))), json.loads(protected(str(HOST_CONFIG))))
    document = read(Path(path))
    timings = None
    if action == 'preflight':
        host.preflight(document)
    elif action in {'enroll-and-verify', 'verify-enrollment'}:
        timings = host.enroll(document, verify_only=action == 'verify-enrollment')
    elif action == 'drain-check':
        host.drain(path)
    elif action in {'teardown-fence-renew', 'teardown-fence-release', 'teardown-fence-begin'}:
        host.teardown_fence(action, path)
    elif action in {'teardown-complete', 'verify-revoked'}:
        host.complete_teardown(document, revoke=action == 'teardown-complete')
    else:
        raise ValueError('unknown host operation')
    print(json.dumps({'verified': True, **({'timings': timings} if timings else {})}))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit('Fleet host handoff failed')
