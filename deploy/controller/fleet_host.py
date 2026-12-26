#!/usr/bin/env python3
"""Receipt-bound installation, smoke test, and drain for a managed runtime host."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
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
import syslog
import tempfile
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from fleet_gate import CONFIG, PILOT, STATE, HostOperationsSetupError, SandboxInternetCheckError, SandboxInternetOffNotPersistedError, SandboxInternetOffNotSavedError, digest, read, recorded_fleet_membership, run, write
from aws_guard import AwsGuard, remaining_request_time
from managed_dns import check_delegation, zone_report
from fleet_host_remote import check_endpoint

HOST_CONFIG = Path('/etc/pilot/fleet-host.json')
REMOTE = Path(__file__).with_name('fleet_host_remote.py')
INSTANCE_ID = re.compile(r'i-[a-f0-9]{8,17}\Z')


class VcpuQuotaExceeded(ValueError):
    def __init__(self, needed, available):
        super().__init__(f"EC2 vCPU quota: {needed} vCPUs required, {available:g} available in this Region.")


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def node_hosted_trust(raw, node):
    document = json.loads(raw)
    if document['placement']['zone'] != node['zone']:
        raise ValueError('fleet node zone differs from the pinned host trust')
    document.update(host_id=node['host_id'], data_origin='https://' + node['hostname'], max_sandboxes=node['max_sandboxes'])
    document['placement']['labels'] = dict(document['placement']['labels'], instance_type=node['instance_type'])
    return json.dumps(document, ensure_ascii=False, separators=(',', ':'))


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
    def __init__(self, gate, config, *, caller=None):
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
        self.audit_guard = (AwsGuard(gate, STATE / 'private', caller or os.environ.get('PPR_FLEET_CALLER', 'controller'))
                            if gate.get('aws_guard') else None)
        if self.audit_guard and gate.get('aws_transport'):
            identity = self.audit_guard.transport(config['profile']).identity()
        else:
            identity = self.aws('sts', 'get-caller-identity')
        if identity['Account'] != self.account or not identity['Arn'].startswith(config['session_arn_prefix'] + '/'):
            raise ValueError('incorrect customer host runner')

    def aws(self, *args):
        if self.audit_guard:
            return self.audit_guard.host_call({**self.env, 'AWS_PROFILE': self.config['profile']}, *args[:2], args[2:])
        return json.loads(run(*self.aws_args, *args, '--output', 'json', env=self.env, timeout=remaining_request_time(8)))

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
        # These two properties are selected by the reviewed fleet revision.
        reviewed = dict(document['deployment'])
        if self.gate.get('sandbox_internet') is True and reviewed.get('guest_egress') == 'internet':
            if 'guest_egress' in self.deployment:
                reviewed['guest_egress'] = self.deployment['guest_egress']
            else:
                reviewed.pop('guest_egress')
        if self.gate.get('sandbox_internet_toggle') is True and reviewed.get('managed_guest_egress') is True:
            reviewed.pop('managed_guest_egress')
        pending = document.get('missing_nodes')
        active = reviewed.pop('fleet_active_nodes', None)
        if pending is not None and self.deployment.get('contract_version') == 2:
            if active != recorded_fleet_membership(STATE / 'private'):
                raise ValueError('preflight retry does not match the recorded fleet membership')
        elif active is not None:
            raise ValueError('only a dispatched fleet retry can use reduced membership')
        if reviewed != self.deployment:
            raise ValueError('preflight does not match independently pinned deployment')
        if pending is not None:
            from fleet_launch import ordered_nodes

            pinned = {node['node_id'] for node in ordered_nodes(self.deployment)}
            if active is not None and (not active or active != sorted(pinned.intersection(active))
                                       or len(active) >= len(pinned)):
                raise ValueError('preflight retry selects unapproved fleet membership')
            if (not isinstance(pending, list) or not pending or pending != sorted(set(pending))
                    or not set(pending) <= (set(active) if active is not None else pinned)):
                raise ValueError('preflight retry selects an unknown fleet node')
        if self.deployment["endpoint"].get("managed_public_zone"):
            check_delegation(zone_report(self), run)
        with ThreadPoolExecutor(max_workers=2) as checks:
            offerings = checks.submit(self.check_offerings)
            quota = checks.submit(self.check_quota, pending=pending) if pending is not None else checks.submit(self.check_quota)
            self.trust()
            offerings.result()
            quota.result()

    def check_offerings(self):
        kind = self.deployment['instance_type']
        zones = self.deployment['availability_zones']
        available = self.aws('ec2', 'describe-availability-zones', '--zone-names', *zones,
                             '--filters', 'Name=state,Values=available')['AvailabilityZones']
        if len(set(zones)) != len(zones) or set(zones) != {row['ZoneName'] for row in available}:
            raise ValueError('the reviewed zones are not distinct and available')
        if self.deployment.get("contract_version") == 2:
            from fleet_launch import ordered_nodes

            required = {(node["instance_type"], node["zone"]) for node in ordered_nodes(self.deployment)}
            offerings = self.aws("ec2", "describe-instance-type-offerings", "--location-type", "availability-zone",
                                 "--filters", "Name=instance-type,Values=" + ",".join(sorted({kind for kind, _ in required})))
            offered = {(row["InstanceType"], row["Location"]) for row in offerings["InstanceTypeOfferings"]}
            if offerings.get("NextToken") or not required <= offered:
                raise ValueError("a reviewed fleet type is unavailable in its assigned zone")
            return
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

    def check_quota(self, applied_quota=None, *, pending=None):
        if self.deployment.get("contract_version") == 2:
            from fleet_launch import ordered_nodes

            kinds = [node["instance_type"] for node in ordered_nodes(self.deployment)
                     if pending is None or node["node_id"] in pending]
        else:
            kinds = [self.deployment["instance_type"]]
        details = self.aws("ec2", "describe-instance-types", "--instance-types", *sorted(set(kinds)))
        types = details["InstanceTypes"]
        # Legacy callers probe one type. Fleet quota must see every requested type exactly once.
        if self.deployment.get("contract_version") == 2:
            selected = {row["InstanceType"]: row for row in types}
            if details.get("NextToken") or len(types) != len(selected) or selected.keys() != set(kinds):
                raise ValueError("EC2 returned incomplete fleet hardware information")
        else:
            only, = types
            selected = {kinds[0]: only}
        market = self.deployment['purchase']
        if any(market not in row["SupportedUsageClasses"] for row in selected.values()):
            raise ValueError('instance does not support the approved purchase option')
        standard = re.compile(r'^[acdhimrtz][0-9][a-z0-9-]*\.')
        if any(not standard.match(kind) for kind in kinds):
            raise ValueError('instance type is not in the standard EC2 quota group')
        quota_code = 'L-34B43A08' if market == 'spot' else 'L-1216C47A'
        quota = (applied_quota(quota_code) if applied_quota is not None else
                 self.aws('service-quotas', 'get-service-quota', '--service-code', 'ec2', '--quota-code', quota_code)['Quota']['Value'])
        inventory = self.aws('ec2', 'describe-instances', '--filters', 'Name=instance-state-name,Values=pending,running')['Reservations']
        used = sum(item['CpuOptions']['CoreCount'] * item['CpuOptions']['ThreadsPerCore']
                   for reservation in inventory for item in reservation['Instances']
                   if standard.match(item['InstanceType']) and (item.get('InstanceLifecycle') == 'spot') == (market == 'spot'))
        needed = sum(selected[kind]["VCpuInfo"]["DefaultVCpus"] for kind in kinds)
        available = max(0, quota - used)
        if needed > available:
            raise VcpuQuotaExceeded(needed, available)
        return f"{needed} vCPUs required, {available:g} available"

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
        if 'node_id' in context:
            body['node_id'] = context['node_id']
        if action == 'record-deployment' and context.get('launch_generation') == 1:
            body['launch_generation'] = 1
        request = Request(url.geturl().rstrip('/') + '/v0/fleet/host', method='POST',
                          data=json.dumps(dict(body, action=action, **fields)).encode(),
                          headers={'Content-Type': 'application/json'})
        with opener.open(request, timeout=8) as response:
            return json.loads(response.read(16_385))

    def ssm(self, instance_id, operation, seconds=120):
        parameters = json.dumps({'Operation': [operation]})
        command = self.aws('ssm', 'send-command', '--instance-ids', instance_id,
                           '--document-name', self.gate['host_document'], '--document-version', '1',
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

    def remote(self, instance_id, action, host_key, payload=None, *, timeout=300):
        if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]{40,120}', host_key):
            raise ValueError('invalid host SSH key')
        proxy = shlex.join([self.gate['python'], str(Path(__file__).with_name('ssm_transport.py')), '%h']
                           if self.gate.get('aws_transport') else [*self.aws_args, 'ssm', 'start-session', '--target', '%h',
                           '--document-name', 'AWS-StartSSHSession', '--parameters', 'portNumber=%p'])
        remote = shlex.join(['sudo', '-n', '/usr/bin/python3', '-c', protected(str(REMOTE)), action])
        with tempfile.NamedTemporaryFile(mode='w', dir=STATE / 'private') as known:
            known.write(instance_id + ' ' + host_key + '\n')
            known.flush()
            return json.loads(run('ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                                  '-o', 'IdentitiesOnly=yes', '-o', 'HostKeyAlgorithms=ssh-ed25519',
                                  '-o', 'UserKnownHostsFile=' + known.name, '-o', 'ProxyCommand=' + proxy,
                                  '-i', self.config['ssh_key'], 'ubuntu@' + instance_id, remote,
                                  env={**self.env, 'PPR_FLEET_CALLER': os.environ.get('PPR_FLEET_CALLER', 'controller')},
                                  data=json.dumps(payload or {}), timeout=timeout))

    def activation_message(self, context, challenge):
        revision = context['revision']
        return '\n'.join(['paperplanes.fleet.activation.v2', self.gate['account_id'], context.get('pilot_host_id', self.gate['host_id']),
                          context['instance_id'], context['operation_id'], str(revision), challenge])

    def confirm_activation(self, context, host_key):
        def issue(**fields):
            return self.api('activation', context, **fields)
        slot = self.retry(issue)
        if slot.get('verified'):
            return
        challenge = slot.get('challenge')
        if not challenge:
            raise ValueError('activation challenge missing')
        signed = self.remote(context['instance_id'], 'activation-sign', host_key,
                             {'message': self.activation_message(context, challenge)})
        self.retry(lambda: issue(activation_signature=signed['signature']))

    def retry(self, request, seconds=160):
        deadline = time.monotonic() + seconds
        while True:
            try:
                response = request()
                if response is not False:
                    return response
            except HTTPError as error:
                if error.code not in {409, 503}:
                    raise
            except (URLError, TimeoutError, json.JSONDecodeError, subprocess.CalledProcessError):
                pass
            if time.monotonic() >= deadline:
                raise TimeoutError('host did not reach the required state')
            time.sleep(3)

    def wait_for_launch_evidence(self, context):
        deadline = time.monotonic() + 780
        while time.monotonic() < deadline:
            result = self.retry(lambda: self.api('record-deployment', context), seconds=30)
            if result.get('recorded'):
                return
            evidence = result.get('launch_evidence') or {}
            status = evidence.get('status')
            if status != 'waiting_for_launch_evidence':
                raise ValueError(f'AWS launch evidence: {status}')
            next_check = datetime.fromisoformat(evidence['next_check_at']).timestamp()
            time.sleep(max(2, min(60, next_check - time.time())))
        raise TimeoutError('AWS launch evidence wait expired')

    def verify_progress(self, operation_dir):
        path = Path(operation_dir) / 'verify-progress.json'
        return read(path) if path.exists() else {}

    def mark_verify_step(self, operation_dir, step):
        path = Path(operation_dir) / 'verify-progress.json'
        progress = self.verify_progress(operation_dir)
        progress[step] = True
        write(path, progress)

    def handoff_node(self, handoff, instance):
        if self.deployment.get('contract_version') != 2:
            if 'node_id' in handoff:
                raise ValueError('a single-host installation cannot enroll a fleet node')
            return None
        from fleet_launch import ordered_nodes

        tags = {tag['Key']: tag['Value'] for tag in instance['Tags']}
        node = next((row for row in ordered_nodes(self.deployment) if row['node_id'] == handoff.get('node_id')), None)
        if (handoff.get('schema_version') != 2 or not node or tags.get('PaperplanesNode') != node['node_id']
                or tags.get('PaperplanesHost') != node['host_id'] or instance['ImageId'] != node['ami_id']
                or instance['Placement']['AvailabilityZone'] != node['zone']):
            raise ValueError('host handoff does not identify one pinned fleet node')
        return node

    def enroll(self, handoff_path, verify_only=False):
        handoff_path = Path(handoff_path)
        handoff = read(handoff_path)
        operation_dir = handoff_path.parent
        instance_id = handoff['host']['instance_id']
        instance = self.instance(instance_id)
        node = self.handoff_node(handoff, instance)
        expected = node or self.deployment
        host_id = node['host_id'] if node else self.gate['host_id']
        cache = self.node_cache(node['node_id'] if node else None)
        market = 'spot' if instance.get('InstanceLifecycle') == 'spot' else 'on-demand'
        if (handoff['account_id'] != self.account or handoff['region'] != self.region or handoff['installation'] != self.name
                or handoff['pilot_host_id'] != host_id or instance['InstanceType'] != expected['instance_type']
                or market != self.deployment['purchase']
                or handoff['endpoint']['mode'] != self.deployment['endpoint']['mode']
                or handoff['enrollment']['build_digest'] != self.deployment['build_digest']):
            raise ValueError('host handoff differs from the reviewed installation')
        trust, tls = self.trust()
        if node:
            trust = node_hosted_trust(trust, node)
        origin = json.loads(trust)['data_origin']
        if handoff['endpoint']['data_origin'] != origin or json.loads(trust)['placement']['zone'] != instance['Placement']['AvailabilityZone']:
            raise ValueError('host origin or zone differs from the pinned enrollment')
        context = {**handoff, 'instance_id': instance_id, 'data_origin': origin}
        probe = {'operation_id': handoff['operation_id'], 'data_origin': origin,
                 'endpoint_mode': handoff['endpoint']['mode'], 'trust_ca': tls and tls['trust_ca'],
                 'guest_egress': handoff.get('network', {}).get('guest_egress', 'runtime-profile'),
                 'manifest_sha256': handoff['manifest_sha256']}
        managed_egress = handoff.get('network', {}).get('managed_guest_egress') is True
        if managed_egress:
            probe['managed_guest_egress'] = True
        started = time.monotonic()
        enrollment_path = operation_dir / 'enrollment-response.json'
        bootstrap_path = operation_dir / 'bootstrap.json'
        progress = self.verify_progress(operation_dir)
        if not progress.get('deployment'):
            self.wait_for_launch_evidence(context)
            self.mark_verify_step(operation_dir, 'deployment')
        if bootstrap_path.exists():
            bootstrap_material = read(bootstrap_path)
        elif progress.get('enrollment') and cache.exists():
            bootstrap_material = read(cache)
            if any(bootstrap_material.get(field) != context[field]
                   for field in ('operation_id', 'manifest_sha256', 'instance_id')):
                raise ValueError('no matching host installation to verify')
        else:
            # SSM registration needs a booted guest, network, and instance-profile credentials.
            # On Nitro bare metal that can take 20 minutes after EC2 reports running.
            boot_wait = 1800 if expected['virtualization'] == 'metal' else 600
            output = self.retry(lambda: self.ssm(instance_id, 'Bootstrap', 400), seconds=boot_wait)
            csr, footer, ssh_key = output.partition('-----END CERTIFICATE REQUEST-----\n')
            if not footer:
                raise ValueError('host bootstrap did not return a CSR')
            bootstrap_material = {'csr': csr + footer, 'host_key': ' '.join(ssh_key.split()[:2])}
            write(bootstrap_path, bootstrap_material)
        key = bootstrap_material['host_key']
        if not enrollment_path.exists():
            status = self.retry(lambda: self.api('enrollment-status', context))
            enrollment = status.get('enrollment')
            if enrollment is None:
                nonce = self.retry(lambda: self.api('enrollment-nonce', context)['nonce'])
                binding = {'account_id': self.gate['account_id'], 'attempt_id': self.gate['pilot_id'],
                           'operation_id': context['operation_id'], 'manifest_sha256': context['manifest_sha256'], 'nonce': nonce}
                if node:
                    binding.update(node_id=node['node_id'], host_id=node['host_id'],
                                   csr_sha256=digest(bootstrap_material['csr']), trust_sha256=digest(trust))
                attestation = self.retry(lambda: self.remote(instance_id, 'enrollment-attestation', key, binding))
                enrollment = self.retry(lambda: self.api('enroll', context, authority_key=attestation['authority_public_key'],
                                                         csr_pem=bootstrap_material['csr'], enrollment_nonce=nonce,
                                                         host_enrollment_attestation=attestation, enrollment_sha256=digest(trust)))
            write(enrollment_path, enrollment)
        if not progress.get('enrollment'):
            fields = ('operation_id', 'manifest_sha256', 'instance_id', 'node_id') if node else ('operation_id', 'manifest_sha256', 'instance_id')
            write(cache, {field: context[field] for field in fields} | {'host_key': key})
            self.mark_verify_step(operation_dir, 'enrollment')
        if not progress.get('install'):
            enrollment = read(enrollment_path)
            options = self.install_options(enrollment, node['max_sandboxes']) if node else self.install_options(enrollment)
            bundle = {**probe, **options, 'enrollment': enrollment, 'trust': trust, 'trust_sha256': digest(trust), 'tls': tls}
            if 'release_signing_keys' in self.gate:
                try:
                    bundle['host_operations'] = self.host_operations()
                except (OSError, ValueError, KeyError, TypeError) as error:
                    raise HostOperationsSetupError('host upgrade configuration is unavailable') from error
            result = self.retry(lambda: self.remote(instance_id, 'enroll', key, bundle), seconds=300)
            if 'host_operations' in bundle and result.get('verified') is not True:
                raise HostOperationsSetupError('host upgrades were not enabled')
            self.mark_verify_step(operation_dir, 'install')
        if not node and not progress.get('activation'):
            self.confirm_activation(context, key)
            self.mark_verify_step(operation_dir, 'activation')
        self.retry(lambda: self.api('status', context)['verified'])
        # Check the endpoint on every resume. Only the host-side canary
        # result may be reused, and the host checks its plan and age.
        timings = None
        if not node or not progress.get('smoke'):
            result = self.internet_probe(instance_id, key, probe) if managed_egress else self.probe(instance_id, key, probe)
            self.mark_verify_step(operation_dir, 'smoke')
            if not verify_only:
                timings = {'handoff_seconds': round(time.monotonic() - started, 3), 'first_sandbox_seconds': result['seconds']}
        if node and not progress.get('activation'):
            self.confirm_activation(context, key)
            self.mark_verify_step(operation_dir, 'activation')
        return timings

    def probe(self, instance_id, key, probe, action='probe'):
        if probe['endpoint_mode'] == 'public' and (probe.get('managed_guest_egress') or probe['guest_egress'] == 'internet'):
            # The listener returns 403 to the runtime's NAT address.
            challenge = self.remote(instance_id, 'public-probe-start', key, probe)
            try:
                check_endpoint(probe, challenge=challenge)
            finally:
                self.remote(instance_id, 'public-probe-stop', key, challenge)
            probe['public_probe_verified'] = True
        result = self.remote(instance_id, action, key, probe)
        return require_internet_result(result)

    def internet_probe(self, instance_id, key, probe):
        if probe['guest_egress'] == 'runtime-profile':
            # Close forwarding before endpoint checks. A broken data endpoint
            # can stop verification, but should never stop us closing access.
            require_internet_result(self.remote(instance_id, 'internet-close', key, probe))
        return self.probe(instance_id, key, probe, action='internet-apply')

    def internet_target(self, path):
        request = read(Path(path))
        source = str(uuid.UUID(request['source_operation']))
        original = STATE / 'private' / source
        node = None
        if self.deployment.get("contract_version") == 2:
            from fleet_launch import ordered_nodes

            approved = next((node for node in ordered_nodes(self.deployment) if node["host_id"] == request["host_id"]), None)
            if not approved:
                raise ValueError('managed sandbox internet requires an approved node')
            node = approved["node_id"]
            original /= node
        handoff = read(original / 'handoff.json')
        instance_id = handoff['host']['instance_id']
        enrolled = self.matching_enrollment(instance_id, node) if node else self.matching_enrollment(instance_id)
        if (not enrolled or enrolled['operation_id'] != source or not INSTANCE_ID.fullmatch(instance_id)
                or handoff.get('node_id') != node
                or handoff['pilot_host_id'] != (request['host_id'] if node else self.gate['host_id'])
                or handoff['network'].get('managed_guest_egress') is not True):
            raise ValueError('managed sandbox internet does not match this installation')
        payload = {key: request[key] for key in ('operation_id', 'manifest_sha256', 'expires_at_ms', 'generation')}
        payload.update(guest_egress='runtime-profile', managed_guest_egress=True)
        return request, handoff, instance_id, enrolled['host_key'], payload

    def close_internet(self, path):
        _, _, instance, key, payload = self.internet_target(path)
        timeout = 8
        started = time.monotonic()
        outcome = 'failed'
        try:
            result = self.remote(instance, 'internet-close', key, payload, timeout=timeout)
            if result.get('superseded') is True:
                outcome = 'superseded'
                return result
            result = require_internet_result(result)
            outcome = 'verified'
            return result
        except subprocess.TimeoutExpired:
            outcome = 'timeout'
            raise
        finally:
            syslog.openlog('paperplanes-fleet-host')
            syslog.syslog(syslog.LOG_INFO, json.dumps({
                'event': 'sandbox_internet_background_close', 'outcome': outcome,
                'duration_ms': round((time.monotonic() - started) * 1000), 'timeout_ms': timeout * 1000,
            }))

    def apply_internet(self, path):
        request, handoff, instance, key, payload = self.internet_target(path)
        if not request['enabled']:
            return require_internet_result(self.remote(instance, 'internet-close', key, payload, timeout=35))
        if self.instance(instance).get('State', {}).get('Name') != 'running':
            raise ValueError('managed sandbox internet host is not running')
        trust, tls = self.trust()
        if handoff.get('node_id'):
            from fleet_launch import ordered_nodes

            node = next(node for node in ordered_nodes(self.deployment) if node['node_id'] == handoff['node_id'])
            trust = node_hosted_trust(trust, node)
        origin = json.loads(trust)['data_origin']
        if handoff['endpoint']['data_origin'] != origin:
            raise ValueError('managed sandbox internet endpoint changed')
        payload.update(endpoint_mode=handoff['endpoint']['mode'], trust_ca=tls and tls['trust_ca'], data_origin=origin)
        payload['guest_egress'] = 'internet'
        return self.probe(instance, key, payload, action='internet-apply')

    def host_operations(self):
        # Use the controller's own pins (also used to verify the setup plan).
        # The Console and enrollment response never select the host's passkey.
        passkeys = json.loads(protected(self.gate['passkeys'], limit=8192, secret=True))
        return {'passkeys': passkeys, 'release_keys': self.gate['release_signing_keys'],
                'releases': {
                    component: {'tag': self.deployment[component]['tag'],
                                'sha256': self.deployment[component][field]}
                    for component, field in (('pilot', 'archive_sha256'), ('runtime', 'checksums_sha256'))
                }}

    def install_options(self, enrollment, slots=None):
        gateway = 'wss://' + urlsplit(self.config['gateway_url']).netloc + '/pilot'
        ca = self.config.get('gateway_ca')
        if not ca:
            return {'gateway': gateway, 'pilot_toml': self.pilot_config(enrollment['pilot_id'], gateway, '', slots)}
        return {'gateway': gateway, 'pilot_toml': self.pilot_config(enrollment['pilot_id'], gateway, 'ca_cert = "console-ca.pem"\n', slots),
                'console_ca': protected(ca)}

    def pilot_config(self, pilot_id, gateway, ca, slots=None):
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
max_concurrent_sandboxes = {self.deployment["max_sandboxes"] if slots is None else slots}
requests_per_minute = 60
'''

    def node_cache(self, node_id):
        if node_id is None:
            return self.cache
        if not isinstance(node_id, str) or not re.fullmatch(r'n[0-9]{2}', node_id):
            raise ValueError('invalid fleet node ID')
        return self.cache.with_name('host-enrollment-' + node_id + '.json')

    def matching_enrollment(self, instance_id, node_id=None):
        try:
            context = read(self.node_cache(node_id))
        except FileNotFoundError:
            return None
        return context if context['instance_id'] == instance_id and context.get('node_id') == node_id else None

    def instance_host_key(self, instance_id):
        return ' '.join(self.ssm(instance_id, 'HostKey').split()[:2])

    def drain(self, receipt_path):
        receipt = read(Path(receipt_path))
        operation = Path(receipt_path).parent
        if (receipt['account_id'], receipt['region'], receipt['name']) != (self.account, self.region, self.name):
            raise ValueError('receipt is for a different installation')
        instance_id = receipt['instance_id']
        instance = self.instance(instance_id)
        node = self.handoff_node(receipt, instance) if receipt.get('node_id') else None
        document = {**receipt, 'operation_id': receipt['operation_id'] if node else operation.name}
        context = self.matching_enrollment(instance_id, node['node_id']) if node else self.matching_enrollment(instance_id)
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
        instance = self.instance(instance_id)
        node = self.handoff_node(receipt, instance) if receipt.get('node_id') else None
        operation_id = receipt['operation_id'] if node else fence_path.parent.name
        document = {**fence, 'operation_id': operation_id}
        context = self.matching_enrollment(instance_id, node['node_id']) if node else self.matching_enrollment(instance_id)
        key = context['host_key'] if context else self.instance_host_key(instance_id)
        if action == 'teardown-fence-begin':
            write(fence_path, {**fence, 'destroy_started_pending': True, 'operation_id': operation_id})
        result = self.remote(instance_id, action, key, document)
        if action == 'teardown-fence-begin' and result.get('reacquire') is True:
            self.drain(fence_path.parent / 'receipt.json')
            replacement = read(fence_path)
            if replacement['operation_id'] != operation_id:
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
            self.node_cache(document.get('node_id')).unlink(missing_ok=True)


def require_internet_result(result):
    if result.get('verified') is not True:
        if result.get('code') == SandboxInternetOffNotPersistedError.code:
            raise SandboxInternetOffNotPersistedError('Sandbox internet is off but could not be saved.')
        if result.get('code') == SandboxInternetOffNotSavedError.code:
            raise SandboxInternetOffNotSavedError('Sandbox internet is off but the setting was not saved.')
        if result.get('code') == SandboxInternetCheckError.code:
            raise SandboxInternetCheckError('Sandbox networking did not match the approved setting.')
        raise ValueError('host readiness check failed')
    return result


def main():
    os.umask(0o077)
    action, path = sys.argv[1:]
    host = Host(json.loads(protected(str(CONFIG))), json.loads(protected(str(HOST_CONFIG))))
    timings = None
    if action == 'preflight':
        host.preflight(read(Path(path)))
    elif action in {'enroll-and-verify', 'verify-enrollment'}:
        timings = host.enroll(path, verify_only=action == 'verify-enrollment')
    elif action in {'internet-apply', 'internet-close'}:
        print(json.dumps(host.apply_internet(path) if action == 'internet-apply' else host.close_internet(path)))
        return
    elif action == 'drain-check':
        host.drain(path)
    elif action in {'teardown-fence-renew', 'teardown-fence-release', 'teardown-fence-begin'}:
        host.teardown_fence(action, path)
    elif action in {'teardown-complete', 'verify-revoked'}:
        host.complete_teardown(read(Path(path)), revoke=action == 'teardown-complete')
    else:
        raise ValueError('unknown host operation')
    print(json.dumps({'verified': True, **({'timings': timings} if timings else {})}))


if __name__ == '__main__':
    try:
        main()
    except (HostOperationsSetupError, SandboxInternetCheckError, SandboxInternetOffNotPersistedError,
            SandboxInternetOffNotSavedError) as error:
        print(json.dumps({'verified': False, 'code': error.code}))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit('Fleet host handoff failed')
