#!/usr/bin/env python3
"""Receipt-bound installation, smoke test, and drain for a managed runtime host."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import copy_context
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException, IncompleteRead
import json
import os
from pathlib import Path
import random
import re
import shlex
import ssl
import stat
import subprocess
import sys
import syslog
import tempfile
from threading import Thread
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from fleet_gate import CONFIG, PILOT, STATE, HostOperationsSetupError, SandboxInternetCheckError, SandboxInternetOffNotPersistedError, SandboxInternetOffNotSavedError, digest, read, run, write
from aws_guard import AwsGuard, GuardDenied, remaining_request_time
from guided_backup import backups_on
from managed_dns import check_delegation, zone_report
from fleet_host_remote import check_endpoint

HOST_CONFIG = Path('/etc/pilot/fleet-host.json')
REMOTE = Path(__file__).with_name('fleet_host_remote.py')
INSTANCE_ID = re.compile(r'i-[a-f0-9]{8,17}\Z')
SETUP_REPORT_MARK = '--- PAPERPLANES SETUP REPORT ---\n'
SETUP_REPORT_LIMIT = 8_192
SETUP_FAILURE = re.compile(r'^Setup failed at step "([A-Za-z ]{1,60})" \((line (?:[0-9]{1,5}|unknown), exit [0-9]{1,3})\)\.$', re.M)
CONSOLE_RETRY_SECONDS = 300
CONSOLE_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class VcpuQuotaExceeded(ValueError):
    def __init__(self, needed, available):
        super().__init__(f"EC2 vCPU quota: {needed} vCPUs required, {available:g} available in this Region.")


class DrainBlocked(ValueError):
    pass


class HostCommandFailed(ValueError):
    def __init__(self, result):
        super().__init__('host SSM setup did not succeed')
        self.code = result.get('ResponseCode')
        self.output = result.get('StandardOutputContent') or ''


class ServerSetupFailed(ValueError):
    pass


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def retry_after(value):
    if not value:
        return 0
    try:
        value = value.strip()
        if re.fullmatch(r'[0-9]+', value):
            return float(value)
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0, when.timestamp() - time.time())
    except (ValueError, OverflowError):
        return 0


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


def save_text(path, text):
    """Replace a private text file. It survives a crash or restart of the controller."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stage:
        try:
            stage.write(text.encode())
            stage.flush()
            os.fsync(stage.fileno())
            os.replace(stage.name, path)
        finally:
            Path(stage.name).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class Host:
    reported_setups = frozenset()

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
        if (self.gate.get('sandbox_internet_toggle') is True and reviewed.get('managed_guest_egress') is True
                and 'managed_guest_egress' not in self.deployment):
            reviewed.pop('managed_guest_egress')
        if reviewed != self.deployment:
            raise ValueError('preflight does not match independently pinned deployment')
        if self.deployment["endpoint"].get("managed_public_zone"):
            check_delegation(zone_report(self), run)
        elif self.gate.get("early_stack") and self.deployment["endpoint"]["mode"] == "public":
            self.check_public_zone()
        with ThreadPoolExecutor(max_workers=2) as checks:
            offerings = checks.submit(self.check_offerings)
            if self.gate.get("early_stack"):
                from fleet_diagnostics import vcpu_quota

                quota = checks.submit(vcpu_quota, self)
            else:
                quota = checks.submit(self.check_quota)
            self.trust()
            offerings.result()
            quota.result()

    def check_public_zone(self):
        endpoint = self.deployment["endpoint"]
        zone_id = endpoint["public_zone_id"]
        result = self.aws("route53", "get-hosted-zone", "--id", zone_id)
        zone = result["HostedZone"]
        apex = zone["Name"].lower().rstrip(".")
        hostname = endpoint["hostname"]
        if (zone["Id"].removeprefix("/hostedzone/") != zone_id or zone["Config"]["PrivateZone"]
                or not (hostname == apex or hostname.endswith("." + apex))):
            raise ValueError("the reviewed runtime hostname is outside the customer public hosted zone")

    def check_offerings(self):
        kind = self.deployment['instance_type']
        zones = self.deployment['availability_zones']
        with ThreadPoolExecutor(max_workers=2) as checks:
            available = checks.submit(copy_context().run, self.aws, 'ec2', 'describe-availability-zones',
                                      '--zone-names', *zones, '--filters', 'Name=state,Values=available')
            offering = self.aws('ec2', 'describe-instance-type-offerings', '--location-type', 'availability-zone',
                                '--filters', 'Name=instance-type,Values=' + kind)['InstanceTypeOfferings']
            available = available.result()['AvailabilityZones']
        if len(set(zones)) != len(zones) or set(zones) != {row['ZoneName'] for row in available}:
            raise ValueError('the reviewed zones are not distinct and available')
        if not set(zones).issubset(row['Location'] for row in offering):
            if self.gate.get("early_stack"):
                from early_stack import CandidateError

                raise CandidateError("instance_type_unavailable", "The server type is no longer offered in a selected zone.")
            raise ValueError('reviewed instance type unavailable in a selected zone')
        market = self.deployment['purchase']
        if market == 'spot':
            ceiling = (self.gate["early_stack"]["spot_ceiling"][kind] if self.gate.get("early_stack")
                       else self.config["spot_ceiling_hourly_usd"])
            now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            with ThreadPoolExecutor(max_workers=2) as checks:
                pending = [checks.submit(copy_context().run, self.aws, 'ec2', 'describe-spot-price-history',
                                         '--instance-types', kind, '--product-descriptions', 'Linux/UNIX',
                                         '--availability-zone', zone, '--start-time', now, '--end-time', now)
                           for zone in zones]
                for result in pending:
                    prices = result.result()['SpotPriceHistory']
                    if not prices or float(prices[0]['SpotPrice']) > ceiling:
                        raise ValueError('Spot exceeds the independently approved hourly ceiling')

    def instance_type_capacity(self):
        selected, = self.aws('ec2', 'describe-instance-types', '--instance-types',
                             self.deployment['instance_type'])['InstanceTypes']
        return tuple(selected['SupportedUsageClasses']), selected['VCpuInfo']['DefaultVCpus']

    def check_quota(self, applied_quota=None, instance_capacity=None):
        kind = self.deployment['instance_type']
        market = self.deployment['purchase']
        standard = re.compile(r'^[acdhimrtz][0-9][a-z0-9-]*\.')
        if not standard.match(kind):
            raise ValueError('instance type is not in the standard EC2 quota group')
        quota_code = 'L-34B43A08' if market == 'spot' else 'L-1216C47A'
        def read_quota():
            if applied_quota is not None:
                return applied_quota(quota_code)
            return self.aws('service-quotas', 'get-service-quota', '--service-code', 'ec2', '--quota-code', quota_code)['Quota']['Value']

        with ThreadPoolExecutor(max_workers=2) as checks:
            capacity = checks.submit(copy_context().run, instance_capacity or self.instance_type_capacity)
            quota = checks.submit(copy_context().run, read_quota)
            inventory = self.aws('ec2', 'describe-instances', '--filters',
                                 'Name=instance-state-name,Values=pending,running')['Reservations']
            markets, needed = capacity.result()
            if market not in markets:
                raise ValueError('instance does not support the approved purchase option')
            quota = quota.result()
        used = sum(item['CpuOptions']['CoreCount'] * item['CpuOptions']['ThreadsPerCore']
                   for reservation in inventory for item in reservation['Instances']
                   if standard.match(item['InstanceType']) and (item.get('InstanceLifecycle') == 'spot') == (market == 'spot'))
        available = max(0, quota - used)
        if needed > available:
            raise VcpuQuotaExceeded(needed, available)
        return f"{needed} vCPUs required, {available:g} available"

    def trust(self):
        from early_stack import enrollment_bytes, verify_seed

        raw = protected(self.config['trust_file'])
        if hashlib.sha256(raw.encode()).hexdigest() != self.config['trust_sha256']:
            raise ValueError('host trust document changed')
        deployment = self.deployment
        if self.gate.get("early_stack"):
            seed = json.loads(raw)
            verify_seed(self.gate, seed)
            if "instance_type" not in deployment:
                # Validate signer trust and the pinned profile before choosing.
                # The validation-only document never leaves this process.
                deployment = deployment | {"availability_zones": ["pending"], "max_sandboxes": 1,
                                           "endpoint": {"mode": "public", "hostname": self.gate["early_stack"]["hostname"]}}
            contents = enrollment_bytes(seed, deployment)
            raw = contents.decode("utf-8")
            with tempfile.NamedTemporaryFile(dir=STATE / "private") as local:
                local.write(contents)
                local.flush()
                run(PILOT, 'check-hosted-enrollment', '--trust', local.name, '--account-id',
                    self.gate['account_id'], '--sha256', hashlib.sha256(contents).hexdigest(), timeout=5)
        elif self.gate.get('bundled_module'):
            run(PILOT, 'check-hosted-enrollment', '--trust', self.config['trust_file'], '--account-id',
                self.gate['account_id'], '--sha256', self.config['trust_sha256'], timeout=5)
        trust = json.loads(raw)
        endpoint = deployment['endpoint']
        # Terraform pins a digest. The hosted runtime requires its revision identifier without a colon.
        profile_revision = deployment['profile_revision'].replace('sha256:', 'sha256-', 1)
        if (trust['account_id'] != self.gate['account_id'] or trust['host_id'] != self.gate['host_id']
                or trust['data_origin'] != 'https://' + endpoint['hostname']
                or trust['max_sandboxes'] != deployment['max_sandboxes']
                or trust['placement']['region'] != self.region
                or (self.gate.get('bundled_module') and trust['placement']['zone'] != deployment['availability_zones'][0])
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

    def api(self, action, context, *, timeout, **fields):
        deadline = time.monotonic() + timeout
        url = urlsplit(self.config['gateway_url'])
        if url.scheme != 'https' or not url.hostname or url.username or url.path not in {'', '/'} or url.query or url.fragment:
            raise ValueError('expected an independently pinned gateway origin')
        body = {key: context[key] for key in ('operation_id', 'manifest_sha256', 'instance_id')}
        request = Request(url.geturl().rstrip('/') + '/v0/fleet/host', method='POST',
                          data=json.dumps(dict(body, action=action, **fields)).encode(),
                          headers={'Content-Type': 'application/json'})
        result = Future()

        def exchange():
            try:
                tls = ssl.create_default_context(cafile=self.config.get('gateway_ca'))
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.load_cert_chain(self.config['controller_cert'], self.config['controller_key'])
                opener = build_opener(NoRedirects(), ProxyHandler({}), HTTPSHandler(context=tls))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Console request deadline exceeded')
                with opener.open(request, timeout=min(8, remaining)) as response:
                    result.set_result(json.loads(response.read(16_385)))
            except HTTPError as error:
                error.close()
                result.set_exception(error)
            except Exception as error:
                result.set_exception(error)

        # The socket timeout only limits inactivity. Bound DNS and the entire
        # response as well, so a stalled request cannot consume the retry window.
        Thread(target=exchange, daemon=True).start()
        response = result.result(timeout=max(0, deadline - time.monotonic()))
        if time.monotonic() >= deadline:
            raise TimeoutError('Console request deadline exceeded')
        return response

    def console_request(self, action, context, *, deadline=None, conflict_seconds=160, wait_for_verified=False, **fields):
        if deadline is None:
            deadline = time.monotonic() + CONSOLE_RETRY_SECONDS
        conflict_deadline = None
        backoff = 2
        failure = TimeoutError('Console could not be reached')
        retry_cause = None
        outcome = 'giving_up'
        try:
            while (now := time.monotonic()) < deadline:
                if conflict_deadline is not None and now >= conflict_deadline:
                    break
                minimum_wait = 0
                try:
                    # Replay the same operation binding and proofs after a lost response.
                    response = self.api(action, context, timeout=min(10, deadline - now), **fields)
                except HTTPError as error:
                    if error.code == 409 and conflict_seconds:
                        if conflict_deadline is None:
                            conflict_deadline = time.monotonic() + conflict_seconds
                        failure = error
                    elif error.code in CONSOLE_RETRYABLE_STATUS:
                        conflict_deadline = None
                        failure = TimeoutError('Console could not be reached')
                    else:
                        raise
                    cause = f'HTTP {error.code}'
                    if error.headers:
                        minimum_wait = min(60, retry_after(error.headers.get('Retry-After')))
                except (URLError, ConnectionError, TimeoutError, IncompleteRead, ssl.SSLEOFError, json.JSONDecodeError) as error:
                    reason = error.reason if isinstance(error, URLError) else error
                    if isinstance(reason, ssl.SSLError) and not isinstance(reason, ssl.SSLEOFError):
                        raise
                    conflict_deadline = None
                    failure = TimeoutError('Console could not be reached')
                    cause = type(error).__name__
                else:
                    failure = TimeoutError('host did not reach the required state')
                    if time.monotonic() >= deadline:
                        break
                    if not wait_for_verified or response['verified'] is not False:
                        outcome = 'recovered'
                        return response
                    conflict_deadline = None
                    cause = 'not verified'

                retry_deadline = min(deadline, conflict_deadline) if conflict_deadline is not None else deadline
                remaining = retry_deadline - time.monotonic()
                if remaining > 0:
                    retry_cause = retry_cause or cause
                    time.sleep(min(remaining, max(minimum_wait, backoff * random.uniform(0.8, 1.2))))
                backoff = min(10, backoff * 2)
            raise failure
        finally:
            if retry_cause is not None:
                syslog.openlog('paperplanes-fleet-host')
                syslog.syslog(syslog.LOG_INFO, json.dumps({
                    'event': 'console_retry', 'action': action, 'cause': retry_cause, 'outcome': outcome,
                }))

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
                raise HostCommandFailed(result)
            time.sleep(2)
        raise TimeoutError('host SSM setup timed out')

    def bootstrap(self, instance_id, operation_dir):
        """Finish the server's setup. Keep the report of a failed run before the next one starts."""
        first_report = operation_dir / 'setup-report-first.txt'
        # Only a saved first report allows the server to run its setup again.
        retry = first_report.exists() or instance_id in self.reported_setups
        try:
            return self.ssm(instance_id, 'RetrySetup' if retry else 'Bootstrap', 400)
        except HostCommandFailed as error:
            _, found, report = error.output.partition(SETUP_REPORT_MARK)
            if not found and error.code != 76:
                raise
            # The server sends only known lines. Do not rely on that here.
            report = ''.join(c if c == '\n' or ' ' <= c <= '~' else ' ' for c in report)[-SETUP_REPORT_LIMIT:]
            failure = next(reversed(SETUP_FAILURE.findall(report)), None)
            step = f'"{failure[0]}" ({failure[1]})' if failure else 'unknown'
            path = operation_dir / 'setup-report-retry.txt' if retry else first_report
            record = {'event': 'server_setup_failed', 'run': 'retry' if retry else 'first',
                      'instance_id': instance_id, 'step': step, 'report': str(path)}
            try:
                save_text(path, report)
            except OSError:
                # The journal then holds the report itself.
                record['report'] = report
            syslog.openlog('paperplanes-fleet-host')
            syslog.syslog(syslog.LOG_ERR, json.dumps(record))
            if not retry:
                self.reported_setups |= {instance_id}
                return False
            raise ServerSetupFailed(f'Server setup failed at step {step}. '
                                    'See journalctl -t paperplanes-fleet-host.') from error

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
        return '\n'.join(['paperplanes.fleet.activation.v2', self.gate['account_id'], self.gate['host_id'],
                          context['instance_id'], context['operation_id'], str(revision), challenge])

    def confirm_activation(self, context, host_key):
        deadline = time.monotonic() + CONSOLE_RETRY_SECONDS
        for attempt in range(2):
            slot = self.console_request('activation', context, deadline=deadline,
                                        conflict_seconds=0 if attempt else 160)
            if slot.get('verified'):
                return
            challenge = slot.get('challenge')
            if not challenge:
                raise ValueError('activation challenge missing')
            signed = self.remote(context['instance_id'], 'activation-sign', host_key,
                                 {'message': self.activation_message(context, challenge)})
            try:
                self.console_request('activation', context, deadline=deadline, conflict_seconds=0,
                                     activation_signature=signed['signature'])
                return
            except HTTPError as error:
                if error.code != 409 or attempt:
                    raise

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
            result = self.console_request('record-deployment', context, deadline=deadline, conflict_seconds=30)
            if result.get('recorded'):
                return
            evidence = result.get('launch_evidence') or {}
            status = evidence.get('status')
            if status != 'waiting_for_launch_evidence':
                raise ValueError(f'AWS launch evidence: {status}')
            next_check = datetime.fromisoformat(evidence['next_check_at']).timestamp()
            pause = max(2, min(60, next_check - time.time()))
            time.sleep(max(0, min(pause, deadline - time.monotonic())))
        raise TimeoutError('AWS launch evidence wait expired')

    def verify_progress(self, operation_dir):
        path = Path(operation_dir) / 'verify-progress.json'
        return read(path) if path.exists() else {}

    def mark_verify_step(self, operation_dir, step):
        path = Path(operation_dir) / 'verify-progress.json'
        progress = self.verify_progress(operation_dir)
        progress[step] = True
        write(path, progress)

    def record_enrollment(self, operation, context, instance_id):
        """Save in S3 and on this disk that a later removal has to drain this server."""
        def record():
            try:
                self.audit_guard.transport(self.config['profile']).mark_enrollment_requested(context['manifest_sha256'], instance_id)
            except (GuardDenied, OSError, HTTPException) as error:
                if getattr(error, 'code', None) == 'recovery_identity':
                    raise
                return False  # AWS did not confirm the write. A repeat reads the record again.
        if self.gate.get('aws_transport'):
            self.retry(record, seconds=60)
        stage = operation / 'enrollment-stage.json'
        if stage.exists():
            write(stage, 'requested')

    def enroll(self, handoff_path, verify_only=False):
        handoff_path = Path(handoff_path)
        handoff = read(handoff_path)
        operation_dir = handoff_path.parent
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
        elif progress.get('enrollment') and self.cache.exists():
            bootstrap_material = read(self.cache)
            if any(bootstrap_material.get(field) != context[field]
                   for field in ('operation_id', 'manifest_sha256', 'instance_id')):
                raise ValueError('no matching host installation to verify')
        else:
            # SSM registration needs a booted guest, network, and instance-profile credentials.
            # On Nitro bare metal that can take 20 minutes after EC2 reports running.
            boot_wait = 1800 if self.deployment['virtualization'] == 'metal' else 600
            output = self.retry(lambda: self.bootstrap(instance_id, operation_dir), seconds=boot_wait)
            csr, footer, ssh_key = output.partition('-----END CERTIFICATE REQUEST-----\n')
            if not footer:
                raise ValueError('host bootstrap did not return a CSR')
            bootstrap_material = {'csr': csr + footer, 'host_key': ' '.join(ssh_key.split()[:2])}
            write(bootstrap_path, bootstrap_material)
        key = bootstrap_material['host_key']
        if not enrollment_path.exists():
            status = self.console_request('enrollment-status', context)
            enrollment = status.get('enrollment')
            if enrollment is None:
                nonce = self.console_request('enrollment-nonce', context)['nonce']
                binding = {'account_id': self.gate['account_id'], 'attempt_id': self.gate['pilot_id'],
                           'operation_id': context['operation_id'], 'manifest_sha256': context['manifest_sha256'], 'nonce': nonce}
                attestation = self.retry(lambda: self.remote(instance_id, 'enrollment-attestation', key, binding))
                # Persist before the request can issue credentials for this host.
                self.record_enrollment(operation_dir, context, instance_id)
                enrollment = self.console_request(
                    'enroll', context, authority_key=attestation['authority_public_key'],
                    csr_pem=bootstrap_material['csr'], enrollment_nonce=nonce,
                    host_enrollment_attestation=attestation, enrollment_sha256=digest(trust))
            else:
                self.record_enrollment(operation_dir, context, instance_id)
            write(enrollment_path, enrollment)
        if not progress.get('enrollment'):
            write(self.cache, {field: context[field] for field in ('operation_id', 'manifest_sha256', 'instance_id')} | {'host_key': key})
            self.mark_verify_step(operation_dir, 'enrollment')
        if not progress.get('install'):
            enrollment = read(enrollment_path)
            options = self.install_options(enrollment)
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
        if not progress.get('activation'):
            self.confirm_activation(context, key)
            self.mark_verify_step(operation_dir, 'activation')
        self.console_request('status', context, wait_for_verified=True)
        # Check the endpoint on every resume. Only the host-side canary
        # result may be reused, and the host checks its plan and age.
        result = self.internet_probe(instance_id, key, probe) if managed_egress else self.probe(instance_id, key, probe)
        if not progress.get('smoke'):
            self.mark_verify_step(operation_dir, 'smoke')
        verification = {}
        storage = self.gate.get('sandbox_backup')
        if backups_on(storage):
            verification = self.check_backup(instance_id, key)
        elif storage and storage.get('sleep') == 'on':
            verification = self.check_sleep_storage(instance_id, key)
        if not verify_only:
            verification.update(handoff_seconds=round(time.monotonic() - started, 3), first_sandbox_seconds=result['seconds'])
        return verification or None

    def check_backup(self, instance_id, key):
        try:
            check = self.remote(instance_id, 'backup-probe', key, timeout=105)
            if isinstance(check, dict) and check.get('backup_check') in ('passed', 'failed', 'not_checked'):
                return {field: check[field] for field in ('backup_check', 'backup_reason') if field in check}
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return {'backup_check': 'not_checked'}

    def check_sleep_storage(self, instance_id, key):
        """The runtime's own test is about backups. With backups off, this is the only check of the server's rights."""
        try:
            check = self.remote(instance_id, 'sleep-storage-probe', key, timeout=60)
            if isinstance(check, dict) and check.get('sleep_storage_check') in ('passed', 'failed', 'not_checked'):
                return {field: check[field] for field in ('sleep_storage_check', 'sleep_storage_reason') if field in check}
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return {'sleep_storage_check': 'not_checked'}

    def recheck_backup(self, path):
        handoff = read(Path(path))
        instance = handoff['host']['instance_id']
        enrollment = self.matching_enrollment(instance)
        if (not backups_on(self.gate.get('sandbox_backup')) or not enrollment or enrollment['operation_id'] != handoff['operation_id']
                or enrollment['manifest_sha256'] != handoff['manifest_sha256'] or handoff['pilot_host_id'] != self.gate['host_id']):
            raise ValueError('backup verification does not match the enrolled server')
        return self.check_backup(instance, enrollment['host_key'])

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
        handoff = read(STATE / 'private' / source / 'handoff.json')
        instance_id = handoff['host']['instance_id']
        enrolled = self.matching_enrollment(instance_id)
        if (not enrolled or enrolled['operation_id'] != source or not INSTANCE_ID.fullmatch(instance_id)
                or handoff['pilot_host_id'] != self.gate['host_id']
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
        return ' '.join(self.ssm(instance_id, 'HostKey').split()[:2])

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
            if not self.console_request('drain', context, conflict_seconds=0)['verified']:
                raise DrainBlocked('console still holds protected or retained sandboxes')
            key = context['host_key']
        else:
            key = self.instance_host_key(instance_id)
        result = self.remote(instance_id, 'drain', key, document)
        if result.get('verified') is not True or 'fence' not in result:
            raise DrainBlocked('host runtime inventory is not empty')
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
        result = self.console_request(action, document, deadline=time.monotonic() + 160, wait_for_verified=True)
        if not result['verified']:
            raise ValueError('managed host certificate is still active')
        if revoke:
            self.cache.unlink(missing_ok=True)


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
    from early_stack import active, scoped, select

    os.umask(0o077)
    action, path = sys.argv[1:]
    gate = json.loads(protected(str(CONFIG)))
    document = read(Path(path)) if action == 'preflight' else None
    if not document or not gate.get("early_stack"):
        gate = active(gate, STATE / "private")
    else:
        desired = document["deployment"]
        endpoint = desired["endpoint"]
        mode = "private" if endpoint["mode"] == "private" else "managed" if endpoint.get("managed_public_zone") else "byo"
        candidate = {"instance_type": desired["instance_type"], "purchase": desired["purchase"],
                     "availability_zones": desired["availability_zones"],
                     "endpoint": {"mode": mode, "hostname": endpoint["hostname"],
                                  "public_zone_id": endpoint.get("public_zone_id") if mode == "byo" else None}}
        gate = scoped(gate, select(gate, candidate))
    host = Host(gate, json.loads(protected(str(HOST_CONFIG))))
    timings = None
    if action == 'preflight':
        host.preflight(document)
    elif action in {'enroll-and-verify', 'verify-enrollment'}:
        timings = host.enroll(path, verify_only=action == 'verify-enrollment')
    elif action == 'backup-recheck':
        timings = host.recheck_backup(path)
    elif action in {'internet-apply', 'internet-close'}:
        print(json.dumps(host.apply_internet(path) if action == 'internet-apply' else host.close_internet(path)))
        return
    elif action == 'drain-check':
        try:
            host.drain(path)
        except HTTPError as error:
            print(json.dumps({'verified': False, 'code': 'drain_console', 'http_status': error.code}))
            return
        except DrainBlocked:
            print(json.dumps({'verified': False, 'code': 'drain_blocked'}))
            return
    elif action in {'teardown-fence-renew', 'teardown-fence-release', 'teardown-fence-begin'}:
        host.teardown_fence(action, path)
    elif action in {'teardown-complete', 'verify-revoked'}:
        host.complete_teardown(read(Path(path)), revoke=action == 'teardown-complete')
    else:
        raise ValueError('unknown host operation')
    checks = {field: timings.pop(field) for field in ('backup_check', 'backup_reason', 'sleep_storage_check', 'sleep_storage_reason')
              if timings and field in timings}
    print(json.dumps({'verified': True, **({'timings': timings} if timings else {}), **checks}))


if __name__ == '__main__':
    try:
        main()
    except (HostOperationsSetupError, SandboxInternetCheckError, SandboxInternetOffNotPersistedError,
            SandboxInternetOffNotSavedError) as error:
        print(json.dumps({'verified': False, 'code': error.code}))
    except ServerSetupFailed as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit('Fleet host handoff failed')
