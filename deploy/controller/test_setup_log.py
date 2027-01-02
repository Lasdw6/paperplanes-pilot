"""The manager keeps the log of a server whose setup failed.

The shell script, the Systems Manager reply and the saved files are real. Only the AWS
call in between is replaced: it runs the script here and cuts its output like AWS does.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from fleet_host import Host, ServerSetupFailed

INSTANCE = 'i-0123456789abcdef0'
CSR = '-----BEGIN CERTIFICATE REQUEST-----\nfixture\n-----END CERTIFICATE REQUEST-----\n'
HEX = '0123456789abcdef' * 4
SECRETS = {
    HEX: f'runtime said {HEX} twice',
    'hunter2secret': 'config {"api_token": "hunter2secret", "port": 8080}',
    's3cr3tvalue': 'PP_ADMIN_PASSWORD=s3cr3tvalue',
    'shortbearer': 'sent Authorization: Bearer shortbearer',
    'X-Amz-Signature': 'GET https://bucket.example.com/key?X-Amz-Credential=abc&X-Amz-Signature=0011',
    'user:pass': 'fetch https://user:pass@example.com/file',
    'AKIAIOSFODNN7EXAMPLE': 'using AKIAIOSFODNN7EXAMPLE now',
    'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY': 'value wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    'eyJhbGciOiJIUzI1NiJ9': 'jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
    'MIIEowIBAAKCAQEA': '-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END PRIVATE KEY-----',
}


@unittest.skipUnless(os.name == 'posix' and shutil.which('flock'), 'Linux bootstrap entrypoint')
class SetupLogTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.operation = self.root / 'operation'
        (self.root / 'keys').mkdir()
        self.operation.mkdir()
        for name in ('client.key', 'authority.der'):
            (self.root / 'keys' / name).write_text('fixture\n')
        (self.root / 'keys/client.csr').write_text(CSR)
        (self.root / 'host.pub').write_text('ssh-ed25519 AAAA fixture\n')
        (self.root / 'ubuntu.sources').write_text('URIs: https://archive.ubuntu.com/ubuntu/\n')
        self.program('cloud-init', 'echo "status: error"\n')
        self.program('systemctl', 'echo failed\n')
        self.first_log('the first run\nSetup failed at step "download Pilot" (line 180, exit 22).\n')
        script = Path(__file__).with_name('fleet_host_bootstrap.sh').read_text()
        for original, fixture in (('/etc/apt/sources.list.d/ubuntu.sources', 'ubuntu.sources'),
                                  ('/usr/local/sbin/paperplanes-bootstrap', 'setup'),
                                  ('/var/lib/paperplanes-bootstrap/ready', 'ready'),
                                  ('/run/paperplanes-fleet-bootstrap.lock', 'lock'),
                                  ('/run/paperplanes-first-setup-log-shown', 'shown'),
                                  ('/var/log/cloud-init-output.log', 'first.log'),
                                  ('/var/log/paperplanes-setup-retry.log', 'retry.log'),
                                  ('/var/lib/paperplanes-bootstrap/fleet-handoff', 'keys'),
                                  ('/etc/ssh/ssh_host_ed25519_key.pub', 'host.pub')):
            self.assertIn(original, script)
            script = script.replace(original, str(self.root / fixture))
        self.script = script.replace('{{Operation}}', 'Bootstrap').replace('${AWS::Region}', 'us-east-2')
        self.assertNotIn('${', self.script)  # CloudFormation would replace it.
        self.replies = []
        self.host = Host.__new__(Host)
        self.host.gate = {'host_document': 'fixture'}
        self.host.aws = self.aws
        syslog = patch('fleet_host.syslog.syslog')
        self.syslog = syslog.start()
        self.addCleanup(syslog.stop)

    def program(self, name, text):
        path = self.root / name
        path.write_text('#!/bin/sh\n' + text)
        path.chmod(0o700)

    def first_log(self, text):
        (self.root / 'first.log').write_text(text)

    def aws(self, service, operation, *_):
        if operation == 'send-command':
            done = subprocess.run(['sh', '-c', self.script], capture_output=True, text=True, errors='replace',
                                  env={**os.environ, 'PATH': f'{self.root}:' + os.environ['PATH']})
            self.replies.append({'Status': 'Failed' if done.returncode else 'Success', 'ResponseCode': done.returncode,
                                 'StandardOutputContent': done.stdout[:24_000], 'StandardErrorContent': done.stderr[:8_000]})
            return {'Command': {'CommandId': 'fixture'}}
        return self.replies[-1]

    def bootstrap(self):
        return self.host.bootstrap(INSTANCE, self.operation)

    def records(self):
        return [json.loads(call.args[1]) for call in self.syslog.call_args_list]

    def test_the_first_log_is_saved_before_the_second_run_starts(self):
        self.program('setup', f'echo second run\ntouch "{self.root}/ran" "{self.root}/ready"\n')
        self.assertIs(self.bootstrap(), False)  # The caller tries again.
        self.assertFalse((self.root / 'ran').exists())
        saved = self.operation / 'setup-log-first.txt'
        self.assertEqual(saved.read_text(), 'the first run\nSetup failed at step "download Pilot" (line 180, exit 22).\n')
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.records(), [{
            'event': 'server_setup_failed', 'run': 'first', 'instance_id': INSTANCE,
            'step': '"download Pilot" (line 180, exit 22)', 'log': str(saved)}])
        self.assertEqual(self.bootstrap(), CSR + 'ssh-ed25519 AAAA fixture\n')
        self.assertTrue((self.root / 'ran').exists())
        self.assertFalse((self.operation / 'setup-log-retry.txt').exists())
        # A repeated request after that changes nothing.
        self.assertEqual(self.bootstrap(), CSR + 'ssh-ed25519 AAAA fixture\n')
        self.assertEqual(len(self.records()), 1)

    def test_a_failed_second_run_names_its_step_and_keeps_both_logs(self):
        self.program('setup', 'echo no space left >&2\necho \'Setup failed at step "install the runtime" (line 264, exit 7).\' >&2\nexit 7\n')
        with patch('fleet_host.time.sleep'), self.assertRaises(ServerSetupFailed) as failure:
            self.host.retry(self.bootstrap)
        saved = self.operation / 'setup-log-retry.txt'
        self.assertEqual(str(failure.exception), 'Server setup failed at step "install the runtime" (line 264, exit 7). '
                         f'The log is in {saved}.')
        self.assertIn('no space left', saved.read_text())
        self.assertIn('the first run', (self.operation / 'setup-log-first.txt').read_text())
        self.assertEqual([record['run'] for record in self.records()], ['first', 'retry'])
        # A later attempt goes straight to the next run.
        self.program('setup', f'touch "{self.root}/ready"\n')
        self.assertIn('CERTIFICATE REQUEST', self.bootstrap())

    def test_secrets_never_leave_the_server(self):
        text = '\n'.join(['before', *SECRETS.values(), 'after', 'the node could not open /dev/kvm']) + '\n'
        self.first_log(text)
        (self.root / 'text').write_text(text)
        self.program('setup', f'cat "{self.root}/text"\nexit 1\n')
        self.assertIs(self.bootstrap(), False)
        with self.assertRaises(ServerSetupFailed):
            self.bootstrap()
        saved = [(self.operation / name).read_text() for name in ('setup-log-first.txt', 'setup-log-retry.txt')]
        for log in (*saved, *map(json.dumps, self.replies)):
            self.assertIn('the node could not open /dev/kvm', log)
            self.assertIn('[hidden]', log)
            for secret in SECRETS:
                self.assertNotIn(secret, log)

    def test_a_long_log_is_cut_at_its_start_and_never_inside_a_secret(self):
        self.program('setup', 'exit 1\n')
        # These lines become short, so the start of the cut part stays in the result.
        rest = ('Q' * 999 + '\n') * 65 + 'the end\n'
        for kept in range(1, 130, 8):
            with self.subTest(kept=kept):
                (self.root / 'shown').unlink(missing_ok=True)
                padding = 'z' * (65_536 - len(rest) - kept - 1) + '\n'
                self.first_log('x' * 99 + ' token=' + 'short.secret.' * 9 + '\n' + padding + rest)
                self.assertIs(self.bootstrap(), False)
                log = (self.operation / 'setup-log-first.txt').read_text()
                self.assertTrue(log.endswith('the end\n'))
                self.assertLessEqual(len(log.encode()), 16_384)
                self.assertNotRegex(self.replies[-1]['StandardOutputContent'], 'short|secret|cret')

    def test_control_characters_and_a_too_long_reply_are_cleaned_by_the_manager(self):
        reply = {'Status': 'Failed', 'ResponseCode': 1,
                 'StandardOutputContent': '--- PAPERPLANES SETUP LOG ---\n' + 'é' * 20_000 + '\x1b[31mred\x07\u202e\nthe end\n'}
        self.host.aws = Mock(side_effect=[{'Command': {'CommandId': 'fixture'}}, reply])
        with self.assertRaisesRegex(ServerSetupFailed, 'at step unknown'):
            self.bootstrap()
        log = (self.operation / 'setup-log-retry.txt').read_bytes()
        self.assertLessEqual(len(log), 16_384)
        self.assertTrue(log.decode().endswith(' [31mred  \nthe end\n'))

    def test_a_boot_that_still_runs_is_left_alone(self):
        self.program('setup', 'exit 1\n')
        self.program('cloud-init', 'echo "status: running"\n')
        self.assertIs(self.bootstrap(), False)
        self.assertEqual(self.replies[-1]['ResponseCode'], 75)
        self.assertEqual(self.replies[-1]['StandardOutputContent'], '')
        self.assertEqual(list(self.operation.iterdir()), [])

    def test_a_second_run_in_progress_keeps_its_log(self):
        self.program('setup', 'exit 1\n')
        (self.root / 'shown').touch()
        (self.root / 'retry.log').write_text('still running\n')
        with open(self.root / 'lock', 'w') as lock:
            subprocess.run(['flock', '-n', str(lock.fileno())], pass_fds=[lock.fileno()], check=True)
            self.assertIs(self.bootstrap(), False)
        self.assertEqual(self.replies[-1]['ResponseCode'], 75)
        self.assertEqual((self.root / 'retry.log').read_text(), 'still running\n')

    def test_a_run_that_takes_too_long_says_so(self):
        (self.root / 'shown').touch()
        self.program('timeout', 'echo partly done\nexit 124\n')
        self.program('setup', 'exit 1\n')
        with self.assertRaisesRegex(ServerSetupFailed, 'at step unknown'):
            self.bootstrap()
        self.assertEqual((self.operation / 'setup-log-retry.txt').read_text(),
                         'partly done\nThe setup took longer than 6 minutes and was stopped.\n')

    def test_the_command_ends_with_the_step_and_not_with_the_log(self):
        error = ServerSetupFailed('Server setup failed at step "install the runtime" (line 264, exit 7). The log is in /x.')
        source = Path(__file__).with_name('fleet_host.py').read_text()
        ending = source[source.index("if __name__ == '__main__':"):].replace("if __name__ == '__main__':", 'if True:')
        import fleet_host
        with patch.dict(fleet_host.__dict__, main=Mock(side_effect=error)), self.assertRaises(SystemExit) as end:
            exec(ending, fleet_host.__dict__)
        self.assertEqual(end.exception.code, str(error))


if __name__ == '__main__':
    unittest.main()
