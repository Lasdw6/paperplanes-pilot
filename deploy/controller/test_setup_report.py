"""The manager keeps a report of a server whose setup failed.

The shell script, the Systems Manager reply and the saved files are real. Only the AWS
call in between is replaced: it runs the script here and cuts its output like AWS does.
"""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from fleet_host import Host, ServerSetupFailed

INSTANCE = 'i-0123456789abcdef0'
CSR = '-----BEGIN CERTIFICATE REQUEST-----\nfixture\n-----END CERTIFICATE REQUEST-----\n'
READY = CSR + 'ssh-ed25519 AAAA fixture\n'
# What the runtime's setup script prints, see deploy/terraform/aws/host/bootstrap.sh there.
FIRST = """Reason: The Pilot archive does not match its pinned digest.
Disk /: 15123M free of 23000M
Disk /var/lib/paperplanes-sandboxes: 130000M free of 131008M
Memory: 5710M free of 7753M
Service paperplanes-node: inactive, result success, exit 0, restarts 0
Service paperplanes-server: inactive, result success, exit 0, restarts 0
Failed unit: cloud-final.service
Setup failed at step "download Pilot" (line 180, exit 22).
"""
RETRY = """Disk /: 10M free of 23000M
Service paperplanes-node: failed, result exit-code, exit 1, restarts 5
Setup failed at step "install the runtime" (line 264, exit 7).
"""
# Secrets in the shapes that a text filter misses, and lines that only look like a report.
NOISE = """password:
correct-horse-1
postgres://user:correct-horse-2@db.example.com/app
b3BlbnNzaC1rZXktcorrect-horse-3
-----END OPENSSH PRIVATE KEY-----
Reason: correct-horse-4
Memory: correct-horse-5
Setup failed at step "correct-horse-6" (line 1, exit 1).
curl: (22) The requested URL https://example.com/?token=correct-horse-7 returned error: 403
The installer stopped at line 12. correct-horse-8
"""


@unittest.skipUnless(os.name == 'posix' and shutil.which('flock'), 'Linux bootstrap entrypoint')
class SetupReportTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.operation = self.root / 'operation'
        self.state = self.root / 'state'
        self.ready = self.state / 'ready'
        (self.state / 'fleet-handoff').mkdir(parents=True)
        self.operation.mkdir()
        for name in ('client.key', 'authority.der'):
            (self.state / 'fleet-handoff' / name).write_text('fixture\n')
        (self.state / 'fleet-handoff/client.csr').write_text(CSR)
        (self.root / 'host.pub').write_text('ssh-ed25519 AAAA fixture\n')
        (self.root / 'ubuntu.sources').write_text('URIs: https://archive.ubuntu.com/ubuntu/\n')
        self.program('cloud-init', 'echo "status: error"\n')
        self.program('systemctl', 'echo failed\n')
        self.program('setup', 'exit 1\n')
        self.first_log = self.root / 'first.log'
        self.first_log.write_text(NOISE + '--- Setup report ---\n' + FIRST + NOISE)
        self.retry_log = self.root / 'retry.log'
        self.first = self.operation / 'setup-report-first.txt'
        self.retry = self.operation / 'setup-report-retry.txt'
        script = Path(__file__).with_name('fleet_host_bootstrap.sh').read_text()
        for original, fixture in (('/etc/apt/sources.list.d/ubuntu.sources', 'ubuntu.sources'),
                                  ('/usr/local/sbin/paperplanes-bootstrap', 'setup'),
                                  ('/run/paperplanes-fleet-bootstrap.lock', 'lock'),
                                  ('/var/log/cloud-init-output.log', 'first.log'),
                                  ('/var/log/paperplanes-setup-retry.log', 'retry.log'),
                                  ('/var/lib/paperplanes-bootstrap', 'state'),
                                  ('/etc/ssh/ssh_host_ed25519_key.pub', 'host.pub')):
            self.assertIn(original, script)
            script = script.replace(original, str(self.root / fixture))
        self.script = script.replace('${AWS::Region}', 'us-east-2')
        self.assertNotIn('${', self.script)  # CloudFormation would replace it.
        self.assertEqual(self.script.count('{{'), 1)  # So would Systems Manager.
        self.replies = []
        self.syslog = patch('fleet_host.syslog.syslog').start()
        self.addCleanup(patch.stopall)
        self.host = self.manager()

    def manager(self):
        host = Host.__new__(Host)
        host.gate = {'host_document': 'fixture'}
        host.aws = self.aws
        return host

    def program(self, name, text):
        path = self.root / name
        path.write_text('#!/bin/sh\n' + text)
        path.chmod(0o700)

    def setup_prints(self, text, ending):
        (self.root / 'text').write_text(text)
        self.program('setup', f'cat "{self.root}/text" >&2\n{ending}\n')

    def command(self, operation):
        return {'args': ['sh', '-c', self.script.replace('{{Operation}}', operation)],
                'env': {**os.environ, 'PATH': f'{self.root}:' + os.environ['PATH']}}

    def wait_for(self, done):
        deadline = time.monotonic() + 20
        while not done():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def aws(self, service, operation, *args):
        if operation == 'send-command':
            asked, = json.loads(args[args.index('--parameters') + 1])['Operation']
            done = subprocess.run(**self.command(asked), capture_output=True, text=True, errors='replace')
            self.replies.append({'Status': 'Failed' if done.returncode else 'Success', 'ResponseCode': done.returncode,
                                 'StandardOutputContent': done.stdout[:24_000], 'StandardErrorContent': done.stderr[:8_000],
                                 'asked': asked})
            return {'Command': {'CommandId': 'fixture'}}
        return self.replies[-1]

    def bootstrap(self):
        return self.host.bootstrap(INSTANCE, self.operation)

    def records(self):
        return [json.loads(call.args[1]) for call in self.syslog.call_args_list]

    def test_the_first_report_is_saved_before_the_second_run_starts(self):
        self.program('setup', f'touch "{self.root}/ran" "{self.ready}"\n')
        self.assertIs(self.bootstrap(), False)  # The caller tries again.
        self.assertFalse((self.root / 'ran').exists())
        self.assertEqual(self.first.read_text(), 'curl: (22)\n' + FIRST + 'curl: (22)\n')
        self.assertEqual(self.first.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.records(), [{
            'event': 'server_setup_failed', 'run': 'first', 'instance_id': INSTANCE,
            'step': '"download Pilot" (line 180, exit 22)', 'report': str(self.first)}])
        self.assertEqual(self.bootstrap(), READY)
        self.assertTrue((self.root / 'ran').exists())
        self.assertFalse(self.retry.exists())
        # A repeated request after that changes nothing.
        self.assertEqual(self.bootstrap(), READY)
        self.assertEqual(len(self.records()), 1)

    def test_a_lost_first_report_is_asked_for_again(self):
        self.program('setup', f'touch "{self.root}/ran" "{self.ready}"\n')
        # The manager stops after the server answered and before it saved anything.
        with patch('fleet_host.save_text', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.bootstrap()
        self.host = self.manager()
        self.assertIs(self.bootstrap(), False)
        self.assertEqual([reply['asked'] for reply in self.replies], ['Bootstrap', 'Bootstrap'])
        self.assertFalse((self.root / 'ran').exists())
        self.assertIn('download Pilot', self.first.read_text())
        # Another stop changes nothing: the saved report allows the next run.
        self.host = self.manager()
        self.assertEqual(self.bootstrap(), READY)
        self.assertEqual(self.replies[-1]['asked'], 'RetrySetup')

    def test_a_failed_second_run_names_its_step_and_keeps_both_reports(self):
        self.setup_prints(NOISE + '--- Setup report ---\n' + RETRY, 'exit 7')
        with patch('fleet_host.time.sleep'), self.assertRaises(ServerSetupFailed) as failure:
            self.host.retry(self.bootstrap)
        self.assertEqual(str(failure.exception), 'Server setup failed at step "install the runtime" (line 264, exit 7). '
                         'See journalctl -t paperplanes-fleet-host.')
        self.assertEqual(self.retry.read_text(), 'curl: (22)\n' + RETRY)
        self.assertIn('download Pilot', self.first.read_text())
        self.assertEqual([record['run'] for record in self.records()], ['first', 'retry'])
        self.assertIn('correct-horse-2', self.retry_log.read_text())  # The full text stays on the server.
        self.assertEqual(self.retry_log.stat().st_mode & 0o777, 0o600)
        # A later attempt goes straight to the next run.
        self.program('setup', f'touch "{self.ready}"\n')
        self.assertEqual(self.bootstrap(), READY)

    def test_no_other_text_leaves_the_server(self):
        # A service can print into the middle of the report.
        inside = 'postgres://user:correct-horse-2@db.example.com/app\nMemory: correct-horse-5\n'
        self.first_log.write_text('--- Setup report ---\n' + FIRST.replace('Memory', inside + 'Memory'))
        self.setup_prints(NOISE, 'exit 1')  # An older runtime prints no report.
        self.assertIs(self.bootstrap(), False)
        self.assertEqual(self.first.read_text(), FIRST)
        with self.assertRaisesRegex(ServerSetupFailed, 'at step unknown'):
            self.bootstrap()
        self.assertEqual(self.retry.read_text(), 'curl: (22)\n')
        for text in (*map(json.dumps, self.replies), *map(json.dumps, self.records()), self.first.read_text()):
            self.assertNotIn('correct-horse', text)

    def test_a_failed_setup_never_goes_on_to_enrollment(self):
        self.assertIs(self.bootstrap(), False)
        # It marks the server as ready and then fails, like a sync at the very end.
        self.setup_prints(RETRY, f'touch "{self.ready}"\nexit 23')
        for _ in range(2):
            with self.assertRaises(ServerSetupFailed):
                self.bootstrap()
            self.assertFalse(self.ready.exists())
            self.assertNotIn('CERTIFICATE', self.replies[-1]['StandardOutputContent'])
        # The first run can end in the same way.
        self.ready.touch()
        self.program('sync', 'exit 1\n')
        with self.assertRaisesRegex(ValueError, 'did not succeed'):
            self.bootstrap()
        self.assertNotIn('CERTIFICATE', self.replies[-1]['StandardOutputContent'])

    def test_a_log_that_cannot_be_used_never_stops_the_setup(self):
        self.program('setup', f'echo some output\ntouch "{self.ready}"\n')
        for path in (self.first_log, self.retry_log):
            path.unlink(missing_ok=True)
            path.mkdir()
        self.assertIs(self.bootstrap(), False)
        self.assertEqual(self.replies[-1]['ResponseCode'], 76)
        self.assertEqual(self.bootstrap(), READY)
        # The manager's own file can fail too. Then the report is in its journal.
        self.ready.unlink()
        self.first.unlink()
        self.first.mkdir()
        self.first_log.rmdir()
        self.first_log.write_text('--- Setup report ---\n' + FIRST)
        self.host = self.manager()
        with patch('pathlib.Path.exists', return_value=False):
            self.assertIs(self.bootstrap(), False)
        self.assertEqual(self.records()[-1]['report'], FIRST)
        with patch('pathlib.Path.exists', return_value=False):
            self.assertEqual(self.bootstrap(), READY)

    def test_a_failure_is_still_reported_when_its_log_cannot_be_written(self):
        self.assertIs(self.bootstrap(), False)
        self.retry_log.mkdir()
        self.setup_prints('--- Setup report ---\n' + RETRY, 'exit 7')
        with self.assertRaisesRegex(ServerSetupFailed, 'install the runtime'):
            self.bootstrap()

    def test_a_run_that_prints_without_end_keeps_a_small_log(self):
        self.assertIs(self.bootstrap(), False)
        self.program('setup', f'yes "a line that says nothing" | head -c 8000000\ncat "{self.root}/text"\nexit 7\n')
        (self.root / 'text').write_text('--- Setup report ---\n' + RETRY)
        with self.assertRaisesRegex(ServerSetupFailed, 'install the runtime'):
            self.bootstrap()
        self.assertLessEqual(self.retry_log.stat().st_size, 262_145)
        self.assertEqual(self.retry.read_text(), RETRY)

    def test_the_manager_limits_and_cleans_a_strange_reply(self):
        self.host.aws = Mock(side_effect=[{'Command': {'CommandId': 'fixture'}}, {
            'Status': 'Failed', 'ResponseCode': 76,
            'StandardOutputContent': '--- PAPERPLANES SETUP REPORT ---\n' + 'é' * 20_000 + '\x1b[31mred\x07\u202e\nend\n'}])
        self.assertIs(self.bootstrap(), False)
        report = self.first.read_bytes()
        self.assertEqual(len(report), 8_192)
        self.assertTrue(report.endswith(b'  [31mred  \nend\n'), report[-30:])

    def test_a_boot_that_still_runs_is_left_alone(self):
        self.program('setup', 'exit 1\n')
        self.program('cloud-init', 'echo "status: running"\n')
        self.assertIs(self.bootstrap(), False)
        self.assertEqual((self.replies[-1]['ResponseCode'], self.replies[-1]['StandardOutputContent']), (75, ''))
        self.assertEqual(list(self.operation.iterdir()), [])

    def test_a_second_run_in_progress_keeps_its_log(self):
        self.assertIs(self.bootstrap(), False)
        self.program('setup', 'exit 1\n')
        self.retry_log.write_text('still running\n')
        with open(self.root / 'lock', 'w') as lock:
            subprocess.run(['flock', '-n', str(lock.fileno())], pass_fds=[lock.fileno()], check=True)
            self.assertIs(self.bootstrap(), False)
        self.assertEqual(self.replies[-1]['ResponseCode'], 75)
        self.assertEqual(self.retry_log.read_text(), 'still running\n')

    def test_a_setup_that_outlives_its_shell_keeps_the_next_one_out(self):
        self.assertIs(self.bootstrap(), False)
        runs, go = self.root / 'runs', self.root / 'go'
        self.addCleanup(go.touch)
        # It ends by itself, so that a second one fails this test and does not block it.
        self.program('setup', f'echo run >> "{runs}"\ntimeout 5 sh -c \'while [ ! -e "{go}" ]; do sleep 0.02; done\'\n'
                     f'touch "{self.ready}"\n')
        shell = subprocess.Popen(**self.command('RetrySetup'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
        try:
            self.wait_for(runs.exists)
        finally:
            # The agent stops the process group of its command. The setup has its own.
            os.killpg(shell.pid, signal.SIGKILL)
            shell.wait()
        for _ in range(2):
            self.assertIs(self.bootstrap(), False)
            self.assertEqual((self.replies[-1]['asked'], self.replies[-1]['ResponseCode']), ('RetrySetup', 75))
        self.assertEqual(runs.read_text(), 'run\n')
        # Its end frees the lock, and its result counts.
        go.touch()
        self.wait_for(self.ready.exists)
        self.assertEqual(self.bootstrap(), READY)
        self.assertEqual(runs.read_text(), 'run\n')

    def test_a_run_that_takes_too_long_says_so(self):
        self.assertIs(self.bootstrap(), False)
        self.program('timeout', 'echo partly done\nexit 124\n')
        self.program('setup', 'exit 1\n')
        with self.assertRaisesRegex(ServerSetupFailed, 'at step unknown'):
            self.bootstrap()
        self.assertEqual(self.retry.read_text(), 'The setup took longer than 6 minutes and was stopped.\n')


if __name__ == '__main__':
    unittest.main()
