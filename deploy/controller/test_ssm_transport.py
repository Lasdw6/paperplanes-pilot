import signal
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from contextlib import nullcontext
from unittest.mock import call, patch

from fleet_gate import write
from ssm_transport import GuardedTransport, main


class SessionTransportTests(unittest.TestCase):
    def test_proxy_binds_the_saved_selection_before_opening_ssh(self):
        instance = 'i-0123456789abcdef0'
        deployment = {'region': 'us-east-2', 'account_id': '123456789012', 'vpc_cidr': '10.40.0.0/16',
                      'instance_type': 'c8i.2xlarge', 'virtualization': 'nested', 'host_count': 1}
        config = {'early_stack': {}, 'deployment': {key: deployment[key] for key in ('region', 'account_id', 'vpc_cidr')},
                  'aws_guard': {'regions': ['us-east-2'], 'instance_types': ['c8i.2xlarge', 'c8i.4xlarge'],
                                'required_tags': {'PaperplanesDeployment': 'test'}, 'max_hosts': 1,
                                'vpc_cidr': deployment['vpc_cidr']},
                  'aws_transport': {'host': ['ec2:DescribeInstances', 'ssm:StartSession', 'ssm:TerminateSession']}}
        config['early_stack']['types'] = {'c8i.2xlarge': {}}
        calls = []

        def aws_reply(transport, service, operation, _credentials, _method, _target, _headers, _body, *_args, **_kwargs):
            calls.append((service, operation))
            self.assertEqual(transport.config['aws_guard']['instance_types'], ['c8i.2xlarge'])
            if operation == 'DescribeInstances':
                body = (f'<DescribeInstancesResponse><reservationSet><item><instancesSet><item>'
                        f'<instanceId>{instance}</instanceId><instanceType>c8i.2xlarge</instanceType>'
                        '<tagSet><item><key>PaperplanesDeployment</key><value>test</value></item></tagSet>'
                        '</item></instancesSet></item></reservationSet></DescribeInstancesResponse>').encode()
            elif operation == 'StartSession':
                body = b'{"SessionId":"ppr-ssh-test"}'
            else:
                body = b'{}'
            return 200, {}, body

        for signum in (signal.SIGHUP, signal.SIGTERM):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))
        with TemporaryDirectory() as directory:
            state = Path(directory)
            private = state / 'private'
            private.mkdir()
            raw = state / 'config.json'
            write(raw, config)
            write(private / 'approved-deployment.json', deployment)
            with (patch('ssm_transport.CONFIG', raw), patch('ssm_transport.STATE', state),
                  patch.object(GuardedTransport, 'forward', autospec=True, side_effect=aws_reply),
                  patch.object(GuardedTransport, 'role_credentials', return_value={}),
                  patch('ssm_transport.guarded_stream', return_value=nullcontext('ws://127.0.0.1/session')),
                  patch('ssm_transport.guarded_environment', return_value=nullcontext({'AWS_ENDPOINT_URL_SSM': 'http://127.0.0.1'})),
                  patch('ssm_transport.isolated_command'), patch('ssm_transport.subprocess.run') as plugin):
                plugin.return_value.returncode = 0
                self.assertEqual(main(instance), 0)
        self.assertEqual(calls, [('ec2', 'DescribeInstances'), ('ssm', 'StartSession'), ('ssm', 'TerminateSession')])

    def test_proxy_hangup_closes_only_the_started_session(self):
        instance = 'i-0123456789abcdef0'
        session = {'SessionId': 'ppr-ssh-test'}

        def hangup(*_args, **_kwargs):
            handler = signal.getsignal(signal.SIGHUP)
            self.assertTrue(callable(handler))
            signal.raise_signal(signal.SIGHUP)

        for signum in (signal.SIGHUP, signal.SIGTERM):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))
        with (patch('ssm_transport.read', return_value={}),
              patch('ssm_transport.GuardedTransport') as broker,
              patch('ssm_transport.request_session', side_effect=[session, {}]) as request,
              patch('ssm_transport.guarded_stream', return_value=nullcontext('ws://127.0.0.1/session')),
              patch('ssm_transport.guarded_environment', return_value=nullcontext({'AWS_ENDPOINT_URL_SSM': 'http://127.0.0.1'})),
              patch('ssm_transport.isolated_command'),
              patch('ssm_transport.subprocess.run', side_effect=hangup)):
            with self.assertRaises(SystemExit):
                main(instance)
        self.assertEqual(request.call_args_list, [
            call(broker.return_value, 'StartSession', {
                'Target': instance, 'DocumentName': 'AWS-StartSSHSession', 'Parameters': {'portNumber': ['22']},
            }),
            call(broker.return_value, 'TerminateSession', {'SessionId': session['SessionId']}),
        ])
