import signal
import unittest
from contextlib import nullcontext
from unittest.mock import call, patch

from ssm_transport import main


class SessionTransportTests(unittest.TestCase):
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
