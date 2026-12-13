import hashlib
import json
import os
from pathlib import Path
from shutil import which
import subprocess
import tempfile
import unittest


FAKE_API = '''#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys

root = Path(os.environ['FIXTURE'])
record = root / 'record.json'
entries = json.loads(record.read_text())
args = sys.argv[1:]
mode = os.environ['MUTATION']
release = 'repos/example/test/releases/42'
version = 'v1.2.3'
report_name = version + '.md'
commit = '1' * 40
tag = '2' * 40

def asset(file, asset_id):
    body = file.read_bytes()
    return {'id': asset_id, 'name': file.name, 'size': len(body), 'state': 'uploaded',
            'updated_at': '2026-12-13T00:00:00Z', 'digest': 'sha256:' + hashlib.sha256(body).hexdigest()}

def log(event):
    entries.append(event)
    record.write_text(json.dumps(entries))

if Path(sys.argv[0]).name == 'curl':
    assert args[-1] == f'https://uploads.github.com/{release}/assets?name={report_name}'
    assert 'test-only' in sys.stdin.read()
    log('attached')
    print(json.dumps(asset(root / report_name, 12)))
    sys.exit()
if args[0] == 'attestation':
    log('attested:' + Path(args[2]).name)
    sys.exit()
assert args[0] == 'api', args
if args[1:3] == ['-X', 'PATCH']:
    assert args[3] == release, args
    assert args[4] == '-F', args
    log(args[5])
    if mode == 'hung-publish' and args[5] == 'draft=false':
        import signal
        import time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(13)
        log('publish-exceeded-timeout')
    if mode in ('publish-reply-lost', 'late-publish', 'hung-rollback-read') and args[5] == 'draft=false':
        sys.exit(1)
    sys.exit()
endpoint = args[1]
draft = 'draft=false' not in entries or 'draft=true' in entries
if endpoint == 'repos/example/test/releases?per_page=100':
    print(json.dumps([[{'id': 42, 'draft': draft, 'tag_name': version}]]))
elif endpoint == release:
    if mode == 'hung-post-publish-read' and not draft:
        import signal
        import time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        log('post-publish-read-started')
        time.sleep(13)
        log('post-publish-read-exceeded-timeout')
    if mode == 'hung-rollback-read' and 'draft=true' in entries and 'rollback-read-started' not in entries:
        import signal
        import time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        log('rollback-read-started')
        time.sleep(8)
        log('rollback-read-exceeded-timeout')
    if mode == 'late-publish' and 'draft=true' in entries:
        if 'rollback-read' not in entries:
            log('rollback-read')
        elif 'delayed-publish-applied' not in entries:
            log('delayed-publish-applied')
        writes = [event for event in entries if event in ('draft=true', 'delayed-publish-applied')]
        draft = writes[-1] == 'draft=true'
    print(json.dumps({'id': 42, 'draft': draft, 'tag_name': version}))
elif endpoint == release + '/assets?per_page=100':
    assets = [asset(root / 'SHA256SUMS', 10), asset(root / os.environ['ARTIFACT'], 11)]
    if 'attached' in entries:
        assets.append(asset(root / report_name, 12))
    if mode == 'partial-jq':
        assets.append(asset(root / 'extra', 13))
    mutate = (mode.startswith('before:') and 'attached' in entries) or (mode.startswith('after:') and not draft)
    if mutate:
        change = mode.split(':', 1)[1]
        if change == 'added': assets.append(asset(root / 'extra', 13))
        if change == 'removed': assets.pop(0)
        if change == 'renamed': assets[0]['name'] = 'changed'
        if change == 'timestamp': assets[0]['updated_at'] = '2026-12-14T00:00:00Z'
        if change == 'id': assets[0]['id'] = 14
    print(json.dumps([assets]))
elif endpoint.startswith('repos/example/test/releases/assets/'):
    name = {'10': 'SHA256SUMS', '11': os.environ['ARTIFACT'], '12': report_name}[endpoint.rsplit('/', 1)[-1]]
    assert args[-1] == 'Accept: application/octet-stream'
    if mode == 'partial-jq':
        log('download:' + name)
    sys.stdout.buffer.write((root / name).read_bytes())
elif endpoint == 'repos/example/test/git/ref/tags/' + version:
    assert 'attached' in entries
    log('tag-checked')
    print(json.dumps({'ref': 'refs/tags/' + version, 'object': {'type': 'tag', 'sha': tag}}))
elif endpoint == 'repos/example/test/git/tags/' + tag:
    changed = mode == 'tag-before' or (mode == 'tag-after' and not draft)
    print(json.dumps({'sha': tag, 'object': {'type': 'commit', 'sha': '3' * 40 if changed else commit}}))
else:
    raise AssertionError(args)
'''

PARTIAL_JQ = '''#!/bin/bash
set -euo pipefail
if [[ "$MUTATION" == partial-jq && "$*" == *'@tsv'* ]]; then
    "$REAL_JQ" "$@" | head -n 2
    exit 5
fi
exec "$REAL_JQ" "$@"
'''


@unittest.skipUnless(os.name == "posix", "release publisher uses Bash on Linux")
class PublishReleaseTest(unittest.TestCase):
    artifact = "pilot-linux-x86_64.tar.gz"

    def publish(self, mutation=""):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for tool in ("gh", "curl"):
                script = root / tool
                script.write_text(FAKE_API)
                script.chmod(0o755)
            for tool, code in (("sleep", "#!/bin/bash\nexit 0\n"), ("jq", PARTIAL_JQ)):
                script = root / tool
                script.write_text(code)
                script.chmod(0o755)
            binary = b"attested artifact"
            (root / self.artifact).write_bytes(binary)
            digest = hashlib.sha256(binary).hexdigest()
            (root / "SHA256SUMS").write_text(f"{digest}  {self.artifact}\n")
            report = root / "v1.2.3.md"
            report.write_text("<!-- paperplanes-reliability example v1.2.3 accepted -->\n"
                              f"<!-- tested-artifact {'1' * 40} {digest} -->\n")
            (root / "extra").write_text("unexpected asset")
            record = root / "record.json"
            record.write_text("[]")
            environment = {**os.environ, "PATH": str(root) + ":" + os.environ["PATH"], "FIXTURE": str(root),
                           "MUTATION": mutation, "ARTIFACT": self.artifact, "GH_TOKEN": "test-only",
                           "REAL_JQ": which("jq")}
            run = subprocess.run(["bash", str(Path(__file__).with_name("publish-release.sh")),
                                  str(root / "download"), "example/test", "v1.2.3", "1" * 40, str(report),
                                  "example", self.artifact], env=environment, capture_output=True, text=True)
            return run, json.loads(record.read_text())

    def test_pins_draft_and_checks_annotated_tag_before_and_after_patch(self):
        run, entries = self.publish()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(entries[-3:], ["tag-checked", "draft=false", "tag-checked"])

    def test_rejects_inventory_changes_after_download(self):
        for change in ("added", "removed", "renamed", "timestamp", "id"):
            with self.subTest(change=change):
                run, entries = self.publish("before:" + change)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("inventory changed", run.stderr)
                self.assertIn("attached", entries)
                self.assertNotIn("draft=false", entries)

    def test_redrafts_when_inventory_changes_during_publish(self):
        for change in ("added", "removed", "renamed", "timestamp", "id"):
            with self.subTest(change=change):
                run, entries = self.publish("after:" + change)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("inventory changed", run.stderr)
                self.assertIn("draft=false", entries)
                self.assertEqual(entries[-1], "draft=true")

    def test_remote_tag_movement_blocks_or_reverts_publish(self):
        before, entries = self.publish("tag-before")
        self.assertNotEqual(before.returncode, 0)
        self.assertIn("Remote tag changed", before.stderr)
        self.assertNotIn("draft=false", entries)
        after, entries = self.publish("tag-after")
        self.assertNotEqual(after.returncode, 0)
        self.assertIn("Remote tag changed", after.stderr)
        self.assertIn("draft=false", entries)
        self.assertEqual(entries[-1], "draft=true")

    def test_ambiguous_publish_response_still_redrafts_the_pinned_release(self):
        run, entries = self.publish("publish-reply-lost")
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(entries[-2:], ["draft=false", "draft=true"])

    def test_redrafts_again_when_the_delayed_publish_lands_after_the_first_read(self):
        run, entries = self.publish("late-publish")
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(entries[-5:], ["draft=false", "draft=true", "rollback-read", "delayed-publish-applied", "draft=true"])

    def test_a_rollback_read_that_ignores_termination_cannot_extend_the_request_deadline(self):
        run, entries = self.publish("hung-rollback-read")
        self.assertNotEqual(run.returncode, 0, entries)
        self.assertEqual(entries[-3:], ["draft=true", "rollback-read-started", "draft=true"])

    def test_a_hung_publish_request_times_out_and_enters_the_rollback_settle_loop(self):
        run, entries = self.publish("hung-publish")
        self.assertNotEqual(run.returncode, 0, entries)
        self.assertEqual(entries[-2:], ["draft=false", "draft=true"])

    def test_a_hung_post_publish_read_times_out_and_redrafts_the_release(self):
        run, entries = self.publish("hung-post-publish-read")
        self.assertNotEqual(run.returncode, 0, entries)
        self.assertEqual(entries[-3:], ["draft=false", "post-publish-read-started", "draft=true"])

    def test_a_partial_asset_listing_is_rejected_before_downloading_anything(self):
        run, entries = self.publish("partial-jq")
        self.assertNotEqual(run.returncode, 0, entries)
        self.assertFalse(any(event.startswith("download:") for event in entries), entries)
        self.assertNotIn("draft=false", entries)
