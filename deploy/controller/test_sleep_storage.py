import itertools
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from backup_cleanup import EMPTY, cleanup_result, run_cleanup, server_makes_copies, sleep_report, totals
from backup_cleanup_review import summarize
from delete_provisioner import keeps_sandbox_storage
from fleet_gate import Gate, deployment_for, write
from guided_backup import backup_settings, review_backup, review_sleep_storage
from render_provisioner import require_sleep_cleaner, template
from sleep_storage import cleaner_layout, missing_rights, require_cleanup, saved_sandboxes, unused
from test_provisioner import PINS, policy_fixture

ARTIFACT = "https://release.example/v2.tar.gz", "a" * 64, 12345
STORAGE = PINS | {"sandbox_backups": True, "backup_cleanup_binary_sha256": "b" * 64}
CHOICES = [(backups, sleep) for backups in ("off", "on") for sleep in ("off", "on")]
SCOPE = "arn:${AWS::Partition}:s3:::${BackupBucket}/paperplanes/hosted/${ConsoleAccountId}/v1/"
SETTINGS = {"bucket": "sandbox-fixture", "account": "test-account", "region": "us-east-2", "aws_account": "123456789012",
            "manager": "manager-fixture", "role": "arn:aws:iam::123456789012:role/backup-cleanup", "sleep": "on"}


def stack(default="off"):
    return template(policy_fixture, STORAGE | {"sandbox_sleep_storage": default}, *ARTIFACT)


class Stack:
    """Resolves a template the way CloudFormation does for the chosen settings."""

    def __init__(self, document, **parameters):
        self.document = document
        self.parameters = {name: field.get("Default") for name, field in document["Parameters"].items()} | parameters

    def holds(self, test):
        if "Condition" in test:
            return self.holds(self.document["Conditions"][test["Condition"]])
        (operation, values), = test.items()
        if operation == "Fn::Equals":
            left, right = (self.parameters[value["Ref"]] if isinstance(value, dict) else value for value in values)
            return left == right
        return {"Fn::And": all, "Fn::Or": any, "Fn::Not": lambda tests: not all(tests)}[operation]([self.holds(item) for item in values])

    def resolve(self, value):
        if isinstance(value, list):
            return [item for item in map(self.resolve, value) if item != {"Ref": "AWS::NoValue"}]
        if not isinstance(value, dict):
            return value
        if set(value) == {"Fn::If"}:
            name, yes, no = value["Fn::If"]
            return self.resolve(yes if self.holds({"Condition": name}) else no)
        return {key: self.resolve(item) for key, item in value.items()}

    def section(self, name):
        return {key: self.resolve(item) for key, item in self.document[name].items()
                if "Condition" not in item or self.holds({"Condition": item["Condition"]})}

    def grants(self, role, action):
        """The object names that this role may use, without the shared start."""
        resources = self.section("Resources")
        if role not in resources:
            return []
        properties = resources[role]["Properties"]
        documents = [properties["PolicyDocument"]] if "PolicyDocument" in properties else [
            policy["PolicyDocument"] for policy in properties["Policies"]]
        return [resource["Fn::Sub"][0].removeprefix(SCOPE) for document in documents for statement in document["Statement"]
                if statement["Effect"] == "Allow" and action in ([statement["Action"]] if isinstance(statement["Action"], str) else statement["Action"])
                for resource in (statement["Resource"] if isinstance(statement["Resource"], list) else [statement["Resource"]])
                if isinstance(resource.get("Fn::Sub"), list) and resource["Fn::Sub"][0].startswith(SCOPE)]


class SleepStorageTemplateTests(unittest.TestCase):
    def test_the_storage_and_its_rights_never_depend_on_the_settings(self):
        document = stack()
        storage = {"SandboxBackupBucket", "SandboxBackupBucketPolicy", "BackupCleanupRole",
                   "PlanBackupEndpointPolicy", "ApplyBackupEndpointPolicy", "TeardownBackupEndpointPolicy"}
        seen = []
        for backups, sleep in CHOICES:
            with self.subTest(backups=backups, sleep=sleep):
                chosen = Stack(document, SandboxBackups=backups, SandboxSleepStorage=sleep)
                self.assertLessEqual(storage, set(chosen.section("Resources")))
                self.assertIn("SandboxBackupBucket", chosen.section("Outputs"))
                for action in ("s3:GetObject", "s3:DeleteObject"):
                    self.assertIn("sleep/*", chosen.grants("BackupCleanupRole", action))
                self.assertNotIn("sleep/*", chosen.grants("BackupCleanupRole", "s3:PutObject"))
                for action in ("s3:GetObject", "s3:PutObject"):
                    self.assertEqual(chosen.grants("RuntimeBoundary", action), ["*"])
                self.assertEqual(chosen.grants("RuntimeBoundary", "s3:DeleteObject"), [])
                seen.append(chosen.section("Resources"))
        # So no change of the settings, on to off included, adds or removes a bucket, a role or a right.
        self.assertTrue(all(resources == seen[0] for resources in seen))
        for name in ("SandboxBackupBucket", "SandboxBackupBucketPolicy"):
            self.assertEqual(document["Resources"][name]["DeletionPolicy"], "RetainExceptOnCreate")

    def test_an_existing_bucket_is_used_instead_of_a_new_one(self):
        chosen = Stack(stack(), ExistingSandboxBackupBucket="customer-bucket")
        self.assertNotIn("SandboxBackupBucket", chosen.section("Resources"))
        self.assertEqual(chosen.section("Outputs")["SandboxBackupBucket"]["Value"], {"Ref": "ExistingSandboxBackupBucket"})
        self.assertIn("sleep/*", chosen.grants("BackupCleanupRole", "s3:DeleteObject"))

    def test_the_default_is_one_value_in_the_release_pins(self):
        off, on = stack("off"), stack("on")
        self.assertEqual(off["Parameters"]["SandboxSleepStorage"]["AllowedValues"], ["on", "off"])
        self.assertEqual(off["Parameters"]["SandboxSleepStorage"].pop("Default"), "off")
        self.assertEqual(on["Parameters"]["SandboxSleepStorage"].pop("Default"), "on")
        self.assertEqual(off, on)

    def test_a_release_without_it_offers_nothing_new(self):
        document = json.dumps(template(policy_fixture, STORAGE, *ARTIFACT))
        for word in ("SandboxSleepStorage", "sandbox_sleep_storage", "sleep/"):
            self.assertNotIn(word, document)

    def test_it_is_not_offered_without_cleanup(self):
        for pins in (PINS, PINS | {"sandbox_backups": True}):
            with self.assertRaisesRegex(ValueError, "S3"):
                template(policy_fixture, pins | {"sandbox_sleep_storage": "off"}, *ARTIFACT)
        with self.assertRaisesRegex(ValueError, "default of on or off"):
            stack("emptying")

    def test_removal_keeps_the_bucket(self):
        for backups, sleep in CHOICES:
            chosen = {"SandboxBackups": backups, "SandboxSleepStorage": sleep}
            self.assertTrue(keeps_sandbox_storage(chosen))
            self.assertTrue(keeps_sandbox_storage({}, chosen))
        self.assertFalse(keeps_sandbox_storage({"SandboxBackups": "off"}))


class SleepStorageSettingsTests(unittest.TestCase):
    def test_settings_and_the_reviewed_plan_name_what_is_on(self):
        backup = {"bucket": "sandbox-fixture", "retention_days": 7}
        for backups, sleep in CHOICES:
            with self.subTest(backups=backups, sleep=sleep):
                settings = backup_settings("sandbox-fixture", "test-account", "us-east-2", backups=backups == "on", sleep=sleep)
                self.assertEqual(review_backup(settings), backup if backups == "on" else None)
                self.assertEqual(review_sleep_storage(settings), None if sleep == "off" else
                                 {"bucket": "sandbox-fixture", "copies": True})
        with self.assertRaises(ValueError):
            backup_settings("sandbox-fixture", "test-account", "us-east-2", sleep="emptying")
        self.assertEqual(backup_settings("sandbox-fixture", "test-account", "us-east-2"),
                         {"bucket": "sandbox-fixture", "account": "test-account", "region": "us-east-2"})

    def test_a_plan_must_name_the_storage_that_the_manager_has(self):
        settings = backup_settings("sandbox-fixture", "test-account", "us-east-2", backups=False, sleep="on")
        for reviewed in (None, False, {"bucket": "another-bucket", "copies": True}, {"bucket": "sandbox-fixture", "copies": False}):
            with self.assertRaisesRegex(ValueError, "sleeping sandboxes differs"):
                deployment_for({"sandbox_backups": False, "sandbox_sleep_storage": reviewed}, {"sandbox_backup": settings})
        with self.assertRaisesRegex(ValueError, "sleeping sandboxes differs"):
            deployment_for({"sandbox_sleep_storage": {"bucket": "sandbox-fixture", "copies": True}}, {})
        # A server that was made while the setting was on can still be removed.
        with self.assertRaises(KeyError):
            deployment_for({"sandbox_sleep_storage": {"bucket": "sandbox-fixture", "copies": True}}, {}, removing=True)

    @unittest.skipUnless(shutil.which("terraform"), "needs Terraform")
    def test_terraform_writes_the_server_settings(self):
        module = Path(__file__).with_name("guided-backup.tf").read_text().split('\nresource "')[0]
        base = ("PP_BACKUP_BUCKET=sandbox-fixture\nPP_BACKUP_REGION=us-east-2\nPP_BACKUP_HOSTED_ACCOUNT=test-account\n"
                "PP_BACKUP_PREFIX=paperplanes\nPP_BACKUP_SSE=aes256\nPP_BACKUP_RETENTION_DAYS=7\n")
        quiet = "PP_BACKUP_INTERVAL_SECONDS=0\nPP_BACKUP_ON_PAUSE=false\nPP_BACKUP_ON_STOP=false\n"
        copies = "PP_BACKUP_SLEEP_COPIES=true\nPP_BACKUP_SLEEP_RELEASE=true\n"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "main.tf").write_text(module + '\nlocals {\n  partition = "aws"\n}\n')
            for backups, sleep in CHOICES:
                with self.subTest(backups=backups, sleep=sleep):
                    settings = backup_settings("sandbox-fixture", "test-account", "us-east-2", backups=backups == "on", sleep=sleep)
                    (Path(tmp) / "terraform.tfvars.json").write_text(json.dumps({"guided_backup": {**settings, "cleanup_manager": True}}))
                    answer = subprocess.run(["terraform", "console"], cwd=tmp, input="jsonencode(local.backup_files[0].content)\n",
                                            capture_output=True, text=True, timeout=30, check=True)
                    self.assertEqual(json.loads(json.loads(answer.stdout)),
                                     base + ("" if backups == "on" else quiet) + (copies if sleep == "on" else ""))


def s3_role(missing=(), *, versions="", sandboxes=0, layout="2\n"):
    """S3 and the cleaner as the manager's check sees them."""
    def run(args, **_options):
        if args[1:] == ["version", "--sleep-storage"]:
            return SimpleNamespace(returncode=0 if layout else 2, stdout=layout, stderr="")
        right = {"list-objects-v2": "list", "get-object": "read", "delete-object": "delete", "get-bucket-versioning": "versions"}[args[2]]
        calls.append(args)
        if right in missing:
            return SimpleNamespace(returncode=254, stdout="", stderr="An error occurred (AccessDenied) when calling the operation: no")
        if right == "read":
            return SimpleNamespace(returncode=254, stdout="", stderr="An error occurred (NoSuchKey) when calling the GetObject operation: no")
        if right == "list":
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(
                {"CommonPrefixes": [{"Prefix": str(index)} for index in range(sandboxes)]} if sandboxes else {}))
        return SimpleNamespace(returncode=0, stdout=versions if right == "versions" else "", stderr="")

    calls = []
    return Mock(side_effect=run, calls=calls)


class SleepStorageCleanupTests(unittest.TestCase):
    def test_the_check_names_each_missing_right_and_touches_nothing_else(self):
        for count in range(4):
            for missing in itertools.combinations(("list", "read", "delete"), count):
                role = s3_role(missing)
                self.assertEqual(missing_rights(SETTINGS, {}, run=role), list(missing))
                keys = [args[args.index("--key") + 1] for args in role.calls if "--key" in args]
                self.assertEqual(len(set(keys)), 1)
                self.assertRegex(keys[0], r"^paperplanes/hosted/test-account/v1/sleep/rights-check-[0-9a-f-]{36}$")
                self.assertTrue(all("123456789012" in args for args in role.calls))

    def test_a_server_gets_the_switch_only_after_the_cleaner_works(self):
        require_cleanup(SETTINGS, "cleaner", run=s3_role())
        for role, message in (
            (s3_role(layout="1\n"), "too old"), (s3_role(layout=""), "too old"), (s3_role(layout="two\n"), "too old"),
            (s3_role(("delete",)), "may not delete"), (s3_role(("list", "read")), "may not list, read"),
            (s3_role(("versions",)), "settings of the S3 bucket"), (s3_role(versions='{"Status": "Suspended"}'), "Turn off versions"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(GuardDenied, message) as refused:
                require_cleanup(SETTINGS, "cleaner", run=role)
            self.assertEqual(refused.exception.code, "sleep_storage")
        for failure in (subprocess.TimeoutExpired("aws", 30), OSError("no program")):
            with self.assertRaisesRegex(GuardDenied, "Try again"):
                require_cleanup(SETTINGS, "cleaner", run=Mock(side_effect=failure))
        # A bucket with versions would keep a deleted object, so nothing is tried in it.
        versioned = s3_role(versions='{"Status": "Enabled"}')
        with self.assertRaises(GuardDenied):
            require_cleanup(SETTINGS, "cleaner", run=versioned)
        self.assertEqual([args[2] for args in versioned.calls], ["get-bucket-versioning"])

    def test_the_gate_checks_only_when_a_server_will_copy(self):
        gate = Gate.__new__(Gate)
        for settings, checked in ((None, 0), ({"bucket": "b"}, 0), ({"backups": False}, 0), ({"sleep": "on"}, 1)):
            gate.config = {"sandbox_backup": settings, "backup_cleanup": SETTINGS}
            with patch("sleep_storage.require_cleanup") as check:
                gate.check_sleep_storage()
            self.assertEqual(check.call_count, checked)

    def test_a_package_needs_a_cleaner_that_knows_sleeping_sandboxes(self):
        for version, accepted in (("echo 2", True), ("echo 3", True), ("echo 1", False), ("echo unknown flag >&2; exit 2", False)):
            script = f"#!/bin/sh\n[ \"$*\" = 'version --sleep-storage' ] || exit 9\n{version}\n".encode()
            with self.subTest(version=version):
                if accepted:
                    require_sleep_cleaner(script)
                else:
                    with self.assertRaisesRegex(ValueError, "can't be offered"):
                        require_sleep_cleaner(script)
        self.assertEqual(cleaner_layout("/bin/false"), 0)

    def test_a_new_server_loses_the_storage_only_if_nothing_sleeps_there(self):
        gate = Gate.__new__(Gate)
        quiet = {"bucket": "sandbox-fixture", "backups": False}
        for name, role, kept in (
            ("fresh stack", s3_role(), False), ("sandboxes left", s3_role(sandboxes=2), True),
            ("no right to look", s3_role(("list",)), True), ("no answer", Mock(side_effect=subprocess.TimeoutExpired("aws", 30)), True),
            ("no program", Mock(side_effect=OSError), True),
        ):
            with self.subTest(name), patch("sleep_storage.unused", lambda settings, role=role: unused(settings, run=role)):
                gate.config = {"sandbox_backup": quiet, "backup_cleanup": SETTINGS | {"sleep": "off"}}
                self.assertEqual(gate.server_storage(), quiet if kept else None)
        # Backups and the setting itself always need the storage, so nothing is asked.
        for storage in (None, {"bucket": "b"}, {"bucket": "b", "sleep": "on"}, quiet | {"sleep": "on"}):
            with patch("sleep_storage.unused", side_effect=AssertionError):
                gate.config = {"sandbox_backup": storage}
                self.assertEqual(gate.server_storage(), storage)

    def test_the_manager_knows_whether_its_server_can_still_make_copies(self):
        with tempfile.TemporaryDirectory() as tmp:
            for index, (variables, copies) in enumerate((({}, False), ({"guided_backup": {"bucket": "b"}}, False),
                                                         ({"guided_backup": {"bucket": "b", "sleep": "on"}}, True), ([], None))):
                operation = Path(tmp) / str(index)
                operation.mkdir()
                write(operation / "deployment.tfvars.json", variables)
                self.assertIs(server_makes_copies(str(index), Path(tmp)), copies)
            self.assertIsNone(server_makes_copies("missing", Path(tmp)))

    def test_off_is_reported_only_with_proof(self):
        done = {"status": "complete", "reason": None}

        def report(setting, count, copies=False, result=done, missing=()):
            return sleep_report(SETTINGS | {"sleep": setting}, result, copies, sandboxes=lambda *_: count, missing=lambda *_: list(missing))

        for setting, count, copies, expected in (
            ("on", 3, True, {"state": "on", "sandboxes": 3}),
            ("on", None, True, {"state": "on"}),
            # A server that can't be reached may still have the switch. Nothing in S3 yet doesn't prove that it stays so.
            ("off", 2, True, {"state": "emptying", "reason": "sandboxes_left", "sandboxes": 2}),
            ("off", 2, False, {"state": "emptying", "reason": "sandboxes_left", "sandboxes": 2}),
            ("off", 0, True, {"state": "emptying", "reason": "server_makes_copies", "sandboxes": 0}),
            ("off", 0, None, {"state": "emptying", "reason": "unknown", "sandboxes": 0}),
            ("off", None, False, {"state": "emptying", "reason": "unknown"}),
            ("off", 0, False, {"state": "off", "sandboxes": 0}),
        ):
            with self.subTest(setting=setting, count=count, copies=copies):
                self.assertEqual(report(setting, count, copies), {"sleep": expected})
        for failure in (OSError, subprocess.TimeoutExpired("aws", 30)):
            self.assertEqual(sleep_report(SETTINGS | {"sleep": "off"}, done, False, sandboxes=Mock(side_effect=failure)),
                             {"sleep": {"state": "emptying", "reason": "unknown"}})
        backups_only = {key: value for key, value in SETTINGS.items() if key != "sleep"}
        self.assertEqual(sleep_report(backups_only, done, False, sandboxes=Mock(side_effect=AssertionError)), {})
        self.assertEqual(saved_sandboxes(SETTINGS, {}, run=s3_role(sandboxes=4)), 4)

        failed = {"status": "storage_error", "reason": "storage_unavailable"}
        self.assertEqual(report("on", None, True, failed, ["list", "read"]), {
            "sleep": {"state": "on"}, "reason": "sleep_rights_missing", "missing_rights": ["list", "read"]})
        self.assertEqual(report("on", 1, True, failed), {"sleep": {"state": "on", "sandboxes": 1}})

    def test_sleeping_files_are_counted_over_all_rounds(self):
        asleep = EMPTY | {"sleep_objects": 4, "bytes": 10}
        self.assertEqual(totals(asleep), asleep)
        for wrong in (EMPTY | {"sleep_objects": -1}, EMPTY | {"sleep_objects": None}, EMPTY | {"another": 1}):
            with self.assertRaises(ValueError):
                totals(wrong)
        rounds = [(asleep, True), (EMPTY | {"chunks": 1}, True), (asleep, False)]

        def command(args, env, output, timeout):
            if "--apply" in args:
                deleted, more = rounds.pop(0)
                output.write_text(json.dumps({"status": "complete", "reason": None, "deleted": deleted, "remaining": EMPTY,
                                              "skipped": EMPTY, "more_remaining": more}))
            else:
                output.write_text(json.dumps({
                    "version": 1, "bucket": SETTINGS["bucket"], "prefix": "paperplanes/hosted/test-account/v1/",
                    "policy": {"retention_days": 7, "tiered_retention": True}, "objects": [{}], "totals": asleep,
                    "stored": asleep, "safety_stop": None}, separators=(",", ":")))
            return 0

        with tempfile.TemporaryDirectory() as tmp, patch("backup_cleanup.CACHE_DIRECTORY", Path(tmp) / "cache"):
            result = run_cleanup(SETTINGS, Mock(), command=command, versioning=Mock(return_value=False))
        self.assertEqual((result["status"], result["deleted"]), ("complete", EMPTY | {"sleep_objects": 8, "chunks": 1, "bytes": 20}))

    def test_unfinished_cleanups_block_a_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps({"status": "blocked", "reason": "too_many_unfinished_cleanups", "deleted": EMPTY,
                                        "remaining": EMPTY, "skipped": EMPTY}))
            self.assertEqual(cleanup_result(path, 4)["reason"], "too_many_unfinished_cleanups")

    def test_the_owner_sees_sleeping_sandboxes_apart_from_backups(self):
        prefix = "paperplanes/hosted/test-account/v1/"
        first, second = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
        backup = {"key": f"{prefix}manifests/{first}/{second}.json", "kind": "snapshot", "bytes": 5}
        asleep = [{"key": f"{prefix}sleep/{sandbox}/1/copy/{name}", "kind": "sleep", "bytes": 7}
                  for sandbox, name in ((first, "memory-0"), (first, "record.json"), (second, "record.json"))]

        def summary(objects, expected):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "preview.json"
                path.write_text(json.dumps({"version": 1, "objects": [
                    {"object": {**item, "etag": "e", "modified_at_ms": 1}, "reason": "deleted"} for item in objects]}, separators=(",", ":")))
                return summarize(path, prefix, EMPTY | expected)

        mixed = summary([backup, *asleep], {"snapshots": 1, "sleep_objects": 3, "bytes": 26})
        self.assertEqual((mixed["backups"], mixed["sandboxes"], mixed["bytes"]), (1, 1, 26))
        self.assertEqual(mixed["sleeping"], {"objects": 3, "bytes": 21, "sandboxes": 2})
        self.assertNotIn("sleeping", summary([backup], {"snapshots": 1, "bytes": 5}))
        with self.assertRaisesRegex(ValueError, "totals did not match"):
            summary([backup, *asleep], {"snapshots": 1, "bytes": 26})
        with self.assertRaises(ValueError):
            summary([{**asleep[0], "key": prefix + "sleep/record.json"}], {"sleep_objects": 1, "bytes": 7})


if __name__ == "__main__":
    unittest.main()
