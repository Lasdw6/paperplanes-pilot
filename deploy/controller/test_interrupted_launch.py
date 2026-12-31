import fcntl
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from cleanup_inventory import EC2_INVENTORY, RemainingResources
from fleet_gate import Gate, digest, encoded, terraform_apply_failure, write
from fleet_host import Host
from interrupted_launch import (
    clear_lock, discover, enrollment_may_have_started, finished, network_targets, owns_gate_lock, record_lock, required_tags, source,
    unsaved_network,
)


ACCOUNT = "123456789012"
INSTANCE = "i-0123456789abcdef0"
OTHER = "i-1123456789abcdef0"
TAGS = {"PaperplanesDeployment": "demo", "Name": "demo", "ppr.owner": "owner"}
STATE = {"bucket": "fixture-state", "key": "installations/demo/terraform.tfstate"}
APPROVAL = "a" * 64
PLAN = "b" * 64
TOKEN = "this-launch"
LOCK_ID = "21c64df0-c6cc-430e-a926-fec2ea12603b"
FIRST_BOOT = "31c64df0-c6cc-430e-a926-fec2ea12603b"
SECOND_BOOT = "41c64df0-c6cc-430e-a926-fec2ea12603b"


class InterruptedLaunchTests(unittest.TestCase):
    def gate(self):
        gate = Mock()
        gate.config = {"deployment": {"name": "demo", "account_id": ACCOUNT, "state": STATE,
                                      "ami_id": "ami-0123456789abcdef0", "instance_type": "c8i.2xlarge",
                                      "availability_zones": ["us-east-2a", "us-east-2b"]},
                       "aws_guard": {"required_tags": TAGS}}
        return gate

    def inventory(self, gate, *instances):
        answer = {"Reservations": [{"OwnerId": ACCOUNT, "Instances": list(instances)}]}
        gate.aws.return_value = subprocess.CompletedProcess([], 0, json.dumps(answer), "")

    def candidate(self, tags=TAGS, identifier=INSTANCE, token=TOKEN):
        return {"InstanceId": identifier, "ClientToken": token, "ImageId": "ami-0123456789abcdef0",
                "InstanceType": "c8i.2xlarge", "State": {"Name": "running"},
                "Placement": {"AvailabilityZone": "us-east-2a"},
                "Tags": [{"Key": key, "Value": value} for key, value in tags.items()]}

    def test_recovers_exactly_one_host_without_ledger_instance_id(self):
        gate = self.gate()
        active = {"approval_sha256": APPROVAL, "plan_sha256": PLAN, "host_count": 1,
                  "client_token_sha256": digest(TOKEN)}
        gate.aws_transport.return_value.read_control.return_value = ({"active": active}, "etag")
        candidate = self.candidate(TAGS | {"cost-center": "42", "aws:ec2launchtemplate:id": "lt-0123456789abcdef0",
                                           "aws:ec2launchtemplate:version": "1"})
        self.inventory(gate, candidate, self.candidate({}, identifier=OTHER, token="unrelated"))
        self.assertEqual(discover(gate, {}, APPROVAL, PLAN), (active, candidate))

    def test_matches_by_tag_and_token_independently_and_names_conflicts(self):
        gate = self.gate()
        gate.aws_transport.return_value.read_control.return_value = ({
            "active": {"approval_sha256": APPROVAL, "plan_sha256": PLAN, "host_count": 1,
                       "client_token_sha256": digest(TOKEN)}}, "etag")
        for inventory, detail in (
            ([self.candidate({})], INSTANCE),
            ([self.candidate(TAGS | {"ppr.owner": "someone-else"})], INSTANCE),
            ([self.candidate(token="other-token")], INSTANCE),
            ([self.candidate(), self.candidate({}, identifier=OTHER)], f"{INSTANCE}, {OTHER}"),
        ):
            with self.subTest(detail=detail, inventory=inventory):
                self.inventory(gate, *inventory)
                with self.assertRaisesRegex(GuardDenied, detail):
                    discover(gate, {}, APPROVAL, PLAN)
        self.assertTrue(all(call.args[2] == "describe-instances" for call in gate.aws.call_args_list))

    def test_only_the_aws_reservation_selects_an_interrupted_server_after_upgrade(self):
        with tempfile.TemporaryDirectory() as scratch:
            private = Path(scratch)
            previous = private / "failed-before-upgrade"
            healthy = private / "healthy-before-upgrade"
            for operation in (previous, healthy):
                operation.mkdir()
                manifest = encoded({"operation_id": operation.name, "action": "apply", "plan_sha256": PLAN})
                write(operation / "prepared.json", manifest)
                write(operation / "dispatch.json", digest(manifest))
            approval = digest(manifest)
            active = {"approval_sha256": approval, "plan_sha256": PLAN}
            self.assertEqual(source(private, active)[0], healthy)
            write(healthy / "apply-complete.json", approval)
            write(healthy / "handoff.json", {"host": {"instance_id": INSTANCE}})
            self.assertTrue(finished(healthy, approval))
            self.assertFalse(finished(previous, approval))
            self.assertIsNone(source(private, None))

    def test_reservation_names_the_launch_when_this_disk_lost_it(self):
        with tempfile.TemporaryDirectory() as scratch:
            private, active = Path(scratch), {"approval_sha256": APPROVAL, "plan_sha256": PLAN}
            self.assertEqual(source(private, active), (private / APPROVAL, {"plan_sha256": PLAN}, APPROVAL))
            self.assertEqual(source(private, active | {"operation_id": LOCK_ID})[0], private / LOCK_ID)
            with self.assertRaises(ValueError):
                source(private, active | {"operation_id": "../elsewhere"})

    def network(self, **found):
        """A gate whose AWS shows only the `found` rows of each kind, and records what it deletes."""
        gate = self.gate()
        gate.aws = Mock(side_effect=lambda _env, _service, command, *args, **_options: subprocess.CompletedProcess([], 0, json.dumps(
            {collection: found.get(kind, []) for kind, (read_command, collection, _, _) in EC2_INVENTORY.items() if read_command == command}), ""))
        return gate

    def test_only_tagged_resources_in_the_recorded_network_are_added_to_the_list(self):
        required = required_tags(self.gate())
        tags = [{"Key": key, "Value": value} for key, value in required.items()]
        nat = {"NatGatewayId": "nat-0123456789abcdef0", "VpcId": "vpc-1", "State": "pending", "Tags": tags}
        table = {"RouteTableId": "rtb-0123456789abcdef0", "VpcId": "vpc-1", "Tags": tags}
        gateway = {"InternetGatewayId": "igw-0123456789abcdef0", "Attachments": [{"VpcId": "vpc-1"}], "Tags": tags}
        gate = self.network(aws_nat_gateway=[nat], aws_route_table=[table], aws_internet_gateway=[gateway])
        found = unsaved_network(gate, {}, {"aws_vpc": ["vpc-1"], "aws_internet_gateway": [gateway["InternetGatewayId"]]})
        self.assertEqual(network_targets({"network": found}), [
            {"address": "recovery.aws_nat_gateway.host", "id": nat["NatGatewayId"]},
            {"address": "recovery.aws_route_table.host", "id": table["RouteTableId"]}])
        for ids in ({}, {"aws_vpc": []}, {"aws_vpc": ["vpc-1", "vpc-2"]}):
            self.assertEqual(unsaved_network(gate, {}, ids), [], "tags alone prove nothing")
        for name, change in {"no tags": {"Tags": []}, "missing owner tag": {"Tags": tags[:-1]}, "another network": {"VpcId": "vpc-2"},
                             "other value": {"Tags": [tag | {"Value": "other"} for tag in tags]}, "deleted": {"State": "deleted"},
                             "another account": {"OwnerId": "999999999999"}}.items():
            with self.subTest(name):
                self.assertEqual(unsaved_network(self.network(aws_nat_gateway=[nat | change]), {}, {"aws_vpc": ["vpc-1"]}), [])

    def test_unsaved_resources_are_deleted_only_while_they_still_match(self):
        tags = [{"Key": key, "Value": value} for key, value in required_tags(self.gate()).items()]
        nat = {"NatGatewayId": "nat-0123456789abcdef0", "VpcId": "vpc-1", "State": "pending", "Tags": tags}
        gateway = {"InternetGatewayId": "igw-0123456789abcdef0", "Attachments": [{"VpcId": "vpc-1"}], "Tags": tags}

        def remove(kind, identifier, replies, refused=0, step=5):
            """`replies` is what each read shows. Returns the changes that were sent."""
            replies, sent, clock = iter(replies), [], iter(range(0, 100_000, step))

            def aws(_env, _service, command, *args, **_options):
                if command.startswith("describe"):
                    return subprocess.CompletedProcess([], 0, json.dumps({EC2_INVENTORY[kind][1]: next(replies)}), "")
                sent.append(command)
                return subprocess.CompletedProcess([], int(len(sent) <= refused), "", "")

            with tempfile.TemporaryDirectory() as scratch, patch("fleet_gate.time.sleep"), \
                    patch("fleet_gate.time.monotonic", side_effect=lambda: next(clock)):
                gate = Gate.__new__(Gate)
                gate.config, gate.private, gate.aws = self.gate().config, Path(scratch), Mock(side_effect=aws)
                gate.current = {"operation_id": LOCK_ID}
                try:
                    gate.delete_unsaved_network({}, {"network": [{"kind": kind, "id": identifier, "vpc": "vpc-1"}]})
                except GuardDenied as error:
                    return sent, str(error)
                self.assertFalse((gate.private / "aws-guard-denial.json").exists())
                return sent

        name = nat["NatGatewayId"]
        self.assertEqual(remove("aws_nat_gateway", name, [[nat], [nat | {"State": "deleting"}], [nat | {"State": "deleted"}]]), ["delete-nat-gateway"])
        self.assertEqual(remove("aws_nat_gateway", name, [[nat], [nat], []], refused=1), ["delete-nat-gateway"] * 2)
        self.assertEqual(remove("aws_nat_gateway", name, [[nat | {"State": "deleting"}], []]), [])
        for changed in ([], [nat | {"Tags": []}], [nat | {"VpcId": "vpc-2"}]):
            self.assertEqual(remove("aws_nat_gateway", name, [changed]), [])
        sent, message = remove("aws_nat_gateway", name, [[nat]] * 99, refused=99)
        self.assertEqual(message, f"Still in AWS: NAT gateway {name}. AWS has not deleted it yet. Approve the new list to try again.")
        self.assertLess(len(sent), 15)
        self.assertEqual(remove("aws_nat_gateway", name, [[nat]] * 99)[0], ["delete-nat-gateway"])
        detached = gateway | {"Attachments": []}
        self.assertEqual(remove("aws_internet_gateway", gateway["InternetGatewayId"], [[gateway], [detached], []], refused=2),
                         ["detach-internet-gateway", "delete-internet-gateway", "delete-internet-gateway"])

    def test_nothing_is_deleted_while_aws_shows_more_than_the_approved_list(self):
        nat = {"kind": "aws_nat_gateway", "id": "nat-0123456789abcdef0", "vpc": "vpc-1"}
        with tempfile.TemporaryDirectory() as scratch, patch("interrupted_launch.unsaved_network", return_value=[nat]):
            receipt = Path(scratch) / "receipt.json"
            write(receipt, {"ids": {"aws_vpc": ["vpc-1"]}})
            gate = Gate.__new__(Gate)
            gate.check_unsaved_network({}, receipt, {"delete_targets": network_targets({"network": [nat]})})
            with self.assertRaisesRegex(GuardDenied, "now also shows nat-0123456789abcdef0 .* Approve the new list"):
                gate.check_unsaved_network({}, receipt, {"delete_targets": []})

    def recovery(self, scratch, *, active, tracked=INSTANCE, outputs=(), live=True, local=(), original=None, matched=True):
        """The receipt for removing a launch whose folder holds only the `local` files."""
        gate = Gate.__new__(Gate)
        gate.config, gate.private = self.gate().config | {"aws_transport": True}, Path(scratch)
        launch = gate.private / LOCK_ID
        for name in local:
            launch.mkdir(exist_ok=True)
            write(launch / name, {})
        active = active if active is None else {"approval_sha256": APPROVAL, "plan_sha256": PLAN, "host_count": 1,
                             "client_token_sha256": digest(TOKEN)} | active
        gate.aws_transport = Mock()
        gate.aws_transport.return_value.read_control.return_value = ({"active": active}, "etag")
        host = self.candidate() | {
            "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-0123456789abcdef0", "DeleteOnTermination": True}}],
            "NetworkInterfaces": [{"NetworkInterfaceId": "eni-0123456789abcdef0", "Attachment": {"DeleteOnTermination": True}}]}
        gate.aws = Mock()
        self.inventory(gate, *([host] if live else []))
        rows = [{"mode": "managed", "instances": [{}]}] if tracked else []
        gate.terraform = Mock(return_value=json.dumps({"lineage": "l", "serial": 3, "resources": rows,
                                                       "outputs": {key: {} for key in outputs}}))
        gate.runtime = Mock(return_value=json.dumps({"instance_id": tracked, "ids": {}}))
        gate.verify_nothing_left = Mock()
        tfvars = gate.private / "tfvars.json"
        write(tfvars, {"deployment": gate.config["deployment"] | {"region": "us-east-2"}})
        return gate.recovery_receipt({}, tfvars, ("l", 3), (launch, {"plan_sha256": PLAN} | ({"operation_id": LOCK_ID} if matched else {}),
                                                         APPROVAL), original)

    def test_enrolled_server_gets_the_ordinary_drained_removal(self):
        ledger = {"instance_id": INSTANCE}
        for name, case in {
            "disk lost after enrollment": {"active": ledger | {"enrollment": "requested"}},
            "disk lost, reservation from an older manager": {"active": ledger, "outputs": ["handoff"]},
            "older manager with a saved handoff": {"active": ledger, "local": ["handoff.json"]},
            "older manager with a finished apply and no handoff": {"active": ledger, "local": ["apply-complete.json"]},
            "older manager without the matching launch record": {"active": ledger, "matched": False},
            "local record contradicts the reservation": {
                "active": ledger | {"enrollment": "unrequested"}, "local": ["enrollment-response.json"]},
            "no reservation": {"active": None},
        }.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as scratch:
                self.assertEqual(self.recovery(scratch, **case), {"instance_id": INSTANCE, "ids": {}})

    def test_removal_skips_the_drain_only_when_enrollment_could_not_have_started(self):
        ledger = {"instance_id": INSTANCE}
        for name, case, orphan, drain in (
            ("disk lost before enrollment", {"active": ledger | {"enrollment": "unrequested"}}, False, False),
            ("disk lost and untracked", {"active": ledger | {"enrollment": "unrequested"}, "tracked": None}, True, False),
            ("untracked but enrolled", {"active": ledger | {"enrollment": "requested"}, "tracked": None}, True, True),
            ("older manager, apply failed", {"active": ledger}, False, False),
            ("instance ID was never recorded", {"active": {}, "live": False}, False, False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as scratch:
                found = self.recovery(scratch, **case)["interrupted_launch"]
                self.assertEqual((found["instance_id"], found["orphan"], found["drain_required"]), (INSTANCE, orphan, drain))

    def test_retried_removal_keeps_its_approved_receipt_kind(self):
        active = {"instance_id": INSTANCE, "enrollment": "unrequested"}
        with tempfile.TemporaryDirectory() as scratch:
            self.assertEqual(self.recovery(scratch, active=active, original={"instance_id": INSTANCE}),
                                 {"instance_id": INSTANCE, "ids": {}})

    def test_empty_removal_tells_console_to_prepare_a_new_launch(self):
        with (tempfile.TemporaryDirectory() as scratch,
              self.assertRaisesRegex(GuardDenied, r"^AWS inventory is empty\. Prepare a new launch\.$")):
            self.recovery(scratch, active=None, tracked=None)

    def test_removal_before_terraform_started_says_the_inventory_is_empty(self):
        gate = Gate.__new__(Gate)
        gate.config, gate.verify_nothing_left = {"aws_transport": True}, Mock()
        gate.managed_state, gate.runtime = Mock(return_value=({}, False)), Mock(return_value='{"instance_id": null}')
        with self.assertRaisesRegex(GuardDenied, r"^AWS inventory is empty\. Prepare a new launch\.$"):
            gate.ordinary_receipt({}, "tfvars", None)
        gate.verify_nothing_left.assert_called_once_with()
        gate.ordinary_receipt({}, "tfvars", {"approved": True})
        gate.managed_state.return_value = ({}, True)
        gate.ordinary_receipt({}, "tfvars", None)
        self.assertEqual((gate.verify_nothing_left.call_count, gate.runtime.call_count), (1, 2))

    def relaunch(self, *, active=None, approvals=(), managed=False, unfinished=None, version=("l", 3), finding=None, **options):
        gate = Gate.__new__(Gate)
        gate.config = {"aws_transport": True}
        gate.launch_ledger = Mock(return_value={"active": active, "approvals": approvals})
        gate.latest_unfinished_apply = Mock(return_value=unfinished)
        gate.managed_state, gate.environment = Mock(return_value=({}, managed)), Mock()
        gate.verify_teardown_inventory = Mock(side_effect=finding)
        gate.verify_relaunch({}, version=version, **options)
        return gate.verify_teardown_inventory.call_count

    def test_relaunch_checks_all_of_aws_once_at_dispatch(self):
        self.assertEqual(self.relaunch(version=(None, 0)), 0, "nothing was ever launched")
        for case in ({}, {"version": (None, 0), "approvals": {"a": 1}}):
            self.assertEqual(self.relaunch(**case), 1)
            self.assertEqual(self.relaunch(**case, planning=True), 0)
        self.assertEqual(self.relaunch(unfinished=("launch",), planning=True), 1, "a launch stopped partway")

    def test_another_server_is_checked_against_the_earlier_choice_at_plan_time(self):
        gate = Gate.__new__(Gate)
        chosen, bound = {"aws_transport": {"chosen": 1}}, {"aws_transport": {"bound": 1}}
        gate.config, gate.launch_ledger = chosen, Mock(return_value={"active": None})
        gate.latest_unfinished_apply, gate.environment, checked = Mock(return_value=None), Mock(), []
        gate.verify_teardown_inventory = lambda *_: checked.append(gate.config)
        gate.verify_relaunch({}, version=(None, 0), planning=True, bound=bound)
        self.assertEqual((checked, gate.config), ([bound], chosen))
        gate.verify_teardown_inventory = Mock(side_effect=RemainingResources("left", ["vpc-1"]))
        with self.assertRaisesRegex(GuardDenied, "vpc-1"):
            gate.verify_relaunch({}, version=(None, 0), planning=True, bound=bound)
        self.assertEqual(gate.config, chosen)

    def test_relaunch_over_partial_state_is_refused_at_plan_time(self):
        for case in ({"managed": True}, {"active": {"instance_id": INSTANCE}, "version": (None, 0)}):
            with self.subTest(case), self.assertRaisesRegex(GuardDenied, "Review removal before launching again"):
                self.relaunch(**case, planning=True)

    def test_relaunch_names_leftovers_without_claiming_a_running_server(self):
        for finding, detail in ((RemainingResources("left", ["nat-1", "vpc-1"], ["tags"]), "Still in AWS: NAT gateway nat-1, VPC vpc-1. Delete"),
                                (RemainingResources("unread", [], ["tags"]), "did not finish"), (OSError("socket"), "did not finish")):
            with self.subTest(detail), self.assertRaises(GuardDenied) as error:
                self.relaunch(finding=finding)
            self.assertIn(detail, str(error.exception))
            self.assertNotIn("server", str(error.exception))

    def test_enrollment_is_recorded_despite_a_passing_aws_failure(self):
        with tempfile.TemporaryDirectory() as scratch, patch("fleet_host.time.sleep"):
            operation = Path(scratch)
            write(operation / "enrollment-stage.json", "not_requested")
            host = Host.__new__(Host)
            host.gate, host.config, host.audit_guard = {"aws_transport": True}, {"profile": "host"}, Mock()
            mark = host.audit_guard.transport.return_value.mark_enrollment_requested
            mark.side_effect = [GuardDenied("recovery_identity", "Another launch.")]
            with self.assertRaises(GuardDenied):
                host.record_enrollment(operation, {"manifest_sha256": APPROVAL}, INSTANCE)
            self.assertFalse(enrollment_may_have_started(operation), "the request must not follow an unsaved record")
            mark.side_effect = [GuardDenied("resource", "Throttled."), ConnectionResetError(), None]
            host.record_enrollment(operation, {"manifest_sha256": APPROVAL}, INSTANCE)
            self.assertTrue(enrollment_may_have_started(operation))
            self.assertEqual(mark.call_count, 4)

    def test_timeout_stops_only_the_scope_that_owns_the_terraform_command(self):
        from contextlib import nullcontext

        gate = Gate.__new__(Gate)
        gate.root = Path(".")
        gate.guarded_env = nullcontext
        gate.scoped_command = Mock(return_value=["systemd-run", "terraform"])
        with (patch("fleet_gate.run", side_effect=subprocess.TimeoutExpired("terraform", 1800)),
              patch("fleet_gate.subprocess.run") as systemctl):
            with self.assertRaises(subprocess.TimeoutExpired):
                gate.run_terraform_command({"PPR_TF_LOCK_OWNER": "operation"}, "terraform", "apply", timeout=1800)
            scope = gate.scoped_command.call_args.kwargs["scope"]
            self.assertRegex(scope, r"^ppr-aws-[a-f0-9]{32}\.scope$")
            self.assertEqual(systemctl.call_args.args[0], ["systemctl", "stop", scope])

    def test_sanitizes_provider_failures_for_the_customer(self):
        for diagnostic, category in (
            ("VcpuLimitExceeded", "quota"),
            ("InsufficientInstanceCapacity", "capacity"),
            ("UnauthorizedOperation", "permissions"),
            ("context deadline exceeded", "request_timeout"),
            ("unrecognized failure with private content", "apply_failed"),
        ):
            with self.subTest(category=category):
                self.assertEqual(terraform_apply_failure(diagnostic), category)

    def test_drain_requires_durable_evidence_that_enrollment_could_have_started(self):
        with tempfile.TemporaryDirectory() as scratch:
            operation = Path(scratch) / "approved-operation"
            operation.mkdir()
            self.assertFalse(enrollment_may_have_started(operation))
            write(operation / "handoff.json", {})
            self.assertTrue(enrollment_may_have_started(operation))  # Legacy handoff.
            stage = operation / "enrollment-stage.json"
            write(stage, "not_requested")
            self.assertFalse(enrollment_may_have_started(operation))
            write(stage, "requested")
            self.assertTrue(enrollment_may_have_started(operation))
            write(stage, "not_requested")
            write(operation.parent / "host-enrollment.json", {"operation_id": "earlier", "instance_id": INSTANCE})
            self.assertTrue(enrollment_may_have_started(operation, INSTANCE))

    def test_gate_lock_proof_uses_the_open_description(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "gate.lock"
            with path.open("w") as lock:
                self.assertFalse(owns_gate_lock(path))
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.assertTrue(owns_gate_lock(path))

    def test_same_boot_lock_requires_a_dead_scope_while_the_gate_holds_its_lock(self):
        from interrupted_launch import scope_gone

        unit = "ppr-aws-" + "a" * 32 + ".scope"
        status = subprocess.CompletedProcess([], 1, "LoadState=not-found\nActiveState=inactive\nSubState=dead\n", "")
        with (patch("interrupted_launch.owns_gate_lock", return_value=True),
              patch("interrupted_launch.subprocess.run", return_value=status)):
            self.assertTrue(scope_gone(unit, Path("gate.lock")))
            status.stdout = "LoadState=loaded\nActiveState=active\nSubState=running\nControlGroup=/system.slice/" + unit
            self.assertFalse(scope_gone(unit, Path("gate.lock")))
        with patch("interrupted_launch.owns_gate_lock", return_value=False):
            self.assertFalse(scope_gone(unit, Path("gate.lock")))

    def test_unlock_requires_exact_request_from_older_boot_and_matching_etag(self):
        gate = self.gate()
        path = f"{STATE['bucket']}/{STATE['key']}"
        body = json.dumps({"Path": path, "ID": LOCK_ID, "Who": "root@manager",
                           "Created": "2026-12-29T00:00:01+00:00"}).encode()
        listing = f"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>{STATE['key']}.tflock</Key></Contents></ListBucketResult>".encode()
        response = (200, {"etag": '"1234567890abcdef"', "last-modified": "Tue, 29 Dec 2026 00:00:02 GMT"}, body)
        stamp = 1798502400
        transport = gate.aws_transport.return_value
        with tempfile.TemporaryDirectory() as work:
            operation = Path(work) / "operation"
            operation.mkdir()
            operations = [operation]
            for boot, start, result, expected in (
                (SECOND_BOOT, stamp + 3, None, False),  # Request has no provenance.
                (FIRST_BOOT, stamp + 3, 204, False),   # Old wall clock on the same boot.
                (SECOND_BOOT, stamp + 2, 204, False),  # S3 wrote the lock on or after this boot began.
                (SECOND_BOOT, stamp + 3, 412, False),  # Another writer changed the lock.
                (SECOND_BOOT, stamp + 3, 204, True),
            ):
                with (self.subTest(boot=boot, start=start, result=result),
                      patch("interrupted_launch.boot_identity", return_value=(boot, start)),
                      patch("interrupted_launch.socket.gethostname", return_value="manager")):
                    if result is not None:
                        with patch("interrupted_launch.boot_identity", return_value=(FIRST_BOOT, stamp)), patch(
                                "interrupted_launch.socket.gethostname", return_value="manager"):
                            record_lock(Path(work), operation.name, "apply", path, body)
                    transport.dispatch.reset_mock()
                    transport.dispatch.side_effect = [(200, {}, listing), response, (result, {}, b"")]
                    if expected:
                        clear_lock(gate, {}, operations)
                    else:
                        with self.assertRaisesRegex(GuardDenied, LOCK_ID):
                            clear_lock(gate, {}, operations)
                    if expected or result == 412:
                        call = transport.dispatch.call_args
                        self.assertEqual(call.args[1], "DELETE")
                        self.assertEqual(call.args[3]["if-match"], response[1]["etag"])
                    else:
                        self.assertEqual(transport.dispatch.call_count, 2)
