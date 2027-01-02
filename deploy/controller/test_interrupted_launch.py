from contextlib import nullcontext
import fcntl
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from aws_guard import GuardDenied
from cleanup_inventory import EC2_INVENTORY, RemainingResources
from fleet_gate import Gate, aws_refusal, digest, encoded, read, terraform_apply_failure, write
from fleet_host import Host
from interrupted_launch import (
    clear_lock, discover, enrollment_may_have_started, finished, launch_limits, network_targets, owns_gate_lock, record_lock, source,
)


ACCOUNT = "123456789012"
INSTANCE = "i-0123456789abcdef0"
OTHER = "i-1123456789abcdef0"
TAGS = {"PaperplanesDeployment": "demo", "Name": "demo", "ppr.owner": "owner"}
STATE = {"bucket": "fixture-state", "key": "installations/demo/terraform.tfstate"}
APPROVAL = "a" * 64
PLAN = "b" * 64
TOKEN = "this-launch"
VPC, SUBNET, NAT, ADDRESS, TABLE, LINK, GROUP, GATEWAY = (
    f"{kind}-0123456789abcdef0" for kind in ("vpc", "subnet", "nat", "eipalloc", "rtb", "rtbassoc", "sg", "igw"))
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

    def network(self, *left_out, **planned):
        """A gate for a launch that Terraform saved only up to its VPC, and the AWS network behind it, by ID.

        `left_out` was never created. `planned` changes how many of a kind the launch planned."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        gate = Gate.__new__(Gate)
        gate.config, gate.private, gate.current = self.gate().config, Path(scratch.name), {"operation_id": LOCK_ID}
        ours = {"VpcId": VPC, "Tags": [{"Key": key, "Value": value} for key, value in TAGS.items()]}
        permission = {"UserIdGroupPairs": [{"GroupId": GROUP}]}
        gate.cloud = {name: ours | row for name, row in {
            NAT: {"State": "available", "CreateTime": "2026-12-30T12:05:00+00:00", "NatGatewayAddresses": [{"AllocationId": ADDRESS}]},
            ADDRESS: {}, SUBNET: {}, GROUP: {}, GATEWAY: {"Attachments": [{"VpcId": VPC}]},
            TABLE: {"Associations": [{"RouteTableAssociationId": LINK, "SubnetId": SUBNET, "AssociationState": {"State": "associated"}}]},
        }.items() if name not in left_out}
        for name in {ADDRESS, GATEWAY} & gate.cloud.keys():
            del gate.cloud[name]["VpcId"]
        gate.sent, gate.refused, gate.rules, gate.ours, gate.uses_group = [], {}, [], ours, {"IpPermissions": [permission]}
        gate.silent, gate.hidden, gate.host = set(), 0, "running"  # Commands without an answer, and reads that miss the address.

        def aws(_env, _service, command, *args, **_options):
            reply = lambda value="", error="": subprocess.CompletedProcess([], int(bool(error)), json.dumps(value), error)
            if command in gate.silent:
                gate.sent.append(command)
                raise subprocess.TimeoutExpired(command, 30)
            if command == "describe-instances":
                return reply({"Reservations": [{"Instances": [{"InstanceId": INSTANCE, "State": {"Name": gate.host}}]}]})
            if command == "describe-security-group-rules":
                return reply({"SecurityGroupRules": gate.rules})
            if command.startswith("describe"):
                (kind, (_, collection, key, by_id)), = ((kind, row) for kind, row in EC2_INVENTORY.items() if row[0] == command)
                name, values = re.fullmatch("Name=(.+),Values=(.+)", args[1]).groups()
                prefix = {"aws_eip": "eipalloc"}.get(kind) or {"RouteTableId": "rtb", "GroupId": "sg", "NatGatewayId": "nat", "SubnetId": "subnet",
                                                              "InternetGatewayId": "igw", "NetworkInterfaceId": "eni"}[key]
                if kind == "aws_eip" and gate.hidden:
                    gate.hidden -= name == by_id
                    return reply({collection: []})
                found = [{key: identifier} | row for identifier, row in gate.cloud.items() if identifier.startswith(prefix + "-") and (
                    identifier in values.split(",") if name == by_id else
                    any(link["RouteTableAssociationId"] == values for link in row["Associations"]) if name.startswith("association") else
                    {"Key": name[4:], "Value": values} in row["Tags"] if name.startswith("tag:") else
                    VPC in {row.get("VpcId"), *(link["VpcId"] for link in row.get("Attachments", []))})]
                return reply({collection: found})
            identifier = args[1]
            gate.sent.append(f"{command} {identifier}")
            if error := gate.refused.get(command):
                return reply(error=error)
            if command == "detach-internet-gateway":
                gate.cloud[identifier]["Attachments"] = []
            elif command == "disassociate-route-table":
                for row in gate.cloud.values():
                    row["Associations"] = [link for link in row.get("Associations", []) if link["RouteTableAssociationId"] != identifier]
            elif command.startswith("revoke"):
                gate.rules = [rule for rule in gate.rules if rule["SecurityGroupRuleId"] != args[3]]
            else:
                del gate.cloud[identifier]
            return reply()

        gate.aws = Mock(side_effect=aws)
        counts = {"aws_vpc": 1, "aws_nat_gateway": 1, "aws_eip": 1, "aws_route_table": 1, "aws_route_table_association": 1,
                  "aws_security_group": 1, "aws_subnet": 1, "aws_internet_gateway": 1} | planned
        launched = {"expires_at_ms": 1798632900_000,  # 2026-12-30T12:15:00Z, so the plan was made at 12:00.
                    "changes": [{"address": f"module.host.{kind}.host[{index}]", "action": "create"}
                                for kind, count in counts.items() for index in range(count)]}
        gate.recovery = {"approval": APPROVAL, "limits": launch_limits(launched)}
        return gate

    def list(self, gate, **saved):
        """The removal list, as the owner would see it."""
        with patch("time.sleep"):
            gate.recovery["network"] = gate.recovered_network({}, gate.recovery, {"aws_vpc": [VPC]} | saved)
        return [*network_targets(gate.recovery), {"address": "module.host.aws_vpc.host[0]", "id": VPC}]

    def remove(self, gate, step=5):
        clock = iter(range(0, 100_000, step))
        with patch("fleet_gate.time.sleep"), patch("fleet_gate.time.monotonic", side_effect=lambda: next(clock)):
            gate.delete_unsaved_network({}, gate.recovery)

    def check(self, gate, targets, **saved):
        write(gate.private / "receipt.json", {"ids": {"aws_vpc": [VPC]} | saved, "interrupted_launch": gate.recovery})
        gate.check_unsaved_network({}, gate.private / "receipt.json", {"delete_targets": targets})

    def finish(self, gate, targets):
        """Run the approved removal of `targets`."""
        operation = gate.private / LOCK_ID
        operation.mkdir(exist_ok=True)
        write(operation / "receipt.json", {"ids": {"aws_vpc": [VPC], "aws_key_pair": ["key-0123456789abcdef0"]}, "interrupted_launch": gate.recovery | {
            "plan": PLAN, "drain_required": True, "orphan": False, "attachments": {}, "instance_id": None}})
        (operation / "plan.tfplan").write_bytes(b"plan")
        manifest = {"receipt_sha256": digest((operation / "receipt.json").read_bytes()), "plan_sha256": digest(b"plan"),
                    "delete_targets": targets, "expires_at_ms": 9999999999999}
        for name, value in (("prepared", encoded(manifest)), ("dispatch", digest(encoded(manifest))), ("original-teardown", encoded(manifest))):
            write(operation / f"{name}.json", value)
        gate.config["aws_transport"] = {"on": 1}
        gate.check_interrupted_instance = gate.complete_approved_teardown = Mock()
        clock = iter(range(0, 100_000, 5))
        with (patch("interrupted_launch.discover", return_value=(None, None)), patch("time.sleep"),
              patch("fleet_gate.time.monotonic", side_effect=lambda: next(clock))):
            gate.finish_teardown({}, operation, manifest, {"AWS_PROFILE": "teardown"}, True)

    def test_the_list_has_every_unsaved_resource_in_the_order_of_deletion(self):
        gate = self.network()
        self.assertEqual([(target["address"], target["id"]) for target in self.list(gate)], [
            ("recovery.aws_nat_gateway.host", NAT), ("recovery.aws_eip.host", ADDRESS),
            (f"recovery.aws_route_table_association.{SUBNET}", LINK), ("recovery.aws_route_table.host", TABLE),
            ("recovery.aws_security_group.host", GROUP), ("recovery.aws_subnet.host", SUBNET),
            ("recovery.aws_internet_gateway.host", GATEWAY), ("module.host.aws_vpc.host[0]", VPC)])
        self.remove(gate)
        self.assertEqual(gate.sent, [f"delete-nat-gateway {NAT}", f"release-address {ADDRESS}", f"disassociate-route-table {LINK}",
                                     f"delete-route-table {TABLE}", f"delete-security-group {GROUP}", f"delete-subnet {SUBNET}",
                                     f"detach-internet-gateway {GATEWAY}", f"delete-internet-gateway {GATEWAY}"])
        self.assertFalse((gate.private / "aws-guard-denial.json").exists())
        saved = {"aws_nat_gateway": [NAT], "aws_eip": [ADDRESS], "aws_route_table": [TABLE], "aws_route_table_association": [LINK],
                 "aws_security_group": [GROUP], "aws_internet_gateway": [GATEWAY]}
        self.assertEqual([target["id"] for target in self.list(self.network(), **saved)], [SUBNET, VPC], "Terraform deletes what it saved")

    def test_only_tagged_resources_in_the_recorded_network_are_listed(self):
        for ids in ({}, {"aws_vpc": []}, {"aws_vpc": [VPC, "vpc-2"]}):
            gate = self.network()
            self.assertEqual(gate.recovered_network({}, gate.recovery, ids), [], "tags alone prove nothing")
        for name, change in {"no tags": {"Tags": []}, "another network": {"VpcId": "vpc-2"}, "deleted": {"State": "deleted"},
                             "other value": {"Tags": [{"Key": key, "Value": "other"} for key in TAGS]}, "another account": {"OwnerId": "9" * 12}}.items():
            with self.subTest(name):
                gate = self.network()
                gate.cloud[NAT] = gate.cloud[NAT] | change
                self.assertNotIn(NAT, str(self.list(gate)))
        gate = self.network()
        self.list(gate)
        gate.cloud[NAT]["Tags"] = []
        self.remove(gate)
        self.assertNotIn(f"delete-nat-gateway {NAT}", gate.sent, "it changed after the approval")

    def test_nothing_is_deleted_while_aws_shows_more_than_the_approved_list(self):
        gate = self.network()
        targets = self.list(gate)
        self.check(gate, targets)
        with self.assertRaisesRegex(GuardDenied, f"now also shows {NAT} .* Approve the new list"):
            self.check(gate, targets[1:])
        # An association made after the approval, on a subnet of this launch.
        gate = self.network(aws_route_table_association=2, aws_subnet=2)
        gate.cloud["subnet-1123456789abcdef0"] = gate.ours
        targets = self.list(gate)
        late = {"RouteTableAssociationId": "rtbassoc-1123456789abcdef0", "SubnetId": "subnet-1123456789abcdef0"}
        gate.cloud[TABLE]["Associations"].append(late)
        with self.assertRaisesRegex(GuardDenied, "now also shows rtbassoc-1123456789abcdef0 .* Approve the new list"):
            self.check(gate, targets)
        # The same, while the removal already runs.
        with self.assertRaisesRegex(GuardDenied, f"{TABLE}. It now also has rtbassoc-1123456789abcdef0. Nothing more was deleted"):
            self.remove(gate)
        self.assertEqual(gate.sent[-1], f"disassociate-route-table {LINK}")
        self.assertIn({"address": "recovery.aws_route_table_association.subnet-1123456789abcdef0", "id": "rtbassoc-1123456789abcdef0"}, self.list(gate))

    def test_what_this_launch_cannot_have_created_is_named_and_nothing_is_listed(self):
        other = "1123456789abcdef0"

        def named(change, *expected, **planned):
            gate = self.network(**planned)
            change(gate)
            with self.assertRaises(GuardDenied) as error:
                self.list(gate)
            for name in expected:
                self.assertIn(name, str(error.exception))
            self.assertIn("did not delete them", str(error.exception))
            self.assertEqual(gate.sent, [])

        named(lambda gate: gate.cloud.update({f"rtb-{other}": gate.ours}), f"route table {TABLE}", f"route table rtb-{other}")
        named(lambda gate: gate.cloud.update({f"nat-{other}": gate.cloud[NAT]}), NAT, f"nat-{other}")
        for created in ("2026-12-30T11:59:00Z", "2026-12-30T13:01:00Z", None):
            named(lambda gate: gate.cloud[NAT].update(CreateTime=created) if created else gate.cloud[NAT].pop("CreateTime"), f"NAT gateway {NAT}")
        named(lambda gate: gate.recovery.update(limits=launch_limits({})), NAT, TABLE)  # This disk lost the plan of the launch.
        link = {"RouteTableAssociationId": f"rtbassoc-{other}"}
        named(lambda gate: gate.cloud[TABLE]["Associations"].append(link | {"SubnetId": f"subnet-{other}"}),
              f"rtbassoc-{other} ({TABLE} with subnet-{other})")
        named(lambda gate: gate.cloud[TABLE]["Associations"].append(link | {"Main": True}),
              f"{TABLE} is the main route table")
        named(lambda gate: gate.cloud.update({f"sg-{other}": {"VpcId": VPC} | gate.uses_group}), f"security group sg-{other} (its rules use {GROUP})")
        named(lambda gate: gate.cloud[ADDRESS].update(Tags=[]), f"Elastic IP {ADDRESS}")

    def test_an_address_and_a_detached_gateway_stay_known_after_a_restart(self):
        gate = self.network()
        self.list(gate)
        del gate.cloud[NAT]  # The manager stopped after these two steps.
        gate.cloud[GATEWAY]["Attachments"] = []
        listed = [target["id"] for target in self.list(gate)]
        self.assertEqual((listed[0], listed[-2]), (ADDRESS, GATEWAY))
        self.remove(gate)
        self.assertFalse({ADDRESS, GATEWAY} & gate.cloud.keys())
        # A removal of another launch starts without them.
        gate = self.network()
        self.list(gate)
        del gate.cloud[NAT]
        gate.cloud[ADDRESS] = gate.cloud[ADDRESS] | {"Tags": []}  # With its tags, it is found again.
        gate.recovery["approval"] = "c" * 64
        self.assertNotIn(ADDRESS, str(self.list(gate)))

    def test_an_address_that_something_else_uses_is_not_released(self):
        for user, name in (({"InstanceId": OTHER, "NetworkInterfaceId": "eni-1"}, OTHER), ({"NetworkInterfaceId": "eni-1"}, "eni-1")):
            gate = self.network()
            self.list(gate)
            gate.cloud[ADDRESS] |= {"AssociationId": "eipassoc-1"} | user  # After the approval.
            with self.assertRaisesRegex(GuardDenied, f"Elastic IP {ADDRESS}. {name} uses it, so it was not released"):
                self.remove(gate)
            self.assertEqual(gate.sent, [f"delete-nat-gateway {NAT}"])
        # A moment after the NAT gateway is gone, AWS can still show its association.
        gate = self.network()
        self.list(gate)
        gate.cloud[ADDRESS]["AssociationId"] = "eipassoc-1"
        clock = iter(range(0, 100_000, 5))
        with patch("time.sleep", side_effect=lambda _: gate.sent.count(f"delete-nat-gateway {NAT}") and gate.cloud.get(ADDRESS, {}).pop("AssociationId", None)), \
                patch("fleet_gate.time.monotonic", side_effect=lambda: next(clock)):
            gate.delete_unsaved_network({}, gate.recovery)
        self.assertNotIn(ADDRESS, gate.cloud)

    def test_a_deletion_that_aws_accepts_late_is_not_called_a_refusal(self):
        gate = self.network()
        self.list(gate)
        clock = iter([0, 61, *range(62, 100_000)])
        aws = gate.aws.side_effect

        def lingering(env, service, command, *args, **options):
            if command == "delete-nat-gateway" and not gate.sent:
                gate.sent.append(f"{command} {NAT}")
                gate.cloud[NAT]["State"] = "deleting"
                return subprocess.CompletedProcess([], 0, "{}", "")
            if gate.cloud.get(NAT, {}).get("State") == "deleting" and command == "describe-nat-gateways" and gate.sent.count("read") < 2:
                gate.sent.append("read")
            elif "read" in gate.sent:
                gate.cloud.pop(NAT, None)
            return aws(env, service, command, *args, **options)

        gate.aws.side_effect = lingering
        with patch("time.sleep"), patch("fleet_gate.time.monotonic", side_effect=lambda: next(clock)):
            gate.delete_unsaved_network({}, gate.recovery)
        self.assertFalse({NAT, ADDRESS} & gate.cloud.keys())

    def test_a_gateway_is_not_listed_before_aws_shows_its_address(self):
        gate = self.network()
        gate.hidden = 2
        self.assertIn(ADDRESS, str(self.list(gate)), "it reads again")
        gate = self.network()
        gate.hidden = 99
        with self.assertRaisesRegex(GuardDenied, f"{ADDRESS} .* does not show the address itself yet"):
            self.list(gate)
        self.assertEqual((read(gate.private / "recovered-network.json")["addresses"], gate.sent), ([ADDRESS], []))
        # The gateway is gone, however that happened. Its address is still found by ID, even without tags.
        del gate.cloud[NAT]
        gate.hidden = 0
        self.assertIn(ADDRESS, str(self.list(gate)))
        gate.cloud[ADDRESS]["Tags"] = []
        with self.assertRaisesRegex(GuardDenied, f"Elastic IP {ADDRESS}"):
            self.list(gate)

    def test_an_address_without_a_gateway_is_found_by_its_tags(self):
        gate = self.network(NAT)
        self.assertIn({"address": "recovery.aws_eip.host", "id": ADDRESS}, self.list(gate))
        self.assertEqual(self.network(NAT).recovered_network({}, gate.recovery, {}), [], "tags alone prove nothing without a recorded network")
        gate = self.network(NAT)
        gate.cloud["eipalloc-1123456789abcdef0"] = gate.cloud[ADDRESS]
        with self.assertRaisesRegex(GuardDenied, f"Elastic IP {ADDRESS}, Elastic IP eipalloc-1123456789abcdef0"):
            self.list(gate)
        gate = self.network(NAT)
        gate.cloud[ADDRESS] |= {"AssociationId": "eipassoc-1", "InstanceId": OTHER}
        with self.assertRaisesRegex(GuardDenied, f"{ADDRESS} \\({OTHER} uses it\\)"):
            self.list(gate)
        gate = self.network(NAT)
        gate.cloud[ADDRESS]["Tags"] = gate.cloud[ADDRESS]["Tags"][:-1]
        self.assertNotIn(ADDRESS, str(self.list(gate)))

    def test_a_deletion_without_an_answer_is_held_back_like_a_refusal(self):
        gate = self.network()
        targets = self.list(gate)
        gate.silent.add("delete-nat-gateway")
        with self.assertRaisesRegex(GuardDenied, rf"NAT gateway {NAT}. AWS refused to delete it \(no answer in 30 seconds\)"):
            self.remove(gate)

        def finish(**refused):
            """The rest of an approved removal, with these commands or steps failing."""
            gate = self.network()
            gate.silent, gate.host = refused.get("silent", set()), "running"
            targets = [*self.list(gate), {"address": "recovery.aws_instance.host", "id": INSTANCE}]
            gate.terminate_interrupted_instance = Mock(side_effect=refused.get("terminate"))
            gate.runtime_with_fence_renew = Mock(side_effect=refused.get("terraform"))
            with self.assertRaises((GuardDenied, subprocess.TimeoutExpired)):
                self.finish(gate, targets)
            return gate, targets

        late = subprocess.TimeoutExpired("aws", 45)
        for case in ({"silent": {"delete-nat-gateway"}}, {"terminate": late}, {"terminate": subprocess.CalledProcessError(254, "aws")}, {"terraform": late}):
            with self.subTest(case):
                gate, targets = finish(**case)
                at = read(gate.private / "recovered-network.json")["refused"]["until"]
                with self.assertRaisesRegex(GuardDenied, "Nothing in this network has changed since"):
                    gate.check_refusal({}, gate.recovery, targets)
                self.assertAlmostEqual(at, time.time() + 600, delta=5)  # Shorter than for a refusal: AWS may answer again.
                gate.host = "shutting-down"
                gate.check_refusal({}, gate.recovery, targets)
        # The same if AWS does not answer the reads either.
        gate = self.network()
        self.list(gate)
        gate.silent.add("describe-nat-gateways")
        gate.note_refusal({}, {"delete_targets": targets}, gate.recovery, "AWS did not answer.", hold=600)
        with self.assertRaisesRegex(GuardDenied, "AWS did not answer. Try again in a few minutes"):
            gate.check_refusal({}, gate.recovery, targets)

    def test_a_refused_list_is_not_offered_again_until_the_network_changes(self):
        gate = self.network()
        targets = self.list(gate)
        gate.refused["delete-security-group"] = ("\naws: [ERROR]: An error occurred (DependencyViolation) when calling the DeleteSecurityGroup operation "
                                                 "(reached max retries: 0): resource sg-0123456789abcdef0 has a dependent object\n")
        with self.assertRaises(GuardDenied) as error:
            self.remove(gate)
        message = f"Still in AWS: security group {GROUP}. AWS refused to delete it (DependencyViolation: resource {GROUP} has a dependent object)."
        self.assertEqual(str(error.exception), message)
        self.assertLess(len(gate.sent), 20)
        gate.note_refusal({}, {"delete_targets": targets}, gate.recovery, message)
        again = self.list(gate)
        self.assertLess(len(again), len(targets))
        with self.assertRaisesRegex(GuardDenied, "has a dependent object.* Nothing in this network has changed since"):
            gate.check_refusal({}, gate.recovery, again)
        gate.check_refusal({}, gate.recovery, [*again, {"address": "new", "id": "new"}])
        with patch("fleet_gate.time.time", return_value=read(gate.private / "recovered-network.json")["refused"]["until"] + 1):
            gate.check_refusal({}, gate.recovery, again)
        gate.cloud["eni-0123456789abcdef0"] = {"VpcId": VPC}
        gate.check_refusal({}, gate.recovery, again)
        gate.note_refusal({}, {"delete_targets": targets}, gate.recovery, message)
        gate.cloud[ADDRESS] = gate.ours  # An address is not in the network, but it can be the cause.
        gate.check_refusal({}, gate.recovery, again)

    def test_a_refusal_never_repeats_a_role_or_account(self):
        self.assertEqual(aws_refusal("An error occurred (UnauthorizedOperation) when calling the DeleteSubnet operation: arn:aws:sts::1:x"),
                         " (UnauthorizedOperation)")
        self.assertEqual(aws_refusal("Could not connect to the endpoint URL"), "")

    def test_rules_between_approved_groups_go_first(self):
        other, foreign = "sg-1123456789abcdef0", "sg-2123456789abcdef0"
        gate = self.network(aws_security_group=2)
        rule = lambda name, group, used, egress=False: {
            "SecurityGroupRuleId": name, "GroupId": group, "IsEgress": egress, "ReferencedGroupInfo": {"GroupId": used}}
        gate.rules = [rule("sgr-1", GROUP, other, True), rule("sgr-2", other, GROUP), rule("sgr-3", GROUP, GROUP), rule("sgr-4", GROUP, foreign),
                      rule("sgr-5", other, GROUP), {"SecurityGroupRuleId": "sgr-6", "GroupId": GROUP, "IsEgress": True}]
        gate.release_security_groups({}, {"delete_targets": [{"id": GROUP}, {"id": other}]}, {"sgr-5"})
        self.assertEqual(gate.sent, [f"revoke-security-group-egress {GROUP}", f"revoke-security-group-ingress {other}"])
        self.assertEqual([rule["SecurityGroupRuleId"] for rule in gate.rules], ["sgr-3", "sgr-4", "sgr-5", "sgr-6"])

    def test_empty_is_impossible_while_a_recovered_address_exists(self):
        gate = self.network()
        self.list(gate)
        record = read(gate.private / "recovered-network.json")
        write(gate.private / "recovered-network.json", record | {"addresses": [*record["addresses"], "eipalloc-unresolved"]})
        gate.config["deployment"] |= {"region": "us-east-2", "endpoint": {"mode": "private", "hostname": "box.test"}, "vpc_cidr": "10.0.0.0/16"}
        gate.config["stack_arn"] = "stack"
        outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "Installation": "demo", "RuntimeHostname": "box.test",
                   "RuntimeVpcCidr": "10.0.0.0/16", "ControllerInstanceId": INSTANCE, "StateBucket": STATE["bucket"]}
        parameters = {"RuntimeHostname": "box.test", "RuntimeVpcCidr": "10.0.0.0/16", "RuntimeEndpointMode": "private"}
        stack = {"StackId": "stack", "StackStatus": "CREATE_COMPLETE",
                 "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in parameters.items()],
                 "Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in outputs.items()]}
        tracked = {"Controller": ["AWS::EC2::Instance", INSTANCE], "StateBucket": ["AWS::S3::Bucket", STATE["bucket"]],
                   "ManagementVpc": 1, "ManagementSubnet": 1}
        gate.scoped_command, gate.guarded_env = (lambda *_: ()), (lambda env: nullcontext(env))
        with (patch("fleet_gate.run", return_value=json.dumps({"Stacks": [stack]})), patch("fleet_gate.stack_resources"),
              patch("fleet_gate.resource_ids", return_value=tracked), patch("fleet_gate.backend_versions"), patch("fleet_gate.inspect_backend"),
              patch("fleet_gate.assert_inventory_empty") as inventory):
            gate.verify_teardown_inventory({"AWS_PROFILE": "teardown"}, {"instance_id": None})
        self.assertEqual(inventory.call_args.args[5], {("aws_eip", ADDRESS), ("aws_eip", "eipalloc-unresolved"), ("aws_internet_gateway", GATEWAY)})

    def test_a_removal_hands_the_guard_its_list_and_remembers_a_refusal(self):
        gate = self.network()
        targets = self.list(gate)
        gate.runtime_with_fence_renew = Mock()
        self.finish(gate, targets)
        self.assertEqual(gate.runtime_with_fence_renew.call_args.args[1], {
            "AWS_PROFILE": "teardown", "PPR_AWS_APPROVED_DELETES": [*(target["id"] for target in targets), "key-0123456789abcdef0"]})
        gate.delete_unsaved_network = Mock(side_effect=GuardDenied("recovery_identity", "AWS said no."))
        with self.assertRaisesRegex(GuardDenied, "AWS said no"):
            self.finish(gate, targets)
        self.assertEqual(read(gate.private / "recovered-network.json")["refused"]["message"], "AWS said no.")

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
        rows = [{"mode": "managed", "type": "aws_vpc", "instances": [{}]}] if tracked else []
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
        gate.verify_nothing_left.assert_called_once_with(for_removal=True)
        with tempfile.TemporaryDirectory() as scratch:
            approved = Path(scratch) / "receipt.json"
            approved.write_text('{"instance_id": "approved"}')
            self.assertEqual(gate.ordinary_receipt({}, "tfvars", approved), {"instance_id": "approved"})
            gate.runtime.assert_not_called()
            gate.managed_state.return_value = ({}, True)
            for receipt in (None, approved):
                self.assertEqual(gate.ordinary_receipt({}, "tfvars", receipt), {"instance_id": None})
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
        gate.verify_teardown_inventory = lambda *_, **options: checked.append((gate.config, options))
        gate.verify_relaunch({}, version=(None, 0), planning=True, bound=bound)
        self.assertEqual((checked, gate.config), ([(bound, {"for_removal": False})], chosen))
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
