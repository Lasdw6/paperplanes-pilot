"""Offline checks for the rendered v2 controller and its diagnostics."""
import ast
import base64
from contextlib import nullcontext
from fnmatch import fnmatchcase
from functools import partial
import gzip
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import io
import itertools
import json
import os
from pathlib import Path
from select import select
import signal
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import shutil
import subprocess
import sys
import tarfile
import tempfile
from threading import Barrier, Event, Thread, Timer, get_ident
import time
import unittest
from unittest.mock import Mock, call, patch
from urllib.parse import parse_qs
from urllib.error import HTTPError
from uuid import uuid4
from xml.etree import ElementTree

from fleet_diagnostics import Handler, candidate_for, checks, elastic_ip_inventory, network_checks, network_quota, network_request, state_backend, supported
from aws_guard import GuardDenied
from aws_transport import request_deadline
from cleanup_inventory import CONTROLLER_STACK_TAG, RemainingResources, assert_inventory_empty, inspect_backend, live_inventory
from delete_provisioner import (
    JOURNAL_SCHEMA_VERSION, cleanup, console_teardown, console_teardown_status, inventory_reads, journal_digest,
    main as delete_provisioner,
)
from fleet_gate import LIMIT, Gate, UncheckedKinds, deployment_for, digest, encoded, read as read_file, write
from fleet_host import Host
from managed_dns import assert_parent_delegation_removed, check_delegation, zone_report
from provisioner_artifact import PILOT_VERSION, pin_from, verify
from provisioner_summary import OHIO_ON_DEMAND, add_guided_prices
import provisioner_bootstrap
import provisioner_enrollment
import provisioner_terraform
from render_provisioner import ACCOUNT, AMI, BUCKET, NAME, REGION, REVISION, qualified_capacity, role_policies, template, with_public_readiness


PINS = {"runtime_amis": {"us-east-1": "ami-123456789abcdef01", "us-east-2": "ami-123456789abcdef02"},
        "deployment": {"instance_type": "c8i.4xlarge", "purchase": "on-demand"}}
UNLOCKED_STATE = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
EC2_INVENTORIES = {
    "DescribeVpcs": ("vpcSet", "Vpcs"),
    "DescribeInternetGateways": ("internetGatewaySet", "InternetGateways"),
    "DescribeAddresses": ("addressesSet", "Addresses"),
    "DescribeSubnets": ("subnetSet", "Subnets"),
    "DescribeNatGateways": ("natGatewaySet", "NatGateways"),
}


def ec2_inventory_response(params, inventory, next_token=None):
    operation, = params["Action"]
    collection, key = EC2_INVENTORIES[operation]
    root = ElementTree.Element(operation + "Response", xmlns="http://ec2.amazonaws.com/doc/2016-11-15/")

    def add_rows(parent, name, rows):
        group = ElementTree.SubElement(parent, name)
        for entry in rows:
            item = ElementTree.SubElement(group, "item")
            for name, value in entry.items():
                lists = {"Tags": "tagSet", "Attachments": "attachmentSet", "NatGatewayAddresses": "natGatewayAddressSet"}
                if name in lists:
                    add_rows(item, lists[name], value)
                else:
                    ElementTree.SubElement(item, name[0].lower() + name[1:]).text = value

    add_rows(root, collection, inventory.get(key, []))
    if next_token:
        ElementTree.SubElement(root, "nextToken").text = next_token
    return 200, {}, ElementTree.tostring(root)


def policy_fixture(deployment):
    assert deployment["state"]["use_lockfile"] and "dynamodb_table" not in deployment["state"]
    assert deployment["endpoint"]["certificate_mode"] == "acm-dns"
    policies = {key: {"Version": "2012-10-17", "Statement": []}
                for key in ("provisioner", "public_endpoint", "runtime_boundary", "backend")}
    policies["provisioner"]["Statement"] = [{
        "Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": [f"arn:aws:ec2:{REGION}::image/{AMI}"],
    }, {"Effect": "Allow", "Action": ["ec2:TerminateInstances", "ec2:ModifyInstanceAttribute"],
        "Resource": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/*",
        "Condition": {"StringEquals": {"aws:ResourceTag/PaperplanesDeployment": NAME}}}]
    state = f"arn:aws:s3:::{BUCKET}/{deployment['state']['key']}"
    policies["backend"]["Statement"] = [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": state},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": state + ".tflock"},
    ]
    return policies


class CleanupAws:
    account = "123456789012"
    region = "us-east-2"
    attempt = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
    arn = f"arn:aws:cloudformation:{region}:{account}:stack/ppr-onboard-{attempt}/{attempt}"
    name = "ppr-" + attempt.replace("-", "")[:16]
    bucket = "fixture-state"
    controller, host = "i-0123456789abcdef0", "i-0123456789abcdef1"
    vpc = "vpc-0123456789abcdef2"
    management_vpc = "vpc-0123456789abcdef3"
    management_subnet = "subnet-0123456789abcdef3"
    cidr = "10.40.0.0/16"
    cert = f"arn:aws:acm:{region}:{account}:certificate/01234567-89ab-4cde-8fab-0123456789ab"
    state_key = f"installations/{name}/terraform.tfstate"
    launch_key = f"installations/{name}/controller-launch.json"
    cert_key = f"installations/{name}/controller-certificate.json"
    extra_cert_key = f"installations/{name}/controller-extra-certificate.json"

    def __init__(self, mode="byo"):
        self.hostname = f"p-{'d' * 32}.run.paperplanes.sh" if mode == "managed" else "runtime.example"
        self.outputs = {"ControllerBootstrapRevision": "pilot-controller-v2", "StateBucket": self.bucket,
                        "Installation": self.name, "ControllerInstanceId": self.controller,
                        "RuntimeVpcCidr": self.cidr, "RuntimeHostname": self.hostname}
        self.parameters = {"RuntimeEndpointMode": mode, "RuntimeHostname": self.hostname, "SetupAttemptId": self.attempt,
                           "RuntimeVpcCidr": self.cidr}
        self.resources = {"Controller": ("AWS::EC2::Instance", self.controller),
                          "StateBucket": ("AWS::S3::Bucket", self.bucket),
                          "ManagementVpc": ("AWS::EC2::VPC", self.management_vpc),
                          "ManagementSubnet": ("AWS::EC2::Subnet", self.management_subnet),
                          "ControllerAuditLog": ("AWS::Logs::LogGroup", "/paperplanes/fixture/audit")}
        if mode == "managed":
            self.outputs["ManagedRuntimeZoneId"] = "ZFIXTURE"
            self.resources["ManagedRuntimeZone"] = ("AWS::Route53::HostedZone", "ZFIXTURE")
        elif mode == "byo":
            self.parameters["PublicZoneId"] = "ZFIXTURE"
        self.status = "CREATE_COMPLETE"
        self.snapshots = {self.state_key: {"1": ""}, self.launch_key: {"1": {"active": None}},
                          self.cert_key: {"1": {"arn": None}}, self.extra_cert_key: {"1": {"arn": None}}}
        self.marker = False
        self.old_markers = set()
        self.network = {}
        self.controller_details = {}
        self.controller_state = "running"
        self.controller_absent = False
        self.resource_status = {}
        self.resource_status_reason = {}
        self.template_outputs = {"ControllerBootstrapRevision": {"Value": "pilot-controller-v2"}}
        self.cert_summary = {}
        self.cert_details = {}
        self.unreadable = set()
        self.bucket_exists = True
        self.live = set()
        self.named = set()
        self.tagged = set()
        self.records = []
        self.events = []
        self.checked = set()
        self.outage = None
        self.single_attempt_errors = False
        self.clearance = True
        self.after = {}

    def record_runtime(self):
        self.snapshots[self.state_key] = {
            "1": {"version": 4, "resources": [
                {"mode": "managed", "type": "aws_vpc", "instances": [{"attributes": {"id": self.vpc}}]},
                {"mode": "data", "type": "aws_vpc", "instances": [{"attributes": {"id": "vpc-shared"}}]},
            ]},
            "2": {"version": 4, "resources": []},
        }
        self.snapshots[self.launch_key]["2"] = {"active": {"instance_id": self.host}}
        self.snapshots[self.cert_key].update({"2": {"arn": self.cert}, "3": {"arn": None}})

    def missing(self, code, operation):
        diagnostic = f"({code}) when calling the {operation} operation"
        if self.single_attempt_errors:
            diagnostic = f"\naws: [ERROR]: An error occurred {diagnostic} (reached max retries: 0)"
        return subprocess.CalledProcessError(254, ["aws"], stderr=f"{diagnostic}: fixture")

    def console_clearance(self, _origin, _key, attempt, name):
        self.events.append(("console", "teardown", attempt, name))
        if not self.clearance:
            raise ValueError("Console withheld DNS clearance")
        return self.hostname, 10

    def authoritative(self, hostname, _dig, deadline):
        self.events.append(("dns", "clearance", hostname, deadline))

    def __call__(self, _profile, _region, service, action, *args, cancel=None):
        self.events.append((service, action, *args))
        if action in self.unreadable:
            raise self.missing("AccessDenied", action)
        if action == "describe-stacks":
            return {"Stacks": [{"StackId": self.arn, "StackStatus": self.status, "EnableTerminationProtection": True,
                                "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in self.outputs.items()],
                                "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in self.parameters.items()]}]}
        if action == "get-template":
            return {"TemplateBody": json.dumps({"Outputs": self.template_outputs})}
        if action == "list-stack-resources":
            return {"StackResourceSummaries": [
                {"LogicalResourceId": key, "ResourceType": kind, "PhysicalResourceId": physical,
                 "ResourceStatus": self.resource_status.get(
                     key, "DELETE_SKIPPED" if key == "ControllerAuditLog" and self.status == "DELETE_COMPLETE" else self.status),
                 "ResourceStatusReason": self.resource_status_reason.get(key, "")}
                for key, (kind, physical) in self.resources.items()]}
        if action == "list-object-versions":
            if not self.bucket_exists:
                raise self.missing("NoSuchBucket", "ListObjectVersions")
            return {"Versions": [
                {"Key": key, "VersionId": version, "IsLatest": version == max(rows) and not (self.marker and key == self.state_key)}
                for key, rows in self.snapshots.items() for version in rows],
                "DeleteMarkers": [{"Key": key, "VersionId": "old-marker", "IsLatest": False} for key in self.old_markers]
                + ([{"Key": self.state_key, "VersionId": "marker", "IsLatest": True}] if self.marker else [])}
        if action == "get-object":
            key, version = args[args.index("--key") + 1], args[args.index("--version-id") + 1]
            value = self.snapshots[key][version]
            Path(args[-1]).write_text(json.dumps(value) if isinstance(value, dict) else value)
            return {}
        if action == "delete-object":
            self.marker = "--version-id" not in args
            if action in self.after:
                self.after[action]()
            if self.marker:
                return {"DeleteMarker": True, "VersionId": "marker"}
            return {}
        if action == "delete-objects":
            if action in self.after:
                self.after[action]()
            for item in json.loads(args[-1])["Objects"]:
                if item["VersionId"] == "old-marker":
                    self.old_markers.discard(item["Key"])
                else:
                    self.snapshots[item["Key"]].pop(item["VersionId"], None)
            return {}
        if action == "describe-instances":
            if args[0] == "--instance-ids":
                if args[1] == self.controller and self.controller_absent:
                    raise self.missing("InvalidInstanceID.NotFound", "DescribeInstances")
                instance_ids = [args[1]]
                self.checked.add(args[1])
                rows = []
            elif args[1].startswith("Name=tag:Name,"):
                instance_ids = [self.host] if self.host in self.named else []
                rows = []
            else:
                instance_ids = [self.controller] if self.resource_status.get("Controller", self.status) != "DELETE_COMPLETE" and (
                    self.management_vpc in args[1] or self.management_subnet in args[1]) else []
                rows = self.network.get((action, args[1]), [])
            return {"Reservations": [{"Instances": rows + [
                {"InstanceId": instance, "State": {"Name": self.controller_state
                    if instance == self.controller and self.status != "DELETE_COMPLETE"
                    else "running" if instance in self.live else "terminated"}}
                | (self.controller_details if instance == self.controller else {})
                for instance in instance_ids]}]}
        ec2_collections = {"describe-vpcs": ("Vpcs", "VpcId"), "describe-subnets": ("Subnets", "SubnetId"),
                           "describe-security-groups": ("SecurityGroups", "GroupId"),
                           "describe-security-group-rules": ("SecurityGroupRules", "SecurityGroupRuleId"),
                           "describe-network-interfaces": ("NetworkInterfaces", "NetworkInterfaceId"),
                           "describe-volumes": ("Volumes", "VolumeId"), "describe-addresses": ("Addresses", "AllocationId"),
                           "describe-nat-gateways": ("NatGateways", "NatGatewayId")}
        if action in ec2_collections:
            collection, field = ec2_collections[action]
            rows = list(self.network.get((action, args[1]), []))
            if action == "describe-vpcs" and args[1] == f"Name=vpc-id,Values={self.vpc}":
                self.checked.add(self.vpc)
                if self.vpc in self.live:
                    rows.append({field: self.vpc})
            subnet_present = self.resource_status.get("ManagementSubnet", self.status) != "DELETE_COMPLETE"
            if action == "describe-subnets" and self.management_vpc in args[1] and subnet_present:
                rows.append({field: self.management_subnet})
            if action == "describe-subnets" and args[1].startswith("Name=subnet-id,") and self.management_subnet in args[1] and (
                    subnet_present):
                rows.append({field: self.management_subnet})
            return {collection: rows}
        if action == "describe-vpc-endpoints":
            self.checked.add(args[1])
            if args[1] not in self.live:
                raise self.missing("InvalidVpcEndpointId.NotFound", "DescribeVpcEndpoints")
            return {"VpcEndpoints": [{"VpcEndpointId": args[1], "State": "available"}]}
        if action == "describe-certificate":
            self.checked.add(args[1])
            if args[1] not in self.live:
                raise self.missing("ResourceNotFoundException", "DescribeCertificate")
            return {"Certificate": {"CertificateArn": args[1], "DomainName": self.hostname,
                                    "SubjectAlternativeNames": []} | self.cert_details}
        if action == "list-certificates":
            return {"CertificateSummaryList": [{"CertificateArn": self.cert, "DomainName": self.hostname,
                                                 "SubjectAlternativeNameSummaries": []} | self.cert_summary]
                    if self.cert in self.live else []}
        if action in {"get-role", "get-instance-profile"}:
            operation, field, kind = ("GetRole", "Role", "role") if action == "get-role" else (
                "GetInstanceProfile", "InstanceProfile", "instance-profile")
            if kind in self.live:
                return {field: {"Arn": f"arn:aws:iam::{self.account}:{kind}/{args[1]}"}}
            raise self.missing("AccessDenied" if self.outage == kind else "NoSuchEntity", operation)
        if action == "list-resource-record-sets":
            if self.outage in {"route53", "zone-missing"}:
                raise self.missing("AccessDenied" if self.outage == "route53" else "NoSuchHostedZone", "ListResourceRecordSets")
            return {"ResourceRecordSets": self.records}
        if action == "get-hosted-zone":
            raise self.missing("NoSuchHostedZone", "GetHostedZone")
        if action == "stop-instances":
            self.controller_state = "stopped"
        if action == "delete-stack":
            self.status = "DELETE_COMPLETE"
        if action in self.after:
            self.after[action]()
        return {"get-caller-identity": {"Account": self.account}, "get-resources": {
                    "ResourceTagMappingList": [{"ResourceARN": arn} for arn in sorted(self.tagged)]},
                "stop-instances": {}, "wait": {}, "update-termination-protection": {}, "delete-stack": {}}[action]

    def actions(self):
        return [event[1] for event in self.events]


def guided_installation():
    """The settings and host trust of one guided setup, without its size."""
    config = {key: "fixture" for key in (
        "aws_account", "console_account", "attempt", "state_bucket", "runtime_boundary", "zone_id",
        "stack_arn", "host_document", "ami_owners", "audit_log",
    )}
    config.update(region="us-east-2", name="fixture-host", virtualization="nested",
                  vpc_cidr="10.50.0.0/16", zones="us-east-2a,us-east-2b", hostname="sandbox.example",
                  endpoint_mode="byo", applies_per_hour="2", mutations_per_minute="10",
                  origin="https://console.example")
    config.update({phase + "_role": "role/fixture" for phase in ("plan", "bootstrap", "apply", "teardown", "host")})
    config["approval_passkey"] = base64.b64encode(json.dumps({
        "format": "paperplanes.passkey-registration.v1", "credential_id": "fixture",
        "public_key_cose": "fixture", "rp_id": "fixture", "origin": "https://console.example",
    }).encode()).decode()
    trust = {"account_id": config["console_account"], "host_id": config["name"],
             "data_origin": "https://sandbox.example", "placement": {"region": config["region"], "zone": "us-east-2a"},
             "profiles": [{"profile_revision": "sha256-" + "b" * 64}]}
    return config, trust


# The runtime's own file is not in this repository. This keeps the parts that the render step calls.
REMOVAL_CHECK_FIXTURE = """import json
NON_OBJECT_RESOURCES = {"aws_route53_record", "aws_sns_topic", "terraform_data"}
aws = current_backend = certificate_exists = deployed_state = None

def verify_empty(args, before):
    unknown = set(before["ids"]) - {"aws_vpc", "aws_ebs_volume"}
    if unknown:
        raise ValueError(f"No exact inventory check for resource kinds: {', '.join(sorted(unknown))}.")
    print(json.dumps({"empty": True}))
"""


class ProvisionerTests(unittest.TestCase):
    def rendered_release(self, root, deployment_fields, terraform=""):
        """Render a bundle from a small runtime repository and return its release settings."""
        import render_provisioner

        runtime = root / "runtime"
        files = {
            "deploy/terraform/aws/deployment-v1.schema.json": json.dumps({"properties": {"deployment": {
                "properties": {"guest_egress": {"enum": ["deny"]}} | deployment_fields}}}),
            "deploy/terraform/aws/provisioning_policy.py": "policies = {}\n",
            "deploy/terraform/aws/compute.tf": '      ], var.deployment.purchase == "spot" ? [\n' + terraform,
            "deploy/terraform/aws/deployment.py": REMOVAL_CHECK_FIXTURE,
            "deploy/terraform/aws/host/enroll.sh": "    location /data/v1/ {\n",
            "deploy/terraform/aws/host/sandbox-internet.sh": "",
            "profiles/agent.json": json.dumps({"id": "agent", "start": {"mode": "warm", "pool_size": 16}}),
        }
        for name, content in files.items():
            (runtime / name).parent.mkdir(parents=True, exist_ok=True)
            (runtime / name).write_text(content, newline="\n")
        git = ["git", "-C", str(runtime), "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]
        for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "runtime"]):
            subprocess.run(git + command, check=True)
        commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        archive = b"pilot archive"
        pins = PINS | {
            "profile_ref": "agent@1", "pilot_artifact": {"version": f"v{PILOT_VERSION}", "bytes": len(archive), "sha256": digest(archive)},
            "starter_profile": {"profile_id": "agent", "resources": {
                "slots": 1, "cpu_millis": 1000, "memory_bytes": 1024 ** 3, "disk_bytes": 4 * 1024 ** 3}},
            "deployment": PINS["deployment"] | {
                "runtime": {"tag": "v0.1.0-alpha.28", "commit": commit, "checksums_sha256": "c" * 64},
                "pilot": {"tag": f"v{PILOT_VERSION}", "archive_sha256": digest(archive)}, "sandbox_volume_gib": 128, "host_count": 1,
                "build_digest": "sha256:" + "a" * 64, "profile_revision": "sha256:" + "b" * 64}}
        (root / "pins.json").write_text(json.dumps(pins))
        (root / "plugin.rpm").write_bytes(b"plugin")
        arguments = ["render_provisioner.py", "--runtime-tree", str(runtime), "--runtime-commit", commit,
                     "--release-pins", str(root / "pins.json"), "--release-signing-key", "unused",
                     "--session-plugin-rpm", str(root / "plugin.rpm"), "--bundle-url", "https://example.com/bundle",
                     "--output-dir", str(root / "output")]
        # Only downloads, the capacity receipts and the CloudFormation part are replaced.
        with patch.object(sys, "argv", arguments), patch.multiple(
            render_provisioner, download=Mock(return_value=archive), vendor_python=Mock(return_value={}),
            release_signing_keys=Mock(return_value=["key"]), qualified_capacity=Mock(return_value={}),
            role_policies=Mock(return_value={}), transport_operations=Mock(return_value={}), template=Mock(return_value={}),
            require_role_actions=Mock(),
        ):
            render_provisioner.main()
        with tarfile.open(root / "output" / (REVISION + ".tar.gz")) as bundle:
            return json.load(bundle.extractfile("release.json"))

    def test_a_new_server_always_gets_disk_limits(self):
        config, trust = guided_installation()
        config.update(instance_type="c8i.2xlarge")
        raw_trust = json.dumps(trust | {"max_sandboxes": 7}).encode()
        config.update(host_trust=base64.b64encode(raw_trust).decode(), host_trust_sha256=digest(raw_trust))
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            release = self.rendered_release(root, {"sandbox_disk_limits": {"type": "boolean"}})
            # Runtimes before the sleep switch refuse unknown settings.
            self.assertNotIn("sleep_enabled", release["deployment"])
            with patch.object(provisioner_bootstrap, "CONF", root), \
                    patch.object(provisioner_bootstrap, "run", return_value=b"fixture-public-key"), \
                    patch.object(provisioner_bootstrap.os, "fchown", create=True), \
                    patch.object(provisioner_bootstrap.os, "chown", create=True):
                document, _, manifest = provisioner_bootstrap.configure_installation(config, root, release, root)
            self.assertIs(json.loads(manifest.read_text())["deployment"]["sandbox_disk_limits"], True)
            self.assertIs(document["deployment"]["sandbox_disk_limits"], True)

    def test_a_new_server_allows_sleep_once_the_runtime_module_can(self):
        config, trust = guided_installation()
        config.update(instance_type="c8i.2xlarge")
        raw_trust = json.dumps(trust | {"max_sandboxes": 7}).encode()
        config.update(host_trust=base64.b64encode(raw_trust).decode(), host_trust_sha256=digest(raw_trust))
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            release = self.rendered_release(root, {name: {"type": "boolean"} for name in ("sandbox_disk_limits", "sleep_enabled")})
            with patch.object(provisioner_bootstrap, "CONF", root), \
                    patch.object(provisioner_bootstrap, "run", return_value=b"fixture-public-key"), \
                    patch.object(provisioner_bootstrap.os, "fchown", create=True), \
                    patch.object(provisioner_bootstrap.os, "chown", create=True):
                document, _, manifest = provisioner_bootstrap.configure_installation(config, root, release, root)
            self.assertIs(json.loads(manifest.read_text())["deployment"]["sleep_enabled"], True)
            self.assertIs(document["deployment"]["sleep_enabled"], True)
            # Sleep does not change how many sandboxes a size may run.
            self.assertEqual(document["deployment"]["max_sandboxes"], 7)

    def test_rendering_refuses_a_runtime_module_without_disk_limits(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch, patch.object(sys, "stderr", errors), self.assertRaises(SystemExit) as stopped:
            self.rendered_release(Path(scratch), {})
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("the runtime module has no sandbox_disk_limits setting; pin runtime alpha.28 or later", errors.getvalue())

    def test_rendering_refuses_a_resource_that_the_removal_check_does_not_know(self):
        known = ('resource "aws_vpc" "host" {\n}\nresource "aws_route53_record" "host" {\n}\n'
                 'resource "terraform_data" "boot" {\n}\n')
        with tempfile.TemporaryDirectory() as scratch:
            self.rendered_release(Path(scratch), {"sandbox_disk_limits": {"type": "boolean"}}, known)
        for kind, reason in (
            ("aws_vpc_endpoint", "No exact inventory check for resource kinds: aws_vpc_endpoint."),
            # The runtime knows this kind, but the manager could not read a saved state with it.
            ("aws_sns_topic", "Cannot verify recorded runtime resource type aws_sns_topic."),
            ("aws_s3_bucket", "Cannot verify recorded runtime resource type aws_s3_bucket."),
        ):
            errors = io.StringIO()
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as scratch, patch.object(sys, "stderr", errors), \
                    self.assertRaises(SystemExit) as stopped:
                self.rendered_release(Path(scratch), {"sandbox_disk_limits": {"type": "boolean"}},
                                      known + (f'  resource {kind} "other" {{\n  }}\n' if kind == "aws_s3_bucket" else
                                               f'resource "{kind}" "other" {{\n}}\n'))
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn("a removal of this package could not finish: " + reason, errors.getvalue())

    def module_tar(self, files):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as module:
            for name, text in files.items():
                entry = tarfile.TarInfo("deploy/terraform/aws/" + name)
                entry.size = len(text.encode())
                module.addfile(entry, io.BytesIO(text.encode()))
        return output.getvalue()

    def test_every_role_has_the_actions_for_what_the_module_creates(self):
        from render_provisioner import require_role_actions

        listed = {"aws_vpc": ["ec2:CreateVpc", "ec2:DescribeVpcs", "ec2:DeleteVpc"],
                  "aws_network_interface": ["ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface"]}
        declared = 'resource "aws_vpc" "host" {\n}\nresource "aws_network_interface" "extra" {\n}\n'
        files = {"main.tf": declared, "tests/required-actions.json": json.dumps({"resource_actions": listed})}
        pins = {"deployment": {"purchase": "on-demand"}}
        main = {"apply": ["ec2:CreateVpc", "ec2:DescribeVpcs"], "teardown": ["ec2:DescribeVpcs", "ec2:DeleteVpc"]}
        both = {"apply": [*main["apply"], "ec2:CreateNetworkInterface"], "teardown": [*main["teardown"], "ec2:DeleteNetworkInterface"]}
        # The interface belongs to the extra server only.
        require_role_actions(self.module_tar(files), main, pins)
        require_role_actions(self.module_tar(files), both, pins | {"extra_server": True})
        for operations, options, missing in (
            (main, {"extra_server": True}, "apply ec2:CreateNetworkInterface, teardown ec2:DeleteNetworkInterface"),
            (main | {"teardown": ["ec2:DeleteVpc"]}, {}, "teardown ec2:DescribeVpcs"),
            # A right to delete in the wrong role does not help a removal.
            ({"apply": [*main["apply"], "ec2:DeleteVpc"], "teardown": ["ec2:DescribeVpcs"]}, {}, "teardown ec2:DeleteVpc"),
        ):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, f"lacks AWS actions: {missing}$"):
                require_role_actions(self.module_tar(files), operations, pins | options)
        for extra, reason in (({"new.tf": "resource aws_s3_bucket new {}"}, "does not list the AWS actions for aws_s3_bucket"),
                              ({"child/new.tf.json": "{}"}, r"\.tf\.json file")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                require_role_actions(self.module_tar(files | extra), main, pins)

    def test_only_the_removal_role_deletes_what_an_extra_server_needed(self):
        from render_provisioner import transport_operations

        deletes = {"ec2:DeleteNetworkInterface", "elasticloadbalancing:RemoveListenerCertificates"}

        def policies(deployment):
            rendered = policy_fixture(deployment)
            rendered["public_endpoint"]["Statement"].append(
                {"Effect": "Allow", "Action": sorted(deletes), "Resource": "fixture"})
            return rendered

        operations = transport_operations(role_policies(policies, PINS | {"extra_server": True}))
        self.assertEqual({role for role, actions in operations.items() if deletes & set(actions)}, {"teardown"})
        self.assertLessEqual(deletes, set(operations["teardown"]))

    def test_a_saved_state_names_listener_certificates_and_skips_what_only_terraform_keeps(self):
        from cleanup_inventory import resource_exists, state_identities

        listener, certificate = "arn:aws:elasticloadbalancing:listener", "arn:aws:acm:certificate"
        rows = [{"mode": "managed", "type": kind, "instances": [{"attributes": attributes}]} for kind, attributes in (
            ("terraform_data", {"id": "note"}), ("aws_acm_certificate_validation", {"id": "wait"}),
            ("aws_lb_listener_certificate", {"id": "both", "listener_arn": listener, "certificate_arn": certificate}))]
        saved = ("aws_lb_listener_certificate", listener, certificate)
        self.assertEqual(list(state_identities({"version": 4, "resources": rows})), [saved])
        gone = subprocess.CalledProcessError(254, "aws", stderr="An error occurred (ListenerNotFound) when calling the "
                                             "DescribeListenerCertificates operation: gone")
        for answer, exists in (({"Certificates": [{"CertificateArn": "other"}, {"CertificateArn": certificate}]}, True),
                               ({"Certificates": [{"CertificateArn": "other"}]}, False), (gone, False)):
            call = Mock(side_effect=[answer])
            self.assertIs(resource_exists(call, *saved), exists)
            call.assert_called_once_with("elbv2", "describe-listener-certificates", "--listener-arn", listener)
        denied = subprocess.CalledProcessError(254, "aws", stderr="An error occurred (AccessDenied) when calling the "
                                               "DescribeListenerCertificates operation: no")
        with self.assertRaises(subprocess.CalledProcessError):
            resource_exists(Mock(side_effect=denied), *saved)

    def test_the_private_test_endpoint_fits_both_forms_of_the_first_boot_command(self):
        from render_provisioner import with_private_test_endpoint

        start = '["/usr/local/sbin/paperplanes-bootstrap"]'
        files = {
            "endpoint.tf": "count = !local.public && var.deployment.endpoint.private_zone_id == null ? 1 : 0\ncount   = local.public ? 0 : 1",
            "outputs.tf": "aws_route53_record.private[0].zone_id", "network.tf": "{ PaperplanesDeployment = local.name }",
            "deployment.py": 'for zone in aws(region, "route53", "list-hosted-zones")["HostedZones"]}',
        }
        for form in ("runcmd = [{}]", "runcmd = concat(\n      server.extra ? [[\"extra\"]] : [],\n      [{}],\n    )"):
            source = self.module_tar(files | {"compute.tf": form.format(start)})
            with tarfile.open(fileobj=io.BytesIO(with_private_test_endpoint(source, "ppr-accept-0d0d0d0d"))) as module:
                changed = module.extractfile("deploy/terraform/aws/compute.tf").read().decode()
            self.assertEqual(changed, form.format('["sh", "-c", "echo 127.0.0.1 ${local.hostname} >> /etc/hosts"], ' + start))

    def test_guided_limits_follow_the_reviewed_trust_for_both_instance_sizes(self):
        config, trust = guided_installation()
        pins = PINS | {"profile_ref": "agent@1", "starter_profile": None,
                       "module_commit": "a" * 40, "aws_transport": {}}
        pins["deployment"] = pins["deployment"] | {
            "max_sandboxes": 3, "sandbox_volume_gib": 128, "host_count": 1,
            "build_digest": "sha256:" + "a" * 64, "profile_revision": "sha256:" + "b" * 64,
        }
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for instance, slots in (("c8i.2xlarge", 7), ("c8i.4xlarge", 16), ("c7i.metal-24xl", 96)):
                with self.subTest(instance=instance), patch.object(provisioner_bootstrap, "CONF", root), \
                        patch.object(provisioner_bootstrap, "run", return_value=b"fixture-public-key"), \
                        patch.object(provisioner_bootstrap.os, "fchown"), \
                        patch.object(provisioner_bootstrap.os, "chown"):
                    raw_trust = json.dumps(trust | {"max_sandboxes": slots}).encode()
                    scaled = instance.endswith("24xl")
                    kind = "metal" if scaled else "nested"
                    storage = {"sandbox_volume_gib": 801, "sandbox_volume_iops": 9600, "sandbox_volume_throughput": 800}
                    release = pins | {"hardware_capacity": {instance: storage | {"max_sandboxes": slots}}} if scaled else pins
                    config.update(instance_type=instance, host_trust=base64.b64encode(raw_trust).decode(),
                                  host_trust_sha256=digest(raw_trust), virtualization=kind)
                    document, host_config, manifest = provisioner_bootstrap.configure_installation(config, root, release, root)
                    local = json.loads(manifest.read_text())["deployment"]
                    self.assertEqual((local["instance_type"], local["max_sandboxes"]), (instance, slots))
                    if scaled:
                        self.assertTrue(local["pin_agent_capacity"])
                        self.assertEqual({key: local[key] for key in storage}, storage)
                        changed = json.dumps(trust | {"max_sandboxes": 95}).encode()
                        with self.assertRaisesRegex(ValueError, "immutable hardware capacity"):
                            provisioner_bootstrap.configure_installation(config | {
                                "host_trust": base64.b64encode(changed).decode(), "host_trust_sha256": digest(changed),
                            }, root, release, root)
                    if slots == 7:
                        library = root / "cleanup-library"
                        library.mkdir()
                        binary = root / "paperplanes-backup-cleanup"
                        reviewed = b"reviewed cleanup binary fixture"
                        cleanup_config = config | {"aws_account": "123456789012", "sandbox_backups": "on",
                                                   "sandbox_backup_bucket": "backup-fixture",
                                                   "backup_cleanup_role": "arn:aws:iam::123456789012:role/backup-cleanup"}
                        cleanup_release = release | {"sandbox_backups": True, "backup_cleanup_binary_sha256": digest(reviewed)}
                        with patch.object(provisioner_bootstrap, "LIB", library):
                            binary.write_bytes(b"different binary")
                            with self.assertRaisesRegex(ValueError, "differs from its release pin"):
                                provisioner_bootstrap.configure_installation(cleanup_config, root, cleanup_release, root)
                            self.assertFalse((root / "backup-cleanup-enabled").exists())
                            self.assertFalse((library / binary.name).exists())
                            binary.write_bytes(reviewed)
                            cleanup_document, _, _ = provisioner_bootstrap.configure_installation(cleanup_config, root, cleanup_release, root)
                        self.assertEqual((library / binary.name).read_bytes(), reviewed)
                        self.assertTrue((root / "backup-cleanup-enabled").is_file())
                        self.assertEqual(cleanup_document["backup_cleanup"]["bucket"], "backup-fixture")
                        self.assertNotIn("sleep", cleanup_document["backup_cleanup"])
                        sleep_release = cleanup_release | {"sandbox_sleep_storage": "off"}
                        for backups, sleep in itertools.product(("on", "off"), ("on", "off")):
                            with self.subTest(backups=backups, sleep=sleep), \
                                    patch.object(provisioner_bootstrap, "LIB", library):
                                chosen = cleanup_config | {"sandbox_backups": backups, "sandbox_sleep_storage": sleep}
                                configured, _, _ = provisioner_bootstrap.configure_installation(chosen, root, sleep_release, root)
                                storage = configured["sandbox_backup"]
                                self.assertEqual((storage.get("backups", True), storage.get("sleep", "off")), (backups == "on", sleep))
                                self.assertEqual(configured["backup_cleanup"]["sleep"], sleep)
                                with self.assertRaisesRegex(ValueError, "need the cleanup role"):
                                    provisioner_bootstrap.configure_installation(chosen | {"backup_cleanup_role": ""}, root, sleep_release, root)
                                if sleep == "on":
                                    with self.assertRaisesRegex(ValueError, "does not support sleeping sandboxes"):
                                        provisioner_bootstrap.configure_installation(chosen, root, cleanup_release, root)

                    revision = {
                        "aws": {"aws_account_id": local["account_id"], "stack_arn": config["stack_arn"]},
                        "host": {"region": local["region"], "instance": instance, "market": "on-demand",
                                 "type": "bare-metal" if scaled else "nested", "count": 1, "zones": local["availability_zones"]},
                        "network": {"mode": "new-vpc", "egress": "nat", "vpcCidr": local["vpc_cidr"]},
                        "endpoint": {"mode": "public", "clientReachable": True, "domain": config["hostname"]},
                        "blockers": [], "awsChecksConfirmed": True,
                        "mappings": [{"imageDigest": local["build_digest"], "profile": "agent@1", "peak": slots}],
                    }
                    self.assertEqual(deployment_for(revision, document)["deployment"], local)
                    host = Host.__new__(Host)
                    host.config, host.gate, host.deployment, host.region = host_config, document, local, local["region"]
                    with patch("fleet_host.protected", return_value=Path(host_config["trust_file"]).read_text()), \
                            patch("fleet_host.run"):
                        self.assertEqual(json.loads(host.trust()[0])["max_sandboxes"], slots)
                    self.assertIn(f"max_concurrent_sandboxes = {slots}\n", host.pilot_config("fixture", "wss://console.example/pilot", ""))
                    revision["mappings"][0]["peak"] += 1
                    with self.assertRaises(ValueError):
                        deployment_for(revision, document)


    def test_cleanup_cli_rejects_scoped_tokens_in_arguments(self):
        args = ["--profile", "customer", "--stack-arn", "fixture"]
        with (patch("delete_provisioner.shutil.which", return_value=None) as which,
              patch("delete_provisioner.cleanup") as cleanup_mock, patch("sys.stderr", new=io.StringIO()) as stderr):
            with self.assertRaises(SystemExit):
                delete_provisioner([*args, "--access-key", "ppr_cleanup_fixture"])
            self.assertNotIn("ppr_cleanup_fixture", stderr.getvalue())
            cleanup_mock.assert_not_called()
            delete_provisioner(args)
            cleanup_mock.assert_called_once()
            which.assert_not_called()

    def test_cleanup_requires_dig_only_for_managed_dns_and_before_changes(self):
        with tempfile.TemporaryDirectory() as scratch:
            fixture = CleanupAws("managed")
            report = Path(scratch) / "managed.json"
            with self.assertRaisesRegex(ValueError, "Install dig"):
                self.run_cleanup(fixture, report, dig=None)
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertNotIn("delete-stack", fixture.actions())
            self.assertFalse(report.exists())
            self.run_cleanup(CleanupAws("private"), Path(scratch) / "private.json", dig=None)

    def test_cleanup_console_status_uses_a_bearer_without_echoing_a_failed_response(self):
        origin, token = "https://console.example.test", "ppr_cleanup_fixture"
        url = origin + "/api/setup/self-hosted/aws/managed-dns/teardown?attempt_id=fixture&installation=installation"
        with patch("delete_provisioner.build_opener") as build:
            fetch = build.return_value.open
            fetch.return_value.__enter__.return_value.read.return_value = b'{"attempt_id":"fixture","installation":"installation"}'
            self.assertEqual(console_teardown_status(origin, token, "fixture", "installation")["attempt_id"], "fixture")
            request, = fetch.call_args.args
            self.assertEqual(request.full_url, url)
            self.assertEqual(request.get_header("Authorization"), "Bearer " + token)
            redirects, https = build.call_args.args
            self.assertIsNone(redirects.redirect_request(request, None, 302, "", {}, "https://other.example.test"))
            self.assertTrue(https._context.check_hostname)
            fetch.side_effect = HTTPError(url, 401, token, {}, io.BytesIO(token.encode()))
            with self.assertRaisesRegex(ValueError, r"HTTP 401.*fresh AWS cleanup command in Servers.*same output path") as result:
                console_teardown_status(origin, token, "fixture", "installation")
            self.assertNotIn(token, str(result.exception))
            with self.assertRaisesRegex(ValueError, "HTTPS origin"):
                console_teardown_status("http://console.example.test", token, "fixture", "installation")

    def test_cleanup_proxy_tunnels_https_without_seeing_bearer_and_honors_no_proxy(self):
        connects = []

        class Proxy(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                connects.append((self.path, self.headers.get("Authorization")))
                self.send_error(403)

            def log_message(self, *_args):
                pass

        origin = "https://console.example.test"
        with HTTPServer(("127.0.0.1", 0), Proxy) as server:
            worker = Thread(target=lambda: server.serve_forever(poll_interval=0.05), daemon=True)
            worker.start()
            try:
                env = {"HTTPS_PROXY": f"http://127.0.0.1:{server.server_port}"}
                with (patch.dict(os.environ, env, clear=True),
                      patch("delete_provisioner.CONSOLE_RETRY_SECONDS", 2),
                      self.assertRaisesRegex(ValueError, "could not be reached")):
                    console_teardown_status(origin, "fixture", "attempt", "installation")
                self.assertEqual(connects, [("console.example.test:443", None)])
                with (patch.dict(os.environ, {**env, "NO_PROXY": "console.example.test"}, clear=True),
                      patch("socket.create_connection", side_effect=OSError) as connect,
                      patch("delete_provisioner.CONSOLE_RETRY_SECONDS", 2),
                      self.assertRaisesRegex(ValueError, "could not be reached")):
                    console_teardown_status(origin, "fixture", "attempt", "installation")
                self.assertEqual(connect.call_args.args[0], ("console.example.test", 443))
            finally:
                server.shutdown()
                worker.join()

    def test_cleanup_status_retries_transport_and_busy_responses_but_not_definite_failures(self):
        origin = "https://console.example.test"
        with (patch("delete_provisioner.build_opener") as build,
              patch("delete_provisioner.time.sleep") as pause,
              patch("sys.stderr", new=io.StringIO()) as stderr):
            fetch = build.return_value.open
            response = Mock()
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=False)
            response.read.return_value = (
                b'{"attempt_id":"fixture","installation":"installation","ready":false,'
                b'"parent_delegation_clear_deadline":"2000-01-01T00:00:00Z"}'
            )
            fetch.side_effect = [
                TimeoutError(),
                HTTPError(origin, 429, "", {"Retry-After": "7"}, None),
                HTTPError(origin, 500, "", {}, None),
                HTTPError(origin, 502, "", {}, None),
                HTTPError(origin, 503, "", {"Retry-After": "3600"}, None),
                HTTPError(origin, 504, "", {}, None),
                response,
            ]
            with self.assertRaisesRegex(ValueError, "has not confirmed parent delegation clearance"):
                console_teardown(origin, "fixture", "fixture", "installation")
            self.assertEqual(fetch.call_count, 7)
            self.assertEqual([args.args[0] for args in pause.call_args_list], [2, 7, 8, 10, 60, 10])
            self.assertIn("Retrying", stderr.getvalue())
            for status in (401, 403, 404):
                fetch.reset_mock()
                pause.reset_mock()
                fetch.side_effect = HTTPError(origin, status, "", {}, None)
                with self.assertRaisesRegex(ValueError, str(status)):
                    console_teardown_status(origin, "fixture", "fixture", "installation")
                fetch.assert_called_once()
                pause.assert_not_called()

    def test_cleanup_recovers_from_refused_silent_and_rejected_connect_outages(self):
        scale = 1 if os.environ.get("PPR_TEST_CONSOLE_REALTIME") else 0.08
        outage = 25 * scale
        token = "fixture-console-bearer"
        payload = b'{"attempt_id":"attempt","installation":"installation","ready":true}'
        with tempfile.TemporaryDirectory() as scratch:
            cert, key = Path(scratch) / "cert.pem", Path(scratch) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=console.example.test", "-addext",
                            "subjectAltName=DNS:console.example.test,IP:127.0.0.1",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            for mode in ("connection refused", "silent CONNECT", "CONNECT 502 and 503"):
                with self.subTest(mode=mode):
                    self.check_console_outage(mode, outage, scale, tls, cert, token, payload)

    def check_console_outage(self, mode, outage, scale, tls, cert, token, payload):
        outside_tls, origin_auth = [], []
        release = Event()

        class Console(BaseHTTPRequestHandler):
            def do_GET(self):
                origin_auth.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        class Proxy(BaseRequestHandler):
            def handle(self):
                plaintext = bytearray()
                outside_tls.append(plaintext)
                self.request.settimeout(2)
                try:
                    while b"\r\n\r\n" not in plaintext:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        plaintext.extend(chunk)
                    if not plaintext.startswith(b"CONNECT "):
                        self.request.shutdown(socket.SHUT_WR)
                        while chunk := self.request.recv(4096):
                            plaintext.extend(chunk)
                        return
                    if time.monotonic() < restored_at:
                        if mode == "silent CONNECT":
                            release.wait(125 * scale)
                        else:
                            code = b"502" if len(outside_tls) % 2 else b"503"
                            self.request.sendall(b"HTTP/1.1 " + code + b" Unavailable\r\n\r\n")
                        return
                    with socket.create_connection(console.server_address, timeout=2) as upstream:
                        self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        # CONNECT opens a TCP tunnel. A client can still send
                        # plaintext through it instead of starting TLS.
                        prefix = bytearray()
                        while len(prefix) < 3:
                            chunk = self.request.recv(4096)
                            if not chunk:
                                plaintext.extend(prefix)
                                return
                            prefix.extend(chunk)
                        client_tls = prefix[:2] == b"\x16\x03"
                        if not client_tls:
                            plaintext.extend(prefix)
                        upstream.sendall(prefix)
                        peers = {self.request: upstream, upstream: self.request}
                        while not release.is_set():
                            readable, _, _ = select(peers, [], [], 0.1)
                            for source in readable:
                                data = source.recv(4096)
                                if not data:
                                    return
                                if source is self.request and not client_tls:
                                    plaintext.extend(data)
                                peers[source].sendall(data)
                except OSError:
                    return

        with ThreadingHTTPServer(("127.0.0.1", 0), Console, bind_and_activate=False) as console:
            console.server_bind()
            console.socket = tls.wrap_socket(console.socket, server_side=True)
            console_worker = Thread(target=lambda: console.serve_forever(poll_interval=0.05), daemon=True)

            def start_console():
                console.server_activate()
                console_worker.start()

            with ThreadingTCPServer(("127.0.0.1", 0), Proxy) as proxy:
                proxy.daemon_threads = True
                proxy_worker = Thread(target=lambda: proxy.serve_forever(poll_interval=0.05), daemon=True)
                proxy_worker.start()
                env = {"SSL_CERT_FILE": str(cert)}
                restored_at = time.monotonic() + outage
                if mode == "connection refused":
                    origin = f"https://127.0.0.1:{console.server_port}"
                    recovery = Timer(outage, start_console)
                    recovery.start()
                else:
                    start_console()
                    recovery = None
                    env["HTTPS_PROXY"] = f"http://127.0.0.1:{proxy.server_address[1]}"
                    origin = "https://console.example.test"
                try:
                    with (patch.dict(os.environ, env, clear=True),
                          patch("delete_provisioner.CONSOLE_RETRY_SECONDS", 120 * scale),
                          patch("delete_provisioner.CONSOLE_ATTEMPT_SECONDS", 10 * scale, create=True),
                          patch("delete_provisioner.CONSOLE_BACKOFF_SECONDS", 2 * scale, create=True),
                          patch("delete_provisioner.CONSOLE_MAX_BACKOFF_SECONDS", 10 * scale, create=True)):
                        document = console_teardown_status(origin, token, "attempt", "installation")
                    self.assertTrue(document["ready"])
                    self.assertLess(time.monotonic() - restored_at, 15 * scale)
                    self.assertEqual(origin_auth, [f"Bearer {token}"])
                finally:
                    release.set()
                    if recovery:
                        recovery.cancel()
                        recovery.join()
                    if console_worker.is_alive():
                        console.shutdown()
                        console_worker.join()
                    proxy.shutdown()
                    proxy_worker.join()
                    if mode == "CONNECT 502 and 503":
                        self.assertGreaterEqual(len(outside_tls), 4)
                    self.assertFalse(any(token.encode() in raw for raw in outside_tls),
                                     "The CONNECT proxy received the Console credential outside TLS.")

    def test_elastic_ip_capacity_excludes_alb_and_keeps_other_service_addresses_advisory(self):
        transport = Mock()

        def addresses(services):
            root = ElementTree.Element("DescribeAddressesResponse")
            rows = ElementTree.SubElement(root, "addressesSet")
            for index, service in enumerate(services):
                row = ElementTree.SubElement(rows, "item")
                ElementTree.SubElement(row, "allocationId").text = f"allocation-{index}"
                ElementTree.SubElement(row, "publicIpv4Pool").text = "byo-pool" if service == "byo" else "amazon"
                if service:
                    ElementTree.SubElement(row, "serviceManaged").text = service
            transport.dispatch.return_value = (200, {}, ElementTree.tostring(root))
            return elastic_ip_inventory(transport)

        def preflight(services):
            inventory = addresses(services)
            return network_quota("elastic-ips", "Elastic IPs", "us-east-2", inventory, (5, True), {}, {})

        live = preflight([None, None, "alb", "ALB", "alb", "alb"])
        self.assertTrue(live["ok"])
        self.assertEqual(live["detail"], "Elastic IPs in us-east-2: 2 of 5 in use. The runtime needs 1 more.")
        self.assertEqual(preflight([None, None, "alb", "ALB", "nlb", "NLB"]), live)
        mixed = preflight([None, None, None, "Alb", "byo", "nlb", "rnat", "rds"])
        self.assertTrue(mixed["ok"])
        self.assertIn("3 of 5 in use", mixed["detail"])
        self.assertIn("service-managed addresses is uncertain", mixed["detail"])
        self.assertIn("Verify available capacity", mixed["remediation"])
        self.assertFalse(preflight([None] * 5 + ["alb", "rnat"])["ok"])
        self.assertEqual(parse_qs(transport.dispatch.call_args.args[4].decode())["Action"], ["DescribeAddresses"])

    def test_pinned_provider_inventory_and_refresh_reads_are_allowed_in_each_phase(self):
        def policies(deployment):
            fixture = policy_fixture(deployment)
            fixture["provisioner"]["Statement"].append({"Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": "*"})
            fixture["public_endpoint"]["Statement"] = [{"Effect": "Allow", "Action": ["elasticloadbalancing:Describe*"], "Resource": "*"}]
            return fixture

        # Read dependencies in AWS provider 6.33.0. Keep this list independent
        # of the rendered expansions so dropped provider reads fail the test.
        required = {
            "ec2:DescribeVpcs", "ec2:DescribeVpcAttribute", "ec2:DescribeSubnets", "ec2:DescribeInternetGateways",
            "ec2:DescribeAddresses", "ec2:DescribeNatGateways", "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups",
            "ec2:DescribeSecurityGroupRules", "ec2:DescribeKeyPairs", "ec2:DescribeInstances", "ec2:DescribeInstanceAttribute",
            "ec2:DescribeVolumes",
            "ec2:DescribeLaunchTemplates", "ec2:DescribeLaunchTemplateVersions",
            "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeLoadBalancerAttributes",
            "elasticloadbalancing:DescribeCapacityReservation", "elasticloadbalancing:DescribeListeners",
            "elasticloadbalancing:DescribeListenerAttributes", "elasticloadbalancing:DescribeRules",
            "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetGroupAttributes",
            "elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DescribeTags",
            "iam:ListRoleTags", "iam:ListInstanceProfileTags",
        }
        rendered = role_policies(policies, PINS)
        for phase in ("Plan", "Apply", "Teardown"):
            with self.subTest(phase=phase):
                actions = {action for policy in rendered[phase] for statement in policy["Statement"]
                           for action in (statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]])}
                self.assertEqual(required - actions, set())
                for unsupported in ("ModifyInstanceAttribute", "DescribeIamInstanceProfileAssociations", "DescribeVolumesModifications"):
                    self.assertNotIn("ec2:" + unsupported, actions)
        host = {action for policy in rendered["Host"] for statement in policy["Statement"]
                for action in (statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]])}
        self.assertTrue({"ec2:DescribeVpcs", "ec2:DescribeInternetGateways", "ec2:DescribeAddresses",
                         "ec2:DescribeNatGateways", "ec2:DescribeSubnets", "servicequotas:GetServiceQuota",
                         "servicequotas:GetAWSDefaultServiceQuota"} <= host)
        listings = [statement for policy in rendered["Host"] for statement in policy["Statement"]
                    if statement["Action"] == "s3:ListBucket"]
        self.assertEqual(len(listings), 1)
        self.assertEqual(listings[0]["Resource"], {"Fn::Sub": "arn:aws:s3:::${StateBucket}"})
        self.assertEqual(listings[0]["Condition"]["StringEquals"]["s3:prefix"]["Fn::Sub"][0],
                         "installations/${Installation}/terraform.tfstate.tflock")

    def test_network_preflight_counts_zonal_capacity_and_reuses_only_live_state_resources(self):
        deployment = {"name": "fixture", "owner": "fixture-owner", "account_id": "fixture-account", "region": "us-east-2",
                      "vpc_cidr": "fixture-cidr", "availability_zones": ["us-east-2b", "us-east-2a"],
                      "state": {"bucket": "fixture-state", "key": "installations/fixture/terraform.tfstate"}}
        host = Mock(account=deployment["account_id"], gate={"aws_transport": True}, config={"profile": "host"})
        tags = [{"Key": "PaperplanesDeployment", "Value": deployment["name"]},
                {"Key": "ppr.owner", "Value": deployment["owner"]}]
        vpc = {"VpcId": "saved-vpc", "Tags": tags, "CidrBlock": deployment["vpc_cidr"]}
        inventory = {
            "Vpcs": [vpc, {}, {}, {}, {}, {"OwnerId": "another-account"}],
            "InternetGateways": [{}] * 4 + [{"OwnerId": "another-account"}],
            "Subnets": [{"SubnetId": "selected"},
                        {"SubnetId": "shared", "OwnerId": "another-account"}],
            "Addresses": [{"AllocationId": f"allocation-{index}"} for index in range(4)],
            "NatGateways": [
                {"SubnetId": "selected", "State": "available"}, {"SubnetId": "other", "State": "pending"},
                {"SubnetId": "selected", "State": "deleting"}, {"SubnetId": "selected", "State": "deleted"},
                {"SubnetId": "selected", "State": "failed"}, {"SubnetId": "shared", "State": "available"},
                {"AvailabilityMode": "regional", "SubnetId": "selected", "State": "available",
                 "NatGatewayAddresses": [{"AvailabilityZone": "us-east-2b"}]}],
        }
        host.aws.side_effect = AssertionError("inventory must not start the AWS CLI")
        snapshot = {"version": 4, "resources": []}
        applied = lambda: (200, {}, b'{"Quota":{"Value":5}}')
        transport = host.audit_guard.transport.return_value
        nat_calls = {operation: Event() for operation in ("DescribeSubnets", "DescribeNatGateways")}
        ec2_requests = []

        def dispatch(service, method, path, headers, body):
            if service == "ec2":
                params = parse_qs(body.decode())
                operation, = params["Action"]
                ec2_requests.append(params)
                if operation in nat_calls:
                    nat_calls[operation].set()
                    other = next(event for name, event in nat_calls.items() if name != operation)
                    self.assertTrue(other.wait(1), "the two NAT inventory reads must overlap")
                if operation == "DescribeVpcs":
                    if "NextToken" not in params:
                        return ec2_inventory_response(params, {"Vpcs": inventory["Vpcs"][:3]}, "last")
                    return ec2_inventory_response(params, {"Vpcs": inventory["Vpcs"][3:]})
                return ec2_inventory_response(params, inventory)
            if service == "s3":
                self.assertEqual(headers, {"x-amz-expected-bucket-owner": "fixture-account"})
                if "?list-type=2&prefix=" in path:
                    self.assertTrue(path.endswith("terraform.tfstate.tflock"))
                    return 200, {}, UNLOCKED_STATE
                self.assertEqual(path, "/fixture-state/installations/fixture/terraform.tfstate")
                data = encoded(snapshot).encode()
                return 200, {"x-amz-version-id": "stable", "content-length": str(len(data))}, data if method == "GET" else b""
            return applied()

        transport.dispatch.side_effect = dispatch
        results = network_checks(lambda: host, deployment)
        self.assertEqual([result["ok"] for result in results], [False, True, True, True])
        self.assertIn("5 of 5 in use. The runtime needs 1 more.", results[0]["detail"])
        self.assertIn("request an increase", results[0]["remediation"])
        self.assertIn("Internet gateways in us-east-2: 4 of 5", results[1]["detail"])
        self.assertIn("Elastic IPs in us-east-2: 4 of 5", results[2]["detail"])
        self.assertIn("NAT gateways in us-east-2b: 2 of 5", results[3]["detail"])
        self.assertIn("regional gateways is uncertain", results[3]["detail"])
        host.aws.assert_not_called()
        self.assertIn({"Action": ["DescribeSubnets"], "Version": ["2016-11-15"],
                       "Filter.1.Name": ["availability-zone"], "Filter.1.Value.1": ["us-east-2b"],
                       "Filter.2.Name": ["owner-id"], "Filter.2.Value.1": ["fixture-account"]}, ec2_requests)
        instance = {"index_key": 0, "attributes": {"id": "saved-vpc"}}
        snapshot["resources"] = [{"mode": "managed", "module": "module.host", "type": "aws_vpc", "name": "host",
                                 "instances": [instance]}]
        reused = network_checks(lambda: host, deployment)[0]
        self.assertTrue(reused["ok"])
        self.assertIn("5 of 5 in use. The runtime needs 0 more.", reused["detail"])
        instance["status"] = "tainted"
        self.assertFalse(network_checks(lambda: host, deployment)[0]["ok"])
        del instance["status"]
        vpc["Tags"] = []
        self.assertFalse(network_checks(lambda: host, deployment)[0]["ok"])
        vpc["Tags"] = tags
        saved = [
            ("aws_internet_gateway", "host", {"id": "saved-gateway"}),
            ("aws_eip", "nat", {"id": "allocation-0"}),
            ("aws_nat_gateway", "host", {"id": "saved-nat", "subnet_id": "selected"}),
        ]
        snapshot["resources"].extend(
            {"mode": "managed", "module": "module.host", "type": kind, "name": name,
             "instances": [{"index_key": 0, "attributes": attributes}]} for kind, name, attributes in saved)
        inventory["InternetGateways"][0] = {
            "InternetGatewayId": "saved-gateway", "Attachments": [{"VpcId": "saved-vpc"}], "Tags": tags,
        }
        inventory["NatGateways"][0].update(
            NatGatewayId="saved-nat", VpcId="saved-vpc", NatGatewayAddresses=[{"AllocationId": "allocation-0"}], Tags=tags)
        inventory["Addresses"][0]["Tags"] = tags
        self.assertTrue(all("The runtime needs 0 more." in row["detail"] for row in network_checks(lambda: host, deployment)))

    def test_network_preflight_uses_zero_byte_seed_and_rejects_unstable_state(self):
        deployment = {"name": "fixture", "owner": "owner", "account_id": "fixture", "region": "us-east-2",
                      "availability_zones": ["us-east-2b"], "state": {"bucket": "fixture", "key": "state"}}
        host = Mock(account=deployment["account_id"], gate={"aws_transport": True}, config={"profile": "host"})
        locked = UNLOCKED_STATE.replace(b"</ListBucketResult>", b"<Contents><Key>state.tflock</Key></Contents></ListBucketResult>")

        for case in ("seed", "stable", "read-error", "corrupt", "truncated", "missing-length",
                     "locked-at-start", "locked-at-end", "new-version"):
            with self.subTest(case=case):
                lock_reads = 0

                def dispatch(service, method, path, _headers, _body):
                    nonlocal lock_reads
                    if service == "ec2":
                        return ec2_inventory_response(parse_qs(_body.decode()), {"Vpcs": [{}] * 5})
                    if service != "s3":
                        return 200, {}, b'{"Quota":{"Value":5}}'
                    if "?list-type=2&prefix=" in path:
                        lock_reads += 1
                        active = (case == "locked-at-start" and lock_reads == 1 or case == "locked-at-end" and lock_reads == 2)
                        return 200, {}, locked if active else UNLOCKED_STATE
                    if method == "HEAD":
                        return 200, {"x-amz-version-id": "changed" if case == "new-version" else "stable"}, b""
                    state_data = b"" if case in {"seed", "truncated", "missing-length"} else (
                        b"corrupt" if case == "corrupt" else b'{"version":4,"resources":[]}')
                    headers = {"x-amz-version-id": "stable"}
                    if case != "missing-length":
                        headers["content-length"] = str(612 if case == "truncated" else len(state_data))
                    return 403 if case == "read-error" else 200, headers, state_data

                transport = host.audit_guard.transport.return_value
                transport.dispatch.side_effect = dispatch
                vpcs = network_checks(lambda: host, deployment)[0]
                available = case in {"seed", "stable"}
                self.assertIs(vpcs["ok"], not available)
                self.assertIn("needs 1 more" if available else "Could not check whether", vpcs["detail"])

    def test_network_preflight_falls_back_to_default_and_isolates_slow_and_failed_reads(self):
        deployment = {"name": "fixture", "owner": "owner", "account_id": "fixture", "region": "us-east-2",
                      "availability_zones": ["us-east-2b"], "state": {"bucket": "fixture", "key": "state"}}
        host = Mock(account=deployment["account_id"], gate={"aws_transport": True}, config={"profile": "host"})
        unblocked, stopped = Event(), Event()

        def dispatch(service, method, path, headers, body):
            if service == "ec2":
                return ec2_inventory_response(parse_qs(body.decode()), {"Vpcs": [{}] * 5, "InternetGateways": [{}] * 5})
            if service == "s3":
                if "?list-type=2&prefix=" in path:
                    return 200, {}, UNLOCKED_STATE
                data = b'{"version":4,"resources":[]}'
                return 200, {"x-amz-version-id": "stable", "content-length": str(len(data))}, data
            code = json.loads(body)["QuotaCode"]
            if code == "L-F678F1CE" and headers["x-amz-target"].endswith(".GetServiceQuota"):
                return 400, {}, b'{"__type":"NoSuchResourceException"}'
            if code == "L-FE5A380F":
                try:
                    unblocked.wait(3)
                    return 200, {}, b'{"Quota":{"Value":5}}'
                finally:
                    stopped.set()
            if code == "L-0263D0A3":
                raise OSError("quota unavailable")
            return 200, {}, b'{"Quota":{"Value":5}}'

        host.audit_guard.transport.return_value.dispatch.side_effect = dispatch
        start = time.monotonic()
        try:
            with patch("fleet_diagnostics.NETWORK_CHECK_TIMEOUT", 0.25):
                results = network_checks(lambda: host, deployment)
            self.assertLess(time.monotonic() - start, 1.5)
        finally:
            unblocked.set()
            self.assertTrue(stopped.wait(2))
        self.assertEqual([row["ok"] for row in results], [True, False, True, True])
        self.assertIn("AWS default estimate", results[0]["detail"])
        self.assertIn("could not check", results[2]["detail"])
        self.assertIn("could not check", results[3]["detail"])

    def test_network_request_logs_redacted_timing_and_outcome(self):
        for response, outcome in (
            ((200, {}, b""), "ok"),
            ((403, {}, b""), "denied"),
            ((400, {"x-amzn-errortype": "ThrottlingException"}, b""), "throttled"),
            ((504, {}, b""), "timeout"),
            (TimeoutError("private endpoint"), "timeout"),
            (GuardDenied("operation", "private detail"), "denied"),
        ):
            with self.subTest(outcome=outcome), patch("builtins.print") as journal:
                transport = Mock()
                if isinstance(response, Exception):
                    transport.dispatch.side_effect = response
                    with self.assertRaises(type(response)):
                        network_request(transport, "servicequotas", "GetServiceQuota", "POST", "/private", {}, b"private")
                else:
                    transport.dispatch.return_value = response
                    network_request(transport, "servicequotas", "GetServiceQuota", "POST", "/private", {}, b"private")
                line, = journal.call_args.args
                event = json.loads(line)
                self.assertEqual(event["event"], "network_preflight_call")
                self.assertEqual(event["operation"], "servicequotas:GetServiceQuota")
                self.assertEqual(event["outcome"], outcome)
                self.assertGreater(event["started_at_ms"], 0)
                self.assertGreaterEqual(event["duration_ms"], 0)
                self.assertNotIn("private", line)

    def test_candidate_report_returns_when_a_required_check_stalls(self):
        deployment = {"instance_type": "fixture", "purchase": "on-demand", "availability_zones": ["us-east-2b"],
                      "region": "us-east-2"}
        entered, release, finished = Event(), Event(), Event()

        def wait_for_release():
            entered.set()
            try:
                release.wait(3)
            finally:
                finished.set()

        start = time.monotonic()
        with (patch("fleet_diagnostics.Gate") as gate, patch("fleet_diagnostics.Host"),
              patch("fleet_diagnostics.state_backend"), patch("fleet_diagnostics.terraform"),
              patch("fleet_diagnostics.approval_gate"), patch("fleet_diagnostics.trust"),
              patch("fleet_diagnostics.network_checks", return_value=[]), patch("fleet_diagnostics.DIAGNOSTICS_TIMEOUT", 0.25)):
            gate.return_value.check_iam.side_effect = wait_for_release
            try:
                result = checks({"deployment": deployment}, {}, candidate_for(deployment))
                self.assertTrue(entered.is_set())
                self.assertLess(time.monotonic() - start, 1.5)
            finally:
                release.set()
                self.assertTrue(finished.wait(1))
        self.assertFalse(result["ready"])
        self.assertEqual(result["readiness"][0]["detail"], "Provisioning permissions check timed out")

    def test_socket_deadline_returns_required_rows_when_optional_quota_stalls(self):
        deployment = {"instance_type": "fixture", "purchase": "on-demand", "availability_zones": ["us-east-2b"],
                      "account_id": "fixture", "region": "us-east-2", "state": {"bucket": "fixture", "key": "state"}}
        called, release, finished = Event(), Event(), Event()

        def dispatch(service, method, path, _headers, body):
            if service == "ec2":
                return ec2_inventory_response(parse_qs(body.decode()), {"Vpcs": [{}] * 5})
            if service == "s3":
                if "list-type=2" in path:
                    return 200, {}, UNLOCKED_STATE
                return 200, {"x-amz-version-id": "stable", "content-length": "0"}, b""
            if json.loads(body)["QuotaCode"] == "L-FE5A380F":
                called.set()
                try:
                    release.wait(3)
                finally:
                    finished.set()
            return 200, {}, b'{"Quota":{"Value":5}}'

        handler = Handler.__new__(Handler)
        handler.request = Mock()
        handler.wfile = io.BytesIO()
        handler.rfile = io.BytesIO(encoded({"op": "fleet.preflight.v1", "params": candidate_for(deployment),
                                          "deadline_ms": time.time_ns() // 1_000_000 + 700}).encode())
        start = time.monotonic()
        with (patch("fleet_diagnostics.read", return_value={"deployment": deployment}),
              patch("fleet_diagnostics.protected", return_value="{}"),
              patch("fleet_diagnostics.Gate") as gate, patch("fleet_diagnostics.Host") as host_factory,
              patch("fleet_diagnostics.state_backend", return_value=None), patch("fleet_diagnostics.terraform", return_value=None),
              patch("fleet_diagnostics.approval_gate", return_value=None), patch("fleet_diagnostics.trust", return_value=None),
              patch("fleet_diagnostics.SOCKET_REPLY_RESERVE", 0.2), patch("fleet_diagnostics.QUOTA_REPLY_RESERVE", 0.075)):
            host = host_factory.return_value
            host.gate = {"aws_transport": True}
            host.config = {"profile": "host"}
            host.check_offerings.return_value = host.check_quota.return_value = None
            gate.return_value.check_iam.return_value = None
            host.audit_guard.transport.return_value.dispatch.side_effect = dispatch
            try:
                handler.handle()
                self.assertTrue(called.is_set())
                self.assertLess(time.monotonic() - start, 0.65)
            finally:
                release.set()
                finished.wait(1)
        report = json.loads(handler.wfile.getvalue())
        rows = {row["id"]: row for row in report["readiness"]}
        self.assertEqual(host_factory.call_count, 1)
        self.assertTrue(rows["az_availability"]["ok"])
        self.assertFalse(rows["quota:vpcs"]["ok"])
        self.assertTrue(rows["quota:nat-gateways"]["ok"])
        self.assertIn("could not check capacity", rows["quota:nat-gateways"]["detail"])

    def test_vcpu_diagnostics_reads_the_applied_quota_without_using_a_default_estimate(self):
        from fleet_diagnostics import vcpu_quota

        host = Mock(gate={"aws_transport": True}, config={"profile": "host"})
        host.check_quota.side_effect = lambda read_quota: read_quota("L-1216C47A")
        transport = host.audit_guard.transport.return_value
        transport.dispatch.return_value = (200, {}, b'{"Quota":{"Value":16}}')
        self.assertEqual(vcpu_quota(host), 16)
        transport.dispatch.reset_mock()
        transport.dispatch.return_value = (400, {}, b'{"__type":"NoSuchResourceException"}')
        with self.assertRaisesRegex(ValueError, "quota unavailable"):
            vcpu_quota(host)
        transport.dispatch.assert_called_once()
        self.assertEqual(transport.dispatch.call_args.args[3]["x-amz-target"],
                         "ServiceQuotasV20190624.GetServiceQuota")

    def test_vcpu_quota_retries_throttling_without_hiding_confirmed_capacity(self):
        from fleet_diagnostics import vcpu_quota
        from fleet_host import VcpuQuotaExceeded

        host = Mock(gate={"aws_transport": True}, config={"profile": "host"})
        transport = host.audit_guard.transport.return_value

        def compare(read_quota):
            available = read_quota("L-1216C47A")
            if available < 8:
                raise VcpuQuotaExceeded(8, available)
            return available

        host.check_quota.side_effect = compare
        throttled = (400, {}, b'{"__type":"ThrottlingException"}')
        with patch('fleet_diagnostics.time.sleep') as backoff:
            transport.dispatch.side_effect = [throttled, throttled]
            self.assertIn('throttled', vcpu_quota(host))
            backoff.assert_called_once()
            transport.dispatch.side_effect = [throttled, (200, {}, b'{"Quota":{"Value":4}}')]
            with self.assertRaises(VcpuQuotaExceeded):
                vcpu_quota(host)
        self.assertEqual(transport.dispatch.call_count, 4)

    def test_enrollment_retries_in_place_while_the_stack_is_pending(self):
        config = {"origin": "https://example.test"}
        csr = b"existing CSR"
        url = config["origin"] + "/v0/bootstrap/aws"
        errors = [HTTPError(url, code, "Pending", None, None) for code in (409, 429, 500, 503, 599)]
        errors.extend([
            HTTPError(provisioner_enrollment.IMDS + "/meta-data/iam", 404, "Pending", None, None),
            provisioner_enrollment.InstanceCredentialsPending(), OSError(),
        ])
        response = {"certificate": "issued"}
        with tempfile.TemporaryDirectory() as scratch, patch.multiple(
            provisioner_enrollment, CONF=Path(scratch), install_identity=Mock(),
            milestone=Mock(), enroll=Mock(side_effect=[*errors, response]),
        ), patch("provisioner_enrollment.time.sleep") as sleep:
            install = provisioner_enrollment.install_identity

            def install_once(config, **kwargs):
                self.assertEqual(kwargs["operations"], provisioner_enrollment.OPERATIONS)
                self.assertEqual(kwargs["enroller"](config, csr), response)

            install.side_effect = install_once
            provisioner_enrollment.enroll_controller(config)
            install.assert_called_once()
            self.assertEqual(provisioner_enrollment.enroll.call_args_list,
                             [call(config, csr, exchange_state={})] * (len(errors) + 1))
            self.assertEqual(sleep.call_args_list, [call(5)] * len(errors))

    def test_enrollment_surfaces_permanent_console_failure(self):
        error = HTTPError("https://example.test/v0/bootstrap/aws", 404, "Missing", None, None)
        with patch.object(provisioner_enrollment, "enroll", side_effect=error) as enroll, patch.object(
            provisioner_enrollment, "milestone",
        ), patch("provisioner_enrollment.time.sleep") as sleep:
            with self.assertRaises(HTTPError):
                provisioner_enrollment.enroll_with_retry({}, b"existing CSR")
        enroll.assert_called_once()
        sleep.assert_not_called()

    def test_only_capabilities_reuse_capacity_metadata(self):
        from fleet_diagnostics import vcpu_quota

        host = Mock(gate={}, deployment={"account_id": "123456789012", "region": "us-east-2",
                                          "instance_type": "c8i.xlarge"})
        host.instance_type_capacity.return_value = (("on-demand",), 4)
        host.check_quota.side_effect = lambda instance_capacity=None: (instance_capacity or host.instance_type_capacity)()
        with patch("fleet_diagnostics.instance_capacity_entry", None), patch("fleet_diagnostics.time.monotonic") as clock:
            clock.return_value = 100
            self.assertEqual(vcpu_quota(host, capabilities=True), (("on-demand",), 4))
            clock.return_value = 101
            vcpu_quota(host, capabilities=True)
            self.assertEqual(host.instance_type_capacity.call_count, 1)
            vcpu_quota(host)
            self.assertEqual(host.instance_type_capacity.call_count, 2)
            clock.return_value = 160
            vcpu_quota(host, capabilities=True)
            self.assertEqual(host.instance_type_capacity.call_count, 3)
            self.assertEqual(host.check_quota.call_count, 4)

    def test_every_size_needs_both_matching_capacity_workloads(self):
        from capacity_acceptance import CATALOG

        sizes = {"c8i.2xlarge": "nested", "c8i.4xlarge": "nested", "c8i.xlarge": "nested"}
        pins = PINS | {
            "module_commit": "c" * 40,
            "deployment": PINS["deployment"] | {"runtime": {"commit": "a" * 40, "checksums_sha256": "b" * 64}},
            "instance_types": sizes,
            "hardware_capacity": {},
        }
        evidence = [CATALOG[kind] | {
            "instance_type": kind, "region": "us-east-2", "ami_id": pins["runtime_amis"]["us-east-2"], "purchase": "spot",
            "runtime_commit": "a" * 40, "runtime_checksums_sha256": "b" * 64, "terraform_module_commit": "c" * 40,
            "sandbox_creation": "sequential_and_burst", "filesystem": "xfs", "filesystem_reflink": True,
            "sandboxes_verified": CATALOG[kind]["max_sandboxes"], "sequential_sandboxes_verified": CATALOG[kind]["max_sandboxes"],
            "burst_sandboxes_verified": CATALOG[kind]["max_sandboxes"], "over_limit_refused": True, "cleanup_verified": True,
        } for kind in sizes]
        default_pins = {key: value for key, value in pins.items() if key not in ("instance_types",)}
        with self.assertRaisesRegex(ValueError, r"c8i\.2xlarge requires a passing AWS capacity test"):
            qualified_capacity(default_pins | {"runtime_capacity_acceptance": [evidence[1]]})
        self.assertEqual(qualified_capacity(default_pins | {"runtime_capacity_acceptance": evidence[:2]}),
                         {"c8i.2xlarge": ["us-east-2"], "c8i.4xlarge": ["us-east-2"]})
        for kind in sizes:
            with self.subTest(missing=kind), self.assertRaisesRegex(ValueError, rf"{kind} requires a passing AWS capacity test"):
                qualified_capacity(pins | {"runtime_capacity_acceptance": [row for row in evidence if row["instance_type"] != kind]})
        for wrong in ({"sandboxes_verified": 2}, {"sandbox_creation": "sequential"}, {"burst_sandboxes_verified": 2},
                      {"sequential_sandboxes_verified": 2}, {"over_limit_refused": False},
                      {"filesystem": "ext4"}, {"filesystem_reflink": False}, {"terraform_module_commit": "d" * 40}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "passing AWS capacity test"):
                qualified_capacity(pins | {"runtime_capacity_acceptance": [*evidence[:-1], evidence[-1] | wrong]})
        self.disk_limits_need_a_full_receipt(pins | {"deployment": pins["deployment"] | {"sandbox_disk_limits": True}}, evidence)
        regions = qualified_capacity(pins | {"runtime_capacity_acceptance": evidence})
        self.assertEqual(regions, {kind: ["us-east-2"] for kind in sizes})
        document = template(policy_fixture, pins, "https://example.test/release", "a" * 64, 12345,
                            qualified_regions=regions)
        self.assertEqual(document["Rules"]["QualifiedRuntimeRegion0"]["Assertions"][0]["Assert"],
                         {"Fn::Contains": [["us-east-2"], {"Ref": "AWS::Region"}]})
        self.assertEqual(document["Mappings"]["RuntimeTypes"]["c8i.xlarge"]["RuntimeMaxSandboxes"], "3")

    def disk_limits_need_a_full_receipt(self, pins, old):
        from capacity_acceptance import disk_limits

        def qualify(rows):
            return qualified_capacity(pins | {"runtime_capacity_acceptance": rows})

        side = {"burst_ms": 200, "warm_create": {"median_ms": 100, "p95_ms": 110}, "cold_create": {"median_ms": 1300, "p95_ms": 1310}}
        rows = [row | {"release_files_verified": True, "sandbox_disk_limits": True, "node_disk_settings": disk_limits(row),
                       "comparison": {"with_limits": side, "without_limits": side}, "slower": []} for row in old]
        with self.subTest("receipts from before the disk limits"), self.assertRaisesRegex(ValueError, "passing AWS capacity test"):
            qualify(old)
        self.assertEqual(qualify(rows), {row["instance_type"]: ["us-east-2"] for row in rows})
        other = rows[-1]["node_disk_settings"] | {"PP_NODE_DISK_WRITE_IOPS": "3000"}
        for wrong in ({"release_files_verified": False}, {"sandbox_disk_limits": False}, {"node_disk_settings": {}},
                      {"node_disk_settings": other}, {"slower": None}, {"comparison": None}, {"comparison": {"with_limits": side}},
                      {"comparison": {"with_limits": side, "without_limits": side | {"cold_create": {}}}}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "passing AWS capacity test"):
                qualify([*rows[:-1], rows[-1] | wrong])
        self.a_slowdown_needs_a_decision(pins, rows)
        pins = pins | {"deployment": pins["deployment"] | {"sleep_enabled": True}}
        with self.subTest("receipts from before sleep"), self.assertRaisesRegex(ValueError, "passing AWS capacity test"):
            qualify(rows)
        self.assertEqual(len(qualify([row | {"sleep_enabled": True} for row in rows])), len(rows))

    def a_slowdown_needs_a_decision(self, pins, rows):
        kind, line = rows[-1]["instance_type"], "than the earlier release: warm_create median_ms 120 against 100"
        other = "than without disk limits: warm_create median_ms 120 against 110"
        # The sweep's own option only lets the next sizes start.
        rows = [*rows[:-1], rows[-1] | {"slower": [line, other], "continue_when_slower": "Owner: measure every size"}]
        accepted = {"runtime_commit": "a" * 40, "runtime_checksums_sha256": "b" * 64, "accepted_at": "2027-01-01",
                    "accepted_by": "Owner", "reason": "it stops a data loss", "slower": {kind: [line]}}
        limits = accepted | {"reason": "disk limits protect other sandboxes", "slower": {kind: [other]}}

        def qualify(*decisions):
            return qualified_capacity(pins | {"runtime_capacity_acceptance": rows, "runtime_capacity_accepted_slowdown": list(decisions)})

        for refused in ({"runtime_commit": "d" * 40}, {"runtime_checksums_sha256": "d" * 64}, {"reason": " "}, {"reason": None},
                        {"accepted_by": ""}, {"accepted_at": ""}, {"slower": {}}, {"slower": {"c8i.2xlarge": [line]}}, {"slower": {kind: [line.replace("120", "119")]}}):
            with self.subTest(refused=refused), self.assertRaisesRegex(ValueError, f"{kind} is slower .* this runtime release: {line}$"):
                qualify(accepted | refused, limits)
        # Each slower timing needs a decision of its own.
        with self.assertRaisesRegex(ValueError, f"this runtime release: {line}; {other}$"):
            qualify()
        with self.assertRaisesRegex(ValueError, f"this runtime release: {other}$"):
            qualify(accepted)
        with self.assertRaisesRegex(ValueError, "must be a list of decisions"):
            qualified_capacity(pins | {"runtime_capacity_acceptance": rows, "runtime_capacity_accepted_slowdown": accepted})
        self.assertEqual(qualify(accepted, limits)[kind], ["us-east-2"])

    def test_published_slowdowns_are_accepted_for_their_release(self):
        from render_provisioner import HERE, unaccepted_slowdown

        for name in ("alpha28", "alpha31"):
            receipts = json.loads((HERE / f"runtime-capacity.{name}-ohio.json").read_bytes())
            measured = {(row["instance_type"], line) for row in receipts["qualified"] for line in row["slower"]}
            accepted = [(kind, line) for decision in receipts["accepted_slowdown"] for kind, lines in decision["slower"].items() for line in lines]
            self.assertEqual(sorted(accepted), sorted(measured))
            for row in receipts["qualified"]:
                self.assertEqual(unaccepted_slowdown(row, receipts["accepted_slowdown"], receipts["runtime"]), [])
                self.assertEqual(unaccepted_slowdown(row, [], receipts["runtime"]), row["slower"])

    def test_published_slowdowns_match_the_published_timings(self):
        from capacity_acceptance import LIMITS_MARGIN, RELEASE_MARGIN, slower_results
        from render_provisioner import HERE

        read = lambda name: json.loads((HERE / f"runtime-capacity.{name}-ohio.json").read_bytes())["qualified"]
        for before, name in (("alpha27", "alpha28"), ("alpha28", "alpha31")):
            earlier = {row["instance_type"]: row for row in read(before)}
            for row in read(name):
                sides = row["comparison"]
                slower = [f"than the earlier release: {line}" for line in slower_results(row, earlier[row["instance_type"]], RELEASE_MARGIN)]
                slower += [f"than without disk limits: {line}" for line in slower_results(
                    sides["with_limits"], sides["without_limits"], LIMITS_MARGIN)]
                self.assertEqual(row["slower"], slower, (name, row["instance_type"]))

    def test_capacity_summary_names_every_purchase_and_unfair_timings(self):
        from capacity_acceptance import summary

        spot, demand = {"purchase": "spot", "zone": "us-east-2a"}, {"purchase": "on-demand", "zone": "us-east-2b"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c8i.2xlarge.json"
            self.assertEqual(summary("c8i.2xlarge", path), "c8i.2xlarge: not started")
            for record, expected in (
                ({"slower": [], "attempts": [spot, demand], "seconds_since_boot": 480,
                  "template_ready": {"burst": False, "warm_create": True}},
                 "passed, spot in us-east-2a, then on-demand in us-east-2b, result 480 s after boot, "
                 "the server ends itself after 1080 s, measured before the prepared image was ready: burst"),
                ({"slower": ["x"], "attempts": [spot], "template_ready": {"burst": True}}, "slower, spot in us-east-2a"),
                ({"slower": [], "attempts": [spot], "template_waited_s": 7.5, "template_ready": {"burst": True}},
                 "passed, spot in us-east-2a, waited 7.5 s for the prepared image"),
                ({"failed": "no capacity", "attempts": [spot]}, "failed, spot in us-east-2a: no capacity"),
                ({"attempts": [spot]}, "unfinished"),
            ):
                path.write_text(json.dumps(record))
                self.assertEqual(summary("c8i.2xlarge", path), "c8i.2xlarge: " + expected)

    def test_capacity_sweep_proves_the_cleanup_with_unfinished_records(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        from capacity_acceptance import finish

        lines = ["c8i.2xlarge: unfinished", "c8i.4xlarge: unfinished", "c8i.8xlarge: not started"]
        for left in (None, RuntimeError("test stacks remain")):
            with self.subTest(left=left), tempfile.TemporaryDirectory() as folder, patch(
                "capacity_acceptance.attest_sweep_cleanup", side_effect=[left or {"Stacks": 0}],
            ) as proof, redirect_stdout(io.StringIO()) as printed:
                folder = Path(folder)
                (folder / "c8i.2xlarge.json").write_text("")
                (folder / "c8i.4xlarge.json").write_text('{"run": "ppr-cap')
                args = Namespace(sweep=True, evidence=folder)
                with self.assertRaisesRegex(RuntimeError, "stacks remain") if left else nullcontext():
                    finish(args, None, ("c8i.2xlarge", "c8i.4xlarge", "c8i.8xlarge"))
                proof.assert_called_once()
                self.assertEqual((folder / "cleanup.json").exists(), not left)
                self.assertEqual(printed.getvalue().splitlines()[-3:], lines)

    def test_capacity_sweep_stops_when_little_time_is_left(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        from decimal import Decimal
        from threading import Event
        from capacity_acceptance import run_candidate

        offers = {"InstanceTypeOfferings": [{"Location": "us-east-2a"}]}
        for seconds, late in ((840, False), (841, True)):
            args, stop = Namespace(sweep=True, zone=None, purchase="on-demand", instance_type="c8i.2xlarge", earlier={},
                                   continue_when_slower=None), Event()
            with self.subTest(seconds=seconds), tempfile.TemporaryDirectory() as folder, patch(
                "capacity_acceptance.qualify", return_value={"seconds_since_boot": seconds},
            ), redirect_stdout(io.StringIO()):
                passed = run_candidate(args, Mock(return_value=offers), Path(folder) / "result.json", {}, Decimal(1), Mock(), Mock(), stop)
                self.assertEqual((passed, stop.is_set()), (not late, late))

    def test_capacity_burst_submits_the_full_limit_before_any_create_finishes(self):
        import capacity_workload

        limit = 10
        requests = Barrier(limit, timeout=5)
        live = {}
        over_limit = Mock(return_value={"error": {"code": "capacity_exceeded"}})

        def api(method, path, token, status, payload=None, binary=False):
            if (method, path, status) == ("POST", "/v0/sandboxes", 201):
                sandbox = str(get_ident())
                requests.wait()
                live[sandbox] = None
                return {"id": sandbox}
            if (method, path, status) == ("POST", "/v0/sandboxes", 409):
                self.assertEqual(len(live), limit)
                return over_limit()
            if path == "/v0/sandboxes":
                return {"items": [{"id": sandbox} for sandbox in live]}
            if path.endswith("/exec"):
                return {"exit_code": 0, "stdout": "Linux\n"}
            if path == "/v0/healthz":
                return {}
            sandbox = path.split("/")[3]
            if method == "PUT":
                live[sandbox] = payload
                return None
            if method == "DELETE":
                return live.pop(sandbox)
            return live[sandbox]

        with patch.object(capacity_workload, "call", side_effect=api):
            self.assertEqual(capacity_workload.exercise(limit, {"operate": "test", "admin": "test"}, burst=True), limit)
        over_limit.assert_called_once()
        self.assertFalse(live)

    def test_capacity_cleanup_retries_only_busy_deletions(self):
        import capacity_workload

        busy = capacity_workload.UnexpectedStatus("DELETE", "/v0/sandboxes/test", 503, 204, "lifecycle_busy", {})
        denied = capacity_workload.UnexpectedStatus("DELETE", "/v0/sandboxes/test", 403, 204, "denied", {})
        with patch.object(capacity_workload, "call", side_effect=[busy, None, denied]) as request, patch.object(
            capacity_workload.time, "sleep",
        ) as sleep:
            capacity_workload.delete("test", "token")
            with self.assertRaises(capacity_workload.UnexpectedStatus):
                capacity_workload.delete("test", "token")
        self.assertEqual(request.call_count, 3)
        sleep.assert_called_once_with(0.2)

    def test_capacity_timings_wait_for_a_template_that_gave_its_room_to_a_create(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        import capacity_workload

        gave_way = "INFO a wake or a new sandbox took the room of a warm template profile=agent"
        prepared = "INFO warm template prepared profile=agent target=2"
        clock = Namespace(now=0)

        def run(ready_at):
            order, clock.now = [], 0
            journal = lambda: "\n".join([gave_way, *([prepared] if clock.now >= ready_at else [])])
            with patch.multiple(
                capacity_workload, wait_healthy=lambda token: None, verify_disk_settings=lambda limits: {},
                verify_sleep_setting=lambda enabled: None, verify_guest_files=lambda tag: None, node_journal=journal,
                exercise=lambda limit, tokens, burst=False, timings=None: order.append(("burst" if burst else "fill", clock.now)) or limit,
                benchmark=lambda tokens, profile, phase: order.append((phase, clock.now)) or {"observations_ms": []},
            ), patch.object(capacity_workload.time, "monotonic", lambda: clock.now), patch.object(
                capacity_workload.time, "sleep", lambda seconds: setattr(clock, "now", clock.now + seconds),
            ), patch.object(capacity_workload.Path, "read_text", return_value="100.0 1.0"), redirect_stdout(io.StringIO()) as printed:
                capacity_workload.run(7, {"operate": "test", "admin": "test"}, "sequential_and_burst", "c" * 40, "v1", {}, True)
            line = next(row for row in printed.getvalue().splitlines() if "CAPACITY_RESULT" in row)
            return order, json.loads(line.partition("RESULT ")[2]), printed.getvalue()

        order, result, printed = run(ready_at=12)
        self.assertEqual(order, [("fill", 0), ("burst", 12), ("warm_pool_adopt", 12), ("firecracker_boot", 12)])
        self.assertEqual((result["template_waited_s"], result["template_gave_way"]), (12, 1))
        self.assertEqual(result["timings_start"], "after the template was ready")
        self.assertEqual(result["template_ready"], {"burst": True, "warm_create": True})
        self.assertIn("PAPERPLANES_CAPACITY_NODE " + gave_way, printed)
        with self.assertRaisesRegex(RuntimeError, "did not prepare its warm template"):
            run(ready_at=1000)

    def test_capacity_repeats_the_disk_limit_rounds_on_one_size_without_risking_its_result(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        import capacity_workload
        from capacity_acceptance import repeats, workload_result

        self.assertEqual([repeats(Namespace(instance_type=size, repeat_comparison="m8i.2xlarge")) for size in
                          ("c8i.2xlarge", "m8i.2xlarge")], [False, True])
        self.assertFalse(repeats(Namespace(instance_type="m8i.2xlarge")))
        limits = {"PP_NODE_DISK_WRITE_IOPS": "2400"}
        with_limits, without = (limits, True), ({}, False)
        for uptime, broken, expected, stopped in (
            (350, None, [with_limits, without, without, with_limits], None),
            (601, None, [], "no time for another pair"), (350, 1, [with_limits], "broken"),
        ):
            with self.subTest(uptime=uptime, broken=broken), tempfile.TemporaryDirectory() as folder:
                setting, seen = Path(folder) / "limits.conf", []
                setting.write_text("limits")

                def measure(limit, tokens, expected):
                    if len(seen) == broken:
                        raise RuntimeError("broken")
                    seen.append((expected, setting.exists()))
                    return {"burst_ms": len(seen)}

                with patch.object(capacity_workload, "DISK_LIMITS", setting), patch.object(
                    capacity_workload, "measure_again", measure), patch.object(
                    capacity_workload, "Path", lambda path: Namespace(read_text=lambda: f"{uptime}.0 1.0")
                ), redirect_stdout(io.StringIO()) as printed:
                    capacity_workload.repeat_disk_limits(7, {}, limits)
                self.assertEqual(seen, expected)
                self.assertEqual(setting.read_text(), "limits")
                result = workload_result(printed.getvalue() + 'PAPERPLANES_CAPACITY_RESULT {"compared":false}')
                self.assertEqual([row["round"] == "with_limits" for row in result.get("comparison_repeats", [])],
                                 [on for _, on in expected])
                self.assertEqual(result.get("comparison_repeats_stopped"), stopped)

    def test_capacity_latency_counts_only_traced_warm_spare_adoptions(self):
        import capacity_workload

        guests = [f"00000000-0000-0000-0000-{index:012x}" for index in range(24)]
        journal = "\n".join(f'sandbox={guest} phase="warm_pool_adopt"' for guest in guests[:22])
        responses = [entry for guest in guests for entry in ({"id": guest}, None)]
        with patch.object(capacity_workload, "call", side_effect=responses), patch.object(
            capacity_workload.subprocess, "check_output", return_value=journal,
        ), patch.object(capacity_workload.time, "sleep"), patch.object(
            capacity_workload.time, "perf_counter", side_effect=[index / 1000 for index in range(48)],
        ):
            result = capacity_workload.benchmark({"operate": "test", "admin": "test"}, "agent", "warm_pool_adopt")
        self.assertEqual((result["samples"], result["attempts"]), (22, 24))
        self.assertEqual((result["median_ms"], result["p95_ms"]), (1, 1))

    def test_capacity_console_preserves_observations_across_serial_timestamps(self):
        from capacity_acceptance import workload_result

        serial = ('PAPERPLANES_CAPACITY_OBSERVATIONS warm_create [1[2026-12-29T17:49:15.184525]23.4]\n'
                  'PAPERPLANES_CAPACITY_RESULT {"warm_create":{"samples":1}}')
        self.assertEqual(workload_result(serial), {"warm_create": {"samples": 1, "observations_ms": [123.4]}})
        with self.assertRaisesRegex(ValueError, "Missing observations"):
            workload_result(serial.splitlines()[-1])

    def test_capacity_server_gets_the_disk_limits_of_the_terraform_module(self):
        from argparse import Namespace
        from capacity_acceptance import CATALOG, disk_limits, userdata

        self.assertEqual(disk_limits(CATALOG["c8i.8xlarge"]), {
            "PP_NODE_DISK_READ_MIB_PER_SEC": "267", "PP_NODE_DISK_WRITE_MIB_PER_SEC": "213", "PP_NODE_DISK_WRITE_IOPS": "2560"})
        args = Namespace(runtime_tag="v0.1.0-alpha.28", runtime_commit="a" * 40, terraform_module_commit="b" * 40,
                         runtime_checksums_sha256="c" * 64, mode="sequential_and_burst", sandbox_disk_limits=True, sleep_enabled=False)
        for enabled, expected in (True, "DISK_LIMITS='PP_NODE_DISK_READ_MIB_PER_SEC=125 PP_NODE_DISK_WRITE_MIB_PER_SEC=100 "
                                        "PP_NODE_DISK_WRITE_IOPS=2400' SLEEP_ENABLED=true\n"), (False, "DISK_LIMITS='' SLEEP_ENABLED=false\n"):
            args.sandbox_disk_limits = args.sleep_enabled = enabled
            packed = userdata(args, CATALOG["c8i.2xlarge"])
            self.assertLess(len(packed), 16 * 1024)
            script = gzip.decompress(packed).decode()
            self.assertTrue(script.startswith("#!/bin/bash\nshutdown -P +18\n"))
            self.assertIn(expected, script)

    def test_capacity_aws_calls_leave_the_shared_lock_free_between_calls(self):
        from contextlib import contextmanager
        from capacity_acceptance import Aws

        steps = []

        @contextmanager
        def lock(_path):
            steps.append("lock")
            yield
            steps.append("unlock")

        aws = Aws("123456789012")
        answers = {"sts": {"Account": "123456789012"}, "ec2": {}}
        with patch("capacity_acceptance.locked", lock), patch(
            "capacity_acceptance.time.sleep", side_effect=lambda seconds: steps.append(seconds),
        ), patch.object(aws, "invoke", side_effect=lambda *args: steps.append(args[0]) or answers[args[0]]):
            aws("ec2", "describe-vpcs")
            aws("ec2", "delete-vpc", change=True)
            self.assertEqual(steps, ["lock", "ec2", "unlock", 3, "lock", "sts", "unlock", 3, "lock", "ec2", "unlock", 3])
            answers["sts"] = {"Account": "210987654321"}
            steps.clear()
            with self.assertRaisesRegex(ValueError, "approved test account"):
                aws("ec2", "delete-vpc", change=True)
            self.assertNotIn("ec2", steps)

    def test_capacity_sweep_stops_when_a_size_is_slower(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        from decimal import Decimal
        from threading import Event

        from capacity_acceptance import run_candidate

        def timings(warm, cold, burst):
            return {"warm_create": {"median_ms": warm, "p95_ms": warm}, "cold_create": {"median_ms": cold, "p95_ms": cold},
                    "burst_ms": burst}

        earlier = timings(100, 1000, 200)
        cases = (
            (timings(109, 1099, 249), timings(104, 1049, 219), timings(100, 1000, 200), []),
            (timings(111, 1000, 200), earlier, earlier, ["than the earlier release: warm_create median_ms 111 against 100"]),
            (timings(100, 1000, 251), earlier, earlier, ["than the earlier release: burst_ms 251 against 200"]),
            (earlier, timings(100, 1060, 200), earlier, ["than without disk limits: cold_create median_ms 1060 against 1000"]),
        )
        for (result, limited, unlimited, slower), decision in itertools.product(cases, (None, "Owner: measure every size")):
            args = Namespace(sweep=True, zone=None, purchase="on-demand", instance_type="c8i.2xlarge",
                             earlier={"c8i.2xlarge": earlier}, continue_when_slower=decision)
            offers = {"InstanceTypeOfferings": [{"Location": "us-east-2a"}]}
            stop = Event()
            measured = {**result, "comparison": {"with_limits": limited, "without_limits": unlimited}}
            with self.subTest(slower=slower, decision=decision), tempfile.TemporaryDirectory() as folder, patch(
                "capacity_acceptance.qualify", return_value=measured,
            ), redirect_stdout(io.StringIO()):
                report = Path(folder) / "qualification.json"
                passed = run_candidate(args, Mock(return_value=offers), report, {}, Decimal(1), Mock(), Mock(), stop)
                goes_on = not slower or bool(decision)
                self.assertEqual((passed, stop.is_set()), (goes_on, not goes_on))
                record = json.loads(report.read_text())
                self.assertEqual((record["slower"], record.get("continue_when_slower")), (slower, decision))

    def test_capacity_sweep_always_stops_for_a_failed_server_or_a_slow_cold_start(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        from decimal import Decimal
        from threading import Event

        from capacity_acceptance import CleanupFailed, run_candidate

        def cold(p95, other=1000):
            return {"cold_create": {"median_ms": 1000, "p95_ms": p95}, "warm_create": {"median_ms": 100, "p95_ms": 100}, "burst_ms": 200,
                    "comparison": {side: {"cold_create": {"median_ms": 1000, "p95_ms": value}, "warm_create": {"median_ms": 100, "p95_ms": 100},
                                          "burst_ms": 200} for side, value in (("with_limits", 1000), ("without_limits", other))}}

        # The outcome, whether its server had started, and whether the sweep has to stop.
        for outcome, launched, stops in ((cold(3000), True, False), (cold(3001), True, True), (cold(1000, 3001), True, True),
                                         (RuntimeError("guest failed"), True, True), (ValueError("wrong count"), True, True),
                                         (RuntimeError("launch failed"), False, False), (CleanupFailed("left"), False, True)):
            def attempt(_args, _aws, _capacity, _cost, receipt, _log):
                if launched:
                    receipt["instance_launched"] = True
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

            args = Namespace(sweep=True, zone=None, purchase="on-demand", instance_type="c8i.2xlarge", earlier={},
                             continue_when_slower="Owner: measure every size")
            offers, stop = {"InstanceTypeOfferings": [{"Location": "us-east-2a"}]}, Event()
            with self.subTest(outcome=str(outcome)[:60]), tempfile.TemporaryDirectory() as folder, patch(
                "capacity_acceptance.qualify", side_effect=attempt,
            ), redirect_stdout(io.StringIO()):
                passed = run_candidate(args, Mock(return_value=offers), Path(folder) / "result.json", {}, Decimal(1), Mock(), Mock(), stop)
                self.assertEqual((passed, stop.is_set()), (not stops and not isinstance(outcome, Exception), stops))

    def test_capacity_sweep_sees_spot_servers_of_other_tests(self):
        from capacity_acceptance import spot_in_use

        servers = [{"Instances": [{"InstanceId": "i-1", "InstanceType": "m8i.large"}]}]
        for reservations, requests, expected in (([], [], []), (servers, [], ["i-1 m8i.large"]),
                                                 ([], [{"SpotInstanceRequestId": "sir-1"}], ["sir-1"])):
            aws = Mock(side_effect=[{"Reservations": reservations}, {"SpotInstanceRequests": requests}])
            self.assertEqual(spot_in_use(aws), expected)

    def test_capacity_comparison_must_arrive_complete(self):
        from capacity_acceptance import workload_result

        creates = {field: {"median_ms": 100, "p95_ms": 110} for field in ("warm_create", "cold_create")}
        rest = json.dumps(creates)[1:]
        lines = ['PAPERPLANES_CAPACITY_COMPARISON without_limits {"burst_ms":2[2026-12-31T17:49:15.184525]1,' + rest,
                 'PAPERPLANES_CAPACITY_COMPARISON with_limits {"burst_ms":22,' + rest, 'PAPERPLANES_CAPACITY_RESULT {"compared":true}']
        self.assertEqual(workload_result("\n".join(lines))["comparison"],
                         {"without_limits": {"burst_ms": 21} | creates, "with_limits": {"burst_ms": 22} | creates})
        for incomplete in (lines[1:], [lines[0].replace("p95_ms", "other"), *lines[1:]]):
            with self.assertRaisesRegex(ValueError, "Missing the comparison"):
                workload_result("\n".join(incomplete))

    @unittest.skipUnless(os.environ.get("PPR_TEST_RUNTIME_SOURCE"), "requires the source of the pinned runtime")
    def test_capacity_script_fits_the_pinned_module(self):
        source = Path(os.environ["PPR_TEST_RUNTIME_SOURCE"])
        pinned = json.loads(Path(__file__).with_name("release-pins.capacity.example.json").read_bytes())["deployment"]["runtime"]["commit"]
        self.assertEqual(subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip(), pinned)
        functions = Path(__file__).with_name("capacity_bootstrap.sh").read_text().partition("\ntrap ")[0]
        module = source / "deploy/terraform/aws"

        def check(folder):
            return subprocess.run(["bash", "-c", functions + '\ncheck_module "$1"', "check", folder], capture_output=True, text=True)

        def agent(path):
            return subprocess.run(["bash", "-c", functions + '\nagent_profile 7 "$1"', "check", path], capture_output=True, text=True)

        self.assertEqual((check(module).returncode, check(module).stderr), (0, ""))
        profile = json.loads(agent(source / "profiles/agent.json").stdout)
        self.assertEqual((profile["admission"]["max_per_node"], profile["start"]["pool_size"]), (7, 2))
        with tempfile.TemporaryDirectory() as scratch:
            copy = Path(scratch)
            (copy / "host").mkdir()
            for name, old, new in (
                ("compute.tf", "iops       = var.deployment.sandbox_volume_iops", "iops       = 3000"),
                ("compute.tf", "throughput = var.deployment.sandbox_volume_throughput", "throughput = 125"),
                ("compute.tf", "floor(coalesce(server.throughput, 125) * 4 / 5)", "coalesce(server.throughput, 125)"),
                ("compute.tf", "coalesce(server.iops, 3000)", "coalesce(server.iops, 6000)"),
                ("compute.tf", "server in local.servers : key => concat(", "server in local.others : key => concat("),
                ("compute.tf", "30-disk-limits.conf", "40-disk-limits.conf"),
                ("compute.tf", "PP_NODE_SLEEP_ENABLED=true", "PP_NODE_SLEEP=true"),
                ("host/bootstrap.sh", "reflink=1", "reflink=0"),
            ):
                for file in ("compute.tf", "host/bootstrap.sh"):
                    (copy / file).write_bytes((module / file).read_bytes())
                text = (copy / name).read_text()
                self.assertIn(old, text)
                (copy / name).write_text(text.replace(old, new))
                with self.subTest(new):
                    self.assertRegex(check(copy).stderr, "^RuntimeError: the module ")
            other = copy / "agent.json"
            other.write_text((source / "profiles/agent.json").read_text().replace('"memory_mb": 1024', '"memory_mb": 2048'))
            self.assertNotEqual(agent(other).returncode, 0)

    def test_capacity_checks_the_settings_of_the_running_node_and_kernel(self):
        import capacity_workload

        limits = {"PP_NODE_DISK_READ_MIB_PER_SEC": "125", "PP_NODE_DISK_WRITE_MIB_PER_SEC": "100", "PP_NODE_DISK_WRITE_IOPS": "2400"}
        environment = b"PATH=/bin\0" + b"\0".join(f"{key}={value}".encode() for key, value in limits.items()) + b"\0"
        kernel = "259:1 rbps=131072000 wbps=104857600 riops=max wiops=2400\n"
        with patch.object(capacity_workload.subprocess, "check_output", return_value="42\n"), patch.object(
            capacity_workload.Path, "read_bytes", return_value=environment,
        ), patch.object(capacity_workload.Path, "read_text", return_value=kernel) as limit:
            self.assertEqual(capacity_workload.verify_disk_settings(limits)["wiops"], "2400")
            with self.assertRaisesRegex(RuntimeError, "running node has disk settings"):
                capacity_workload.verify_disk_settings({})
            capacity_workload.verify_sleep_setting(False)
            with self.assertRaisesRegex(RuntimeError, "sleep should be on"):
                capacity_workload.verify_sleep_setting(True)
            limit.return_value = kernel.replace("104857600", "524288000")
            with self.assertRaisesRegex(RuntimeError, "kernel limits sandboxes"):
                capacity_workload.verify_disk_settings(limits)

    def test_capacity_sweep_tries_other_spot_zones_before_on_demand(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        from decimal import Decimal
        from threading import Event

        from capacity_acceptance import SpotUnavailable, run_candidate

        attempts = [("spot", "us-east-2b"), ("spot", "us-east-2c"), ("on-demand", "us-east-2b")]
        args = Namespace(sweep=True, zone="us-east-2b", purchase="spot", instance_type="r8i.4xlarge", earlier={}, continue_when_slower=None)
        offers = {"InstanceTypeOfferings": [{"Location": zone} for zone in ("us-east-2b", "us-east-2c")]}
        reserve, refund = Mock(return_value=True), Mock()
        cost = Decimal("0.64")

        def attempt(options, _aws, _capacity, _cost, receipt, _log):
            self.assertEqual((options.purchase, options.zone), attempts.pop(0))
            if options.purchase == "spot":
                receipt.update(instance_never_launched=True, cleanup_inventory={"Reservations": 0})
                raise SpotUnavailable("Spot unavailable")
            return {"passed": True}

        with tempfile.TemporaryDirectory() as folder, patch(
            "capacity_acceptance.qualify", side_effect=attempt,
        ), redirect_stdout(io.StringIO()):
            report = Path(folder) / "qualification.json"
            self.assertTrue(run_candidate(args, Mock(return_value=offers), report, {}, cost, reserve, refund, Event()))
            self.assertEqual([row["maximum_estimated_usd"] for row in json.loads(report.read_text())["attempts"]],
                             ["0", "0", "0.64"])
        self.assertFalse(attempts)
        self.assertEqual(reserve.call_args_list, [call(cost), call(cost)])
        self.assertEqual(refund.call_args_list, [call(cost), call(cost)])

    def test_capacity_cleanup_waits_for_the_tagged_spot_request_to_close(self):
        from capacity_acceptance import attest_cleanup

        run = "ppr-capacity-test"
        request_id = "sir-12345678"
        spot_status = iter([[{"SpotInstanceRequestId": request_id}], [{"SpotInstanceRequestId": request_id}], [], []])

        def aws(service, operation, *args, **kwargs):
            if service == "cloudformation" and operation == "describe-stacks":
                return {"Stacks": [{"StackStatus": "DELETE_COMPLETE"}]}
            if operation == "describe-spot-instance-requests":
                self.assertIn(f"Name=tag:ppr.test,Values={run}", args)
                return {"SpotInstanceRequests": next(spot_status)}
            if operation.startswith("describe-"):
                return dict.fromkeys(("Reservations", "Volumes", "NetworkInterfaces", "Vpcs", "Subnets",
                                      "SecurityGroups", "InternetGateways", "RouteTables", "LaunchTemplates"), [])
            return {}

        client = Mock(side_effect=aws)
        with patch("capacity_acceptance.time.sleep") as sleep:
            inventory = attest_cleanup(client, run, run)
        self.assertEqual(inventory["SpotInstanceRequests"], 0)
        self.assertEqual(sleep.call_count, 2)
        client.assert_any_call("ec2", "cancel-spot-instance-requests", "--spot-instance-request-ids", request_id, change=True)
    def test_vcpu_diagnostics_report_required_and_available_slots(self):
        from fleet_diagnostics import check

        host = Host.__new__(Host)
        host.deployment = {"instance_type": "c7i.metal-24xl", "purchase": "on-demand"}
        host.aws = Mock(side_effect=lambda _, operation, *args: {
            "describe-instance-types": {"InstanceTypes": [{"SupportedUsageClasses": ["on-demand"], "VCpuInfo": {"DefaultVCpus": 96}}]},
            "describe-instances": {"Reservations": [{"Instances": [{"InstanceType": "t3.small",
                                                                   "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": 2}}]}]},
        }[operation])
        result = check("quota:c7i.metal-24xl", lambda: host.check_quota(lambda _: 96), "EC2 vCPU quota", "Free capacity.")
        self.assertFalse(result["ok"])
        self.assertIn("96 vCPUs required, 94 available", result["detail"])

    def test_guided_snapshot_adds_on_demand_prices_and_preserves_spot_rates(self):
        prices = {"regions": {"us-east-2": {"instances": {"c8i.4xlarge": {"spot": "0.2184"}}}}, "sources": {}}
        add_guided_prices(prices)
        instances = prices["regions"]["us-east-2"]["instances"]
        self.assertEqual(set(instances), set(OHIO_ON_DEMAND))
        self.assertEqual(str(instances["c7i.metal-24xl"]["on_demand"]), "4.284")
        self.assertEqual(instances["c8i.4xlarge"]["spot"], "0.2184")

    def test_reviewed_guided_types_render_with_their_virtualization_mode(self):
        types = {
            "c8i.2xlarge": "nested", "c8i.4xlarge": "nested", "c8i.8xlarge": "nested",
            "m8i.2xlarge": "nested", "c7i.metal-24xl": "metal", "m7i.metal-24xl": "metal",
            "r7i.metal-24xl": "metal", "r7iz.metal-16xl": "metal",
        }
        document = template(policy_fixture, PINS | {"instance_types": types},
                            "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        parameter = document["Parameters"]["RuntimeInstanceType"]
        self.assertEqual(parameter["Default"], "c8i.2xlarge")
        self.assertEqual(parameter["AllowedValues"], sorted(types))
        self.assertEqual(document["Mappings"]["RuntimeTypes"],
                         {instance: {"Virtualization": mode} for instance, mode in types.items()})

    def test_scaled_template_outputs_exact_capacity_for_the_selected_type(self):
        types = {"c8i.4xlarge": "nested", "c7i.metal-24xl": "metal"}
        hardware = {
            "c8i.4xlarge": {"max_sandboxes": 16, "sandbox_volume_gib": 161,
                           "sandbox_volume_iops": 3000, "sandbox_volume_throughput": 134},
            "c7i.metal-24xl": {"max_sandboxes": 96, "sandbox_volume_gib": 801,
                               "sandbox_volume_iops": 9600, "sandbox_volume_throughput": 800},
        }
        document = template(policy_fixture, PINS | {"instance_types": types, "hardware_capacity": hardware},
                            "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        metal = document["Mappings"]["RuntimeTypes"]["c7i.metal-24xl"]
        self.assertEqual(metal, {
            "Virtualization": "metal", "RuntimeMaxSandboxes": "96", "RuntimeSandboxVolumeGiB": "801",
            "RuntimeSandboxVolumeIops": "9600", "RuntimeSandboxVolumeThroughput": "800",
        })
        for field in metal.keys() - {"Virtualization"}:
            self.assertEqual(document["Outputs"][field]["Value"],
                             {"Fn::FindInMap": ["RuntimeTypes", {"Ref": "RuntimeInstanceType"}, field]})
        with self.assertRaisesRegex(ValueError, "immutable hardware capacity entry"):
            template(policy_fixture, PINS | {"instance_types": types,
                     "hardware_capacity": {"c8i.4xlarge": hardware["c8i.4xlarge"]}},
                     "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)

    def test_alpha7_socket_fallback_leaves_room_for_one_capabilities_report(self):
        started = time.monotonic()
        deadline_by_op = {}

        for request in ({"op": "fleet.capabilities.v1", "params": {}},
                        {"op": "fleet.preflight.v1", "params": {"instance_type": "fixture"}}):
            handler = Handler.__new__(Handler)
            handler.request = Mock()
            handler.wfile = io.BytesIO()
            handler.rfile = io.BytesIO(encoded(request).encode())
            with (patch("fleet_diagnostics.read"), patch("fleet_diagnostics.protected", return_value="{}"),
                  patch("fleet_diagnostics.checks", return_value={"readiness": []}) as report):
                handler.handle()
                self.assertTrue(handler.wfile.getvalue())
                deadline_by_op[request["op"]] = report.call_args.kwargs["deadline"] - started
        self.assertGreater(deadline_by_op["fleet.capabilities.v1"], 0)
        self.assertGreater(deadline_by_op["fleet.preflight.v1"], 0)
        self.assertLess(sum(deadline_by_op.values()), 27)

    def test_background_diagnostics_preserve_failed_operation_denial(self):
        operation = str(uuid4())
        denial = {"operation_id": operation, "action": "elasticloadbalancing:DescribeCapacityReservation",
                  "code": "aws_access_denied", "message": "AWS denied the apply request."}
        config = {"aws_guard": True, "aws_transport": True, "aws_home": "/fixture",
                  "module_commit": "a" * 40, "host_id": "fixture",
                  "authority": {phase: {"profile": phase, "session_arn_prefix": "runner"} for phase in ("plan", "apply")},
                  "deployment": {"instance_type": "fixture", "account_id": "fixture", "vpc_cidr": "fixture", "name": "fixture"},
                  "starter_profile": {"profile_id": "fixture", "label": "Fixture", "resources": {}}}
        config["deployment"].update(host_count=1, purchase="on-demand", build_digest="fixture")
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "inbox").mkdir()
            (base / "private").mkdir()
            write(base / "progress.json", {"operation_id": operation})
            path = base / "private/aws-guard-denial.json"
            write(path, denial)
            callers = []

            def transport(_config, private, phase, caller, _session):
                callers.append(caller)
                broker = Mock()
                broker.identity.return_value = {"Account": "fixture", "Arn": "runner/probe"}

                def unauthorized(*_args, **_kwargs):
                    if caller != "controller":
                        write(private / path.name, {"operation_id": caller, "action": "ec2:CreateVpc", "code": "aws_access_denied",
                                                    "message": "AWS denied the background IAM probe."})
                    return 403, ElementTree.fromstring("<Error><Code>UnauthorizedOperation</Code></Error>")

                broker.query.side_effect = unauthorized
                return broker

            with (patch("fleet_diagnostics.STATE", base), patch("fleet_diagnostics.Gate", side_effect=lambda *a, **kw: Gate(*a, base=base, **kw)),
                  patch("fleet_diagnostics.Host") as host, patch("fleet_diagnostics.state_backend"),
                  patch("fleet_diagnostics.terraform"), patch("fleet_diagnostics.approval_gate"), patch("fleet_diagnostics.trust"),
                  patch("aws_transport.GuardedTransport", side_effect=transport)):
                report = checks(config, {})
                write(base / "progress.json", {"operation_id": operation, "phase": "empty"})
                completed = checks(config, {})
                self.assertEqual(json.loads(path.read_text()), denial)
                write(base / "progress.json", {"operation_id": operation})
                write(path, {**denial, "code": "stack_status", "action": None, "message": "Old stack status"})
                with patch.object(Gate, "verify_launch_stack", side_effect=[
                    GuardDenied("stack_status", "The latest AWS stack status blocks launch."), None,
                ]) as verify_stack:
                    blocked = checks(config, {})
                    recovered = checks(config, {})
                self.assertEqual(verify_stack.call_count, 2)
            self.assertIn({"id": "aws_guard:stack_status", "ok": False,
                           "detail": "The latest AWS stack status blocks launch.",
                           "remediation": "Check the manager stack in CloudFormation before launching a server."},
                          blocked["readiness"])
            self.assertFalse(any(row["id"] == "aws_guard:stack_status" and not row["ok"] for row in recovered["readiness"]))
            self.assertTrue(callers)
            self.assertEqual(set(callers), {"controller"})
            host.assert_called_with(config, {}, caller="controller")
            self.assertIn(denial["action"] + ": " + denial["message"], [entry["detail"] for entry in report["readiness"]])
            self.assertFalse(any(entry["id"].startswith("aws_guard:") for entry in completed["readiness"]))
            self.assertEqual(json.loads(path.read_text())["message"], "Old stack status")

    def test_diagnostics_report_what_the_last_teardown_check_found(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            operation = str(uuid4())
            (base / "private" / operation).mkdir(parents=True)
            retry = base / "private" / operation / "verify-empty-retry.json"
            check = str(uuid4())
            write(retry, {"attempts": 4, "after": 1_700_000_240, "checked": 1_700_000_000, "code": "remaining", "check": check,
                          "detail": "AWS deleted every resource in the plan. Still in AWS: " + "x" * 2000})
            config = {"deployment": {"instance_type": "c8i.4xlarge"}}
            gate = Mock(current={"operation_id": operation, "phase": "recovery_required"})
            with (patch("fleet_diagnostics.STATE", base), patch("fleet_diagnostics.Gate", return_value=gate),
                  patch("fleet_diagnostics.Host"), patch("fleet_diagnostics.supported", return_value={}),
                  patch("fleet_diagnostics.state_backend"), patch("fleet_diagnostics.terraform"),
                  patch("fleet_diagnostics.approval_gate"), patch("fleet_diagnostics.trust"), patch("fleet_diagnostics.vcpu_quota")):
                def found():
                    return [entry for entry in checks(config, {})["readiness"] if entry["id"].startswith("teardown_check:")]

                entry, = found()
                self.assertEqual((entry["id"], entry["ok"]), (f"teardown_check:remaining:{operation}:{check}", False))
                self.assertRegex(entry["id"], r"\A[a-z0-9_.:-]{1,128}\Z")
                self.assertTrue(entry["detail"].endswith("Last checked at 2023-11-14T22:13:20Z. Next check after 2023-11-14T22:17:20Z."))
                self.assertLessEqual(len(entry["detail"]), 1000)
                write(retry, {"attempts": 1, "after": 0})  # Written by an earlier version.
                self.assertEqual(found(), [])
                write(retry, {"attempts": 1, "after": 0, "checked": 0, "code": "unverified", "detail": "Old."})
                self.assertNotIn("Delete anything", found()[0]["remediation"])

                def finished(path, **options):
                    # The gate passes its check and removes the record just before this read.
                    if path == retry:
                        retry.unlink(missing_ok=True)
                    return read_file(path, **options)

                with patch("fleet_diagnostics.read", side_effect=finished):
                    self.assertEqual(found(), [])
                gate.current["phase"] = "empty"
                write(retry, {"attempts": 1, "after": 0, "checked": 0, "code": "unverified", "detail": "Old."})
                self.assertEqual(found(), [])

    def test_an_unreadable_launch_record_does_not_claim_a_running_server(self):
        with tempfile.TemporaryDirectory() as scratch:
            base, operation = Path(scratch), str(uuid4())
            launch = base / "private" / operation
            launch.mkdir(parents=True)
            config = {"deployment": {"instance_type": "c8i.4xlarge"}, "aws_transport": True, "aws_guard": True}
            gate = Mock(current={"operation_id": operation, "phase": "recovery_required"})
            with (patch("fleet_diagnostics.STATE", base), patch("fleet_diagnostics.Gate", return_value=gate),
                  patch("fleet_diagnostics.Host"), patch("fleet_diagnostics.supported", return_value={}),
                  patch("fleet_diagnostics.state_backend"), patch("fleet_diagnostics.terraform"),
                  patch("fleet_diagnostics.approval_gate"), patch("fleet_diagnostics.trust"), patch("fleet_diagnostics.vcpu_quota")):
                def found():
                    return [(entry["id"], entry["detail"]) for entry in checks(config, {})["readiness"]
                            if entry["id"].startswith(("runtime_launch", "aws_guard:"))]

                gate.interrupted_launch.side_effect = GuardDenied("resource", "S3 throttled the read.")
                self.assertEqual(found(), [("aws_guard:launch_check", "The manager could not finish its check for an interrupted launch.")])
                gate.interrupted_launch.side_effect = None
                gate.interrupted_launch.return_value = None
                self.assertEqual(found(), [])
                gate.interrupted_launch.return_value = (launch, {}, "a" * 64)
                self.assertEqual(found(), [("runtime_launch", "The approved server may be running and incurring AWS charges.")])

                gate.interrupted_launch.return_value = None
                write(launch / "verify-empty-retry.json", {"attempts": 1, "after": 0, "checked": 0, "code": "remaining",
                                                           "detail": "Still in AWS: nat-1."})
                (row, detail), = found()
                self.assertEqual(row, "aws_guard:remaining")
                gate.interrupted_launch.return_value = (launch, {}, "a" * 64)
                self.assertEqual([row for row, _ in found()], ["aws_guard:remaining"], "the server is not on the finished list")
                for unknown in ("server i-0123456789abcdef0. Delete it.", "nat-1. Some checks for anything left behind did not finish: tags."):
                    write(launch / "verify-empty-retry.json", {"attempts": 1, "after": 0, "checked": 0, "code": "remaining",
                                                               "detail": "Still in AWS: " + unknown})
                    self.assertEqual([row for row, _ in found()], ["runtime_launch", "aws_guard:remaining"])
                gate.interrupted_launch.return_value = None
                self.assertRegex(detail, r"^Still in AWS: nat-1\. .*Delete what it lists as still in AWS\.$")
                write(launch / "verify-empty-retry.json", {"attempts": 1, "after": 0, "checked": 0, "code": "remaining",
                                                           "detail": "Still in AWS: vpc-1. Delete vpc-1 on the Your VPCs page."})
                self.assertRegex(found()[0][1], r"The manager repeats this check by itself\.$")
                write(launch / "verify-empty-retry.json", {"attempts": 1, "after": 0, "checked": 0, "code": "unverified",
                                                           "detail": str(UncheckedKinds(["aws_vpc_endpoint"]))})
                self.assertEqual(found(), [("aws_guard:unverified", "This manager version cannot check whether AWS deleted: "
                                                                    "VPC endpoint. Contact support.")])
                gate.current["phase"] = "verified"
                for until, shown in ((time.time() + 60, 1), (time.time() - 60, 0)):
                    write(base / "private/aws-guard-denial.json", {"code": "busy", "message": "Wait.", "operation_id": operation, "until": until})
                    self.assertEqual(found(), [("aws_guard:busy", "Wait.")] * shown)

    def test_provider_warmup_uses_the_pinned_mirror_without_a_backend(self):
        with tempfile.TemporaryDirectory() as folder:
            aws_home = Path(folder)
            mirror = aws_home / "terraform-provider-mirror"
            mirror.mkdir()
            with (
                patch.object(provisioner_bootstrap.os, "fchown"),
                patch.object(provisioner_bootstrap.subprocess, "run") as terraform,
            ):
                provisioner_bootstrap.prepare_provider(aws_home)
            terraform.assert_called_once()
            args, = terraform.call_args.args
            self.assertEqual(args, ["/usr/local/bin/terraform", "init", "-backend=false",
                                    "-input=false", "-lockfile=readonly", "-no-color"])
            options = terraform.call_args.kwargs
            self.assertEqual(options["cwd"], provisioner_terraform.ROOT)
            self.assertTrue(options["check"])
            config = aws_home / "terraform.rc"
            self.assertEqual(options["env"]["TF_CLI_CONFIG_FILE"], str(config))
            self.assertEqual(options["env"]["AWS_EC2_METADATA_DISABLED"], "true")
            self.assertIn(f'filesystem_mirror {{ path = "{mirror}" }}', config.read_text())

    def test_provider_warmup_overlaps_local_setup_and_blocks_aws_on_failure(self):
        provider_started, installation_done = Event(), Event()
        failure = subprocess.CalledProcessError(1, ["terraform", "init"])

        def prepare_provider(_aws_home):
            provider_started.set()
            self.assertTrue(installation_done.wait(timeout=5))
            raise failure

        def configure_installation(*_args):
            self.assertTrue(provider_started.wait(timeout=5))
            installation_done.set()
            return {}, {}, None

        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder)
            (bundle / "release.json").write_text('{"module_commit":"test-pin"}')
            with patch.multiple(
                provisioner_bootstrap,
                STATE=bundle / "state",
                private_directory=Mock(),
                install_controller_files=Mock(),
                install_module=Mock(),
                prepare_provider=prepare_provider,
                configure_installation=configure_installation,
                initialize_installation=Mock(),
            ), patch.object(provisioner_bootstrap.shutil, "copytree"):
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    provisioner_bootstrap.configure({}, bundle, Mock())
                self.assertIs(error.exception, failure)
                provisioner_bootstrap.initialize_installation.assert_not_called()

    def test_completed_early_terraform_skips_duplicate_init(self):
        configured = ({}, {}, None)
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder)
            (bundle / "release.json").write_text('{"module_commit":"test-pin"}')
            with patch.multiple(
                provisioner_bootstrap,
                STATE=bundle / "state",
                private_directory=Mock(),
                install_controller_files=Mock(),
                install_module=Mock(),
                prepare_provider=Mock(),
                configure_installation=Mock(return_value=configured),
                initialize_installation=Mock(),
            ), patch.object(provisioner_bootstrap.shutil, "copytree"):
                config = {}
                provisioner_bootstrap.configure(config, bundle, Mock(), provider_ready=True)
                provisioner_bootstrap.install_module.assert_not_called()
                provisioner_bootstrap.prepare_provider.assert_not_called()
                provisioner_bootstrap.initialize_installation.assert_called_once_with(config, *configured)

    def test_bootstrap_retries_host_identity_in_place_with_a_bounded_request(self):
        from aws_guard import request_deadline

        config, document, host = {}, {}, object()
        deadlines = []

        def connect(_document, _config, **_kwargs):
            deadlines.append(request_deadline.get())
            if len(deadlines) == 1:
                raise TimeoutError("STS connect timed out")
            return host

        with patch("fleet_host.Host", side_effect=connect) as connect_host, patch.multiple(
            provisioner_bootstrap, milestone=Mock(), time=Mock(),
        ):
            provisioner_bootstrap.time.monotonic.side_effect = [100, 110]
            self.assertIs(provisioner_bootstrap.initialize_host(document, config), host)
            self.assertEqual(connect_host.call_args_list, [call(document, config, caller="controller")] * 2)
            self.assertEqual(deadlines, [108, 118])
            self.assertIsNone(request_deadline.get())
            provisioner_bootstrap.time.sleep.assert_called_once_with(1)

        refused = GuardDenied("role", "wrong session")
        with patch("fleet_host.Host", side_effect=refused) as connect_host:
            with self.assertRaises(GuardDenied):
                provisioner_bootstrap.initialize_host(document, config)
        connect_host.assert_called_once()
        self.assertIsNone(request_deadline.get())

    def test_enrollment_retry_keeps_the_completed_manager_preparation(self):
        with tempfile.TemporaryDirectory() as folder:
            scratch = Path(folder)
            config_file = scratch / "config.json"
            config_file.write_text("{}")
            failure = subprocess.CalledProcessError(1, ["systemctl", "start", "pilot-controller-enrollment.service"])

            def write_file(path, body, *_args):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)

            with patch.multiple(
                provisioner_bootstrap,
                CONF=scratch,
                UNITS=scratch / "units",
                __file__=str(scratch / "provisioner_bootstrap.py"),
                configure=Mock(), early_terraform=Mock(return_value=True), install_release=Mock(),
                private_directory=Mock(), atomic_write=write_file, run=Mock(side_effect=[failure, None, None, None]),
                milestone=Mock(),
            ), patch("provisioner_bootstrap.pwd.getpwnam", return_value=Mock()), patch.object(
                provisioner_bootstrap.sys, "argv", ["provisioner_bootstrap.py", str(config_file)],
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    provisioner_bootstrap.main()
                self.assertTrue((scratch / "fleet-prepared").exists())
                self.assertFalse((scratch / "fleet-enabled").exists())
                provisioner_bootstrap.main()
                provisioner_bootstrap.configure.assert_called_once()
                provisioner_bootstrap.early_terraform.assert_called_once()
                provisioner_bootstrap.install_release.assert_called_once()
                self.assertTrue((scratch / "fleet-enabled").exists())

    def test_bootstrap_seeds_the_bucket_only_after_stack_enrollment(self):
        gate = Mock()
        failure = subprocess.CalledProcessError(1, ["systemctl", "start", "pilot-controller-enrollment.service"])
        with (patch("fleet_gate.Gate", return_value=gate),
              patch("provisioner_bootstrap.socket.create_connection"),
              patch("provisioner_bootstrap.subprocess.run"),
              patch("provisioner_bootstrap.initialize_host"),
              patch("provisioner_bootstrap.sys.path", list(sys.path)),
              patch("provisioner_bootstrap.run", side_effect=[failure, None]) as enroll):
            args = ({}, {"early_stack": True}, {}, Path("fixture.json"))
            with self.assertRaises(subprocess.CalledProcessError):
                provisioner_bootstrap.initialize_installation(*args)
            gate.runtime.assert_not_called()
            gate.aws_transport.assert_not_called()
            provisioner_bootstrap.initialize_installation(*args)
        self.assertEqual(enroll.call_args_list, [call("systemctl", "start", "pilot-controller-enrollment.service")] * 2)
        gate.runtime.assert_called_once_with(gate.environment.return_value, "seed-state", Path("fixture.json"))
        gate.aws_transport.return_value.seed_control.assert_called_once_with()

    def test_state_readiness_checks_the_fixed_backend_through_the_broker(self):
        host = Mock()
        host.gate = {"aws_transport": True}
        host.config = {"profile": "host"}
        host.deployment = {"account_id": "123456789012", "state": {"bucket": "fixed-state", "key": "fleet/terraform.tfstate",
                                                               "use_lockfile": True}}
        sec_fields = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        public = "<PublicAccessBlockConfiguration>" + "".join(f"<{key}>true</{key}>" for key in sec_fields) + "</PublicAccessBlockConfiguration>"
        policy = {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                  "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                  "Resource": ["arn:aws:s3:::fixed-state", "arn:aws:s3:::fixed-state/*"]}]}
        broker = host.audit_guard.transport.return_value
        responses = {
            "/fixed-state?versioning": b'<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>',
            "/fixed-state?encryption": b"<ServerSideEncryptionConfiguration><Rule/></ServerSideEncryptionConfiguration>",
            "/fixed-state?publicAccessBlock": public.encode(),
            "/fixed-state?policy": json.dumps(policy).encode(),
            "/fixed-state/fleet/terraform.tfstate": b"",
        }
        def respond(_service, _method, path, _headers, _body):
            return (403, {}, b"") if path not in responses else (200, {}, responses[path])

        broker.dispatch.side_effect = respond
        self.assertIn("Versioned encrypted state", state_backend(lambda: host))
        host.aws.assert_not_called()
        self.assertCountEqual([call.args[:3] for call in broker.dispatch.call_args_list], [
            ("s3", "GET", "/fixed-state?versioning"), ("s3", "GET", "/fixed-state?encryption"),
            ("s3", "GET", "/fixed-state?publicAccessBlock"), ("s3", "GET", "/fixed-state?policy"),
            ("s3", "HEAD", "/fixed-state/fleet/terraform.tfstate"),
        ])
        del responses["/fixed-state/fleet/terraform.tfstate"]
        with self.assertRaisesRegex(ValueError, "state backend"):
            state_backend(lambda: host)

    def test_failed_state_check_returns_while_a_sibling_is_in_flight(self):
        host = Mock()
        host.gate = {"aws_transport": True}
        host.config = {"profile": "host"}
        host.deployment = {"account_id": "123456789012", "state": {"bucket": "fixed-state", "key": "fleet/state"}}
        slow_started = Event()
        release = Event()
        returned = Event()
        deadlines = []
        errors = []
        authentication_deadlines = []

        def authenticate():
            authentication_deadlines.append(request_deadline.get())
            return host

        def respond(_service, _method, path, _headers, _body):
            deadlines.append(request_deadline.get())
            if path.endswith("?versioning"):
                slow_started.set()
                release.wait(timeout=4)
            elif path.endswith("?encryption"):
                slow_started.wait(timeout=2)
                return 403, {}, b""
            return 200, {}, b""

        def run_check():
            try:
                state_backend(authenticate)
            except ValueError as error:
                errors.append(str(error))
            finally:
                returned.set()

        host.audit_guard.transport.return_value.dispatch.side_effect = respond
        checker = Thread(target=run_check)
        checker.start()
        try:
            self.assertTrue(returned.wait(timeout=2))
            self.assertEqual(errors, ["AWS could not verify the state backend"])
            self.assertNotIn(None, deadlines)
            self.assertEqual(len(set(deadlines)), 1)
            self.assertEqual(authentication_deadlines, [deadlines[0]])
            calls = host.audit_guard.transport.return_value.dispatch.call_count
            with patch("fleet_diagnostics.STATE_CHECK_TIMEOUT", 0.05):
                with self.assertRaisesRegex(TimeoutError, "diagnostics are busy"):
                    state_backend(authenticate)
            self.assertEqual(host.audit_guard.transport.return_value.dispatch.call_count, calls)
            self.assertEqual(len(authentication_deadlines), 1)
        finally:
            release.set()
            checker.join(timeout=5)

    def test_installed_controller_imports_run_without_the_unpacked_bundle(self):
        bundle = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            library = root / "lib"
            units = root / "units"
            units.mkdir()

            def copy(path, data, _mode):
                path.write_bytes(data)

            with patch.multiple(provisioner_bootstrap, LIB=library, UNITS=units, atomic_write=copy), \
                    patch.object(provisioner_bootstrap.os, "chown"):
                provisioner_bootstrap.install_controller_files(bundle)
            for unit in ("pilot-backup-cleanup.service", "pilot-backup-cleanup-review.service"):
                cleanup_service = (units / unit).read_text().splitlines()
                self.assertIn("ReadWritePaths=/var/lib/paperplanes-fleet-ops/private", cleanup_service)
                self.assertIn("TimeoutStopSec=45s", cleanup_service)
                self.assertIn("Environment=TMPDIR=/var/lib/paperplanes-fleet-ops/private", cleanup_service)
                self.assertIn("MemoryMax=384M", cleanup_service)
                self.assertIn("MemorySwapMax=0", cleanup_service)
                self.assertIn("OOMPolicy=continue", cleanup_service)
            self.assertIn("OOMScoreAdjust=-500", (units / "pilot-fleet-gate.service").read_text().splitlines())

            subprocess.run([sys.executable, "-I", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                            "import fleet_diagnostics, aws_transport, ssm_transport, automatic_capacity_service", str(library)],
                           cwd=root, check=True, timeout=10)

    def test_enables_cleanup_timer_only_when_the_verified_binary_is_enabled(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            config = root / "config.json"
            config.write_text("{}", encoding="utf-8")
            (root / "fleet-enabled").touch()
            unit = call("systemctl", "enable", "--now", "pilot-backup-cleanup.timer", "pilot-backup-cleanup-review.timer")
            with patch.object(provisioner_bootstrap, "CONF", root), patch.object(provisioner_bootstrap, "run") as run, \
                    patch.object(provisioner_bootstrap.pwd, "getpwnam"), patch.object(sys, "argv", ["bootstrap", str(config)]):
                provisioner_bootstrap.main()
                self.assertNotIn(unit, run.call_args_list)
                run.reset_mock()
                (root / "backup-cleanup-enabled").touch()
                provisioner_bootstrap.main()
                self.assertIn(unit, run.call_args_list)

    def test_public_spot_teardown_iam_and_broker_cover_the_provider_destroy_path(self):
        from render_provisioner import transport_operations

        # Use the real module policy when validating a reviewed runtime pin. CI
        # uses the provider actions below as fixture input and checks role routing.
        deletes = {
            "ec2": ("TerminateInstances CancelSpotInstanceRequests DeleteKeyPair DeleteLaunchTemplate "
                    "DeleteVpc DeleteSubnet DetachInternetGateway DeleteInternetGateway DeleteNatGateway "
                    "ReleaseAddress DisassociateRouteTable DeleteRouteTable DeleteSecurityGroup "
                    "RevokeSecurityGroupEgress RevokeSecurityGroupIngress"),
            "iam": "DeleteRole DeleteRolePolicy RemoveRoleFromInstanceProfile DeleteInstanceProfile",
            "elasticloadbalancing": "DeleteLoadBalancer DeregisterTargets DeleteTargetGroup DeleteListener DeleteRule",
            "route53": "ChangeResourceRecordSets",
            "logs": "DeleteLogGroup DeleteLogStream",
        }
        lookups = {
            "ec2": ("DescribeInstances DescribeInstanceAttribute DescribeInstanceStatus DescribeSpotInstanceRequests DescribeKeyPairs "
                    "DescribeLaunchTemplates DescribeLaunchTemplateVersions DescribeVpcs DescribeSubnets "
                    "DescribeInternetGateways DescribeNatGateways DescribeAddresses DescribeAddressesAttribute "
                    "DescribeRouteTables DescribeSecurityGroups DescribeSecurityGroupRules DescribeNetworkInterfaces DescribeVolumes"),
            "iam": "GetRole GetRolePolicy GetInstanceProfile ListInstanceProfilesForRole ListRoleTags ListInstanceProfileTags",
            "elasticloadbalancing": ("DescribeLoadBalancers DescribeLoadBalancerAttributes DescribeCapacityReservation "
                                     "DescribeTargetHealth DescribeTargetGroups DescribeTargetGroupAttributes DescribeListeners "
                                     "DescribeListenerAttributes DescribeListenerCertificates DescribeRules DescribeTags"),
            "route53": "GetHostedZone ListHostedZones ListResourceRecordSets GetChange",
            "acm": "ListCertificates DescribeCertificate ListTagsForCertificate",
            "logs": "DescribeLogGroups DescribeLogStreams ListTagsForResource",
            "cloudformation": "DescribeStacks ListStackResources",
            "s3": "GetBucketLocation ListBucket ListBucketVersions GetObjectVersion GetObject",
        }
        def action_set(actions):
            return {service + ":" + action for service, values in actions.items() for action in values.split()}

        destroy = action_set(deletes)
        required = destroy | action_set(lookups) | {"acm:DeleteCertificate", "s3:PutObject", "s3:DeleteObject"}

        def runtime_fixture(deployment):
            fixture = policy_fixture(deployment)
            runner = fixture["provisioner"]["Statement"]
            runner.append({"Effect": "Allow", "Action": sorted((destroy - {"route53:ChangeResourceRecordSets"}) | {
                "ec2:Describe*", "elasticloadbalancing:Describe*",
                "iam:GetRole", "iam:GetRolePolicy", "iam:GetInstanceProfile", "iam:ListInstanceProfilesForRole",
                "route53:GetHostedZone", "route53:ListHostedZones", "route53:ListResourceRecordSets", "route53:GetChange",
                "acm:ListTagsForCertificate", "logs:DescribeLogGroups", "logs:DescribeLogStreams", "logs:ListTagsForResource",
            }), "Resource": "*"})
            runner.append({"Effect": "Allow", "Action": ["route53:ChangeResourceRecordSets"], "Resource": "*",
                           "Condition": {"ForAllValues:StringEquals": {"route53:ChangeResourceRecordSetsActions": ["UPSERT", "DELETE"]}}})
            fixture["backend"]["Statement"].append({"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
                                                      "Resource": f"arn:aws:s3:::{BUCKET}"})
            return fixture

        runtime_policy_path = os.environ.get("PPR_TEST_RUNTIME_POLICY")
        if runtime_policy_path:
            from runpy import run_path
            runtime_policies = run_path(runtime_policy_path)["policies"]
        else:
            runtime_policies = runtime_fixture
        pins = {**PINS, "deployment": {**PINS["deployment"], "contract_version": 1, "purchase": "spot"}}
        document = template(runtime_policies, pins, "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        broker = transport_operations(role_policies(runtime_policies, pins))
        def iam_actions(role):
            actions = set()
            for logical, resource in document["Resources"].items():
                if logical.startswith(role + "Policy"):
                    for statement in resource["Properties"]["PolicyDocument"]["Statement"]:
                        value = statement["Action"]
                        actions.update(value if isinstance(value, list) else [value])
            return actions

        iam = {role: iam_actions(role) for role in ("Plan", "Bootstrap", "Apply", "Teardown", "Host")}
        for role, actions in iam.items():
            self.assertEqual(actions, set(broker[role.lower()]), role)
            self.assertNotIn("ec2:DisassociateAddress", actions, role)
        self.assertEqual(required - iam["Teardown"], set())
        self.assertTrue({"ec2:TerminateInstances", "ec2:ReleaseAddress", "acm:DeleteCertificate"}
                        .isdisjoint(iam["Plan"] | iam["Apply"] | iam["Host"] | iam["Bootstrap"]))
        self.assertNotIn("ec2:RunInstances", iam["Teardown"])

    def test_the_extra_server_role_exists_only_when_pinned_and_reaches_only_its_slot(self):
        artifact = "https://release.example/v2.tar.gz", "a" * 64, 12345
        default = template(policy_fixture, PINS, *artifact)
        enabled = template(policy_fixture, PINS | {"extra_server": True}, *artifact)
        self.assertNotIn("ExtraRole", default["Resources"])
        self.assertNotIn("extra_role", json.dumps(default))
        self.assertEqual({name for name in enabled["Resources"] if name not in default["Resources"]},
                         {"ExtraRole", "ExtraPolicy0"})
        self.assertIn('extra_role', json.dumps(enabled["Resources"]["ControllerLaunch"]))
        role = enabled["Resources"]["ExtraRole"]["Properties"]
        self.assertEqual(role["ManagedPolicyArns"], [{"Ref": "ExtraPolicy0"}])
        trust, = role["AssumeRolePolicyDocument"]["Statement"]
        self.assertEqual((trust["Principal"], trust["Action"]),
                         ({"AWS": {"Fn::GetAtt": ["ControllerRole", "Arn"]}}, "sts:AssumeRole"))
        statements = enabled["Resources"]["ExtraPolicy0"]["Properties"]["PolicyDocument"]["Statement"]

        def values(item):
            return item if isinstance(item, list) else [item]

        self.assertEqual({action for statement in statements for action in values(statement["Action"])}, {
            "ec2:DescribeInstances", "ec2:DescribeVolumes", "ec2:RunInstances", "ec2:CreateTags",
            "ec2:TerminateInstances", "pricing:GetProducts", "iam:PassRole"})
        for statement in statements:
            condition = json.dumps(statement.get("Condition", {}))
            if statement["Action"] in ("ec2:TerminateInstances", "ec2:CreateTags"):
                self.assertIn("PaperplanesElasticSlot", condition)
                self.assertIn("PaperplanesDeployment", condition)
            if statement["Action"] == "ec2:CreateTags":
                self.assertEqual(statement["Condition"]["StringEquals"]["ec2:CreateAction"], "RunInstances")
            if statement["Action"] == "ec2:RunInstances":
                self.assertRegex(condition, "PaperplanesElasticSlot|IsLaunchTemplateResource|PaperplanesDeployment")
        installation = statements[2]["Condition"]["StringEquals"]["aws:ResourceTag/PaperplanesDeployment"]
        self.assertIn("SetupAttemptId", json.dumps(installation))

        def launch_allowed(kind, tag=None, from_template=False):
            """One part of a launch, as AWS describes it to the role."""
            facts = {"aws:RequestedRegion": {"Fn::Sub": "${AWS::Region}"}, "aws:ResourceTag/PaperplanesDeployment": tag,
                     "ec2:IsLaunchTemplateResource": str(from_template).lower()}
            return any(
                f":{kind}/*" in json.dumps(arn)
                for statement in statements if statement["Action"] == "ec2:RunInstances"
                and all(facts.get(key) == value for test in statement["Condition"].values() for key, value in test.items())
                for arn in values(statement["Resource"]))

        instance, = (statement for statement in statements if "ec2:InstanceType" in json.dumps(statement))
        self.assertEqual(instance["Condition"]["StringEquals"]["ec2:InstanceType"], ["c8i.2xlarge", "c8i.4xlarge"])
        # AWS describes the subnet and group of the slot's interface as not from the template.
        for kind in ("subnet", "security-group"):
            self.assertTrue(launch_allowed(kind, installation), kind)
            self.assertFalse(launch_allowed(kind, "another-setup"), kind)
            self.assertFalse(launch_allowed(kind), kind)
            self.assertFalse(launch_allowed(kind, from_template=True), kind)
        for kind in ("image", "key-pair"):
            self.assertTrue(launch_allowed(kind, from_template=True), kind)
            self.assertFalse(launch_allowed(kind, installation), kind)

    def test_cleanup_delete_access_is_confined_to_the_manager_maintenance_role(self):
        args = policy_fixture, PINS | {"sandbox_backups": True}
        artifact = "https://release.example/v2.tar.gz", "a" * 64, 12345
        default = template(*args, *artifact)
        self.assertNotIn("BackupCleanupRole", default["Resources"])
        deployed = args[1]["deployment"] | {"runtime": {"tag": "v0.1.0-fixture"}}
        enabled = template(args[0], args[1] | {"backup_cleanup_binary_sha256": "b" * 64, "deployment": deployed}, *artifact)
        self.assertEqual(enabled["Outputs"]["SandboxBackupCleanupRuntimeTag"],
                         {"Value": "v0.1.0-fixture", "Condition": "BackupsEnabled"})
        role = enabled["Resources"]["BackupCleanupRole"]
        self.assertEqual(role["Condition"], "BackupsEnabled")
        props = role["Properties"]
        self.assertEqual(props["AssumeRolePolicyDocument"]["Statement"][0]["Principal"],
                         {"AWS": {"Fn::GetAtt": ["ControllerRole", "Arn"]}})
        statements = props["Policies"][0]["PolicyDocument"]["Statement"]
        actions = {action for entry in statements if entry["Effect"] == "Allow" for action in
                   (entry["Action"] if isinstance(entry["Action"], list) else [entry["Action"]])}
        self.assertEqual(actions, {"s3:ListBucket", "s3:GetBucketVersioning", "s3:GetObject", "s3:DeleteObject", "s3:PutObject"})
        for statement in statements:
            self.assertEqual(statement["Condition"]["StringEquals"]["s3:ResourceAccount"], {"Ref": "AWS::AccountId"})
        scope = "arn:${AWS::Partition}:s3:::${BackupBucket}/paperplanes/hosted/${ConsoleAccountId}/v1/"
        get_keys, delete_keys, put_keys, denied_deletes, denied_reads = [
            [arn["Fn::Sub"][0].removeprefix(scope) for arn in statement["Resource"]] for statement in statements[2:]
        ]
        self.assertEqual(put_keys, [
            "coordination.json", "maintenance/cleanup-started", "maintenance/cleanup-policy.json", "maintenance/cleanup-chunks-v1.json",
        ])
        self.assertEqual(set(get_keys), {*delete_keys, *put_keys})
        list_prefix = statements[0]["Condition"]["StringLike"]["s3:prefix"]["Fn::Sub"]
        self.assertEqual(list_prefix, "paperplanes/hosted/${ConsoleAccountId}/v1/*")
        self.assertTrue(all(fnmatchcase("paperplanes/hosted/${ConsoleAccountId}/v1/" + key, list_prefix)
                            for key in put_keys))
        self.assertEqual(delete_keys, ["manifests/*", "chunks/*", "self-test/?*/manifest.json", "self-test/?*/chunk",
                                       "self-test/?*/lease", "maintenance/cleanup-chunks-v1.json"])
        self.assertEqual(denied_deletes, ["self-test/*/*/*"])
        self.assertEqual(denied_reads, ["chunks/*"])
        self.assertEqual(statements[5]["Effect"], "Deny")
        self.assertEqual(statements[5]["Action"], ["s3:GetObject", "s3:DeleteObject"])
        self.assertEqual(statements[6]["Effect"], "Deny")
        self.assertEqual(statements[6]["Action"], "s3:GetObjectVersion")
        self.assertNotIn("s3:DeleteObject", json.dumps(enabled["Resources"]["RuntimeBoundary"]))
        self.assertNotIn("BackupCleanupRole", json.dumps(enabled["Resources"]["ApplyRole"]))

    def test_guided_backups_are_optional_retained_and_namespace_scoped(self):
        stack = template(policy_fixture, PINS | {"sandbox_backups": True}, "https://release.example/v2.tar.gz", "a" * 64, 12345)
        self.assertEqual(stack["Parameters"]["SandboxBackups"]["Default"], "off")
        resources = stack["Resources"]
        bucket, policy = (resources[name] for name in ("SandboxBackupBucket", "SandboxBackupBucketPolicy"))
        for resource in (bucket, policy):
            self.assertEqual(resource["Condition"], "CreateSandboxBackupBucket")
            self.assertEqual(resource["DeletionPolicy"], "RetainExceptOnCreate")
        self.assertNotIn("LifecycleConfiguration", bucket["Properties"])
        self.assertTrue(all(bucket["Properties"]["PublicAccessBlockConfiguration"].values()))
        self.assertIn("BucketEncryption", bucket["Properties"])
        self.assertIn("aws:SecureTransport", json.dumps(policy["Properties"]))
        self.assertIn("ExistingSandboxBackupBucket", json.dumps(stack["Outputs"]["SandboxBackupBucket"]))
        status_attached = resources["StatusRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        status_backup, = [grant["Fn::If"][1] for grant in status_attached if grant.get("Fn::If", [None])[0] == "BackupsEnabled"]
        self.assertEqual(status_backup["Action"], "s3:GetBucketLocation")
        self.assertEqual(status_backup["Resource"], {"Fn::Sub": [
            "arn:${AWS::Partition}:s3:::${BackupBucket}", {"BackupBucket": stack["Outputs"]["SandboxBackupBucket"]["Value"]},
        ]})
        for role in ("Plan", "Apply", "Teardown"):
            policy = role + "BackupEndpointPolicy"
            self.assertIn({"Fn::If": ["BackupsEnabled", {"Ref": policy}, {"Ref": "AWS::NoValue"}]},
                          resources[role + "Role"]["Properties"]["ManagedPolicyArns"])
        boundary = resources["RuntimeBoundary"]["Properties"]["PolicyDocument"]["Statement"]
        grants = [json.dumps(statement) for statement in boundary if statement.get("Fn::If", [None])[0] == "BackupsEnabled"]
        self.assertEqual(len(grants), 2)
        for grant in grants:
            self.assertIn("paperplanes/hosted/${ConsoleAccountId}/v1/*", grant)
            self.assertIn("s3:ResourceAccount", grant)
            self.assertNotIn("Delete", grant)

    def test_backup_terraform_grants_only_scoped_read_write_and_s3_gateway(self):
        module = Path(__file__).with_name("guided-backup.tf").read_text()
        self.assertNotIn('"s3:DeleteObject', module)
        self.assertNotIn('"s3:*"', module)
        self.assertIn('Action   = ["s3:GetObject", "s3:PutObject"]', module)
        self.assertIn('Resource = "${local.backup_arn}/${local.backup_namespace}*"', module)
        self.assertIn('"s3:prefix" = "${local.backup_namespace}*"', module)
        self.assertIn('backup_namespace = var.guided_backup == null ? "" : "paperplanes/hosted/${var.guided_backup.account}/v1/"', module)
        self.assertIn('vpc_endpoint_type = "Gateway"', module)
        self.assertIn('service_name      = "com.amazonaws.${var.deployment.region}.s3"', module)
        self.assertNotIn('policy            =', module.split('resource "aws_vpc_endpoint" "guided_backup"')[1])

    def test_rendered_stack_uses_a_pinned_bundle_and_scoped_customer_roles(self):
        document = template(policy_fixture, PINS, "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        group = document["Resources"]["ControllerSecurityGroup"]["Properties"]
        self.assertNotIn("SecurityGroupIngress", group)
        self.assertCountEqual(group["SecurityGroupEgress"], [
            {"IpProtocol": protocol, "FromPort": port, "ToPort": port, "CidrIp": "0.0.0.0/0"}
            for protocol, port in (("tcp", 443), ("udp", 53), ("tcp", 53))
        ])
        result = document["Resources"]
        self.assertEqual(REVISION, document["Outputs"]["ControllerBootstrapRevision"]["Value"])
        self.assertEqual(result["StateBucket"]["Properties"]["VersioningConfiguration"], {"Status": "Enabled"})
        self.assertTrue(all(result["StateBucket"]["Properties"]["PublicAccessBlockConfiguration"].values()))
        transport, = result["StateBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(transport["Effect"], "Deny")
        self.assertEqual(transport["Condition"], {"Bool": {"aws:SecureTransport": "false"}})
        assume, audit, *records = result["ControllerAssume"]["Properties"]["PolicyDocument"]["Statement"]
        self.assertEqual(assume["Action"], "sts:AssumeRole")
        self.assertEqual(set(arn["Fn::GetAtt"][0] for arn in assume["Resource"]),
                         {"ApplyRole", "PlanRole", "BootstrapRole", "TeardownRole", "HostRole"})
        self.assertEqual([row["Action"] for row in records], ["s3:GetObject", "s3:PutObject", "s3:PutObject"])
        self.assertEqual(audit["Action"], "logs:PutLogEvents")
        self.assertTrue(audit["Resource"]["Fn::Sub"].endswith(":log-stream:controller"))
        self.assertEqual(result["ControllerAuditLog"]["Properties"]["RetentionInDays"], {"Ref": "AuditRetentionDays"})
        for logical in ("ControllerAuditLog", "ControllerAuditStream"):
            self.assertEqual(result[logical]["DeletionPolicy"], "RetainExceptOnCreate")
            self.assertEqual(result[logical]["UpdateReplacePolicy"], "Retain")
        def statements(role):
            return [item for logical, policy in result.items() if logical.startswith(role + "Policy")
                    for item in policy["Properties"]["PolicyDocument"]["Statement"]]
        def permits(role, action):
            return [item for item in statements(role) if action in item["Action"]]
        lock_write, = permits("Plan", "s3:PutObject")
        self.assertIn("terraform.tfstate.tflock", json.dumps(lock_write["Resource"]))
        seed, = permits("Bootstrap", "s3:PutObject")
        self.assertEqual(seed["Condition"], {"StringEquals": {"s3:if-none-match": "*"}})
        self.assertIn("terraform.tfstate", json.dumps(seed["Resource"]))
        self.assertNotIn(".tflock", json.dumps(seed["Resource"]))
        self.assertEqual(permits("Teardown", "ec2:RunInstances"), [])
        stack_read, = permits("Teardown", "cloudformation:ListStackResources")
        self.assertEqual(stack_read["Resource"], {"Ref": "AWS::StackId"})
        history_list, = permits("Teardown", "s3:ListBucketVersions")
        self.assertIn("s3:prefix", history_list["Condition"]["StringEquals"])
        history_read, = permits("Teardown", "s3:GetObjectVersion")
        resources = json.dumps(history_read["Resource"])
        for key in ("terraform.tfstate", "controller-launch.json", "controller-certificate.json",
                    "controller-extra-certificate.json"):
            self.assertIn(key, resources)
        self.assertNotIn(".tflock", resources)
        for role in ("Plan", "Apply", "Bootstrap", "Host"):
            self.assertEqual(permits(role, "s3:GetObjectVersion"), [])
            self.assertEqual(permits(role, "cloudformation:ListStackResources"), [])
        self.assertEqual(permits("Teardown", "ec2:ModifyInstanceAttribute"), [])
        self.assertEqual(permits("Apply", "ec2:ModifyInstanceAttribute"), [])
        self.assertEqual(permits("Apply", "ec2:TerminateInstances"), [])
        terminate, = permits("Teardown", "ec2:TerminateInstances")
        self.assertIn("aws:ResourceTag/PaperplanesDeployment", terminate["Condition"]["StringEquals"])
        self.assertNotIn("AWS-RunShellScript", json.dumps(statements("Host")))
        ssm_document = result["RuntimeHostDocument"]["Properties"]["Content"]
        self.assertEqual(ssm_document["parameters"]["Operation"]["allowedValues"], ["Bootstrap", "RetrySetup", "HostKey"])
        launch = result["ControllerLaunch"]["Properties"]["LaunchTemplateData"]
        self.assertNotIn("IamInstanceProfile", launch)
        profile_name = {"Fn::Sub": "${AWS::StackName}-profile"}
        self.assertEqual(result["ControllerProfile"]["Properties"]["InstanceProfileName"], profile_name)
        self.assertEqual(result["Controller"]["Properties"]["IamInstanceProfile"], profile_name)
        self.assertNotIn("ControllerProfile", result["Controller"]["DependsOn"])
        self.assertIn("ControllerAssume", result["Controller"]["DependsOn"])
        self.assertEqual(result["ControllerProfile"]["Properties"]["Roles"], [{"Ref": "ControllerRole"}])
        tags = {spec["ResourceType"]: {tag["Key"]: tag["Value"] for tag in spec["Tags"]}
                for spec in launch["TagSpecifications"]}
        expected_tags = {CONTROLLER_STACK_TAG: {"Ref": "AWS::StackId"},
                         "PaperplanesDeployment": document["Outputs"]["Installation"]["Value"]}
        self.assertEqual(tags, {"volume": expected_tags, "network-interface": expected_tags})
        instance = result["Controller"]["Properties"]
        self.assertNotIn("UserData", instance)
        self.assertEqual(instance["LaunchTemplate"], {
            "LaunchTemplateId": {"Ref": "ControllerLaunch"}, "Version": {"Fn::GetAtt": ["ControllerLaunch", "LatestVersionNumber"]},
        })
        script, _ = launch["UserData"]["Fn::Base64"]["Fn::Sub"]
        self.assertIn('"applies_per_hour": "${MaxAppliesPerHour}"', script)
        self.assertEqual(launch["CreditSpecification"]["CpuCredits"], {"Ref": "ControllerCpuCredits"})
        self.assertEqual(document["Parameters"]["ControllerCpuCredits"]["Default"], "unlimited")
        self.assertEqual(document["Parameters"]["ControllerCpuCredits"]["AllowedValues"], ["standard", "unlimited"])
        self.assertIn("a" * 64, script)
        self.assertIn('"aws_account": "${AWS::AccountId}"', script)
        self.assertLess(script.index("systemctl start --no-block pilot-controller-enrollment.service"), script.index("dnf install"))
        self.assertEqual(document["Parameters"]["ExpectedAccountId"],
                         {"Type": "String", "Default": "", "AllowedPattern": "([0-9]{12})?"})
        self.assertRegex("signup-" + "x" * 48, "^" + document["Parameters"]["ConsoleAccountId"]["AllowedPattern"] + "$")
        location = document["Rules"]["ExpectedLocation"]["Assertions"]
        self.assertEqual(location[0]["Assert"], {"Fn::Or": [
            {"Fn::Equals": [{"Ref": "ExpectedAccountId"}, ""]},
            {"Fn::Equals": [{"Ref": "ExpectedAccountId"}, {"Ref": "AWS::AccountId"}]},
        ]})
        self.assertEqual(location[1]["Assert"], {"Fn::Equals": [{"Ref": "ExpectedRegion"}, {"Ref": "AWS::Region"}]})
        self.assertIn("--max-filesize 12345", script)
        self.assertLess(len(script) + 8192, 16 * 1024)
        self.assertIn("OnActiveSec=1s\nOnUnitInactiveSec=30s\nAccuracySec=1s", script)
        self.assertEqual(script.count("dnf install"), 1)
        self.assertLess(script.index("sha256sum --check"), script.index("dnf install"))
        self.assertLess(script.index("dnf install"), script.index("touch release/verified"))
        self.assertNotIn("ssm:PutParameter", json.dumps(document))
        self.assertNotIn("ssm:GetParameter", json.dumps(result["PlanPolicy0"]))
        self.assertNotIn("TeardownApproval", result)
        self.assertNotIn("TeardownApprovalParameter", document["Outputs"])
        self.assertEqual(document["Parameters"]["RuntimeEndpointMode"]["Default"], "managed")
        zone = result["ManagedRuntimeZone"]
        self.assertEqual(zone["Condition"], "ManagedDns")
        self.assertEqual(zone["Properties"]["Name"], {"Ref": "RuntimeHostname"})
        self.assertEqual(result["StatusRole"]["Type"], "AWS::IAM::Role")
        status_policy = result["StatusRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertIn({"Effect": "Allow", "Action": "route53:GetHostedZone",
                       "Resource": {"Fn::Sub": "arn:${AWS::Partition}:route53:::hostedzone/*"}}, status_policy)
        self.assertNotIn("pip install", script)

    def test_private_acceptance_template_limits_acm_to_inventory_reads_and_has_no_dns(self):
        private = {"hostname": "runtime.ppr-accept-12345678.test",
                   "key_parameter": "/paperplanes/acceptance/ppr-accept-12345678/tls-key",
                   "tag": "ppr-accept-12345678"}

        def private_policies(deployment):
            self.assertEqual(deployment["endpoint"]["certificate_mode"], "customer-tls")
            policies = {key: {"Version": "2012-10-17", "Statement": []}
                        for key in ("provisioner", "public_endpoint", "runtime_boundary", "backend")}
            policies["provisioner"]["Statement"].extend([
                {"Effect": "Allow", "Action": "route53:CreateHostedZone", "Resource": "*"},
                {"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"},
            ])
            return policies

        document = template(private_policies, PINS | {"test_private_endpoint": private},
                            "https://release.example/pilot-controller-v2.tar.gz", "a" * 64, 12345)
        rendered = json.dumps(document)
        self.assertNotIn("route53:", rendered)
        acm_actions = {action for name, resource in document["Resources"].items() if name.startswith("TeardownPolicy")
                       for statement in resource["Properties"]["PolicyDocument"]["Statement"]
                       for action in (statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]])
                       if action.startswith("acm:")}
        self.assertEqual(acm_actions, {"acm:ListCertificates", "acm:DescribeCertificate"})
        self.assertNotIn("acm:RequestCertificate", rendered)
        self.assertNotIn("acm:DeleteCertificate", rendered)
        self.assertNotIn("AWS::Route53::HostedZone", rendered)
        self.assertIn(private["key_parameter"], rendered)
        self.assertEqual(document["Parameters"]["RuntimeHostname"]["AllowedValues"], [private["hostname"]])
        self.assertEqual(document["Parameters"]["RuntimeInstanceType"]["AllowedValues"], ["c8i.2xlarge"])
        host_statements = [statement for name, resource in document["Resources"].items() if name.startswith("HostPolicy")
                           for statement in resource["Properties"]["PolicyDocument"]["Statement"]]
        ec2_reads, = [statement for statement in host_statements if "ec2:DescribeInstanceTypes" in statement["Action"]]
        self.assertIn("ec2:DescribeInstanceTypeOfferings", ec2_reads["Action"])
        self.assertIn("ec2:DescribeInstances", ec2_reads["Action"])
        self.assertEqual(ec2_reads["Condition"]["StringEquals"]["aws:RequestedRegion"], {"Fn::Sub": "${AWS::Region}"})
        close_session, = [statement for statement in host_statements if "ssm:TerminateSession" in statement["Action"]]
        self.assertEqual(close_session["Action"], ["ssm:TerminateSession", "ssmmessages:OpenDataChannel"])
        self.assertEqual(close_session["Resource"], {"Fn::Sub": "arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:session/*"})
        self.assertEqual(close_session["Condition"], {
            "StringEquals": {"ssm:resourceTag/aws:ssmmessages:session-id": "${aws:userid}"},
        })
        for role in ("Plan", "Apply"):
            statements = [statement for name, resource in document["Resources"].items() if name.startswith(role + "Policy")
                          for statement in resource["Properties"]["PolicyDocument"]["Statement"]]
            actions = {action for row in statements for action in (row["Action"] if isinstance(row["Action"], list) else [row["Action"]])}
            self.assertTrue({"ec2:DescribeAddressesAttribute", "ec2:DescribeNetworkAcls"}.issubset(actions))
            self.assertNotIn("ec2:Describe*", actions)

    def test_pilot_release_is_verified_by_bytes_and_digest(self):
        payload = b"reviewed Pilot archive"
        artifact = {"version": f"v{PILOT_VERSION}", "bytes": len(payload), "sha256": sha256(payload).hexdigest()}
        pin = pin_from({"pilot_artifact": artifact})
        self.assertEqual(verify(io.BytesIO(payload), pin), payload)
        for wrong in (b"X" + payload[1:], payload[1:], payload + b"X"):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verify(io.BytesIO(wrong), pin)

    def test_report_checks_zone_identity_and_readiness_compares_the_full_dns_set(self):
        hostname = f"p-{'1' * 32}.run.paperplanes.sh"
        zone = "ZCUSTOMER"
        servers = ["ns-1.awsdns-1.com", "ns-2.awsdns-2.net", "ns-3.awsdns-3.org", "ns-4.awsdns-4.co.uk"]
        host = Mock()
        host.deployment = {"endpoint": {"hostname": hostname, "public_zone_id": zone}}
        hosted_zone = {"Id": f"/hostedzone/{zone}", "Name": hostname + ".", "Config": {"PrivateZone": False}}
        host.aws.return_value = {"HostedZone": hosted_zone, "DelegationSet": {"NameServers": servers[::-1]}}
        report = zone_report(host)
        self.assertEqual(servers, report["name_servers"])
        header = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"

        def apex(cmd):
            return len(cmd) >= 2 and cmd[-2] == "paperplanes.sh."

        def resolver(*cmd, **kwargs):
            if apex(cmd):
                return header + ";; ANSWER SECTION:\npaperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header + ";; AUTHORITY SECTION:\n" + "\n".join(f"{hostname}. 60 IN NS {server}." for server in servers) + "\n"
            return header

        self.assertIn("four", check_delegation(report, resolver))
        def partial(*cmd, **kwargs):
            if apex(cmd):
                return header + ";; ANSWER SECTION:\npaperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header + f";; AUTHORITY SECTION:\n{hostname}. 60 IN NS {servers[0]}.\n"
            return header
        with self.assertRaisesRegex(ValueError, "exact nameservers"):
            check_delegation(report, partial)
        hosted_zone["Name"] = "other.run.paperplanes.sh"
        with self.assertRaisesRegex(ValueError, "did not match"):
            zone_report(host)

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
    def test_renderer_entry_point_does_not_shadow_module_functions(self):
        tree = ast.parse(Path(__file__).with_name("render_provisioner.py").read_text(encoding="utf-8"))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        assigned = {node.id for node in ast.walk(functions["main"])
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
        self.assertEqual(assigned & set(functions), set())

    def test_renderer_accepts_only_distinct_p256_release_public_keys(self):
        import base64
        from render_provisioner import release_signing_keys

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            good = root / "release.der"
            wrong = root / "other.der"
            for curve, target in (("P-256", good), ("P-384", wrong)):
                key = subprocess.check_output(["openssl", "genpkey", "-algorithm", "EC",
                                               "-pkeyopt", f"ec_paramgen_curve:{curve}"])
                target.write_bytes(subprocess.check_output(
                    ["openssl", "pkey", "-pubout", "-outform", "DER"], input=key
                ))
            self.assertEqual(release_signing_keys([good]), [base64.b64encode(good.read_bytes()).decode()])
            for paths in ([], [wrong], [good, good]):
                with self.subTest(paths=paths), self.assertRaises(ValueError):
                    release_signing_keys(paths)

    def test_bundle_adds_readiness_location_to_runtime_proxy(self):
        path = "deploy/terraform/aws/host/enroll.sh"
        body = b"    location /data/v1/ {\n        proxy_pass http://runtime;\n    }\n"
        module = io.BytesIO()
        with tarfile.open(fileobj=module, mode="w") as archive:
            entry = tarfile.TarInfo(path)
            entry.size = len(body)
            archive.addfile(entry, io.BytesIO(body))
        with tarfile.open(fileobj=io.BytesIO(with_public_readiness(module.getvalue()))) as archive:
            script = archive.extractfile(path).read()
        self.assertIn(b"location ^~ /data/v1/fleet-readiness/ {", script)
        self.assertIn(b"alias /run/paperplanes-fleet-readiness/;", script)
        self.assertIn(b"add_header Cache-Control no-store always;", script)
        self.assertTrue(script.endswith(body))

    def run_cleanup(self, fixture, output, *, abandoned=True, authorization=None, dig="/usr/bin/dig",
                    unrelated=()):
        if authorization is None:
            authorization = {"abandoned": True, "abandonment_approved": True, "stack_arn": fixture.arn}
        with (
            patch("builtins.input", return_value=fixture.arn),
            patch("delete_provisioner.aws", side_effect=fixture),
            patch("delete_provisioner.shutil.which", return_value=dig),
            patch("delete_provisioner.console_teardown_status", return_value=authorization),
            patch("delete_provisioner.console_teardown", side_effect=fixture.console_clearance),
            patch("delete_provisioner.assert_parent_delegation_removed", side_effect=fixture.authoritative),
        ):
            cleanup("fixture", fixture.arn, output, "https://console.example", "fixture", abandoned_fleet=abandoned,
                    unrelated_vpcs=frozenset(unrelated))

    def test_cleanup_progress_uses_stderr_and_preserves_the_stdout_prompt(self):
        fixture = CleanupAws()
        with (tempfile.TemporaryDirectory() as scratch, patch("delete_provisioner.aws", side_effect=fixture),
              patch("sys.stdin", new=io.StringIO(fixture.arn + "\n")),
              patch("sys.stdout", new=io.StringIO()) as stdout,
              patch("sys.stderr", new=io.StringIO()) as stderr):
            output = Path(scratch) / "audit.json"
            delete_provisioner(["--profile", "fixture", "--stack-arn", fixture.arn, "--output", str(output)])
            self.assertTrue(output.exists())
        self.assertEqual(stdout.getvalue(),
                         "Enter the full reviewed stack ARN to stop and delete the controller and its state: ")
        lines = stderr.getvalue().splitlines()
        self.assertEqual(lines[0], "AWS cleanup takes several minutes. You can stop and rerun the same command.")
        self.assertEqual(lines[-1], f"Cleanup complete. Audit saved to {output}.")
        self.assertEqual(lines.count("Checking that no server resources remain."), 5)
        steps = ["Stopping the controller.", "Deleting saved setup state.", "Requesting AWS stack deletion.",
                 "Waiting for AWS to delete the stack."]
        self.assertEqual([line for line in lines if line in steps], steps)
        self.assertNotIn(fixture.account, stderr.getvalue())
        self.assertNotIn(fixture.arn, stderr.getvalue())

    def test_parallel_passes_preserve_read_sets_and_only_coalesce_within_a_pass(self):
        def run(scratch, parallel):
            fixture = CleanupAws()
            # The BYO check and both recorded identities read the same zone.
            fixture.snapshots[fixture.state_key]["0"] = {"version": 4, "resources": [
                {"mode": "managed", "type": "aws_route53_record", "instances": [
                    {"attributes": {"zone_id": "ZFIXTURE", "fqdn": host, "type": "A"}}
                    for host in ("one.example", "two.example")
                ]},
            ]}
            passes = []

            def record(operation):
                def run_pass(*args, **kwargs):
                    start = len(fixture.events)
                    result = operation(*args, **kwargs)
                    events = [event[:-1] if event[1] == "get-object" else event for event in fixture.events[start:]]
                    passes.append(events)
                    return result
                return run_pass

            def sequential(profile, region):
                return nullcontext((partial(fixture, profile, region), partial))

            with (patch("delete_provisioner.assert_inventory_empty", side_effect=record(assert_inventory_empty)),
                  patch("delete_provisioner.inspect_backend", side_effect=record(inspect_backend)),
                  nullcontext() if parallel else patch("delete_provisioner.inventory_reads", side_effect=sequential)):
                self.run_cleanup(fixture, Path(scratch) / f"{parallel}.json", abandoned=False)
            return passes

        with tempfile.TemporaryDirectory() as scratch:
            serial, parallel = run(scratch, False), run(scratch, True)
        self.assertEqual(len(serial), 8)
        self.assertEqual(len(parallel), len(serial))
        dns = ("route53", "list-resource-record-sets", "--hosted-zone-id", "ZFIXTURE")
        for old, new in zip(serial, parallel, strict=True):
            self.assertEqual(set(new), set(old))
            self.assertEqual(len(new), len(set(new)))
            if dns in old:
                self.assertEqual(old.count(dns), 3)
                self.assertEqual(new.count(dns), 1)

    def test_parallel_inventory_failure_waits_for_slow_read_and_keeps_deterministic_evidence(self):
        errors = []
        for slow_action in ("get-resources", "list-certificates"):
            fixture = CleanupAws()
            fixture.unreadable.update({"get-resources", "list-certificates"})
            started = Event()
            released = Event()
            finished = Event()

            def aws(*args, **kwargs):
                action = args[3]
                if action == slow_action:
                    started.set()
                    self.assertTrue(released.wait(3))
                    finished.set()
                elif action in fixture.unreadable:
                    self.assertTrue(started.wait(3))
                    released.set()
                return fixture(*args, **kwargs)

            with (tempfile.TemporaryDirectory() as scratch, patch("delete_provisioner.aws", side_effect=aws),
                  patch("builtins.input") as prompt, self.assertRaises(ValueError) as error):
                output = Path(scratch) / "audit.json"
                cleanup("fixture", fixture.arn, output)
            errors.append(str(error.exception))
            self.assertTrue(finished.is_set())
            prompt.assert_not_called()
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertFalse(output.exists())
        self.assertEqual(errors[0], errors[1])
        self.assertEqual(errors[0], "Cannot certify zero remaining resources without complete AWS evidence. "
                         "Inventory checks unavailable: ACM hostname, deployment tags\n"
                         "Required live AWS reads did not complete: acm:list-certificates, resourcegroupstaggingapi:get-resources")

    def test_unused_network_read_cannot_satisfy_required_inventory(self):
        fixture = CleanupAws()
        fixture.unreadable.add("describe-instances")
        interfaces_read = Event()

        def aws(*args, **kwargs):
            action = args[3]
            if action == "describe-network-interfaces":
                if args[-1].startswith("Name=tag:"):
                    raise fixture.missing("AccessDenied", "DescribeNetworkInterfaces")
                interfaces_read.set()
            return fixture(*args, **kwargs)

        with patch("delete_provisioner.aws", side_effect=aws), inventory_reads("fixture", fixture.region) as (call, defer):
            # Wait for the prefetched interfaces response before returning the
            # failed instances response to the network check.
            def read(service, action, *args):
                if action == "describe-instances" and args[-1].startswith("Name=vpc-id,"):
                    self.assertTrue(interfaces_read.wait(3))
                return call(service, action, *args)

            with self.assertRaises(ValueError) as error:
                assert_inventory_empty(read, fixture.name, fixture.hostname, fixture.cidr,
                                       {key: list(row) for key, row in fixture.resources.items()},
                                       set(), None, stack_arn=fixture.arn, before_stack_removal=True, defer=defer)
        self.assertTrue(interfaces_read.is_set())
        self.assertIn("Required live AWS reads did not complete: ec2:describe-instances, ec2:describe-network-interfaces",
                      str(error.exception))

    @unittest.skipUnless(os.name == "posix", "requires POSIX subprocess signals")
    def test_inventory_aws_cli_controls_throttle_retries(self):
        with tempfile.TemporaryDirectory() as scratch:
            script = Path(scratch) / "aws"
            script.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys

with Path(os.environ["INVOCATIONS"]).open("a") as log:
    log.write(sys.argv[-1] + "\\n")
assert os.environ["AWS_RETRY_MODE"] == "standard"
assert os.environ["AWS_MAX_ATTEMPTS"] == "5"
assert "PPR_CLEANUP_TOKEN" not in os.environ
if sys.argv[-1] == "exhausted":
    sys.exit("(ThrottlingException) when calling the DescribeInstances operation (reached max retries: 4): fixture")
print('{"Reservations": []}')
""")
            script.chmod(0o700)
            logfile = Path(scratch) / "calls"
            env = {key: value for key, value in os.environ.items() if key not in {"AWS_RETRY_MODE", "AWS_MAX_ATTEMPTS"}}
            env.update(PATH=scratch + os.pathsep + os.environ["PATH"], INVOCATIONS=str(logfile), PPR_CLEANUP_TOKEN="fixture")
            with (patch.dict(os.environ, env, clear=True), inventory_reads("fixture", "us-east-2") as (call, defer)):
                exhausted = defer(call, "ec2", "describe-instances", "exhausted")
                retried = defer(call, "ec2", "describe-instances", "retried")
                self.assertEqual(retried(), {"Reservations": []})
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    exhausted()
                self.assertIn("ThrottlingException", error.exception.stderr)
            self.assertCountEqual(logfile.read_text().splitlines(), ["exhausted", "retried"])

    @unittest.skipUnless(os.name == "posix", "requires POSIX subprocess signals")
    def test_inventory_interrupt_reaps_cli_processes_and_joins_workers(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            script = root / "aws"
            script.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import time
Path(os.environ["PID_DIR"], str(os.getpid())).touch()
time.sleep(60)
""")
            script.chmod(0o700)
            program = """
from threading import enumerate
from delete_provisioner import inventory_reads
try:
    with inventory_reads("fixture", "us-east-2") as (call, defer):
        reads = [defer(call, "ec2", "describe-instances", str(i)) for i in range(20)]
        reads[0]()
except KeyboardInterrupt:
    assert not any(t.name.startswith("cleanup-inventory") for t in enumerate())
    raise SystemExit(130)
"""
            env = dict(os.environ, PATH=scratch + os.pathsep + os.environ["PATH"], PID_DIR=scratch)
            with subprocess.Popen([sys.executable, "-B", "-c", program], cwd=Path(__file__).parent, env=env) as process:
                try:
                    deadline = time.monotonic() + 5
                    while len([row for row in root.iterdir() if row.name.isdigit()]) < 2:
                        self.assertIsNone(process.poll())
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                    process.send_signal(signal.SIGINT)
                    self.assertEqual(process.wait(timeout=5), 130)
                finally:
                    if process.poll() is None:
                        process.send_signal(signal.SIGINT)
                        process.wait(timeout=5)
            children = [int(row.name) for row in root.iterdir() if row.name.isdigit()]
            self.assertLessEqual(len(children), 8)
            for pid in children:
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

    def test_stack_delete_rechecks_console_and_authoritative_dns_after_backend_cleanup(self):
        fixture = CleanupAws("managed")
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            fixture.snapshots[fixture.state_key]["2"] = {"version": 4, "resources": [
                {"mode": "managed", "type": "aws_vpc", "instances": [{"attributes": {"id": fixture.vpc}}]},
            ]}
            with self.assertRaisesRegex(ValueError, "Terraform still records"):
                self.run_cleanup(fixture, output, abandoned=False)
            self.assertNotIn("stop-instances", fixture.actions())
            # A failed launch leaves these for resources that Terraform never created.
            fixture.snapshots[fixture.state_key]["2"]["resources"] = [
                {"mode": "managed", "type": "aws_lb", "instances": []}, {"mode": "data", "type": "aws_vpc", "instances": []}]
            fixture.tagged.add("arn:aws:ec2:us-east-2:123456789012:vpc/vpc-live")
            with self.assertRaisesRegex(ValueError, "still carries the installation tag"):
                self.run_cleanup(fixture, output)
            fixture.tagged.clear()
            fixture.events.clear()
            self.run_cleanup(fixture, output, abandoned=False)
            self.assertEqual(json.loads(output.read_text())["retained_audit_resources"], ["/paperplanes/fixture/audit"])
        actions = fixture.actions()
        self.assertIn("clearance", actions[:actions.index("stop-instances")])
        self.assertIn("clearance", actions[actions.index("delete-objects"):actions.index("delete-stack")])
        self.assertIn("clearance", actions[actions.index("delete-stack") + 1:])
        self.assertEqual(actions.count("get-resources"), 5)

    def test_final_cleanup_rechecks_clearance_after_disabling_termination_protection(self):
        fixture = CleanupAws("managed")
        fixture.after["update-termination-protection"] = lambda: setattr(fixture, "clearance", False)
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            with self.assertRaisesRegex(ValueError, "withheld DNS clearance.*rerun with the same output"):
                self.run_cleanup(fixture, output, abandoned=False)
            self.assertTrue(json.loads(output.with_suffix(".json.pending").read_text())["backend_purged"])
        self.assertNotIn("delete-stack", fixture.actions())
        protection = [event[2] for event in fixture.events if event[1] == "update-termination-protection"]
        self.assertEqual(protection, ["--no-enable-termination-protection", "--enable-termination-protection"])

    def test_first_cleanup_rechecks_aws_after_the_final_console_read(self):
        for change in ("controller restarted", "new tagged resource"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws("managed")
                original_clearance = fixture.console_clearance

                def clearance(*args):
                    answer = original_clearance(*args)
                    if not fixture.marker and not any(fixture.snapshots.values()):
                        if change == "controller restarted":
                            fixture.controller_state = "running"
                        else:
                            fixture.tagged.add(f"arn:aws:ec2:{fixture.region}:{fixture.account}:vpc/vpc-live")
                    return answer

                fixture.console_clearance = clearance
                expected = "controller stopped" if change == "controller restarted" else "still carries the installation tag"
                with self.assertRaisesRegex(ValueError, expected):
                    self.run_cleanup(fixture, Path(scratch) / "audit.json")
                self.assertNotIn("delete-stack", fixture.actions())
                protection = [event[2] for event in fixture.events if event[1] == "update-termination-protection"]
                self.assertEqual(protection, ["--no-enable-termination-protection", "--enable-termination-protection"])

    def test_final_cleanup_rechecks_the_controller_and_bucket_after_inventory(self):
        fixture = CleanupAws("managed")

        def restart_after_scan():
            if "update-termination-protection" in fixture.actions():
                fixture.controller_state = "running"
                fixture.old_markers.add(fixture.state_key)

        fixture.after["get-resources"] = restart_after_scan
        with tempfile.TemporaryDirectory() as scratch:
            with self.assertRaisesRegex(ValueError, "bucket must still be empty and the controller stopped"):
                self.run_cleanup(fixture, Path(scratch) / "audit.json", abandoned=False)
        self.assertNotIn("delete-stack", fixture.actions())
        protection = [event[2] for event in fixture.events if event[1] == "update-termination-protection"]
        self.assertEqual(protection, ["--no-enable-termination-protection", "--enable-termination-protection"])

    def test_final_cleanup_restores_protection_on_interrupt_or_delete_refusal(self):
        for failure in ("protection interrupted", "inventory interrupted", "delete refused", "delete accepted"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws("managed")

                def interrupt():
                    if fixture.actions().count("update-termination-protection") == 1:
                        raise KeyboardInterrupt()

                def lose_delete_response():
                    raise TimeoutError()

                if failure == "protection interrupted":
                    fixture.after["update-termination-protection"] = interrupt
                elif failure == "inventory interrupted":
                    fixture.after["get-resources"] = interrupt
                elif failure == "delete refused":
                    fixture.unreadable.add("delete-stack")
                else:
                    fixture.after["delete-stack"] = lose_delete_response
                expected = {"delete refused": "did not start stack deletion", "delete accepted": "DELETE_COMPLETE"}
                with self.assertRaisesRegex(ValueError, expected.get(failure, "Cleanup was interrupted")):
                    self.run_cleanup(fixture, Path(scratch) / "audit.json", abandoned=False)
                protection = [event[2] for event in fixture.events if event[1] == "update-termination-protection"]
                expected_protection = ["--no-enable-termination-protection"]
                if failure != "delete accepted":
                    expected_protection.append("--enable-termination-protection")
                self.assertEqual(protection, expected_protection)
                actions = fixture.actions()
                if failure.startswith("delete"):
                    deletion = actions.index("delete-stack")
                    self.assertEqual(actions[deletion + 1], "describe-stacks")
                else:
                    self.assertNotIn("delete-stack", actions)

    def test_cleanup_console_retry_deadline_includes_reading_the_response(self):
        started, release, closed = Event(), Event(), Event()
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(side_effect=lambda *_: closed.set())

        def read_body(_size):
            started.set()
            release.wait(5)
            return b'{}'

        response.read.side_effect = read_body
        with (patch("delete_provisioner.build_opener") as build,
              patch("delete_provisioner.CONSOLE_RETRY_SECONDS", 0.25)):
            build.return_value.open.return_value = response
            try:
                with self.assertRaisesRegex(ValueError, "retry window expired"):
                    console_teardown_status("https://console.example", "fixture", "attempt", "installation")
                self.assertTrue(started.is_set())
                self.assertFalse(closed.is_set())
            finally:
                release.set()
                self.assertTrue(closed.wait(2))

    def test_cleanup_console_retries_while_a_previous_read_is_still_blocked(self):
        release, closed = Event(), Event()
        slow, ready = Mock(), Mock()
        slow.__enter__ = Mock(return_value=slow)
        slow.__exit__ = Mock(side_effect=lambda *_: closed.set())
        slow.read.side_effect = lambda _size: release.wait(5)
        ready.__enter__ = Mock(return_value=ready)
        ready.__exit__ = Mock(return_value=False)
        ready.read.return_value = b'{"attempt_id":"attempt","installation":"installation"}'
        with (patch("delete_provisioner.build_opener") as build,
              patch("delete_provisioner.CONSOLE_RETRY_SECONDS", 2),
              patch("delete_provisioner.CONSOLE_ATTEMPT_SECONDS", 0.15),
              patch("delete_provisioner.CONSOLE_BACKOFF_SECONDS", 0.01)):
            fetch = build.return_value.open
            fetch.side_effect = [slow, ready]
            try:
                console_teardown_status("https://console.example", "fixture", "attempt", "installation")
                first, second = fetch.call_args_list
                self.assertIsNot(first.args[0], second.args[0])
                self.assertFalse(closed.is_set())
            finally:
                release.set()
                self.assertTrue(closed.wait(2))

    def test_cleanup_retries_console_after_purge_and_can_resume_the_saved_checkpoint(self):
        for resume in (False, True):
            with (self.subTest(resume=resume), tempfile.TemporaryDirectory() as scratch,
                  patch("builtins.input") as confirmation,
                  patch("delete_provisioner.build_opener") as build,
                  patch("delete_provisioner.shutil.which", return_value="/usr/bin/dig"),
                  patch("delete_provisioner.CONSOLE_RETRY_SECONDS", 5),
                  patch("delete_provisioner.time.monotonic") as monotonic,
                  patch("delete_provisioner.time.sleep") as pause):
                fixture = CleanupAws("managed")
                output = Path(scratch) / "audit.json"
                journal = output.with_suffix(".json.pending")
                confirmation.return_value = fixture.arn
                elapsed = [0]
                monotonic.side_effect = lambda: elapsed[0]
                pause.side_effect = lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
                response = Mock()
                response.__enter__ = Mock(return_value=response)
                response.__exit__ = Mock(return_value=False)
                response.read.return_value = json.dumps({
                    "attempt_id": fixture.attempt, "installation": fixture.name, "ready": True,
                    "hostname": fixture.hostname, "parent_delegation_clear_deadline": "2000-01-01T00:00:00Z",
                }).encode()
                outage = [0]

                def status(request, timeout):
                    if fixture.status != "DELETE_COMPLETE" and not fixture.marker and not any(fixture.snapshots.values()):
                        self.assertTrue(json.loads(journal.read_text())["backend_purged"])
                        outage[0] += 1
                        if resume or outage[0] == 1:
                            fixture.events.append(("console", "unavailable"))
                            raise TimeoutError()
                    return response

                fetch = build.return_value.open
                fetch.side_effect = status
                with (patch("delete_provisioner.aws", side_effect=fixture),
                      patch("delete_provisioner.assert_parent_delegation_removed", side_effect=fixture.authoritative)):
                    def run():
                        cleanup("fixture", fixture.arn, output, "https://console.example", "fixture")

                    if resume:
                        with self.assertRaisesRegex(ValueError, "could not be reached"):
                            run()
                        self.assertNotIn("delete-stack", fixture.actions())
                        fetch.side_effect = None
                        fetch.return_value = response
                        fixture.events.clear()
                        fixture.controller_state = "running"
                        with self.assertRaisesRegex(ValueError, "controller stopped"):
                            run()
                        fixture.controller_state = "stopped"
                        fixture.old_markers.add(fixture.state_key)
                        with self.assertRaisesRegex(ValueError, "bucket must still be empty"):
                            run()
                        fixture.old_markers.clear()
                    run()
                self.assertGreater(outage[0], 0)
                self.assertLessEqual(fixture.actions().count("delete-objects"), 0 if resume else 1)
                self.assertIn("clearance", fixture.actions()[fixture.actions().index("delete-stack") + 1:])
                self.assertTrue(output.exists())
                self.assertFalse(journal.exists())

    def test_abandoned_byo_checks_console_and_reports_exact_iam_and_route53_resources(self):
        fixture = CleanupAws()
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            approval = {"abandoned": True, "abandonment_approved": True, "stack_arn": fixture.arn}
            for field, wrong in [("abandoned", False), ("abandonment_approved", False), ("stack_arn", "wrong")]:
                with self.assertRaisesRegex(ValueError, "Approve fleet abandonment"):
                    self.run_cleanup(fixture, output, authorization=approval | {field: wrong})
            fixture.live.update({"role", "instance-profile"})
            fixture.records = [{"Name": fixture.hostname + ".", "Type": "A"},
                               {"Name": f'_{"b" * 32}.{fixture.hostname}.', "Type": "CNAME"}]
            with self.assertRaises(ValueError) as failed:
                self.run_cleanup(fixture, output)
            for resource in ("iam::123456789012:role/", "iam::123456789012:instance-profile/",
                             f"Route 53 ZFIXTURE A {fixture.hostname}", "Route 53 ZFIXTURE CNAME"):
                self.assertIn(resource, str(failed.exception))
            fixture.live.clear()
            fixture.records = [{"Name": "unrelated.example.", "Type": "A"}]
            for fixture.outage in ("role", "route53"):
                with self.assertRaisesRegex(ValueError, "Inventory checks unavailable"):
                    self.run_cleanup(fixture, output)
            self.assertNotIn("stop-instances", fixture.actions())
            fixture.outage = None
            fixture.after["stop-instances"] = lambda: fixture.records.append({"Name": fixture.hostname + ".", "Type": "A"})
            with self.assertRaisesRegex(ValueError, f"Route 53 ZFIXTURE A {fixture.hostname}"):
                self.run_cleanup(fixture, output)
            del fixture.after["stop-instances"]
            fixture.records.pop()
            fixture.after["delete-stack"] = lambda: fixture.live.add("instance-profile")
            with self.assertRaisesRegex(ValueError, "iam::123456789012:instance-profile/"):
                self.run_cleanup(fixture, output)
            self.assertFalse(output.exists())

    def test_cleanup_keeps_the_verified_backup_bucket_and_reports_leftover_gateway(self):
        fixture = CleanupAws()
        bucket = "fixture-retained-backups"
        fixture.outputs.update(SandboxBackups="on", SandboxBackupBucket=bucket)
        fixture.resources.update(SandboxBackupBucket=("AWS::S3::Bucket", bucket),
                                 SandboxBackupBucketPolicy=("AWS::S3::BucketPolicy", bucket))
        def keep_backup_resources():
            fixture.resource_status.update(SandboxBackupBucket="DELETE_SKIPPED", SandboxBackupBucketPolicy="DELETE_SKIPPED")
        fixture.after["delete-stack"] = keep_backup_resources
        endpoint = "vpce-0123456789abcdef0"
        fixture.snapshots[fixture.state_key]["1"] = {"version": 4, "resources": [
            {"mode": "managed", "type": "aws_vpc_endpoint", "instances": [{"attributes": {"id": endpoint}}]},
        ]}
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            fixture.live.add(endpoint)
            with self.assertRaisesRegex(ValueError, endpoint):
                self.run_cleanup(fixture, output)
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertFalse(output.exists())
            fixture.live.remove(endpoint)
            self.run_cleanup(fixture, output)
            self.assertEqual(read_file(output)["retained_sandbox_backup_bucket"], bucket)
            self.assertTrue(all(bucket not in event for event in fixture.events if event[0] == "s3api"))

    def test_abandoned_cleanup_checks_recorded_ids_before_and_after_purging_s3(self):
        fixture = CleanupAws()
        fixture.record_runtime()
        fixture.live = {fixture.host, fixture.cert, fixture.vpc}
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            with self.assertRaises(ValueError) as refused:
                self.run_cleanup(fixture, output)
            for resource in fixture.live:
                self.assertIn(resource, str(refused.exception))
            self.assertEqual(fixture.checked - {fixture.controller}, fixture.live)
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertFalse(journal.exists())
            fixture.live.clear()

            def assert_checkpoint():
                self.assertTrue(fixture.marker)
                self.assertEqual({row[1] for row in json.loads(journal.read_text())["runtime_identities"]},
                                 {fixture.host, fixture.cert, fixture.vpc})

            fixture.after["delete-objects"] = assert_checkpoint
            fixture.after["delete-stack"] = lambda: fixture.live.add(fixture.host)
            with self.assertRaisesRegex(ValueError, fixture.host):
                self.run_cleanup(fixture, output)
            self.assertFalse(output.exists())
            fixture.live.clear()
            self.run_cleanup(fixture, output)
            self.assertTrue(output.exists())

    def test_cleanup_resumes_across_s3_and_cloudformation_interruptions(self):
        for point in ("after-stop", "before-marker", "after-marker", "partly-purged", "empty-unrecorded",
                      "bucket-deleted", "delete-in-progress", "delete-complete", "delete-failed",
                      "delete-in-progress-no-outputs", "delete-complete-no-outputs"):
            with self.subTest(point=point), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                fixture.record_runtime()
                lock = fixture.state_key + ".tflock"
                fixture.old_markers.add(lock)
                output = Path(scratch) / "audit.json"
                journal = output.with_suffix(".json.pending")

                def interrupt():
                    raise OSError("interrupted")

                def after_delete_object():
                    if fixture.marker == (point == "after-marker"):
                        interrupt()

                def partial_purge():
                    fixture.snapshots[fixture.state_key].pop("1")
                    fixture.snapshots[fixture.cert_key].pop("2")
                    fixture.old_markers.remove(lock)
                    interrupt()

                def after_delete_stack():
                    fixture.bucket_exists = False
                    fixture.controller_absent = True
                    fixture.status = "DELETE_IN_PROGRESS" if point.startswith("delete-in-progress") else "DELETE_COMPLETE"
                    if point.endswith("no-outputs"):
                        fixture.outputs.clear()
                    interrupt()

                if point in {"after-marker", "empty-unrecorded"}:
                    fixture.after["delete-object"] = after_delete_object
                if point == "after-stop":
                    fixture.after["stop-instances"] = interrupt
                if point == "partly-purged":
                    fixture.after["delete-objects"] = partial_purge
                if point.startswith("delete-"):
                    fixture.after["delete-stack"] = after_delete_stack
                if point == "before-marker":
                    with (patch("delete_provisioner.empty_backend", side_effect=OSError("interrupted")),
                          self.assertRaisesRegex(OSError, "interrupted")):
                        self.run_cleanup(fixture, output)
                elif point == "bucket-deleted":
                    def remove_empty_bucket():
                        fixture.bucket_exists = False
                        interrupt()

                    fixture.after["delete-object"] = lambda: None if fixture.marker else remove_empty_bucket()
                    with self.assertRaisesRegex(OSError, "interrupted"):
                        self.run_cleanup(fixture, output)
                else:
                    with self.assertRaisesRegex((OSError, ValueError), "interrupted|CloudFormation reports DELETE_"):
                        self.run_cleanup(fixture, output)
                fixture.after.clear()
                original = journal.read_bytes()
                fixture.events.clear()
                if point == "delete-failed":
                    fixture.status = "DELETE_FAILED"
                    with self.assertRaisesRegex(ValueError, "DELETE_FAILED.*Events tab.*support"):
                        self.run_cleanup(fixture, output)
                    self.assertEqual(journal.read_bytes(), original)
                    self.assertNotIn("delete-stack", fixture.actions())
                    continue
                if point.startswith("delete-in-progress"):
                    fixture.after["wait"] = lambda: setattr(fixture, "status", "DELETE_COMPLETE")
                self.run_cleanup(fixture, output)
                if point.startswith("delete-"):
                    self.assertNotIn("delete-stack", fixture.actions())
                    self.assertNotIn("delete-objects", fixture.actions())
                    self.assertEqual("wait" in fixture.actions(), point.startswith("delete-in-progress"))
                else:
                    self.assertIn("delete-stack", fixture.actions())
                self.assertFalse(journal.exists())
                self.assertFalse(fixture.marker)
                self.assertFalse(fixture.old_markers)
                self.assertFalse(any(fixture.snapshots.values()))
                audit = json.loads(output.read_text())
                self.assertEqual(audit["remaining_resources"], 0)
                self.assertIn(["aws_instance", fixture.host], audit["verified_runtime_identities"])

    def test_partial_purge_rejects_wrong_or_missing_journal_and_live_resources(self):
        fixture = CleanupAws()
        fixture.record_runtime()
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")

            def partial_purge():
                fixture.snapshots[fixture.launch_key].pop("2")
                raise OSError("interrupted")

            fixture.after["delete-objects"] = partial_purge
            with self.assertRaisesRegex(OSError, "interrupted"):
                self.run_cleanup(fixture, output)
            fixture.after.clear()
            saved = json.loads(journal.read_text())

            def refuse(document, message, *, rehash=True):
                if rehash:
                    document["evidence_sha256"] = journal_digest(document)
                journal.write_text(json.dumps(document))
                fixture.events.clear()
                with self.assertRaisesRegex(ValueError, message):
                    self.run_cleanup(fixture, output)
                self.assertNotIn("delete-stack", fixture.actions())
                self.assertNotIn("delete-objects", fixture.actions())
                self.assertFalse(output.exists())

            for field in ("account_id", "region", "stack_arn", "backend_bucket", "controller_instance_id"):
                with self.subTest(field=field):
                    message = "different stack" if field in ("account_id", "region", "stack_arn") else "matches the purge journal"
                    refuse(saved | {field: "different"}, message)
            refuse(saved | {"runtime_identities": []}, "evidence digest", rehash=False)
            legacy = {key: value for key, value in saved.items()
                      if key not in {"purge_versions", "backend_purge_started", "backend_bucket", "controller_instance_id"}}
            refuse(legacy, "surviving delete marker.*Paperplanes support")
            journal.unlink()
            with self.assertRaisesRegex(ValueError, "no journal.*controller is stopped"):
                self.run_cleanup(fixture, output)

            fixture.snapshots[fixture.launch_key]["3"] = {"active": None}
            refuse(saved.copy(), "outside the reviewed purge checkpoint")
            fixture.snapshots[fixture.launch_key].pop("3")
            fixture.old_markers.add(fixture.launch_key)
            refuse(saved.copy(), "outside the reviewed purge checkpoint")
            fixture.old_markers.clear()
            fixture.live.add(fixture.host)
            refuse(saved.copy(), fixture.host)
            fixture.live.clear()
            fixture.tagged.add(f"arn:aws:ec2:{fixture.region}:{fixture.account}:vpc/vpc-live")
            refuse(saved.copy(), "still carries the installation tag")
            fixture.tagged.clear()
            self.run_cleanup(fixture, output)

    def test_cleanup_resumes_after_s3_retry_creates_two_guard_markers(self):
        fixture = CleanupAws()
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"

            def lose_marker_response():
                fixture.old_markers.add(fixture.state_key)
                raise OSError("lost response after S3 retried DeleteObject")

            fixture.after["delete-object"] = lose_marker_response
            with self.assertRaisesRegex(OSError, "lost response"):
                self.run_cleanup(fixture, output)
            fixture.after.clear()
            fixture.events.clear()
            self.run_cleanup(fixture, output)
            batch, = [event for event in fixture.events if event[1] == "delete-objects"]
            deleted = json.loads(batch[-1])["Objects"]
            self.assertIn({"Key": fixture.state_key, "VersionId": "old-marker"}, deleted)
            self.assertNotIn({"Key": fixture.state_key, "VersionId": "marker"}, deleted)
            final_marker, = [event for event in fixture.events if event[1] == "delete-object"]
            self.assertEqual(final_marker[-2:], ("--version-id", "marker"))
            self.assertLess(fixture.events.index(batch), fixture.events.index(final_marker))
            self.assertTrue(output.exists())

    def test_large_purge_manifest_is_saved_before_stop_and_read_on_resume(self):
        fixture = CleanupAws()
        fixture.snapshots[fixture.state_key].update({f"version-{index:032d}": "" for index in range(3500)})
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            with (patch("delete_provisioner.JOURNAL_LIMIT", 2 * 1024),
                  self.assertRaisesRegex(ValueError, "cleanup checkpoint exceeds the journal size limit")):
                self.run_cleanup(fixture, output)
            self.assertFalse(journal.exists())
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertNotIn("delete-object", fixture.actions())

            def check_before_stop():
                saved = json.loads(journal.read_bytes())
                self.assertFalse(saved["backend_purge_started"])
                self.assertEqual(len(saved["purge_versions"]["Versions"]), 3504)
                self.assertGreater(journal.stat().st_size, LIMIT)

            fixture.after["stop-instances"] = check_before_stop
            with (patch("delete_provisioner.empty_backend", side_effect=OSError("interrupted before purge")),
                  self.assertRaisesRegex(OSError, "interrupted before purge")):
                self.run_cleanup(fixture, output)
            self.assertTrue(json.loads(journal.read_bytes())["backend_purge_started"])
            fixture.events.clear()
            self.run_cleanup(fixture, output)
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertEqual(fixture.actions().count("delete-objects"), 4)
            self.assertTrue(output.exists())

    def test_reseeded_backend_with_a_surviving_purge_marker_cannot_be_certified(self):
        for label in ("state_key", "launch_key", "cert_key"):
            with self.subTest(record=label), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                output = Path(scratch) / "new-output-path.json"
                # The partial purge lost the original launch ID. All three
                # current objects exist above the marker and appear empty.
                fixture.old_markers.add(getattr(fixture, label))
                fixture.snapshots[fixture.state_key] = {"3": ""}
                fixture.snapshots[fixture.launch_key] = {"3": {"active": None}}
                fixture.network[("describe-vpcs", f"Name=cidr,Values={fixture.cidr}")] = [{"VpcId": fixture.vpc}]
                scope = f"Name=vpc-id,Values={fixture.vpc}"
                fixture.network[("describe-instances", scope)] = [{"InstanceId": fixture.host, "State": {"Name": "running"}}]
                with self.assertRaisesRegex(ValueError, "surviving delete marker") as error:
                    self.run_cleanup(fixture, output)
                self.assertIn(fixture.host, str(error.exception))
                fixture.network.clear()
                with self.assertRaisesRegex(ValueError, "surviving delete marker"):
                    self.run_cleanup(fixture, output)
                self.assertNotIn("stop-instances", fixture.actions())
                self.assertFalse(output.exists())

    def test_pending_acm_request_blocks_cleanup_even_without_a_matching_certificate(self):
        with tempfile.TemporaryDirectory() as scratch:
            fixture = CleanupAws()
            fixture.snapshots[fixture.cert_key]["2"] = {"arn": None, "requesting": "fixture-event"}
            output = Path(scratch) / "audit.json"
            fixture.live.add(fixture.cert)
            with self.assertRaisesRegex(ValueError, "unresolved ACM certificate request") as error:
                self.run_cleanup(fixture, output)
            self.assertIn(fixture.cert, str(error.exception))
            fixture.live.clear()
            with self.assertRaisesRegex(ValueError, "unresolved ACM certificate request"):
                self.run_cleanup(fixture, output)
            self.assertNotIn("stop-instances", fixture.actions())
            self.assertFalse(output.exists())
            # Historical pending records are expected after a resolved request.
            fixture.snapshots[fixture.cert_key]["3"] = {"arn": None}
            self.run_cleanup(fixture, output)
            self.assertEqual(json.loads(output.read_text())["remaining_resources"], 0)

    def test_unresolved_launch_blocks_cleanup_and_historical_lock_markers_are_allowed(self):
        with tempfile.TemporaryDirectory() as scratch:
            fixture = CleanupAws()
            output = Path(scratch) / "audit.json"
            fixture.snapshots[fixture.launch_key]["2"] = {"active": {"client_token_sha256": "a" * 64}}
            fixture.old_markers.add(fixture.state_key + ".tflock")
            with self.assertRaisesRegex(ValueError, "unresolved EC2 launch reservation"):
                self.run_cleanup(fixture, output)
            fixture.snapshots[fixture.launch_key]["3"] = {"active": None}
            self.run_cleanup(fixture, output)
            self.assertEqual(json.loads(output.read_text())["remaining_resources"], 0)

    def test_acm_inventory_covers_name_summary_and_truncated_sans_without_ledger(self):
        for source in ("domain", "summary SAN", "extended SAN"):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                fixture.live.add(fixture.cert)
                if source != "domain":
                    fixture.cert_summary["DomainName"] = "other.example"
                if source == "summary SAN":
                    fixture.cert_summary["SubjectAlternativeNameSummaries"] = [fixture.hostname.upper() + "."]
                elif source == "extended SAN":
                    fixture.cert_summary["HasAdditionalSubjectAlternativeNames"] = True
                    fixture.cert_details = {"DomainName": "other.example", "SubjectAlternativeNames": [fixture.hostname]}
                output = Path(scratch) / "audit.json"
                with self.assertRaisesRegex(ValueError, fixture.cert):
                    self.run_cleanup(fixture, output)
                self.assertNotIn("stop-instances", fixture.actions())
                self.assertFalse(output.exists())

    def test_independent_ec2_inventory_finds_untagged_and_mistagged_resources(self):
        attached = "eni-0123456789abcdef0"
        volume = "vol-0123456789abcdef0"
        address = "eipalloc-0123456789abcdef0"
        gateway = "nat-0123456789abcdef0"
        extra_subnet = "subnet-0123456789abcdef4"
        for kind in ("VPC instance", "subnet instance", "subnet", "interface", "volume", "ENI address", "NAT address"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                network = f"Name=vpc-id,Values={fixture.management_vpc}"
                subnet = f"Name=subnet-id,Values={fixture.management_subnet}"
                tags = [{"Key": "PaperplanesDeployment", "Value": "some-other-installation"}]
                host = {"InstanceId": fixture.host, "State": {"Name": "running"}, "Tags": tags}
                interface = {"NetworkInterfaceId": attached}
                if kind == "VPC instance":
                    fixture.network[("describe-instances", network)] = [host]
                    expected = fixture.host
                elif kind == "subnet instance":
                    fixture.network[("describe-instances", subnet)] = [host]
                    expected = fixture.host
                elif kind == "subnet":
                    fixture.network[("describe-subnets", network)] = [{"SubnetId": extra_subnet}]
                    selector = f"Name=subnet-id,Values={fixture.management_subnet},{extra_subnet}"
                    fixture.network[("describe-subnets", selector)] = [{"SubnetId": extra_subnet}]
                    expected = extra_subnet
                elif kind == "interface":
                    fixture.network[("describe-network-interfaces", network)] = [interface]
                    expected = attached
                elif kind == "volume":
                    fixture.network[("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")] = [
                        {"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]}]
                    expected = volume
                elif kind == "ENI address":
                    fixture.network[("describe-network-interfaces", network)] = [interface]
                    fixture.network[("describe-addresses", f"Name=network-interface-id,Values={attached}")] = [{"AllocationId": address}]
                    expected = address
                else:
                    fixture.network[("describe-nat-gateways", network)] = [
                        {"NatGatewayId": gateway, "State": "available", "NatGatewayAddresses": [{"AllocationId": address}]}]
                    expected = address
                output = Path(scratch) / "audit.json"
                with self.assertRaisesRegex(ValueError, expected):
                    self.run_cleanup(fixture, output)
                self.assertFalse(output.exists())
                self.assertNotIn("stop-instances", fixture.actions())

    def same_range_vpc(self, fixture):
        # An untagged network with the runtime's address range, and billable resources in it.
        vpc, gateway, address, interface = ("vpc-0a0a0a0a0a0a0a0a0", "nat-0a0a0a0a0a0a0a0a0", "eipalloc-0a0a0a0a0a0a0a0a0",
                                            "eni-0a0a0a0a0a0a0a0a0")
        scope = f"Name=vpc-id,Values={vpc}"
        fixture.network.update({
            ("describe-vpcs", f"Name=cidr,Values={fixture.cidr}"): [{"VpcId": vpc}],
            ("describe-nat-gateways", scope): [{"NatGatewayId": gateway, "State": "available",
                                                "NatGatewayAddresses": [{"AllocationId": address}]}],
            ("describe-network-interfaces", scope): [{"NetworkInterfaceId": interface, "RequesterManaged": True}],
        })
        return [address, interface, gateway, vpc]

    def verify_empty(self, fixture, identities=(), **options):
        return assert_inventory_empty(lambda *args: fixture("test", fixture.region, *args), fixture.name, fixture.hostname,
                                      fixture.cidr, fixture.resources, set(identities), None, stack_arn=fixture.arn,
                                      before_stack_removal=True, **options)

    def test_untagged_network_blocks_removal_until_the_records_name_ours(self):
        recorded = ("aws_vpc", CleanupAws.vpc)
        management = ("aws_vpc", CleanupAws.management_vpc)
        cases = {
            "records name no resource": (set(), {}),
            "records name other resources only": ({("aws_eip", "eipalloc-0123456789abcdef0")}, {}),
            "records name only the management network": ({management}, {}),
            "creation stopped before its records were saved": ({recorded}, {}),
            "records are incomplete": ({recorded}, {"incomplete": "No state."}),
        }
        for name, (identities, options) in cases.items():
            with self.subTest(name):
                fixture = CleanupAws()
                billable = self.same_range_vpc(fixture)
                with self.assertRaises(RemainingResources) as error:
                    self.verify_empty(fixture, identities, **options)
                self.assertEqual(error.exception.unattributed, billable)
                self.assertEqual(error.exception.remaining, [], "it could be somebody else's network")
                for identifier in billable:
                    self.assertIn(identifier, str(error.exception))

    def test_manager_accepts_an_untagged_network_that_only_shares_the_range(self):
        for identities in (set(), {("aws_vpc", CleanupAws.vpc)}):
            fixture = CleanupAws()
            self.same_range_vpc(fixture)
            self.assertEqual(self.verify_empty(fixture, identities, same_range_blocks=False), set())

    def test_cleanup_needs_the_owner_to_rule_out_a_same_range_network(self):
        # S3 can hold the ID of an earlier network that is gone while a later apply left another one behind.
        for recorded in (False, True):
            for abandoned in (False, True):
                with self.subTest(recorded=recorded, abandoned=abandoned), tempfile.TemporaryDirectory() as scratch:
                    fixture = CleanupAws()
                    vpc = self.same_range_vpc(fixture)[-1]
                    if recorded:
                        fixture.record_runtime()
                        fixture.snapshots[fixture.launch_key]["3"] = {"active": None}
                    output = Path(scratch) / "audit.json"
                    with self.assertRaises(ValueError) as error:
                        self.run_cleanup(fixture, output, abandoned=abandoned)
                    self.assertIn("nat-0a0a0a0a0a0a0a0a0", str(error.exception))
                    self.assertIn(f"who created it: {vpc}\n", str(error.exception))
                    self.assertNotIn(f"--unrelated-vpc {vpc}", str(error.exception), "the owner decides about each network")
                    self.assertFalse(output.exists())
                    self.assertNotIn("stop-instances", fixture.actions())
                    self.run_cleanup(fixture, output, abandoned=abandoned, unrelated={vpc})
                    audit = json.loads(output.read_text())
                    self.assertEqual((audit["remaining_resources"], audit["owner_confirmed_unrelated_vpcs"]), (0, [vpc]))

    def test_owner_cannot_rule_out_a_network_that_tags_or_records_show_is_ours(self):
        for evidence in ("tag", "record"):
            with self.subTest(evidence), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                vpc = self.same_range_vpc(fixture)[-1]
                if evidence == "tag":
                    fixture.network["describe-vpcs", f"Name=tag:Name,Values={fixture.name}"] = [{"VpcId": vpc}]
                else:
                    fixture.vpc = vpc
                    fixture.record_runtime()
                    fixture.live.add(vpc)
                output = Path(scratch) / "audit.json"
                with self.assertRaisesRegex(ValueError, vpc):
                    self.run_cleanup(fixture, output, unrelated={vpc})
                self.assertFalse(output.exists())
                self.assertNotIn("stop-instances", fixture.actions())

    def test_recorded_network_still_in_aws_or_unreadable_keeps_the_other_in_doubt(self):
        for failure in ("live", "unreadable"):
            with self.subTest(failure):
                fixture = CleanupAws()
                billable = self.same_range_vpc(fixture)
                if failure == "live":
                    fixture.live.add(fixture.vpc)

                def call(*args, fixture=fixture, failure=failure):
                    if failure == "unreadable" and args[-1] == f"Name=vpc-id,Values={fixture.vpc}":
                        raise fixture.missing("RequestLimitExceeded", args[1])
                    return fixture("test", fixture.region, *args)

                with self.assertRaises(RemainingResources) as error:
                    assert_inventory_empty(call, fixture.name, fixture.hostname, fixture.cidr, fixture.resources,
                                           {("aws_vpc", fixture.vpc)}, None, stack_arn=fixture.arn, before_stack_removal=True)
                self.assertEqual(error.exception.unattributed, billable)
                self.assertEqual(error.exception.remaining, [fixture.vpc] if failure == "live" else [])

    def test_tags_show_that_a_same_range_network_is_ours(self):
        fixture = CleanupAws()
        billable = self.same_range_vpc(fixture)
        vpc = billable[-1]
        fixture.network["describe-vpcs", f"Name=tag:Name,Values={fixture.name}"] = [{"VpcId": vpc}]
        for options in ({}, {"same_range_blocks": False}):
            with self.assertRaises(RemainingResources) as error:
                self.verify_empty(fixture, **options)
            self.assertEqual(error.exception.remaining, billable)
            self.assertEqual(error.exception.unattributed, [])
            self.assertEqual(error.exception.owners, {billable[1]: "AWS"})  # It disappears with the NAT gateway.

    def test_ec2_tag_index_matches_require_live_identity_checks(self):
        gateway = "nat-0123456789abcdef0"
        rule = "sgr-0123456789abcdef0"
        for state in ("deleted", "live", "unavailable"):
            with self.subTest(state=state):
                fixture = CleanupAws()
                prefix = f"arn:aws:ec2:{fixture.region}:{fixture.account}:"
                fixture.tagged.update({prefix + f"instance/{fixture.host}", prefix + f"natgateway/{gateway}",
                                       prefix + f"security-group-rule/{rule}"})
                fixture.network[("describe-nat-gateways", f"Name=nat-gateway-id,Values={gateway}")] = [
                    {"NatGatewayId": gateway, "State": "available" if state == "live" else "deleted"},
                ]
                if state == "live":
                    fixture.live.add(fixture.host)
                    fixture.network[("describe-security-group-rules", f"Name=security-group-rule-id,Values={rule}")] = [
                        {"SecurityGroupRuleId": rule},
                    ]
                elif state == "unavailable":
                    fixture.unreadable.add("describe-security-group-rules")

                def call(*args):
                    return fixture("test", fixture.region, *args)

                remaining, unavailable, _ = live_inventory(call, fixture.name, fixture.hostname, fixture.cidr,
                    fixture.resources, set(), None, stack_arn=fixture.arn, before_stack_removal=True)
                self.assertIn(("ec2", "describe-instances", "--instance-ids", fixture.host), fixture.events)
                self.assertIn(("ec2", "describe-nat-gateways", "--filter", f"Name=nat-gateway-id,Values={gateway}"), fixture.events)
                self.assertIn(("ec2", "describe-security-group-rules", "--filters", f"Name=security-group-rule-id,Values={rule}"),
                              fixture.events)
                self.assertCountEqual(remaining, [fixture.host, gateway, rule] if state == "live" else [])
                self.assertEqual(unavailable, [f"recorded identity aws_security_group_rule {rule}"] if state == "unavailable" else [])

    def test_aws_cli_single_attempt_absence_is_distinct_from_unavailable_inventory(self):
        for readable in (True, False):
            with self.subTest(readable=readable), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws(mode="private")
                fixture.single_attempt_errors = True
                report = Path(scratch) / "audit.json"
                if readable:
                    self.run_cleanup(fixture, report)
                    self.assertEqual(json.loads(report.read_text())["remaining_resources"], 0)
                    self.assertIn("get-instance-profile", fixture.actions())
                else:
                    fixture.unreadable.add("get-role")
                    with self.assertRaisesRegex(ValueError, "runtime IAM names"):
                        self.run_cleanup(fixture, report)
                    self.assertFalse(report.exists())
                    self.assertNotIn("stop-instances", fixture.actions())

    def test_final_inventory_rechecks_stack_resources_and_journal_identity(self):
        with tempfile.TemporaryDirectory() as scratch:
            fixture = CleanupAws()
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            with patch("delete_provisioner.empty_backend", side_effect=OSError("interrupted")):
                with self.assertRaisesRegex(OSError, "interrupted"):
                    self.run_cleanup(fixture, output)
            snapshot = json.loads(journal.read_text())
            snapshot["runtime_identities"].append(["aws_instance", fixture.host])
            snapshot["evidence_sha256"] = journal_digest(snapshot)
            journal.write_text(json.dumps(snapshot))
            fixture.live.add(fixture.host)
            with self.assertRaisesRegex(ValueError, fixture.host):
                self.run_cleanup(fixture, output)
            fixture.live.clear()

            def unexpected_after_stack_removal():
                fixture.network[("describe-vpcs", f"Name=vpc-id,Values={fixture.management_vpc}")] = [
                    {"VpcId": fixture.management_vpc}]

            fixture.after["delete-stack"] = unexpected_after_stack_removal
            with self.assertRaisesRegex(ValueError, fixture.management_vpc):
                self.run_cleanup(fixture, output)
            self.assertFalse(output.exists())

    def test_resumed_cleanup_checks_detached_controller_volumes_from_the_journal(self):
        for abandoned in (False, True):
            with self.subTest(abandoned=abandoned), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                volume = "vol-0123456789abcdef0"
                fixture.controller_details["BlockDeviceMappings"] = [
                    {"Ebs": {"VolumeId": volume, "DeleteOnTermination": True}}]
                attachment = ("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")
                fixture.network[attachment] = [{"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]}]
                output = Path(scratch) / "audit.json"
                journal = output.with_suffix(".json.pending")
                with patch("delete_provisioner.empty_backend", side_effect=OSError("crash before purge")):
                    with self.assertRaisesRegex(OSError, "crash before purge"):
                        self.run_cleanup(fixture, output, abandoned=abandoned)
                saved = json.loads(journal.read_text())
                self.assertIn(["aws_ebs_volume", volume], saved["attachment_identities"])
                self.assertIn(["aws_vpc", fixture.management_vpc], saved["stack_identities"])
                fixture.controller_details.clear()
                del fixture.network[attachment]
                fixture.network[("describe-volumes", f"Name=volume-id,Values={volume}")] = [
                    {"VolumeId": volume, "Attachments": []}]
                fixture.events.clear()
                with self.assertRaisesRegex(ValueError, volume):
                    self.run_cleanup(fixture, output, abandoned=abandoned)
                self.assertNotIn("stop-instances", fixture.actions())
                self.assertNotIn("delete-objects", fixture.actions())
                self.assertFalse(output.exists())

    def test_cleanup_checkpoint_survives_a_crash_immediately_after_stopping_controller(self):
        for abandoned in (False, True):
            with self.subTest(abandoned=abandoned), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                volume = "vol-0123456789abcdef0"
                fixture.controller_details["BlockDeviceMappings"] = [
                    {"Ebs": {"VolumeId": volume, "DeleteOnTermination": True}}]
                attachment = ("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")
                fixture.network[attachment] = [{"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]}]
                output = Path(scratch) / "audit.json"
                journal = output.with_suffix(".json.pending")

                def already_checkpointed():
                    saved = json.loads(journal.read_text())
                    self.assertEqual(saved["schema_version"], JOURNAL_SCHEMA_VERSION)
                    self.assertIn(["aws_ebs_volume", volume], saved["attachment_identities"])

                def crash_after_stop():
                    self.assertEqual(fixture.controller_state, "stopped")
                    raise OSError("crash after the controller was stopped")

                fixture.after["stop-instances"] = already_checkpointed
                fixture.after["wait"] = crash_after_stop
                with self.assertRaisesRegex(OSError, "crash after the controller was stopped"):
                    self.run_cleanup(fixture, output, abandoned=abandoned)
                self.assertNotIn("delete-object", fixture.actions())
                fixture.after.clear()
                fixture.controller_details.clear()
                del fixture.network[attachment]
                fixture.network[("describe-volumes", f"Name=volume-id,Values={volume}")] = [
                    {"VolumeId": volume, "Attachments": [], "Tags": []}]
                fixture.events.clear()
                with self.assertRaisesRegex(ValueError, volume):
                    self.run_cleanup(fixture, output, abandoned=abandoned)
                self.assertIn(("ec2", "describe-volumes", "--filters", f"Name=volume-id,Values={volume}"), fixture.events)
                self.assertNotIn("delete-stack", fixture.actions())
                self.assertFalse(output.exists())

    def test_missing_journal_after_interrupted_stop_cannot_be_bypassed_with_another_output(self):
        for abandoned in (False, True):
            with self.subTest(abandoned=abandoned), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                volume = "vol-0123456789abcdef0"
                fixture.controller_details["BlockDeviceMappings"] = [
                    {"Ebs": {"VolumeId": volume, "DeleteOnTermination": True}}]
                attachment = ("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")
                fixture.network[attachment] = [{"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]}]
                output = Path(scratch) / "audit.json"

                def crash():
                    self.assertEqual(fixture.controller_state, "stopped")
                    raise OSError("interrupted after stop")

                fixture.after["wait"] = crash
                with self.assertRaisesRegex(OSError, "interrupted after stop"):
                    self.run_cleanup(fixture, output, abandoned=abandoned)
                fixture.after.clear()
                fixture.controller_details.clear()
                del fixture.network[attachment]
                fixture.network[("describe-volumes", f"Name=volume-id,Values={volume}")] = [
                    {"VolumeId": volume, "Attachments": [], "Tags": []}]

                alternate = output.with_name("different-output.json")
                fixture.events.clear()
                with self.assertRaisesRegex(ValueError, "Manual review required.*controller is stopped"):
                    self.run_cleanup(fixture, alternate, abandoned=abandoned)
                output.with_suffix(".json.pending").unlink()
                with self.assertRaisesRegex(ValueError, "Manual review required.*controller is stopped"):
                    self.run_cleanup(fixture, output, abandoned=abandoned)
                self.assertNotIn("delete-object", fixture.actions())
                self.assertNotIn("delete-stack", fixture.actions())
                self.assertFalse(output.exists())
                self.assertFalse(alternate.exists())

    def test_absent_journal_blocks_other_evidence_of_prior_cleanup(self):
        for reason in ("stopping", "terminated", "absent", "resource deleted", "deletion failed"):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                if reason == "resource deleted":
                    fixture.resource_status["ManagementSubnet"] = "DELETE_COMPLETE"
                elif reason == "deletion failed":
                    fixture.status = "DELETE_FAILED"
                elif reason == "absent":
                    fixture.controller_absent = True
                else:
                    fixture.controller_state = reason
                output = Path(scratch) / "audit.json"
                with self.assertRaisesRegex(ValueError, "Manual review required"):
                    self.run_cleanup(fixture, output)
                self.assertNotIn("stop-instances", fixture.actions())
                self.assertNotIn("delete-stack", fixture.actions())
                self.assertFalse(output.exists())

    def test_cleanup_can_retry_the_boundary_failure_after_server_removal(self):
        for resumed in (False, True):
            with self.subTest(resumed=resumed), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws("managed")
                fixture.parameters.pop("RuntimeEndpointMode")
                fixture.template_outputs["RuntimeSelectionMode"] = {"Value": "plan"}
                fixture.outputs.clear()
                fixture.record_runtime()
                fixture.snapshots[fixture.launch_key]["3"] = {"active": None}
                fixture.snapshots[f"installations/{fixture.name}/controller-zone.json"] = {"1": {"id": None}}
                fixture.resources["RuntimeBoundary"] = ("AWS::IAM::ManagedPolicy",
                                                        f"arn:aws:iam::{fixture.account}:policy/{fixture.name}-runtime-boundary")
                fixture.resource_status = dict.fromkeys(fixture.resources, "CREATE_COMPLETE")
                fixture.resource_status["RuntimeBoundary"] = "DELETE_FAILED"
                fixture.status = "DELETE_FAILED"
                fixture.after["delete-stack"] = fixture.resource_status.clear
                output = Path(scratch) / "audit.json"
                if resumed:
                    def interrupt():
                        raise OSError("interrupted after stopping the manager")

                    fixture.after["stop-instances"] = interrupt
                    with self.assertRaisesRegex(OSError, "interrupted"):
                        self.run_cleanup(fixture, output, abandoned=False)
                    del fixture.after["stop-instances"]
                    self.assertTrue(output.with_suffix(".json.pending").exists())
                self.run_cleanup(fixture, output, abandoned=False)
                self.assertIn("get-template", fixture.actions())
                self.assertIn("stop-instances", fixture.actions())
                self.assertIn("delete-objects", fixture.actions())
                self.assertIn("delete-stack", fixture.actions())
                self.assertEqual(json.loads(output.read_text())["remaining_resources"], 0)

    def test_cleanup_resumes_a_plain_delete_only_when_the_bucket_is_the_last_resource(self):
        for state in ("verified", "manager remains", "history missing", "server remains"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                fixture.record_runtime()
                fixture.snapshots[fixture.launch_key]["3"] = {"active": None}
                fixture.status = "DELETE_FAILED"
                fixture.resource_status = dict.fromkeys(fixture.resources, "DELETE_COMPLETE")
                fixture.resource_status.update(StateBucket="DELETE_FAILED", ControllerAuditLog="DELETE_SKIPPED")
                fixture.resource_status_reason["StateBucket"] = "The bucket you tried to delete is not empty."
                fixture.controller_absent = state != "manager remains"
                fixture.after["delete-stack"] = fixture.resource_status.clear
                if state == "history missing":
                    del fixture.snapshots[fixture.launch_key]
                if state == "server remains":
                    fixture.live.add(fixture.host)
                output = Path(scratch) / "audit.json"
                if state == "verified":
                    self.run_cleanup(fixture, output, abandoned=False)
                    self.assertIn("delete-objects", fixture.actions())
                    self.assertTrue(output.exists())
                else:
                    with self.assertRaisesRegex(ValueError, "Manual review required|Cannot certify zero|Review these resources"):
                        self.run_cleanup(fixture, output, abandoned=False)
                    self.assertNotIn("delete-objects", fixture.actions())
                    self.assertNotIn("delete-stack", fixture.actions())
                self.assertNotIn("stop-instances", fixture.actions())

    def test_cleanup_journal_digest_binds_runtime_and_attachments_to_backend_history(self):
        fixture = CleanupAws()
        fixture.record_runtime()
        volume = "vol-0123456789abcdef0"
        fixture.controller_details["BlockDeviceMappings"] = [
            {"Ebs": {"VolumeId": volume, "DeleteOnTermination": True}}]
        fixture.network[("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")] = [
            {"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]}]
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            with patch("delete_provisioner.empty_backend", side_effect=OSError("interrupted before purge")):
                with self.assertRaisesRegex(OSError, "interrupted before purge"):
                    self.run_cleanup(fixture, output)
            saved = json.loads(journal.read_text())
            self.assertIn(["aws_ebs_volume", volume], saved["attachment_identities"])
            self.assertIn(["aws_instance", fixture.host], saved["runtime_identities"])
            self.assertEqual(saved["evidence_sha256"], journal_digest(saved))
            for field, value in (("runtime_identities", []), ("attachment_identities", []),
                                 ("stack_identities", []), ("backend_fingerprint", "0" * 64),
                                 ("evidence_sha256", None)):
                with self.subTest(field=field):
                    changed = json.dumps(saved | {field: value})
                    journal.write_text(changed)
                    fixture.events.clear()
                    with self.assertRaisesRegex(ValueError, "Manual review required.*evidence digest"):
                        self.run_cleanup(fixture, output)
                    self.assertEqual(journal.read_text(), changed)
                    self.assertNotIn("delete-object", fixture.actions())
                    self.assertFalse(output.exists())

    def test_legacy_pre_purge_journal_without_attachment_coverage_never_certifies(self):
        for abandoned in (False, True):
            for controller_state, version in (("stopped", None), ("stopped", 9000), ("terminated", None)):
                with (self.subTest(abandoned=abandoned, controller=controller_state, version=version),
                      tempfile.TemporaryDirectory() as scratch):
                    fixture = CleanupAws()
                    fixture.controller_state = controller_state
                    output = Path(scratch) / "audit.json"
                    journal = output.with_suffix(".json.pending")
                    volume = "vol-0123456789abcdef0"
                    fixture.network[("describe-volumes", f"Name=volume-id,Values={volume}")] = [
                        {"VolumeId": volume, "Attachments": [], "Tags": []}]

                    def call(*args):
                        return fixture("fixture", fixture.region, *args)

                    versions = call("s3api", "list-object-versions")
                    _, fingerprint = inspect_backend(call, fixture.bucket, fixture.account, fixture.name, versions, set())
                    # This is the pre-purge checkpoint from 766a991. It knows
                    # the S3 versions and misses the now detached EBS volume.
                    saved = {"stack_arn": fixture.arn, "region": fixture.region, "account_id": fixture.account,
                             "abandoned_fleet": abandoned, "backend_fingerprint": fingerprint, "runtime_identities": []}
                    if version is not None:
                        saved["schema_version"] = version
                    original = json.dumps(saved)
                    journal.write_text(original)
                    fixture.events.clear()
                    for _ in range(2):
                        with self.assertRaisesRegex(ValueError, "Manual review required") as error:
                            self.run_cleanup(fixture, output, abandoned=abandoned)
                        self.assertEqual(journal.read_text(), original)
                        self.assertFalse(output.exists())
                    if controller_state == "stopped":
                        self.assertIn("list-certificates", fixture.actions())
                        self.assertIn(("ec2", "describe-volumes", "--filters",
                                       f"Name=tag:{CONTROLLER_STACK_TAG},Values={fixture.arn}"), fixture.events)
                    else:
                        self.assertIn("controller instance no longer exists", str(error.exception))
                    self.assertNotIn("stop-instances", fixture.actions())
                    self.assertNotIn("delete-object", fixture.actions())
                    self.assertNotIn("delete-stack", fixture.actions())

    def test_detached_controller_volumes_and_interfaces_are_found_by_either_creation_tag(self):
        for collection, operation, field, identifier in (
                ("Volumes", "describe-volumes", "VolumeId", "vol-0123456789abcdef0"),
                ("NetworkInterfaces", "describe-network-interfaces", "NetworkInterfaceId", "eni-0123456789abcdef0")):
            for tag in (CONTROLLER_STACK_TAG, "PaperplanesDeployment"):
                with self.subTest(resource=collection, tag=tag), tempfile.TemporaryDirectory() as scratch:
                    fixture = CleanupAws()
                    value = fixture.arn if tag == CONTROLLER_STACK_TAG else fixture.name
                    fixture.network[(operation, f"Name=tag:{tag},Values={value}")] = [
                        {field: identifier, "AvailabilityZone": "us-east-2b", "Tags": [{"Key": tag, "Value": value}]}]
                    output = Path(scratch) / "audit.json"
                    with self.assertRaisesRegex(ValueError, identifier):
                        self.run_cleanup(fixture, output)
                    self.assertNotIn("stop-instances", fixture.actions())
                    self.assertFalse(output.exists())

    def test_only_the_exact_lock_marker_is_allowed_and_only_with_marker_free_state(self):
        for extra_key in ("terraform.tfstate", "terraform.tfstate.tflock.bak", "other.tflock",
                          "nested/terraform.tfstate.tflock", "controller-launch.json", "controller-certificate.json",
                          "controller-extra-certificate.json"):
            with self.subTest(key=extra_key), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                fixture.old_markers.add(fixture.state_key + ".tflock")
                fixture.old_markers.add(fixture.state_key.rsplit("/", 1)[0] + "/" + extra_key)
                output = Path(scratch) / "audit.json"
                with self.assertRaisesRegex(ValueError, "Cannot certify zero"):
                    self.run_cleanup(fixture, output)
                self.assertNotIn("stop-instances", fixture.actions())
                self.assertFalse(output.exists())

    def test_cleanup_requires_a_complete_inventory_before_recording_zero_resources(self):
        for abandoned in (False, True):
            with self.subTest(abandoned=abandoned), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                output = Path(scratch) / "audit.json"

                def spy(*args, **kwargs):
                    if not kwargs["before_stack_removal"]:
                        return [], [], set()  # Looks empty, but skipped all mandated AWS reads.
                    return live_inventory(*args, **kwargs)

                with patch("cleanup_inventory.live_inventory", side_effect=spy) as inventory:
                    with self.assertRaisesRegex(ValueError, "Required live AWS reads did not complete"):
                        self.run_cleanup(fixture, output, abandoned=abandoned)
                self.assertTrue(any(not call.kwargs["before_stack_removal"] for call in inventory.call_args_list))
                self.assertIn("delete-stack", fixture.actions())
                self.assertFalse(output.exists())

    def verify_manager_inventory(self, fixture, run_cli=None):
        gate = Gate.__new__(Gate)
        gate.config = {"stack_arn": fixture.arn, "deployment": {
            "account_id": fixture.account, "region": fixture.region, "name": fixture.name,
            "vpc_cidr": fixture.cidr, "state": {"bucket": fixture.bucket, "key": fixture.state_key},
            "endpoint": {"mode": "public", "hostname": fixture.hostname, "public_zone_id": "ZFIXTURE"},
        }}

        def cli(*argv, **options):
            if run_cli is not None:
                return run_cli(argv, options)
            return encoded(fixture("fixture", fixture.region, *argv[7:]))

        with patch("fleet_gate.run", side_effect=cli):
            return gate.verify_teardown_inventory({"AWS_PROFILE": "teardown"}, {"instance_id": None})

    def test_manager_keeps_baseline_discovery_order(self):
        fixture = CleanupAws()
        fixture.network["describe-network-interfaces", f"Name=vpc-id,Values={fixture.management_vpc}"] = [{
            "NetworkInterfaceId": "eni-0123456789abcdef0",
            "Attachment": {"InstanceId": fixture.controller, "DeleteOnTermination": True},
        }]
        self.verify_manager_inventory(fixture)
        reads = []
        for service, operation, *arguments in fixture.events:
            if service not in {"cloudformation", "s3api"}:
                scope = next((arg.partition(",Values=")[0].removeprefix("Name=")
                              for arg in arguments if arg.startswith("Name=")), "")
                reads.append((operation, scope))
        # Recorded from #81's manager with a live controller interface.
        self.assertEqual(reads, [
            ("get-resources", ""),
            ("describe-instances", "tag:Name"),
            ("describe-vpcs", "tag:Name"),
            ("describe-subnets", "tag:Name"),
            ("describe-security-groups", "tag:Name"),
            ("get-role", ""),
            ("get-instance-profile", ""),
            ("list-certificates", ""),
            ("list-resource-record-sets", ""),
            ("describe-vpcs", "cidr"),
            ("describe-subnets", "vpc-id"),
            ("describe-instances", "vpc-id"),
            ("describe-network-interfaces", "vpc-id"),
            ("describe-instances", "subnet-id"),
            ("describe-network-interfaces", "subnet-id"),
            ("describe-subnets", "subnet-id"),
            ("describe-volumes", "attachment.instance-id"),
            ("describe-addresses", "network-interface-id"),
            ("describe-nat-gateways", "vpc-id"),
            ("describe-volumes", "tag:PaperplanesControllerStack"),
            ("describe-volumes", "tag:PaperplanesDeployment"),
            ("describe-network-interfaces", "tag:PaperplanesControllerStack"),
            ("describe-network-interfaces", "tag:PaperplanesDeployment"),
        ])

    def test_manager_inventory_retries_one_read_only_after_a_clean_transport_failure(self):
        timeout = subprocess.TimeoutExpired(["aws"], 20)
        disconnected = subprocess.CalledProcessError(
            255, ["aws"], stderr='aws: [ERROR]: Could not connect to the endpoint URL: "http://127.0.0.1:12345/"')
        denied = subprocess.CalledProcessError(254, ["aws"], stderr="An error occurred (AccessDenied) when calling DescribeStacks")
        throttled = subprocess.CalledProcessError(254, ["aws"], stderr="An error occurred (Throttling) when calling DescribeStacks")
        broker_failure = subprocess.CalledProcessError(254, ["aws"], stderr="Guarded AWS request could not be completed")
        partial = subprocess.TimeoutExpired(["aws"], 20, output=b'{"Stacks":')
        cases = (
            ("timeout once", [timeout], None, 2),
            ("connect failure once", [disconnected], None, 2),
            ("always times out", [timeout, timeout], subprocess.TimeoutExpired, 2),
            ("always fails to connect", [disconnected, disconnected], subprocess.CalledProcessError, 2),
            ("denied", [denied], subprocess.CalledProcessError, 1),
            ("throttled", [throttled], subprocess.CalledProcessError, 1),
            ("unspecified broker error", [broker_failure], subprocess.CalledProcessError, 1),
            ("partial timeout output", [partial], subprocess.TimeoutExpired, 1),
            ("malformed JSON", ['{"Stacks":'], ValueError, 1),
            ("wrong JSON type", ["[]"], ValueError, 1),
        )
        for label, replies, expected_error, expected_attempts in cases:
            with self.subTest(label=label):
                fixture = CleanupAws()
                pending = iter(replies)
                commands = []

                def cli(argv, options):
                    if argv[7:9] == ("cloudformation", "describe-stacks"):
                        commands.append(argv)
                        self.assertEqual(options["timeout"], 20)
                        answer = next(pending, None)
                        if isinstance(answer, Exception):
                            raise answer
                        if answer is not None:
                            return answer
                    return encoded(fixture("fixture", fixture.region, *argv[7:]))

                if expected_error is None:
                    self.verify_manager_inventory(fixture, cli)
                else:
                    with self.assertRaises(expected_error):
                        self.verify_manager_inventory(fixture, cli)
                self.assertEqual(len(commands), expected_attempts)
                self.assertTrue(all(command == commands[0] for command in commands))

    def test_manager_discovery_reports_resources_that_become_visible_between_reads(self):
        interface = "eni-0123456789abcdef0"
        late_subnet = "subnet-0123456789abcdef4"
        subnet_ids = f"{CleanupAws.management_subnet},{late_subnet}"
        vpc_scope = f"Name=vpc-id,Values={CleanupAws.management_vpc}"
        vpc_interfaces = ("describe-network-interfaces", vpc_scope)
        subnet_interfaces = ("describe-network-interfaces", f"Name=subnet-id,Values={subnet_ids}")
        host_volumes = ("describe-volumes", f"Name=attachment.instance-id,Values={CleanupAws.controller}")
        cases = [
            ("untagged interface", vpc_interfaces, subnet_interfaces,
             "NetworkInterfaceId", "eni-0123456789abcdef1"),
            ("untracked subnet", subnet_interfaces, ("describe-subnets", f"Name=subnet-id,Values={subnet_ids}"),
             "SubnetId", late_subnet),
            ("Elastic IP on the controller interface", host_volumes,
             ("describe-addresses", f"Name=network-interface-id,Values={interface}"),
             "AllocationId", "eipalloc-0123456789abcdef0"),
            ("pending NAT gateway", host_volumes, ("describe-nat-gateways", vpc_scope),
             "NatGatewayId", "nat-0123456789abcdef0"),
            ("Name-only VPC", ("get-resources", ""), ("describe-vpcs", f"Name=tag:Name,Values={CleanupAws.name}"),
             "VpcId", CleanupAws.vpc),
        ]
        for name, expose_after, probe, id_field, identifier in cases:
            with self.subTest(resource=name):
                early_probe = Event()
                late_resource = {id_field: identifier}
                if id_field == "NatGatewayId":
                    late_resource["State"] = "pending"

                class ChangesDuringInventory(CleanupAws):
                    def __call__(self, profile, region, service, action, *args, cancel=None):
                        scope = args[-1] if args and args[-1].startswith("Name=") else ""
                        result = super().__call__(profile, region, service, action, *args, cancel=cancel)
                        if (action, scope) == probe:
                            early_probe.set()
                        elif (action, scope) == expose_after:
                            # Give an incorrectly prefetched scan time to complete before the resource appears.
                            early_probe.wait(0.1)
                            self.network[probe] = [late_resource]
                        return result

                fixture = ChangesDuringInventory()
                fixture.network["describe-subnets", vpc_scope] = [{"SubnetId": late_subnet}]
                fixture.network[vpc_interfaces] = [{
                    "NetworkInterfaceId": interface,
                    "Attachment": {"InstanceId": fixture.controller, "DeleteOnTermination": True},
                }]
                with self.assertRaisesRegex(RemainingResources, identifier):
                    self.verify_manager_inventory(fixture)
                self.assertTrue(early_probe.is_set())


    def test_fleet_teardown_checks_live_inventory_before_reporting_empty(self):
        for attempt in ("initial", "recovery", "durable-reconcile"):
            for problem in ("pending-acm", "unreadable-acm", "timed-out-acm", "early-return"):
                with self.subTest(attempt=attempt, problem=problem), tempfile.TemporaryDirectory() as scratch:
                    fixture = CleanupAws()
                    env = {"AWS_PROFILE": "teardown"}
                    if problem == "pending-acm":
                        fixture.snapshots[fixture.cert_key]["2"] = {"arn": None, "requesting": "fixture-event"}
                    elif problem != "early-return":
                        fixture.unreadable.add("list-certificates")
                    gate = Gate.__new__(Gate)
                    gate.config = {"stack_arn": fixture.arn, "aws_transport": True, "deployment": {
                        "account_id": fixture.account, "region": fixture.region, "name": fixture.name,
                        "vpc_cidr": fixture.cidr, "state": {"bucket": fixture.bucket, "key": fixture.state_key},
                        "endpoint": {"mode": "public", "hostname": fixture.hostname, "public_zone_id": "ZFIXTURE"},
                    }}
                    gate.current = None
                    gate.base = gate.private = Path(scratch)
                    gate.results = gate.private / "results"
                    gate.results.mkdir()
                    gate.runtime, gate.hook, gate.emit = Mock(return_value="{}"), Mock(), Mock()
                    gate.runtime_with_fence_renew, gate.aws_transport = Mock(), Mock()
                    gate.environment = Mock(return_value=env)
                    gate.guarded_env = nullcontext
                    gate.scoped_command = lambda *args: args
                    operation_id = str(uuid4())
                    operation = Path(scratch) / operation_id
                    operation.mkdir()
                    receipt = operation / "receipt.json"
                    write(receipt, {"instance_id": None})
                    frame = {"operation_id": operation_id, "revision_sha256": "a" * 64,
                             "command": {"kind": "reconcile", "check_id": str(uuid4()), "durable_result": True}}
                    if attempt == "durable-reconcile":
                        gate.current = {**frame, "phase": "empty"}
                    manifest = {**frame, "receipt_sha256": digest(receipt.read_bytes()), "plan_sha256": "b" * 64,
                                "delete_targets": [], "expires_at_ms": 9999999999999}
                    write(operation / "original-teardown.json", encoded(manifest))

                    def cli(*argv, **options):
                        self.assertIs(options["env"], env)
                        self.assertEqual(argv[:7], ("aws", "--profile", "teardown", "--region", fixture.region, "--output", "json"))
                        try:
                            return encoded(fixture("test", fixture.region, *argv[7:]))
                        except subprocess.CalledProcessError:
                            if problem == "timed-out-acm" and argv[7:9] == ("acm", "list-certificates"):
                                raise subprocess.TimeoutExpired(argv, 45) from None
                            raise

                    def observed_inventory(*args, **kwargs):
                        if problem == "early-return" and not fixture.snapshots[fixture.cert_key].get("3"):
                            return [], [], set()
                        return live_inventory(*args, **kwargs)

                    with (patch("fleet_gate.run", side_effect=cli),
                          patch("fleet_gate.time.time", return_value=100) as clock,
                          patch("cleanup_inventory.live_inventory", side_effect=observed_inventory) as inventory):
                        if attempt == "initial":
                            gate.finish_teardown(frame, operation, manifest, env, host_gone=True)
                        elif attempt == "durable-reconcile":
                            self.assertFalse(gate.step(frame))
                        else:
                            self.assertFalse(gate.complete_approved_teardown(frame, operation))
                        gate.runtime.assert_called_once_with(env, "verify-empty", receipt)
                        inventory.assert_called_once()
                        gate.hook.assert_not_called()
                        self.assertNotIn("empty", [event.args[1] for event in gate.emit.call_args_list])
                        self.assertEqual("list-certificates" in fixture.actions(), problem != "early-return")
                        self.assertTrue(any(event[:2] == ("s3api", "list-object-versions") and "--prefix" in event
                                            for event in fixture.events))
                        fixture.snapshots[fixture.cert_key]["3"] = {"arn": None}
                        fixture.unreadable.clear()
                        clock.return_value = 115
                        if attempt == "durable-reconcile":
                            self.assertTrue(gate.step(frame))
                            gate.hook.assert_not_called()
                        else:
                            self.assertTrue(gate.complete_approved_teardown(frame, operation))
                        self.assertEqual(inventory.call_count, 2)
                        self.assertEqual(gate.runtime.call_count, 2)
                        gate.emit.assert_called_with(frame, "empty", inventory_verified=True)

    def test_runtime_inventory_accepts_only_live_controller_attachments(self):
        volume = "vol-0123456789abcdef0"
        interface = "eni-0123456789abcdef0"
        for attachment in ("verified", "persistent-interface", "missing-volume"):
            with self.subTest(attachment=attachment), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                fixture.controller_details = {
                    "NetworkInterfaces": [{"NetworkInterfaceId": interface}],
                }
                if attachment != "missing-volume":
                    fixture.controller_details["BlockDeviceMappings"] = [
                        {"Ebs": {"VolumeId": volume, "DeleteOnTermination": True}},
                    ]
                    fixture.network[("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")] = [
                        {"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]},
                    ]
                fixture.network[("describe-network-interfaces", f"Name=vpc-id,Values={fixture.management_vpc}")] = [
                    {"NetworkInterfaceId": interface, "Attachment": {
                        "InstanceId": fixture.controller, "DeleteOnTermination": attachment != "persistent-interface",
                    }},
                ]
                env = {"AWS_PROFILE": "teardown"}
                gate = Gate.__new__(Gate)
                gate.config = {"stack_arn": fixture.arn, "deployment": {
                    "account_id": fixture.account, "region": fixture.region, "name": fixture.name,
                    "vpc_cidr": fixture.cidr, "state": {"bucket": fixture.bucket, "key": fixture.state_key},
                    "endpoint": {"mode": "public", "hostname": fixture.hostname, "public_zone_id": "ZFIXTURE"},
                }}
                gate.current = None
                gate.guarded_env = nullcontext
                gate.scoped_command = lambda *args: args
                gate.hook, gate.emit = Mock(), Mock()
                gate.runtime = Mock(side_effect=subprocess.CalledProcessError(
                    1, ["verify-empty"], output=encoded({
                        "deployment": fixture.name, "empty": False, "remaining": [interface, volume],
                    }),
                ))
                gate.private = Path(scratch)
                operation = Path(scratch) / "operation"
                operation.mkdir()
                frame = {"operation_id": operation.name, "revision_sha256": "a" * 64}
                receipt = operation / "receipt.json"
                write(receipt, {"instance_id": None})
                write(operation / "original-teardown.json", encoded({
                    **frame, "receipt_sha256": digest(receipt.read_bytes()),
                }))

                def cli(*argv, **_options):
                    return encoded(fixture("test", fixture.region, *argv[7:]))

                with (patch("fleet_gate.run", side_effect=cli),
                      patch("cleanup_inventory.live_inventory", wraps=live_inventory) as inventory):
                    self.assertEqual(gate.complete_approved_teardown(frame, operation, env), attachment == "verified")
                gate.runtime.assert_called_once_with(env, "verify-empty", receipt)
                inventory.assert_called_once()
                if attachment == "verified":
                    gate.emit.assert_called_once_with(frame, "empty", inventory_verified=True)
                else:
                    gate.emit.assert_called_once_with(frame, "recovery_required", reason="verify_empty_inconclusive")
                    gate.hook.assert_not_called()

    def test_zero_resource_emitters_use_live_inventory_in_the_same_invocation(self):
        directory = Path(__file__).resolve().parent
        with self.assertRaisesRegex(ValueError, "live inventory verification"):
            Gate.__new__(Gate).emit({}, "empty")

        def literal(node, value):
            return isinstance(node, ast.Constant) and type(node.value) is type(value) and node.value == value

        def name(node):
            return getattr(node, "attr", getattr(node, "id", None))

        def emits_certificate(node):
            if isinstance(node, ast.Call) and name(node.func) == "emit":
                phases = node.args[1:2] + [field.value for field in node.keywords if field.arg == "phase"]
                return (any(any(literal(phase, value) for value in ("empty", "certified", "zero")) for phase in phases)
                        or any(field.arg == "inventory_verified" for field in node.keywords))
            if isinstance(node, ast.Dict):
                return any((literal(key, "remaining_resources") and literal(value, 0))
                           or (any(literal(key, field) for field in ("empty", "certified")) and literal(value, True))
                           or (literal(key, "phase") and any(literal(value, field) for field in ("empty", "certified", "zero")))
                           for key, value in zip(node.keys, node.values))
            return False

        emitters = []
        trees = {}
        for path in directory.glob("*.py"):
            if path.name.startswith("test_"):
                continue
            tree = trees[path.name] = ast.parse(path.read_text(encoding="utf-8"))
            functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
            for node in ast.walk(tree):
                if emits_certificate(node):
                    enclosing = [function for function in functions if function.lineno <= node.lineno <= function.end_lineno]
                    function = max(enclosing, key=lambda fn: fn.lineno)
                    emitters.append((path.name, function.name, node.lineno, function))
        self.assertCountEqual([(path, function) for path, function, _, _ in emitters], [
            ("delete_provisioner.py", "cleanup"), ("fleet_gate.py", "complete_approved_teardown")])
        for path, _, line, function in emitters:
            if path == "delete_provisioner.py":
                self.assertTrue(any(isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
                    and name(statement.value.func) == "check_inventory" and statement.lineno < line
                    and any(field.arg == "before_stack_removal" and literal(field.value, False)
                            for field in statement.value.keywords) for statement in function.body))
            else:
                for required in ("runtime", "verify_teardown_inventory"):
                    self.assertTrue(any(isinstance(statement, ast.Try) and statement.lineno < line
                        and any(isinstance(call, ast.Call) and name(call.func) == required for call in ast.walk(statement))
                        for statement in function.body))
        for file, caller, required in (
            ("delete_provisioner.py", "check_inventory", "assert_inventory_empty"),
            ("fleet_gate.py", "verify_teardown_inventory", "assert_inventory_empty"),
            ("cleanup_inventory.py", "assert_inventory_empty", "live_inventory"),
        ):
            function, = [node for node in ast.walk(trees[file]) if isinstance(node, ast.FunctionDef) and node.name == caller]
            self.assertTrue(any(isinstance(node, ast.Call) and name(node.func) == required for node in ast.walk(function)))

    def test_controller_attachments_are_verified_after_cloudformation_deletion(self):
        for leaked_resource in ("volume", "interface"):
            with self.subTest(leaked_resource=leaked_resource), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                volume = "vol-0123456789abcdef0"
                interface = "eni-0123456789abcdef0"
                fixture.controller_details["BlockDeviceMappings"] = [
                    {"Ebs": {"VolumeId": volume, "DeleteOnTermination": True}}]
                volume_attachment = ("describe-volumes", f"Name=attachment.instance-id,Values={fixture.controller}")
                interface_scope = ("describe-network-interfaces", f"Name=vpc-id,Values={fixture.management_vpc}")
                fixture.network[volume_attachment] = [{"VolumeId": volume, "Attachments": [{"InstanceId": fixture.controller}]}]
                fixture.network[interface_scope] = [{"NetworkInterfaceId": interface, "Attachment": {
                    "InstanceId": fixture.controller, "DeleteOnTermination": True}}]

                fixture.network[("describe-volumes", f"Name=tag:{CONTROLLER_STACK_TAG},Values={fixture.arn}")] = [
                    {"VolumeId": volume}]
                fixture.network[("describe-network-interfaces", f"Name=tag:PaperplanesDeployment,Values={fixture.name}")] = [
                    {"NetworkInterfaceId": interface}]
                fixture.tagged.update({f"arn:aws:ec2:{fixture.region}:{fixture.account}:volume/{volume}",
                                       f"arn:aws:ec2:{fixture.region}:{fixture.account}:network-interface/{interface}"})

                def orphan_after_delete():
                    fixture.network.clear()
                    if leaked_resource == "volume":
                        fixture.network[("describe-volumes", f"Name=volume-id,Values={volume}")] = [{"VolumeId": volume}]
                    else:
                        fixture.network[("describe-network-interfaces", f"Name=network-interface-id,Values={interface}")] = [
                            {"NetworkInterfaceId": interface}]

                fixture.after["delete-stack"] = orphan_after_delete
                output = Path(scratch) / "audit.json"
                with self.assertRaisesRegex(ValueError, volume if leaked_resource == "volume" else interface):
                    self.run_cleanup(fixture, output)
                self.assertIn("delete-stack", fixture.actions())
                self.assertFalse(output.exists())

    def test_unreadable_inventory_blocks_certification(self):
        for action in ("get-object", "list-stack-resources", "describe-vpcs", "describe-instances", "list-certificates"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as scratch:
                fixture = CleanupAws()
                fixture.unreadable.add(action)
                output = Path(scratch) / "audit.json"
                reason = "Manual review required" if action == "describe-instances" else "Cannot certify zero"
                with self.assertRaisesRegex(ValueError, reason):
                    self.run_cleanup(fixture, output)
                self.assertFalse(output.exists())
                self.assertNotIn("stop-instances", fixture.actions())

    def test_resumed_managed_cleanup_derives_dns_even_if_the_journal_has_none(self):
        fixture = CleanupAws("managed")
        fixture.status = "DELETE_FAILED"
        fixture.bucket_exists = False
        fixture.clearance = False
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "audit.json"
            journal = output.with_suffix(".json.pending")
            journal.write_text(json.dumps({"stack_arn": fixture.arn, "region": fixture.region,
                                           "account_id": fixture.account, "abandoned_fleet": True, "dns": None}))
            with self.assertRaisesRegex(ValueError, "Console withheld DNS clearance"):
                self.run_cleanup(fixture, output)
            self.assertNotIn("list-object-versions", fixture.actions())
            self.assertNotIn("delete-stack", fixture.actions())
            self.assertIn(("console", "teardown", fixture.attempt, fixture.name), fixture.events)
            fixture.clearance = True
            with self.assertRaisesRegex(ValueError, "Cannot certify zero"):
                self.run_cleanup(fixture, output)
            self.assertIn(("dns", "clearance", fixture.hostname, 10), fixture.events)
            self.assertNotIn("delete-stack", fixture.actions())
            self.assertFalse(output.exists())

    def test_managed_teardown_requires_public_delegation_removal(self):
        hostname = f"p-{'d' * 32}.run.paperplanes.sh"
        servers = ["ns-1.awsdns-1.com", "ns-2.awsdns-2.net", "ns-3.awsdns-3.org", "ns-4.awsdns-4.co.uk"]
        header = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"

        def apex(cmd):
            return len(cmd) >= 2 and cmd[-2] == "paperplanes.sh."

        def resolver(*cmd, **kwargs):
            if apex(cmd):
                return header + ";; ANSWER SECTION:\npaperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            if any(arg.startswith("@") for arg in cmd):
                return header + ";; AUTHORITY SECTION:\n" + "\n".join(f"{hostname}. 60 IN NS {server}." for server in servers) + "\n"
            return header
        with self.assertRaisesRegex(ValueError, "Parent delegation still"):
            assert_parent_delegation_removed(hostname, resolver, 0)

        def cleared(*cmd, **kwargs):
            if apex(cmd):
                return header + ";; ANSWER SECTION:\npaperplanes.sh. 300 IN NS parent-ns.example.net.\n"
            return (header + ";; flags: qr aa;\n;; AUTHORITY SECTION:\n"
                    "paperplanes.sh. 60 IN SOA parent-ns.example.net. dns.example.net. 1 2 3 4 5\n")
        assert_parent_delegation_removed(hostname, cleared, 0)

        def redelegated(*cmd, **kwargs):
            if any(arg.startswith("@") for arg in cmd):
                return header + f";; AUTHORITY SECTION:\n{hostname}. 60 IN NS replacement.example.net.\n"
            return cleared(*cmd, **kwargs)

        with self.assertRaisesRegex(ValueError, "Parent delegation still"):
            assert_parent_delegation_removed(hostname, redelegated, 0)

    def test_mismatched_preflight_candidate_has_no_aws_side_effects(self):
        config = {"deployment": {"instance_type": "c8i.4xlarge", "purchase": "on-demand",
                                 "availability_zones": ["us-east-2a", "us-east-2b"], "host_count": 1,
                                 "build_digest": "sha256:" + "a" * 64},
                  "starter_profile": {"profile_id": "agent", "label": "Agent", "resources": {}}}
        candidate = candidate_for(config["deployment"])
        self.assertEqual(supported(config)["instance_types"], [candidate["instance_type"]])
        self.assertEqual(supported(config)["purchase_options"], [candidate["purchase"]])
        with patch("fleet_diagnostics.Gate") as gate:
            output = checks(config, {}, dict(candidate, purchase="spot"))
        self.assertFalse(output["ready"])
        self.assertEqual(output["readiness"][0]["id"], "candidate")
        gate.assert_not_called()


if __name__ == "__main__":
    unittest.main()

