import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from runpy import run_path
from unittest.mock import Mock

from fleet_host import Host
from render import render
from render_provisioner import GUIDED_TYPES, load_regional_images, regional_catalog, template
from test_provisioner import PINS, CleanupAws, policy_fixture, run_cleanup


IMAGES_FILE = Path(__file__).with_name("regional-images.json")
IMAGES = json.loads(IMAGES_FILE.read_text())
PROFILE_REVISION = "sha256:" + "b" * 64
REGIONAL_PINS = {
    "deployment": {**PINS["deployment"], "profile_revision": PROFILE_REVISION},
    "controller_amis": {region: row["controller_ami"] for region, row in IMAGES.items()},
    "runtime_amis": {region: row["runtime_ami"] for region, row in IMAGES.items()},
}


def template_fixture(pins=REGIONAL_PINS, policies=policy_fixture):
    return template(policies, pins, "https://release.example/v2.tar.gz", "a" * 64, 12345)


def runtime_boundary(document):
    return document["Resources"]["RuntimeBoundary"]["Properties"]["PolicyDocument"]["Statement"]


def module_prices(regions):
    data = json.dumps({"regions": regions}).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("deploy/terraform/aws/prices.json")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class RegionalReleaseTests(unittest.TestCase):
    def test_template_images_regions_and_primary_zone(self):
        document = template_fixture()
        regions = document["Parameters"]["ExpectedRegion"]["AllowedValues"]
        self.assertEqual(regions, sorted(IMAGES))
        pattern = document["Parameters"]["RuntimeZones"]["AllowedPattern"]
        for region, images in IMAGES.items():
            with self.subTest(region=region):
                self.assertEqual(document["Mappings"]["ControllerImages"][region], {"ImageId": images["controller_ami"]})
                self.assertEqual(document["Mappings"]["RuntimeImages"][region], {"ImageId": images["runtime_ami"]})
                self.assertIsNotNone(re.fullmatch(pattern, f"{region}c,{region}d"))
        self.assertIsNone(re.fullmatch(pattern, "us-east-1c,eu-west-1a"))
        self.assertIsNone(re.fullmatch(pattern, "ap-south-1a,ap-south-1b"))
        self.assertEqual(document["Resources"]["ManagementSubnet"]["Properties"]["AvailabilityZone"],
                         {"Fn::Select": [0, {"Fn::Split": [",", {"Ref": "RuntimeZones"}]}]})

    def test_requires_both_amis_and_all_required_prices(self):
        with self.assertRaisesRegex(ValueError, "matching controller and runtime AMI pins"):
            template_fixture({**REGIONAL_PINS, "runtime_amis": {}})
        types = {kind: "nested" for kind in GUIDED_TYPES}
        rates = {"gp3_gib_month": 0.08, "nat_hour": 0.045, "ipv4_hour": 0.005, "alb_hour": 0.0225, "zone_month": 0.5,
                 "instances": {kind: {"on_demand": 0.1} for kind in (*types, "t3.small")}}
        prices = {region: rates for region in IMAGES}
        catalog = regional_catalog(module_prices(prices), REGIONAL_PINS, types)
        self.assertEqual(set(catalog), set(IMAGES))
        for region in IMAGES:
            self.assertEqual(catalog[region]["runtime_ami"], IMAGES[region]["runtime_ami"])
            self.assertEqual(catalog[region]["profile_revision"], PROFILE_REVISION)
        region = next(iter(IMAGES))
        for field in rates:
            incomplete = {key: value for key, value in rates.items() if key != field}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"{region} is missing"):
                regional_catalog(module_prices({**prices, region: incomplete}), REGIONAL_PINS, types)

    def check_boundary(self, policies, deployment):
        legacy = runtime_boundary(template_fixture({**PINS, "deployment": {**PINS["deployment"], **deployment}}, policies))
        regional = runtime_boundary(template_fixture(
            {**REGIONAL_PINS, "deployment": {**REGIONAL_PINS["deployment"], **deployment}}, policies))
        channels = {"Effect": "Allow", "Resource": "*", "Action": ["ssmmessages:" + action for action in (
            "CreateControlChannel", "CreateDataChannel", "OpenControlChannel", "OpenDataChannel")]}
        self.assertIn(channels, legacy)
        self.assertEqual(regional, [
            {**statement, "Condition": {"StringEquals": {"aws:RequestedRegion": {"Fn::Sub": "${AWS::Region}"}}}}
            if statement == channels else statement for statement in legacy])
        for statement in regional:
            self.assertTrue(statement["Resource"] != "*" or "aws:RequestedRegion" in json.dumps(statement), statement)
        return legacy

    def test_regional_boundary_limits_session_channels_to_the_stack_region(self):
        self.check_boundary(policy_fixture, {})

    @unittest.skipUnless(os.environ.get("PPR_TEST_RUNTIME_POLICY"), "pinned runtime checkout required")
    def test_pinned_runtime_boundary_is_limited_to_the_stack_region(self):
        policies = run_path(os.environ["PPR_TEST_RUNTIME_POLICY"])["policies"]
        self.assertEqual(self.check_boundary(policies, {"contract_version": 1}), self.check_boundary(policy_fixture, {}))

    @unittest.skipUnless(os.environ.get("PPR_TEST_RUNTIME_POLICY"), "pinned runtime checkout required")
    def test_pinned_runtime_prices_cover_every_regional_image(self):
        module = Path(os.environ["PPR_TEST_RUNTIME_POLICY"]).parent
        rates = json.loads((module / "prices.json").read_bytes())["regions"]
        types = {kind: "nested" for kind in GUIDED_TYPES}
        catalog = regional_catalog(module_prices(rates), REGIONAL_PINS, types)
        self.assertEqual(set(catalog), set(IMAGES))

    def test_controller_images_match_the_startup_script_and_disk_map(self):
        document = template_fixture()
        launch = document["Resources"]["ControllerLaunch"]["Properties"]["LaunchTemplateData"]
        script = launch["UserData"]["Fn::Base64"]["Fn::Sub"]
        script = script if isinstance(script, str) else script[0]
        disk, = launch["BlockDeviceMappings"]
        # Amazon Linux installs packages with dnf and boots from /dev/xvda.
        # Ubuntu has neither, so its instance would never enroll.
        self.assertIn("dnf install -y", script)
        self.assertNotIn("apt-get", script)
        ohio = render()["Mappings"]["ControllerImages"]
        self.assertEqual(IMAGES["us-east-1"]["controller_ami"], ohio["us-east-1"]["ImageId"])
        builds = set()
        for region, row in IMAGES.items():
            with self.subTest(region=region):
                controller, runtime = row["controller_image"], row["runtime_image"]
                self.assertRegex(controller["name"], r"^al2023-ami-2023\.[0-9.]+-kernel-[0-9.]+-x86_64$")
                self.assertEqual(controller["root_device"], disk["DeviceName"])
                self.assertEqual(controller["architecture"], "x86_64")
                self.assertRegex(runtime["name"], r"^ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24\.04-amd64-server-[0-9]{8}$")
                self.assertNotEqual(row["controller_ami"], row["runtime_ami"])
                builds.add(controller["name"])
        self.assertEqual(len(builds), 1)

    def test_renderer_refuses_an_image_that_cannot_run_the_controller(self):
        controller, runtime = load_regional_images(IMAGES_FILE)
        self.assertEqual(controller, REGIONAL_PINS["controller_amis"])
        self.assertEqual(runtime, REGIONAL_PINS["runtime_amis"])
        row = IMAGES["eu-west-1"]
        for broken in (
            {**row, "controller_ami": row["runtime_ami"], "controller_image": row["runtime_image"]},
            {**row, "controller_image": {**row["controller_image"], "root_device": "/dev/sda1"}},
            {**row, "controller_image": {**row["controller_image"], "architecture": "arm64"}},
            {**row, "runtime_ami": row["controller_ami"], "runtime_image": row["controller_image"]},
            {key: value for key, value in row.items() if key != "controller_image"},
        ):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as scratch:
                path = Path(scratch) / "images.json"
                path.write_text(json.dumps({**IMAGES, "eu-west-1": broken}))
                with self.assertRaisesRegex(ValueError, "eu-west-1"):
                    load_regional_images(path)

    @unittest.skipUnless(os.environ.get("PPR_TEST_AWS_PROFILE"), "read-only AWS profile required")
    def test_published_images_match_the_recorded_metadata(self):
        for region, row in IMAGES.items():
            for kind in ("controller", "runtime"):
                with self.subTest(region=region, kind=kind):
                    # Amazon also publishes the Canonical images under its owner alias.
                    found, = json.loads(subprocess.check_output([
                        "aws", "--profile", os.environ["PPR_TEST_AWS_PROFILE"], "--region", region, "--output", "json",
                        "ec2", "describe-images", "--owners", "amazon", "--image-ids", row[kind + "_ami"]]))["Images"]
                    self.assertEqual(found["State"], "available")
                    self.assertEqual({"name": found["Name"], "architecture": found["Architecture"],
                                      "root_device": found["RootDeviceName"]}, row[kind + "_image"])

    def test_cleanup_works_in_every_guided_region(self):
        for region in ("us-east-2", *IMAGES):
            fixture = type("RegionalCleanup", (CleanupAws,), {
                "region": region, "arn": CleanupAws.arn.replace("us-east-2", region),
                "cert": CleanupAws.cert.replace("us-east-2", region)})
            for abandoned in (False, True):
                with self.subTest(region=region, abandoned=abandoned), tempfile.TemporaryDirectory() as scratch:
                    output = Path(scratch) / "audit.json"
                    run_cleanup(fixture(), output, abandoned=abandoned)
                    audit = json.loads(output.read_text())
                    self.assertEqual((audit["region"], audit["abandoned_fleet"]), (region, abandoned))

    def test_legacy_templates_keep_existing_region_contract(self):
        legacy = template_fixture(PINS)
        self.assertEqual(legacy["Parameters"]["ExpectedRegion"]["AllowedPattern"], "us-east-[12]")
        self.assertEqual(legacy["Parameters"]["RuntimeZones"]["AllowedPattern"], "us-east-[12][a-z],us-east-[12][a-z]")
        self.assertEqual(legacy["Mappings"]["ControllerImages"], render()["Mappings"]["ControllerImages"])
        self.assertNotIn("AvailabilityZone", legacy["Resources"]["ManagementSubnet"]["Properties"])

    def test_secondary_az_needs_no_runtime_offering_for_single_host(self):
        host = Host.__new__(Host)
        primary, secondary = "eu-west-1c", "eu-west-1a"
        host.config = {"single_zone_runtime": True}
        host.deployment = {"availability_zones": [primary, secondary], "instance_type": "c8i.2xlarge", "purchase": "on-demand"}
        host.aws = Mock(side_effect=[
            {"AvailabilityZones": [{"ZoneName": primary}, {"ZoneName": secondary}]},
            {"InstanceTypeOfferings": [{"Location": primary}]},
        ] * 2)
        host.check_offerings()
        host.config.clear()
        with self.assertRaisesRegex(ValueError, "unavailable in a selected zone"):
            host.check_offerings()
