import io
import json
import os
import re
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from fleet_host import Host
from render import render
from render_provisioner import GUIDED_TYPES, regional_catalog, template
from test_provisioner import PINS, CleanupAws, policy_fixture, run_cleanup


IMAGES = json.loads(Path(__file__).with_name("regional-images.json").read_text())
REGIONAL_PINS = {
    "deployment": PINS["deployment"],
    "controller_amis": {region: row["controller_ami"] for region, row in IMAGES.items()},
    "runtime_amis": {region: row["runtime_ami"] for region, row in IMAGES.items()},
}


def template_fixture(pins=REGIONAL_PINS):
    return template(policy_fixture, pins, "https://release.example/v2.tar.gz", "a" * 64, 12345)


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
        region = next(iter(IMAGES))
        for field in rates:
            incomplete = {key: value for key, value in rates.items() if key != field}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"{region} is missing"):
                regional_catalog(module_prices({**prices, region: incomplete}), REGIONAL_PINS, types)

    @unittest.skipUnless(os.environ.get("PPR_TEST_RUNTIME_POLICY"), "pinned runtime checkout required")
    def test_pinned_runtime_prices_cover_every_regional_image(self):
        module = Path(os.environ["PPR_TEST_RUNTIME_POLICY"]).parent
        rates = json.loads((module / "prices.json").read_bytes())["regions"]
        types = {kind: "nested" for kind in GUIDED_TYPES}
        catalog = regional_catalog(module_prices(rates), REGIONAL_PINS, types)
        self.assertEqual(set(catalog), set(IMAGES))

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
