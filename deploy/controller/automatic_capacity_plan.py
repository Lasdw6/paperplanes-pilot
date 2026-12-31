"""Exact automatic capacity approval bytes shared with the owner review."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from uuid import UUID

FORMAT = "paperplanes.automatic-capacity.plan.v1"
DAY = 86_400
HOUR = 3_600
MAX_BYTES = 8192
MAX_VALUE = 2**53 - 1
PATTERNS = {
    "account_id": r"[A-Za-z0-9_-]{1,128}",
    "aws_account_id": r"[0-9]{12}",
    "instance": r"i-[0-9a-f]{17}",
    "template": r"lt-[0-9a-f]{17}",
    "image": r"ami-[0-9a-f]{17}",
    "subnet": r"subnet-[0-9a-f]{17}",
    "interface": r"eni-[0-9a-f]{17}",
    "zone": r"use2-az[1-9][0-9]?",
    "sha256": r"[0-9a-f]{64}",
    "version": r"[A-Za-z0-9._-]{1,64}",
    "dns": r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?",
}


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(exact):
    return sha256(exact.encode("ascii")).hexdigest()


def fields(value, names):
    if type(value) is not dict or set(value) != set(names.split()):
        raise ValueError("unexpected automatic capacity fields")


def uuid_text(value):
    if not isinstance(value, str) or str(UUID(value)) != value or UUID(value).int == 0:
        raise ValueError("invalid automatic capacity identity")


def match(value, name):
    if not isinstance(value, str) or re.fullmatch(PATTERNS[name], value) is None:
        raise ValueError("invalid automatic capacity " + name)


def number(value, low=1, high=MAX_VALUE):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("automatic capacity number outside its bounds")


def parse(exact):
    if not isinstance(exact, str) or len(exact) > MAX_BYTES or not exact.isascii():
        raise ValueError("invalid automatic capacity bytes")
    try:
        plan = json.loads(exact)
        if canonical(plan) != exact:
            raise ValueError("automatic capacity plan must use canonical bytes")
    except (RecursionError, OverflowError) as error:
        raise ValueError("invalid automatic capacity plan") from error
    fields(plan, "format account_id aws_account_id setup_id manager_id epoch revision nonce issued_at expires_at "
                 "policy_version runtime_version guest_sha256 main_instance_id slot profile pricing limits")
    if plan["format"] != FORMAT or plan["policy_version"] != 1 or type(plan["policy_version"]) is not int:
        raise ValueError("unsupported automatic capacity plan")
    for name in ("setup_id", "manager_id", "epoch", "nonce"):
        uuid_text(plan[name])
    for name in ("account_id", "aws_account_id"):
        match(plan[name], name)
    match(plan["main_instance_id"], "instance")
    match(plan["runtime_version"], "version")
    match(plan["guest_sha256"], "sha256")
    number(plan["revision"])
    number(plan["issued_at"], high=4_102_444_800)
    number(plan["expires_at"], plan["issued_at"] + 1, plan["issued_at"] + 90 * DAY)

    slot = plan["slot"]
    fields(slot, "template_id template_version template_sha256 instance_type region zone_id subnet_id interface_id "
                 "image_id profile_arn private_hostname market")
    if (slot["template_version"], slot["instance_type"], slot["region"], slot["market"]) != (
            "1", "c8i.2xlarge", "us-east-2", "on-demand"):
        raise ValueError("unsupported automatic capacity slot")
    for key, pattern in {"template_id": "template", "template_sha256": "sha256", "zone_id": "zone",
                         "subnet_id": "subnet", "interface_id": "interface", "image_id": "image",
                         "private_hostname": "dns"}.items():
        match(slot[key], pattern)
    if not isinstance(slot["profile_arn"], str) or not re.fullmatch(
            rf'arn:aws:iam::{plan["aws_account_id"]}:instance-profile/[A-Za-z0-9_+=,.@-]{{1,128}}', slot["profile_arn"]):
        raise ValueError("invalid automatic capacity instance profile")

    profile = plan["profile"]
    fields(profile, "id revision sandboxes max_lease_seconds")
    uuid_text(profile["id"])
    number(profile["revision"])
    number(profile["sandboxes"], 1, 7)
    number(profile["max_lease_seconds"], 60, HOUR)

    price = plan["pricing"]
    fields(price, "currency period source_version compute_micros_per_hour storage_micros_per_hour "
                  "usage_micros_per_attempt quoted_at valid_until")
    if (price["currency"], price["period"]) != ("USD", "UTC-month"):
        raise ValueError("unsupported automatic capacity billing")
    match(price["source_version"], "version")
    number(price["quoted_at"], high=plan["issued_at"])
    number(price["valid_until"], plan["issued_at"] + 1, price["quoted_at"] + 7 * DAY)
    number(price["compute_micros_per_hour"], high=1_000_000)
    number(price["storage_micros_per_hour"], high=1_000_000)
    number(price["usage_micros_per_attempt"], high=1_000_000)

    limits = plan["limits"]
    fields(limits, "hourly_micros monthly_micros monthly_attempts bootstrap_seconds drain_seconds hard_lifetime_seconds")
    # One hour can intersect two billing months, each with its own attempt limit.
    number(limits["monthly_attempts"], 1, 12)
    hourly_ceiling = hourly_rate(plan) + 2 * limits["monthly_attempts"] * price["usage_micros_per_attempt"]
    number(limits["hourly_micros"], hourly_ceiling, 3_000_000)
    number(limits["monthly_micros"], limits["hourly_micros"], 1_000_000_000)
    number(limits["bootstrap_seconds"], 60, 1800)
    number(limits["drain_seconds"], 60, 1800)
    number(limits["hard_lifetime_seconds"], 1800, 1800)
    if limits["bootstrap_seconds"] + profile["max_lease_seconds"] + limits["drain_seconds"] >= limits["hard_lifetime_seconds"]:
        raise ValueError("lease window exceeds the automatic capacity lifetime")
    return plan


def hourly_rate(plan):
    price = plan["pricing"]
    return price["compute_micros_per_hour"] + price["storage_micros_per_hour"]


def billing_month(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")


def modeled_cost(plan, start, end):
    """Round independently in each UTC month. AWS charges at least 60 seconds."""
    if end < start:
        raise ValueError("automatic capacity clock moved backwards")
    end = max(end, start + 60)
    amounts = {}
    cursor = start
    while cursor < end:
        date = datetime.fromtimestamp(cursor, timezone.utc)
        boundary = datetime(date.year + (date.month == 12), date.month % 12 + 1, 1, tzinfo=timezone.utc)
        stop = min(end, int(boundary.timestamp()))
        amounts[billing_month(cursor)] = ((stop - cursor) * hourly_rate(plan) + HOUR - 1) // HOUR
        cursor = stop
    amounts[billing_month(start)] += plan["pricing"]["usage_micros_per_attempt"]
    return amounts
