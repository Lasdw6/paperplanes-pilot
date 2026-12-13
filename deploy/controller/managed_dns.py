"""Report the controller's public zone and check its visible delegation."""
import re
import time


AWS_NS = re.compile(r"ns-[0-9]+\.awsdns-[0-9]+\.(?:com|net|org|co\.uk)")
PARENT_NS_TTL_SECONDS = 60
PARENT_CLEAR_MARGIN_SECONDS = 120


def zone_report(host):
    endpoint = host.deployment["endpoint"]
    zone_id = endpoint["public_zone_id"]
    result = host.aws("route53", "get-hosted-zone", "--id", zone_id)
    zone = result["HostedZone"]
    servers = {server.lower().rstrip(".") for server in result["DelegationSet"]["NameServers"]}
    if (zone["Id"].removeprefix("/hostedzone/") != zone_id or zone["Config"]["PrivateZone"]
            or zone["Name"].lower().rstrip(".") != endpoint["hostname"]
            or len(servers) != 4 or not all(AWS_NS.fullmatch(server) for server in servers)):
        raise ValueError("The managed public hosted zone did not match this installation.")
    return {"hostname": endpoint["hostname"], "zone_id": zone_id, "name_servers": sorted(servers)}


def parent_zone_nameservers(parent_zone, run):
    records = run("dig", "+short", "+time=2", "+tries=1", parent_zone + ".", "NS", timeout=4)
    servers = [item.lower().rstrip(".") for item in records.splitlines() if item.strip()]
    if not servers:
        raise ValueError("Parent zone nameservers are unavailable")
    return servers


def authoritative_delegation(hostname, parent_ns, run):
    live = set()
    for server in parent_ns:
        records = run("dig", "+short", "+time=2", "+tries=1", "@" + server, hostname + ".", "NS", timeout=4)
        for item in records.splitlines():
            if item.strip():
                live.add(item.lower().rstrip("."))
    return live


def parent_zone_for_hostname(hostname):
    parts = hostname.lower().rstrip(".").split(".")
    if len(parts) < 3 or not parts[0].startswith("p-"):
        raise ValueError("Managed DNS hostname has an invalid label")
    return ".".join(parts[1:])


def check_delegation(report, run):
    parent_ns = parent_zone_nameservers(parent_zone_for_hostname(report["hostname"]), run)
    live = authoritative_delegation(report["hostname"], parent_ns, run)
    if live != set(report["name_servers"]):
        raise ValueError("Public DNS does not delegate to the exact nameservers assigned by Route 53.")
    return "Public DNS delegates to the four customer Route 53 nameservers"


def assert_parent_delegation_removed(hostname, expected, run, deadline_unix=None, parent_zone=None):
    """Require parent NS removal at the parent's authoritative nameservers."""
    parent_zone = parent_zone or parent_zone_for_hostname(hostname)
    parent_ns = parent_zone_nameservers(parent_zone, run)
    live = authoritative_delegation(hostname, parent_ns, run)
    remaining = live.intersection({item.lower().rstrip(".") for item in expected})
    if remaining:
        raise ValueError("Parent delegation still publishes Route 53 nameservers in public DNS.")
    if deadline_unix is not None and time.time() < deadline_unix:
        raise ValueError("Parent delegation removal is still inside its safety deadline.")