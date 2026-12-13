"""Report the controller's public zone and check its visible delegation."""
import re


AWS_NS = re.compile(r"ns-[0-9]+\.awsdns-[0-9]+\.(?:com|net|org|co\.uk)")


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


def check_delegation(report, run):
    records = run("dig", "+short", "+time=2", "+tries=1", report["hostname"] + ".", "NS", timeout=4)
    if {item.lower().rstrip(".") for item in records.splitlines()} != set(report["name_servers"]):
        raise ValueError("Public DNS does not delegate to the exact nameservers assigned by Route 53.")
    return "Public DNS delegates to the four customer Route 53 nameservers"


def assert_parent_delegation_removed(hostname, expected, run):
    """Require parent NS removal before deleting a managed public hosted zone."""
    records = run("dig", "+short", "+time=2", "+tries=1", hostname + ".", "NS", timeout=4)
    live = {item.lower().rstrip(".") for item in records.splitlines() if item.strip()}
    remaining = live.intersection({item.lower().rstrip(".") for item in expected})
    if remaining:
        raise ValueError("Parent delegation still publishes Route 53 nameservers in public DNS.")
