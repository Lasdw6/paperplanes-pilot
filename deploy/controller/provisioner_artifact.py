"""Verify the exact Pilot release archive used by the v2 controller."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

PILOT_VERSION = "0.1.0-alpha.10"
ARCHIVE = "pilot-linux-x86_64.tar.gz"
def public_url(pin):
    return f"https://github.com/Lasdw6/paperplanes-pilot/releases/download/{pin['version']}/{ARCHIVE}"


def pin_from(pins):
    pin = pins["pilot_artifact"]
    if (not re.fullmatch(r"v[0-9][A-Za-z0-9.-]{0,78}", pin["version"])
            or type(pin["bytes"]) is not int
            or not 0 < pin["bytes"] <= 32 * 1024 * 1024
            or not re.fullmatch(r"[a-f0-9]{64}", pin["sha256"])):
        raise ValueError("Supply the exact Pilot tag, archive size and SHA-256 in the release pins.")
    return pin


def verify(stream, pin):
    data = stream.read(pin["bytes"] + 1)
    if len(data) != pin["bytes"] or hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise ValueError("Pilot archive size or SHA-256 does not match the release pin.")
    return data


class ReleaseRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc not in (
                "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"):
            raise ValueError("Unexpected Pilot release redirect.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(pin):
    opener = build_opener(ProxyHandler({}), ReleaseRedirects())
    with opener.open(public_url(pin), timeout=30) as response:
        return verify(response, pin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_pins", type=Path)
    args = parser.parse_args()
    try:
        pin = pin_from(json.loads(args.release_pins.read_bytes()))
        download(pin)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Public Pilot release check failed: {error}\n")
    print(f"Verified {public_url(pin)}")
