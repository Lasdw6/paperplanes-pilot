"""Verify the exact Pilot release archive used by the v2 controller."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

PILOT_VERSION = "0.1.0-alpha.5"
ARCHIVE = "pilot-linux-x86_64.tar.gz"
PUBLIC_URL = f"https://github.com/Lasdw6/paperplanes-pilot/releases/download/v{PILOT_VERSION}/{ARCHIVE}"


def pin_from(pins):
    pin = pins["pilot_artifact"]
    if (pin["version"] != f"v{PILOT_VERSION}" or type(pin["bytes"]) is not int
            or not 0 < pin["bytes"] <= 32 * 1024 * 1024
            or not re.fullmatch(r"[a-f0-9]{64}", pin["sha256"])):
        raise ValueError(f"Supply the exact v{PILOT_VERSION} archive size and SHA-256 in the release pins.")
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
    with opener.open(PUBLIC_URL, timeout=30) as response:
        return verify(response, pin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_pins", type=Path)
    args = parser.parse_args()
    try:
        download(pin_from(json.loads(args.release_pins.read_bytes())))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Public Pilot v{PILOT_VERSION} release check failed: {error}\n")
    print(f"Verified {PUBLIC_URL}")
