"""Verify the controller pin against the public gateway before template rollout."""

from bootstrap import ARTIFACT, download_release
from render import ORIGIN


if __name__ == "__main__":
    try:
        download_release(ORIGIN)
    except (OSError, ValueError) as error:
        raise SystemExit(f"{ORIGIN}{ARTIFACT}: {error}") from None
    print(f"Verified {ORIGIN}{ARTIFACT}")
