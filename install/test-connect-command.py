
#!/usr/bin/env python3
"""Exercise the published installer line without starting a Console service."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import errno
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import time


def read_command():
    guide = Path(__file__).resolve().parent.parent / "docs" / "data-center-assessment.md"
    return next(line for line in guide.read_text().splitlines() if line.startswith("( d=$(mktemp -d)"))


def command(digest, code="archive-wrapper-test-pairing-code", separate=False):
    line = read_command()
    if separate:
        line = line.replace("--code='<code>'", "--code '<code>'")
    return (
        line.replace("<sha256>", digest)
        .replace("<archive URL>", "https://example.invalid/pilot.tar.gz")
        .replace("<origin>", "https://console.paperplanes.sh")
        .replace("<code>", code)
    )


def executable(path, text):
    path.write_text(text, encoding="ascii")
    path.chmod(0o755)


def terminal_run(shell, source, environment, prompt, response):
    child, terminal = pty.fork()
    if child == 0:
        os.execvpe(shell, [shell, "-c", source], environment)
    output = bytearray()
    replied = False
    deadline = time.monotonic() + 45
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([terminal], [], [], 1)
            if not ready:
                continue
            try:
                block = os.read(terminal, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not block:
                break
            output.extend(block)
            if not replied and prompt in output:
                os.write(terminal, response)
                replied = True
        else:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
            raise AssertionError("The wrapper did not exit")
        _, status = os.waitpid(child, 0)
    finally:
        os.close(terminal)
    return os.waitstatus_to_exitcode(status), bytes(output), replied


def test_line(root, pilot=None):
    tools = root / "bin"
    tools.mkdir()
    executable(tools / "curl", """#!/bin/sh
if [ "$WRAPPER_CASE" = interrupt_download ]; then
    printf '%s\\n' 'Download started'
    exec sleep 30
fi
while [ "$1" != -o ]; do shift; done
cp "$ARCHIVE" "$2"
""")
    # This test is about the shell line, not sudo authorization or HTTP.
    executable(tools / "sudo", '#!/bin/sh\nexec "$@"\n')
    package = root / "pilot-linux-x86_64"
    package.mkdir()
    stub = package / "pilot"
    executable(stub, """#!/bin/sh
case "$WRAPPER_CASE" in
    refuse) exit 1;;
    decline) printf '%s\\n' 'Connection cancelled.';;
    *) printf '%s\\n' 'Pilot is installed in read-only mode.';;
esac
""")
    archive = root / "fixture.tar.gz"
    for real in (False, True) if pilot else (False,):
        if real:
            shutil.copy2(pilot, stub)
        subprocess.run(["tar", "-czf", archive, "-C", root, package.name], check=True)
        digest = sha256(archive.read_bytes()).hexdigest()
        for shell in ("bash", "dash"):
            cases = ("decline", "interrupt_consent", "decline_hyphen_equals", "decline_hyphen_separate") if real else (
                "success", "decline", "bad_checksum", "refuse", "interrupt_download",
            )
            for case in cases:
                scratch = root / f"{shell}-{case}-{real}"
                scratch.mkdir()
                env = {
                    **os.environ, "PATH": str(tools) + ":" + os.environ["PATH"],
                    "TMPDIR": str(scratch), "ARCHIVE": str(archive), "WRAPPER_CASE": case,
                }
                code = "-archive-wrapper-test-pairing-code" if "hyphen" in case else "archive-wrapper-test-pairing-code"
                source = command("0" * 64 if case == "bad_checksum" else digest, code, case.endswith("_separate"))
                if real or case == "interrupt_download":
                    prompt = b"Connect this server?" if real else b"Download started"
                    status, output, replied = terminal_run(
                        shell, source, env, prompt, b"n\n" if real and case.startswith("decline") else b"\x03",
                    )
                    assert replied, f"{shell} {case} never reached its prompt"
                else:
                    result = subprocess.run([shell, "-c", source], env=env, capture_output=True, timeout=10)
                    status, output = result.returncode, result.stdout
                if case == "success" or case.startswith("decline"):
                    assert status == 0, (shell, case, status)
                else:
                    assert status != 0, (shell, case, status)
                if case.startswith("decline"):
                    assert b"Connection cancelled." in output
                assert not list(scratch.iterdir()), f"{shell} {case} left an unpack directory"
                if real:
                    for path in ("/run/pilot-assess-install.lock", "/var/lib/pilot-assess-install", "/var/lib/pilot-assess"):
                        assert not Path(path).exists(), f"{shell} {case} left {path}"
                print(shell, case, "with real Pilot" if real else "shell test", "passed")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="pilot-wrapper-proof-") as directory:
        test_line(Path(directory), Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None)
