#!/usr/bin/env python3

import subprocess
import sys
import re

PINENTRY = "/usr/bin/pinentry"

def escape(value):
    """Escape a string for the Assuan protocol."""
    data = value.encode("utf-8")
    return "".join(
        chr(b) if 0x21 <= b <= 0x7E and b != 0x25
        else f"%{b:02X}"
        for b in data
    )


def unescape(value):
    """Decode Assuan percent-escaped data."""
    return re.sub(
        rb"%([0-9A-Fa-f]{2})",
        lambda m: bytes([int(m.group(1), 16)]),
        value
    )


def response(proc):
    """Read an Assuan response."""
    data = []

    while True:
        line = proc.stdout.readline()

        if not line:
            raise RuntimeError("Pinentry terminated unexpectedly")

        line = line.rstrip(b"\r\n")

        if line.startswith(b"D "):
            data.append(line[2:])

        elif line.startswith((b"S ", b"#")):
            continue

        elif line.startswith(b"OK"):
            return True, b"".join(data)

        elif line.startswith(b"ERR"):
            return False, b""


def send(proc, command):
    proc.stdin.write(command.encode() + b"\n")
    proc.stdin.flush()
    return response(proc)


def main():
    prompt = sys.argv[1] if len(sys.argv) > 1 else "Enter your password to authorize this operation."

    proc = subprocess.Popen(
        [PINENTRY],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL
    )

    try:
        # Initial greeting
        response(proc)

        # Configure the dialog
        commands = [
            "SETDESC " + escape(prompt),
            "SETPROMPT " + escape("Authentication Required"),
        ]

        for command in commands:
            success, _ = send(proc, command)
            if not success:
                return 1

        # Request password
        success, password = send(proc, "GETPIN")

        if not success:
            return 1

        # Return password to sudo
        sys.stdout.buffer.write(unescape(password) + b"\n")
        sys.stdout.buffer.flush()

        return 0

    except (BrokenPipeError, RuntimeError, OSError):
        return 1

    finally:
        try:
            proc.stdin.write(b"BYE\n")
            proc.stdin.flush()
            proc.wait(timeout=2)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
