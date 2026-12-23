"""Credential-free relay. Run only as the engine's dedicated MCP child."""

import socket
import sys


def main():
    with socket.socket(socket.AF_UNIX) as stream:
        stream.connect(sys.argv[1])
        with stream.makefile("rb") as response:
            while packet := sys.stdin.buffer.readline(65537):
                if len(packet) > 65536 or not packet.endswith(b"\n"):
                    return 1
                stream.sendall(packet)
                # The broker returns an empty line for notifications.
                line = response.readline(2_000_001)
                if not line.endswith(b"\n") or len(line) > 2_000_000:
                    return 1
                if line != b"\n":
                    sys.stdout.buffer.write(line)
                    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
