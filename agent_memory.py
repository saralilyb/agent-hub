"""Use the pinned interpreter with -I from any enrolled project root."""

import sys
from pathlib import Path


def main():
    if not sys.flags.isolated:
        sys.exit("Start agent_memory.py with an absolute interpreter and -I.")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if len(sys.argv) < 2 or sys.argv[1] not in {"run", "proxy", "check"}:
        sys.exit("Usage: agent_memory.py run|proxy|check --help")
    command = sys.argv.pop(1)
    if command == "proxy":
        from memory_proxy.server import main as serve

        serve()
    else:
        from clients.memory.__main__ import main as launch

        launch(check=command == "check")


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        sys.exit(
            "Memory command incomplete. Check authorization, task "
            "receipts and cleanup before retrying."
        )
