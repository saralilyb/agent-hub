"""Run as /usr/bin/python3 -I -B /absolute/release/native_memory.py ..."""

import sys
from pathlib import Path


def main():
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        sys.exit("Use an isolated Python interpreter with -I -B.")
    root = Path(__file__).resolve().parent
    sys.path.insert(0, str(root))
    action, *args = sys.argv[1:]
    home = root.parents[1]
    if action == "diagnostics" and args in ([], ["--otlp"]):
        import json

        if args:
            from clients.native.metrics import snapshot

            print(json.dumps(snapshot(home), separators=(",", ":")))
        else:
            from clients.native.diagnostics import summary

            print(json.dumps(summary(home), indent=2))
    elif action == "diagnostics" and len(args) == 2 and args[0] == "--trace":
        import json

        from clients.native.tracing import observe

        if not (len(args[1]) <= 3 and args[1].isascii() and args[1].isdigit()):
            sys.exit("Specify 1 to 300 whole seconds")
        print(json.dumps(observe(home, int(args[1])), separators=(",", ":")))
    elif action == "yuu" and not args:
        from clients.native.service import yuu

        yuu(home)
    elif action in ("proxy", "proxy-with-yuu"):
        from clients.native.service import run

        run(home, *args, linked=action == "proxy-with-yuu")
    elif action in ("hook", "mcp", "notify") and args in (
        ["codex"],
        ["claude"],
        ["antigravity"],
    ):
        from clients.native.transport import hook, serve

        if action == "mcp":
            serve(home, args[0])
        else:
            hook(home, args[0], background=action == "notify")
    else:
        sys.exit("Unsupported native entry point")


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        # Optional memory must never block a normal coding session.
        if sys.argv[1:2] not in (["hook"], ["notify"]):
            sys.exit("Native project memory unavailable")
