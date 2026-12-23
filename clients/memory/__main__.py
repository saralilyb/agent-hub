"""Foreground task launcher. No history import, files, argv or piped prompts."""

import argparse
import sys
import unicodedata
from dataclasses import replace
from pathlib import Path

from memory_proxy.guards import brief, require

from .registry import read
from .task import Task


def display(note, source):
    print(f"\nHindsight suggestion · {source['document_id']}", flush=True)
    print(note["advice"], flush=True)
    print(f"Original passage\n{source['text']}\n", flush=True)


def main(*, check=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=["codex", "claude"])
    parser.add_argument(
        "--mode", choices=["project", "shared", "workbench"], default="project"
    )
    access = parser.add_mutually_exclusive_group()
    access.add_argument(
        "--allow-notes",
        dest="read_only",
        action="store_false",
        help="permit explicit, attributed memory notes",
    )
    access.add_argument(
        "--read-only",
        action="store_true",
        help="disable durable notes (default)",
    )
    parser.set_defaults(read_only=True)
    parser.add_argument(
        "--no-live",
        action="store_true",
        help="use explicit tools without Sessions or Thoughts",
    )
    parser.add_argument(
        "--no-diagnostics",
        action="store_true",
        help="suppress optional local trace summaries",
    )
    args = parser.parse_args()
    reg = read(
        Path.home() / ".config/agent-hub/memory.toml", args.engine, args.mode
    )
    if args.no_live:
        reg = replace(reg, live=False)
    if args.no_diagnostics:
        reg = replace(reg, diagnostics=None)
    print(f"{reg.principal} · {reg.bank} · project files read-only")
    print(
        "Sessions and Thoughts on."
        if reg.live
        else "Sessions and Thoughts off."
    )
    if reg.diagnostics:
        print("Local diagnostic counts enabled.")
    print(
        "Memory notes disabled."
        if args.read_only
        else "The agent may save explicit notes in this bank."
    )
    if check:
        print("Local registry and executable verified. No network check.")
        return
    require(sys.stdin.isatty() and sys.stdout.isatty())
    print(
        "This short task goes to the model and Hindsight for recall"
        + (" and live advice." if reg.live else ".")
    )
    print("Enter no credentials or private excerpts. Ctrl-C cancels.")
    prompt = brief(input("Task > "))
    task = Task(
        reg,
        *reg.credentials(),
        prompt,
        read_only=args.read_only,
        display=display,
    )
    try:
        answer = task.run(prompt)
    finally:
        for op, receipt in task.receipts.items():
            label = "verified" if receipt["stored"] else "unverified"
            print(
                f"Memory note {op} · {label} ({receipt['status']})",
                file=sys.stderr,
            )
    if task.tips_failed:
        print("Live suggestions were interrupted.", file=sys.stderr)
    if task.withheld:
        print("Some suggestions lacked usable evidence.", file=sys.stderr)
    if task.diagnostics_failed:
        print("Diagnostics could not be saved.", file=sys.stderr)
    print(
        "".join(
            c
            for c in answer
            if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs")
        )
    )


if __name__ == "__main__":
    sys.exit("Use the isolated agent_memory.py entry point.")
