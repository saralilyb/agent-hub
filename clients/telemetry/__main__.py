"""Read-only weekly coding diagnostics. No network, storage or pruning."""

import argparse
import json
from pathlib import Path

from .storage import weekly_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        result = weekly_digest(args.directory)
    except (OSError, ValueError):
        parser.error("Cannot open the private diagnostics directory")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
