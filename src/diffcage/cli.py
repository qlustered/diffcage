"""Command-line interface. Filled in as the imported scripts are wired up."""

import sys


def main(argv: list[str] | None = None) -> int:
    print("diffcage: not implemented yet", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
