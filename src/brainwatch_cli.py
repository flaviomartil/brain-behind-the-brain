"""Top-level CLI entry point for `brainwatch`."""

from __future__ import annotations

import sys

from brain_behind_the_brain.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
