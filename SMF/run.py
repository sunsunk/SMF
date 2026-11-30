#!/usr/bin/env python3
"""SMF entry point.  Run ``python run.py --help`` for usage."""

from __future__ import annotations

import sys

from smf.cli import main


if __name__ == "__main__":
    sys.exit(main())
