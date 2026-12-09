#!/usr/bin/env python3
"""Convenience wrapper for running 23step-scanner directly from a checkout."""

from __future__ import annotations

import sys

from step23_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
