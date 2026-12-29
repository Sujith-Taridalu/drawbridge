"""Lets the CLI run as ``python -m drawbridge``."""

import sys

from .cli import main

sys.exit(main())
