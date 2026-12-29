"""Ensures the project root is importable when tests run via the `pytest`
console script (not just `python -m pytest`)."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
