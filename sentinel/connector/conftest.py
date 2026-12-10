"""Make the connector package importable in tests (sibling-module layout)."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
