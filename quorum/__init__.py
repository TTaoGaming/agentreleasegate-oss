"""Agent Release Gate evidence-bound multi-family review package."""

from __future__ import annotations

import sys
from pathlib import Path


# The Gen134 core predates package-relative imports. Keep its directory visible
# while the source-first V0 is packaged without rewriting the reviewed core.
_PACKAGE_ROOT = str(Path(__file__).resolve().parent)
if _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

__version__ = "0.1.0"
