"""Backwards-compatible shim re-exporting the canonical rigmesh_sdk Python client."""
from __future__ import annotations

import sys
from pathlib import Path

try:
    from rigmesh_sdk import Frame, MAGIC, PREFIX_BYTES, RigmeshClient
except ImportError:
    _SDK_PATH = Path(__file__).resolve().parents[3] / "sdks" / "python"
    if _SDK_PATH.is_dir() and str(_SDK_PATH) not in sys.path:
        sys.path.insert(0, str(_SDK_PATH))
    from rigmesh_sdk import Frame, MAGIC, PREFIX_BYTES, RigmeshClient

IpcFrame = Frame

__all__ = ["Frame", "IpcFrame", "MAGIC", "PREFIX_BYTES", "RigmeshClient"]
