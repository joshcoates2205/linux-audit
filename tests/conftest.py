"""Shared test fixtures.

Every test builds a small fake Linux filesystem inside pytest's tmp_path and
points the audit at it, so tests never depend on (or change) the real machine.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from linaudit.models import AuditContext


class FakeRoot:
    def __init__(self, root: Path):
        self.root = root
        self.ctx = AuditContext(root=root)

    def write(self, path: str, content: str = "", mode: int | None = None) -> Path:
        full = self.root / path.lstrip("/")
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content)
        if mode is not None:
            full.chmod(mode)
        return full

    def mkdir(self, path: str, mode: int | None = None) -> Path:
        full = self.root / path.lstrip("/")
        full.mkdir(parents=True, exist_ok=True)
        if mode is not None:
            full.chmod(mode)
        return full


@pytest.fixture
def fake_root(tmp_path: Path) -> FakeRoot:
    return FakeRoot(tmp_path)
