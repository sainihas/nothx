"""Shared settings and fixtures for the invariant suites (docs/invariants.md)."""

import os
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import HealthCheck, settings

# Modest by default so the suite stays fast; raise for a deeper local search,
# e.g. NOTHX_INVARIANT_EXAMPLES=20000 pytest tests/test_invariants_*.py
EXAMPLES = int(os.environ.get("NOTHX_INVARIANT_EXAMPLES", "200"))

PROPERTY = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

FIXED_DATE = datetime(2026, 7, 1, tzinfo=UTC)


def doc(anchor: str) -> str:
    return f"docs/invariants.md#{anchor}"


@pytest.fixture
def isolated_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point HOME and the database at a throwaway directory; never ~/.nothx."""
    from nothx import db
    from nothx.classifier.learner import reset_learner

    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        monkeypatch.setenv("HOME", str(home))
        for name in (
            "NOTHX_API_KEY",
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GOOGLE_API_KEY",
            "GEMINI_API_KEY",
            "NOTHX_MICROSOFT_CLIENT_ID",
        ):
            monkeypatch.delenv(name, raising=False)
        with patch("nothx.db.get_db_path", return_value=home / "nothx.db"):
            db.init_db()
            reset_learner()
            yield home
            reset_learner()
