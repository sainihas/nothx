"""Durable state invariants (docs/invariants.md, INV-27..32).

All state lives in a temporary HOME and database (``isolated_state``).
"""

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from nothx import db
from nothx.config import AccountConfig, Config, get_config_path
from nothx.timeutil import ensure_utc

from .invariant_support import EXAMPLES, PROPERTY, isolated_state

__all__ = ["isolated_state"]

STATEFUL = settings(parent=PROPERTY, max_examples=max(EXAMPLES // 4, 20))


def _reset_tables(*tables: str) -> None:
    with db.get_db() as conn:
        for table in tables:
            conn.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table names


# INV-27 -----------------------------------------------------------------------

CURSOR_STEP = st.tuples(st.sampled_from([70, 70, 70, 71]), st.integers(0, 500), st.booleans())


@STATEFUL
@given(st.lists(CURSOR_STEP, min_size=1, max_size=15))
def test_inv27_cursor_is_monotonic_within_one_uidvalidity(isolated_state: Path, steps) -> None:
    del isolated_state
    _reset_tables("mailbox_state")
    previous: tuple[int, int] | None = None
    for uidvalidity, last_uid, complete in steps:
        row = db.upsert_mailbox_state(
            "me@example.com",
            "INBOX",
            "inbox",
            uidvalidity=uidvalidity,
            last_uid=last_uid,
            scan_complete=complete,
        )
        assert row["uidvalidity"] == uidvalidity
        if previous is not None and previous[0] == uidvalidity:
            assert row["last_uid"] == max(previous[1], last_uid)
        else:
            assert row["last_uid"] == last_uid
        previous = (row["uidvalidity"], row["last_uid"])


def test_inv27_unknown_uidvalidity_does_not_rewind_the_cursor(isolated_state: Path) -> None:
    del isolated_state
    db.upsert_mailbox_state("me@example.com", "INBOX", "inbox", uidvalidity=70, last_uid=500)
    row = db.upsert_mailbox_state("me@example.com", "INBOX", "inbox", uidvalidity=None, last_uid=3)
    assert (row["uidvalidity"], row["last_uid"]) == (70, 500)
    row = db.upsert_mailbox_state(
        "me@example.com", "INBOX", "inbox", uidvalidity=None, last_uid=600
    )
    assert (row["uidvalidity"], row["last_uid"]) == (70, 600)
    row = db.upsert_mailbox_state("me@example.com", "INBOX", "inbox", uidvalidity=71, last_uid=2)
    assert (row["uidvalidity"], row["last_uid"]) == (71, 2)
    row = db.upsert_mailbox_state(
        "me@example.com", "INBOX", "inbox", uidvalidity=None, last_uid=1, allow_uid_regression=True
    )
    assert (row["uidvalidity"], row["last_uid"]) == (71, 1)


# INV-28 / INV-29 ---------------------------------------------------------------

INSTANT = st.datetimes(
    min_value=datetime(1990, 1, 1),
    max_value=datetime(2090, 1, 1),
    timezones=st.sampled_from([UTC, timezone(timedelta(hours=-8)), timezone(timedelta(hours=5))]),
)
POLICY = st.sampled_from(
    [
        (None, None),
        ("keep", "manual"),
        ("block", "manual"),
        ("unsub", "manual"),
        ("keep", "automatic"),
        ("block", "automatic"),
        ("unsub", "automatic"),
        ("review", "automatic"),
    ]
)


@STATEFUL
@given(st.lists(st.tuples(INSTANT, INSTANT, POLICY), min_size=1, max_size=12))
def test_inv28_inv29_subscription_upserts_merge_monotonically(isolated_state: Path, steps) -> None:
    del isolated_state
    _reset_tables("subscriptions")
    first = last = None
    sticky: str | None = None
    policy: str | None = None
    for a, b, (action, source) in steps:
        seen_first, seen_last = min(a, b), max(a, b)
        row = db.upsert_subscription(
            "me@example.com",
            "list_id",
            "weekly.example.com",
            first_seen=seen_first,
            last_seen=seen_last,
            policy_action=action,
            policy_source=source,
        )
        first = seen_first if first is None else min(first, seen_first)
        last = seen_last if last is None else max(last, seen_last)
        assert datetime.fromisoformat(row["first_seen"]) == first
        assert datetime.fromisoformat(row["last_seen"]) == last
        assert datetime.fromisoformat(row["first_seen"]) <= datetime.fromisoformat(row["last_seen"])
        # INV-29: a manual keep/block survives anything but another manual decision.
        if action is not None and (sticky is None or source == "manual"):
            policy = action
            sticky = action if source == "manual" and action in ("keep", "block") else None
        assert row["policy_action"] == policy


# INV-30 -----------------------------------------------------------------------

ACCOUNT = st.builds(
    AccountConfig,
    provider=st.sampled_from(["gmail", "outlook", "icloud"]),
    email=st.emails(),
    password=st.text(max_size=8),
    auth=st.sampled_from(["password", "oauth"]),
    junk_mailbox=st.none() | st.text(max_size=8),
    extra_scan_mailboxes=st.lists(st.text(max_size=6), max_size=2),
)


@STATEFUL
@given(
    accounts=st.dictionaries(st.text(min_size=1, max_size=6), ACCOUNT, max_size=2),
    mode=st.sampled_from(["hands_off", "notify", "confirm"]),
    level=st.sampled_from(["standard", "thorough"]),
    flags=st.lists(st.booleans(), min_size=5, max_size=5),
    scan_days=st.integers(1, 365),
    never=st.lists(st.text(max_size=8), max_size=3),
    consent=st.sampled_from([1, -1]),
)
def test_inv30_config_round_trips(
    isolated_state: Path, accounts, mode, level, flags, scan_days, never, consent
) -> None:
    del isolated_state
    config = Config(
        accounts=accounts,
        operation_mode=mode,
        cleanup_level=level,
        scan_junk=flags[0],
        footer_scan_enabled=flags[1],
        browser_fallback_enabled=flags[2],
        move_unwanted_to_junk=flags[3],
        review_engaged_marketing=flags[4],
        scan_days=scan_days,
        unsubscribe_consent_version=consent,
    )
    config.safety.never_unsub_domains = never
    config.save()
    assert Config.load() == config
    assert get_config_path().stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("variable", "provider"),
    [
        ("ANTHROPIC_API_KEY", "anthropic"),
        ("NOTHX_API_KEY", "anthropic"),
        ("OPENAI_API_KEY", "openai"),
        ("GOOGLE_API_KEY", "gemini"),
        ("GEMINI_API_KEY", "gemini"),
    ],
)
def test_inv30_environment_secrets_are_never_written_to_disk(
    isolated_state: Path, monkeypatch: pytest.MonkeyPatch, variable: str, provider: str
) -> None:
    del isolated_state
    initial = Config()
    initial.ai.provider = provider
    initial.save()
    secret = "sk-test-environment-only-0000"
    monkeypatch.setenv(variable, secret)
    config = Config.load()
    config.ai.enabled = False  # what `nothx config --ai off` does before saving
    config.save()
    assert secret not in get_config_path().read_text()
    assert json.loads(get_config_path().read_text())["ai"]["api_key"] is None


def test_inv30_file_key_stays_when_the_environment_overrides_it(
    isolated_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    del isolated_state
    stored = Config()
    stored.ai.api_key = "sk-test-file-0000"
    stored.save()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-environment-only-0000")
    config = Config.load()
    assert config.ai.api_key == "sk-test-environment-only-0000"
    config.operation_mode = "confirm"
    config.save()
    saved = json.loads(get_config_path().read_text())
    assert saved["ai"]["api_key"] == "sk-test-file-0000"
    assert saved["operation_mode"] == "confirm"


def test_inv30_a_key_the_user_enters_is_saved_despite_the_environment(
    isolated_state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    del isolated_state
    Config().save()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-environment-only-0000")
    config = Config.load()
    config.ai.api_key = "sk-test-entered-0000"
    config.save()
    assert json.loads(get_config_path().read_text())["ai"]["api_key"] == "sk-test-entered-0000"
    config.ai.api_key = None
    config.save()
    assert json.loads(get_config_path().read_text())["ai"]["api_key"] is None


# INV-31 -----------------------------------------------------------------------


@PROPERTY
# Fixed offsets only: every datetime nothx parses carries a numeric offset, and
# zoneinfo DST-gap times are a stdlib comparison quirk, not a nothx property.
@given(
    st.datetimes(
        timezones=st.none()
        | st.integers(-23 * 60, 23 * 60).map(lambda m: timezone(timedelta(minutes=m)))
    )
)
def test_inv31_ensure_utc_is_idempotent_and_keeps_aware_instants(value: datetime) -> None:
    try:
        coerced = ensure_utc(value)
    except OverflowError:
        return  # converting an instant outside datetime's range cannot be represented
    assert coerced.tzinfo is UTC
    assert ensure_utc(coerced) == coerced
    if value.tzinfo is not None and value.utcoffset() is not None:
        assert coerced == value
    else:
        assert coerced.replace(tzinfo=None) == value


# INV-32 -----------------------------------------------------------------------

TERMINAL_OUTCOMES = ("verified_quiet", "blocked")
FIXED_INSTANT = datetime(2026, 7, 1, tzinfo=UTC)
OUTCOME = st.sampled_from(
    ["requested", "needs_user", "verified_quiet", "ineffective", "failed", "blocked"]
)


def _operation_subscription() -> dict:
    return db.upsert_subscription(
        "me@example.com",
        "list_id",
        "weekly.example.com",
        first_seen=FIXED_INSTANT,
        last_seen=FIXED_INSTANT,
    )


@STATEFUL
@given(
    st.sampled_from(["unsubscribe", "block"]),
    st.booleans(),
    st.lists(st.tuples(OUTCOME, st.booleans()), min_size=1, max_size=10),
)
def test_inv32_terminal_operation_outcomes_never_regress(
    isolated_state: Path, kind: str, claimed: bool, steps
) -> None:
    del isolated_state
    _reset_tables("unsubscribe_operations", "subscriptions")
    subscription = _operation_subscription()
    if claimed:
        operation, acquired = db.claim_unsubscribe_operation(
            subscription["id"], "inv32", "worker", kind=kind
        )
        assert acquired
    else:
        operation = db.get_or_create_unsubscribe_operation(subscription["id"], "inv32", kind=kind)
    row = operation
    for outcome, stale_owner in steps:
        claim_owner = "worker" if stale_owner else None
        current = row["outcome"]
        if current in TERMINAL_OUTCOMES and (
            outcome != current or row["claim_owner"] != claim_owner
        ):
            # A repeat or late write to a terminal operation is a no-op.
            after = db.update_unsubscribe_operation_outcome(
                row["id"], outcome, claim_owner=claim_owner
            )
            assert after == row
        elif row["claim_owner"] != claim_owner:
            with pytest.raises(ValueError, match="not owned"):
                db.update_unsubscribe_operation_outcome(row["id"], outcome, claim_owner=claim_owner)
        elif current == "requested" and outcome in ("needs_user", "failed"):
            with pytest.raises(ValueError, match="accepted request"):
                db.update_unsubscribe_operation_outcome(row["id"], outcome, claim_owner=claim_owner)
        else:
            row = db.update_unsubscribe_operation_outcome(
                row["id"], outcome, claim_owner=claim_owner
            )
            assert row["outcome"] == outcome
            assert row["claim_owner"] is None
        stored = db.get_unsubscribe_operation(row["id"])
        assert stored == row
        if current in TERMINAL_OUTCOMES:
            assert stored is not None and stored["outcome"] == current
            assert db.get_subscription(subscription["id"])["last_outcome"] == current


@STATEFUL
@given(st.sampled_from(TERMINAL_OUTCOMES), OUTCOME)
def test_inv32_block_consent_on_a_terminal_operation_does_not_crash(
    isolated_state: Path, terminal: str, late: str
) -> None:
    """Counterexample: re-recording block consent for a sender already
    ``blocked`` raised ``Cannot regress terminal outcome blocked`` mid-run."""
    from nothx import cli

    del isolated_state
    _reset_tables("unsubscribe_operations", "subscriptions")
    subscription = _operation_subscription()
    operation = db.get_or_create_unsubscribe_operation(
        subscription["id"], "block-consent-v1", kind="block", outcome=terminal
    )
    cli._record_persisted_block_needs_consent(subscription)
    assert db.get_unsubscribe_operation(operation["id"]) == operation
    after = db.update_unsubscribe_operation_outcome(operation["id"], late)
    assert after["outcome"] == terminal
    if late != terminal:
        assert after == operation
