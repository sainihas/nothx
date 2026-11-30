"""Header parsing and subscription identity invariants (docs/invariants.md, INV-01..08)."""

import string
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from nothx import db
from nothx.config import AccountConfig, Config
from nothx.mailbox import MailboxDiscovery
from nothx.models import EmailHeader, SubscriptionIdentity
from nothx.scanner import _stats_for_emails, scan_inbox

from .invariant_support import FIXED_DATE, PROPERTY, isolated_state

__all__ = ["isolated_state"]

HEADER_ALPHABET = st.sampled_from(
    list(string.ascii_letters + string.digits + "@.<>\"(),;:\\ \t\r\n[]!#$%&'*+-/=?^_`{|}~")
    + ["ß", "ſ", "K", "İ", "é", " ", "\x00"]
)
HEADER_TEXT = st.text(HEADER_ALPHABET, max_size=40) | st.text(max_size=40)
ATOM = st.text(string.ascii_lowercase + string.digits, min_size=1, max_size=8)
DOT_ATOM_ADDRESS = st.builds(
    lambda local, labels: f"{local}@{'.'.join(labels)}",
    ATOM,
    st.lists(ATOM, min_size=2, max_size=3),
)


def make_header(sender: str, **kwargs) -> EmailHeader:
    values = {
        "subject": "Issue",
        "date": FIXED_DATE,
        "message_id": "",
        "account_key": "me@example.com",
    }
    values.update(kwargs)
    return EmailHeader(sender=sender, **values)


# INV-01 -----------------------------------------------------------------------


@PROPERTY
@given(HEADER_TEXT)
def test_inv01_sender_address_is_total_and_well_formed(sender: str) -> None:
    address = make_header(sender).sender_address
    if address == "":
        return
    local, domain = address.rsplit("@", 1)
    assert address.count("@") == 1
    assert address == address.lower()
    assert len(address) <= 320
    assert not any(ch.isspace() or ord(ch) < 33 for ch in address)
    assert local and "." in domain
    assert not domain.startswith(".") and not domain.endswith(".")


# INV-02 -----------------------------------------------------------------------


@PROPERTY
@given(HEADER_TEXT)
def test_inv02_domain_is_the_address_suffix_or_unknown(sender: str) -> None:
    header = make_header(sender)
    if header.sender_address:
        assert header.domain == header.sender_address.rsplit("@", 1)[1]
        assert "@" not in header.domain
    else:
        assert header.domain == "unknown"


# INV-03 -----------------------------------------------------------------------


def _persist_like_scanner(header: EmailHeader) -> dict:
    identity = header.subscription_identity
    return db.upsert_subscription(
        "me@example.com",
        identity.kind,
        identity.value,
        list_id=header.normalized_list_id,
        from_address=header.sender_address or None,
        sender_domain=header.domain if header.domain != "unknown" else None,
        first_seen=FIXED_DATE,
        last_seen=FIXED_DATE,
        last_delivery_at=FIXED_DATE,
    )


@PROPERTY
@given(DOT_ATOM_ADDRESS)
def test_inv03_ascii_dot_atom_identities_persist_unchanged(address: str) -> None:
    header = make_header(f"News <{address}>")
    identity = header.subscription_identity
    assert db._normalize_identity(identity.kind, identity.value) == identity.value
    assert db._normalize_identity("from", header.sender_address) == identity.value


@pytest.mark.parametrize(
    "sender",
    [
        pytest.param('"x;y@example.com"', id="quoted-whole-address"),
        pytest.param("straße@example.de", id="casefold-differs-from-lower"),
        pytest.param("ſale@example.com", id="long-s"),
    ],
)
def test_inv03_unstorable_sender_identities_are_left_alone(sender: str) -> None:
    # The scanner skips and counts a message whose From it cannot store.
    assert make_header(sender).sender_address == ""


@pytest.mark.parametrize("sender", ["José <josé@example.com>", "news@example.com"])
def test_inv03_storable_sender_identities_are_kept(isolated_state: Path, sender: str) -> None:
    del isolated_state
    header = make_header(sender)
    assert header.sender_address
    row = _persist_like_scanner(header)
    assert row["identity_value"] == header.subscription_identity.value


@PROPERTY
@given(HEADER_TEXT)
def test_inv03_every_kept_sender_identity_is_storable(sender: str) -> None:
    header = make_header(sender)
    if not header.sender_address:
        return
    identity = header.subscription_identity
    assert db._normalize_identity(identity.kind, identity.value) == identity.value
    assert db._normalize_identity("from", header.sender_address) == identity.value


def test_inv03_one_hostile_from_header_does_not_abort_the_scan(isolated_state: Path) -> None:
    del isolated_state
    hostile = make_header(
        '"x;y@example.com"',
        account_key=None,
        message_id="<1@example.com>",
        mailbox_name="INBOX",
        uidvalidity=70,
        uid=1,
    )
    conn = MagicMock()
    conn.__enter__.return_value = conn
    conn.__exit__.return_value = None
    conn.discover_mailboxes.return_value = MailboxDiscovery((), None, None, ())

    def fetch(**kwargs):
        conn.last_fetch_complete = True
        conn.last_fetch_uidvalidity = 70
        conn.last_fetch_highest_uid = 1
        return iter([hostile])

    conn.fetch_marketing_emails.side_effect = fetch
    config = Config(scan_junk=False, accounts={"main": AccountConfig("gmail", "me@example.com")})
    with patch("nothx.scanner.IMAPConnection", return_value=conn):
        result = scan_inbox(config)
    assert db.get_mailbox_state("me@example.com", "INBOX")["last_uid"] == 1
    assert result.skipped_invalid_senders == 1


# INV-04 -----------------------------------------------------------------------

KINDS = st.sampled_from(["list_id", "from"])
NUL_FREE = st.text(
    st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"), max_size=12
)


@PROPERTY
@given(NUL_FREE, KINDS, NUL_FREE, NUL_FREE, KINDS, NUL_FREE)
def test_inv04_subscription_key_is_injective_on_nul_free_identities(
    account_a: str, kind_a: str, value_a: str, account_b: str, kind_b: str, value_b: str
) -> None:
    a = SubscriptionIdentity(account_a, kind_a, value_a)
    b = SubscriptionIdentity(account_b, kind_b, value_b)
    same = (account_a.casefold(), kind_a, value_a.casefold()) == (
        account_b.casefold(),
        kind_b,
        value_b.casefold(),
    )
    assert (a.key == b.key) == same


# INV-05 -----------------------------------------------------------------------

UNSUB_TEXT = st.lists(
    st.sampled_from(
        [
            "<https://example.com/u?a=1,2>",
            "<HTTPS://example.com/v>",
            "<http://example.com/u>",
            "<mailto:u@example.com>",
            "<ftp://example.com/x>",
            "<javascript:alert(1)>",
            "https://bare.example.com/x",
            "(comment)",
            ", ",
            "\r\n ",
            "<",
            ">",
            " ",
        ]
    ),
    max_size=6,
).map("".join)


@PROPERTY
@given(UNSUB_TEXT, st.integers(0, 2), st.integers(0, 2), st.booleans(), st.booleans())
def test_inv05_unsubscribe_targets_are_clean(
    value: str, count: int, post_count: int, can_unsub: bool, dkim_covers: bool
) -> None:
    header = make_header(
        "news@example.com",
        list_unsubscribe=value,
        list_unsubscribe_post="List-Unsubscribe=One-Click",
        list_unsubscribe_count=count,
        list_unsubscribe_post_count=post_count,
        keywords=("$CanUnsubscribe",) if can_unsub else (),
        dkim_covers_unsubscribe=dkim_covers,
    )
    targets = header.list_unsubscribe_targets
    for target in targets:
        assert target.lower().startswith(("https://", "http://", "mailto:"))
        assert not any(ch.isspace() for ch in target)


# INV-06 -----------------------------------------------------------------------

LIST_ID_TEXT = st.text(
    st.sampled_from(list("<> .-_@abcXYZ019!#") + ["ſ", "K", "ß", "é", "\t"]), max_size=30
)


@PROPERTY
@given(LIST_ID_TEXT)
@example("<Kexample.com>")
def test_inv06_normalized_list_id_is_a_storable_fixed_point(raw: str) -> None:
    value = make_header("news@example.com", list_id=raw).normalized_list_id
    if value is None:
        return
    assert db._normalize_identity("list_id", value) == value
    assert make_header("news@example.com", list_id=f"<{value}>").normalized_list_id == value


# INV-07 / INV-08 ---------------------------------------------------------------

ROLE = st.sampled_from(["inbox", "junk", "custom"])
FLAGS = st.lists(st.sampled_from(["$Junk", "\\Junk", "$NotJunk", "$Phishing", "\\Seen"]))
MESSAGE = st.builds(
    lambda sender, seen, role, flags, cleaned, minutes, received, subject: make_header(
        sender,
        is_seen=seen,
        mailbox_role=role,
        keywords=tuple(flags),
        locally_cleaned=cleaned,
        date=FIXED_DATE + timedelta(minutes=minutes),
        received_at=(FIXED_DATE + timedelta(minutes=received)) if received is not None else None,
        subject=subject,
    ),
    st.sampled_from(["a@example.com", "b@example.org", "Shop <deals@example.net>"]),
    st.booleans(),
    ROLE,
    FLAGS,
    st.booleans(),
    st.integers(-10_000, 10_000),
    st.none() | st.integers(-10_000, 10_000),
    st.sampled_from(["Your receipt", "50% off today", "Weekly news", "Password reset"]),
)


@PROPERTY
@given(st.lists(MESSAGE, min_size=1, max_size=12))
def test_inv07_aggregate_counts_are_bounded_and_consistent(messages: list[EmailHeader]) -> None:
    stats = _stats_for_emails("example.com", messages)
    total = stats.total_emails
    assert total == len(messages)
    assert 0 <= stats.seen_emails <= total
    assert 0.0 <= stats.open_rate <= 100.0
    for name in (
        "inbox_emails",
        "clean_inbox_emails",
        "junk_emails",
        "junk_keyword_emails",
        "not_junk_emails",
        "phishing_emails",
        "can_unsubscribe_emails",
        "authenticated_emails",
        "authentication_failed_emails",
        "authentication_unknown_emails",
        "provider_bulk_emails",
        "protected_subject_emails",
        "promotional_subject_emails",
    ):
        assert 0 <= getattr(stats, name) <= total, name
    assert stats.clean_inbox_emails <= stats.inbox_emails
    assert stats.junk_emails <= stats.junk_keyword_emails
    assert stats.first_seen is not None and stats.last_seen is not None
    assert stats.first_seen <= stats.last_seen
    assert len(stats.sample_subjects) <= 5 and len(stats.sample_senders) <= 5
    assert len(set(stats.sample_senders)) == len(stats.sample_senders)


COUNT_FIELDS = (
    "total_emails",
    "seen_emails",
    "first_seen",
    "last_seen",
    "has_unsubscribe",
    "inbox_emails",
    "clean_inbox_emails",
    "junk_emails",
    "junk_keyword_emails",
    "not_junk_emails",
    "phishing_emails",
    "protected_subject_emails",
    "promotional_subject_emails",
    "dkim_pass",
)


@PROPERTY
@given(st.lists(MESSAGE, min_size=1, max_size=10), st.randoms(use_true_random=False))
def test_inv08_aggregate_counts_ignore_message_order(messages, rnd) -> None:
    identity = SubscriptionIdentity("me@example.com", "from", "a@example.com")
    shuffled = list(messages)
    rnd.shuffle(shuffled)
    left = _stats_for_emails("example.com", messages, identity)
    right = _stats_for_emails("example.com", shuffled, identity)
    for name in COUNT_FIELDS:
        assert getattr(left, name) == getattr(right, name), name
