"""Raw-message parsing invariants (docs/invariants.md, INV-09 and INV-10).

Messages are built from raw bytes and parsed by the production
``IMAPConnection._parse_header``; no network or mailbox is involved.
"""

import email
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import given
from hypothesis import strategies as st

from nothx import db
from nothx.config import AccountConfig, Config
from nothx.imap import IMAPConnection
from nothx.mailbox import MailboxDiscovery
from nothx.models import EmailHeader
from nothx.scanner import ScanResult, scan_inbox

from .invariant_support import PROPERTY, isolated_state

__all__ = ["isolated_state"]

BASE = {
    b"From": b"News <news@example.com>",
    b"Subject": b"Weekly issue",
    b"Date": b"Wed, 01 Jul 2026 00:00:00 +0000",
    b"Message-ID": b"<1@example.com>",
    b"List-Id": b"<weekly.example.com>",
    b"List-Unsubscribe": b"<https://example.com/u>",
    b"Return-Path": b"<bounce@example.com>",
    b"Precedence": b"bulk",
}

STR_FIELDS = (
    "sender",
    "subject",
    "message_id",
    "list_unsubscribe",
    "list_unsubscribe_post",
    "x_mailer",
    "list_id",
    "precedence",
    "auto_submitted",
    "feedback_id",
    "return_path",
)
DERIVED = (
    "sender_address",
    "domain",
    "normalized_list_id",
    "list_unsubscribe_targets",
    "return_path_mismatch",
    "is_bulk_precedence",
    "cleanup_identity",
    "subscription_identity",
)


def raw_message(overrides: dict[bytes, bytes]) -> bytes:
    fields = {**BASE, **overrides}
    lines = [name + b": " + value for name, value in fields.items()]
    return b"\r\n".join(lines) + b"\r\n\r\nbody\r\n"


def parse(raw: bytes) -> EmailHeader | None:
    connection = IMAPConnection(AccountConfig("gmail", "me@example.com"))
    header = connection._parse_header(email.message_from_bytes(raw), False)
    if header is not None:
        header.account_key = "me@example.com"
    return header


def assert_well_typed(header: EmailHeader | None) -> None:
    if header is None:
        return
    for name in STR_FIELDS:
        value = getattr(header, name)
        assert value is None or isinstance(value, str), (name, type(value).__name__)
    for name in DERIVED:
        getattr(header, name)
    header.subscription_identity.key  # noqa: B018 - must not raise


# INV-09 -----------------------------------------------------------------------

EIGHT_BIT = b"caf\xe9"


@pytest.mark.parametrize("name", [b"From", b"Subject"])
def test_inv09_eight_bit_header_bytes_parse_to_text(name: bytes) -> None:
    assert_well_typed(parse(raw_message({name: b"<" + EIGHT_BIT + b"@example.com>"})))


@pytest.mark.parametrize(
    "name",
    [
        b"List-Id",
        b"Return-Path",
        b"Message-ID",
        b"Precedence",
        b"Auto-Submitted",
        b"X-Mailer",
        b"Feedback-ID",
        b"Authentication-Results",
        b"DKIM-Signature",
        b"X-MS-Exchange-Organization-AuthSource",
    ],
)
def test_inv09_eight_bit_list_headers_parse_to_text(name: bytes) -> None:
    header = parse(raw_message({name: b"<" + EIGHT_BIT + b".example.com>"}))
    assert header is not None, "the message was dropped as unparseable"
    assert_well_typed(header)


@pytest.mark.parametrize("name", [b"List-Unsubscribe", b"List-Unsubscribe-Post"])
def test_inv09_unsubscribe_headers_are_never_guessed(name: bytes) -> None:
    # Contacted verbatim, so bytes that are not UTF-8 make the message unparseable
    # (skipped and counted by the fetch loop) rather than a lossy target.
    assert parse(raw_message({name: b"<https://" + EIGHT_BIT + b".example.com/u>"})) is None
    utf8 = parse(raw_message({name: b"<https://caf\xc3\xa9.example.com/u>"}))
    assert utf8 is not None
    assert_well_typed(utf8)


HEADER_BYTES = st.binary(max_size=40).filter(lambda b: b"\r" not in b and b"\n" not in b)


@PROPERTY
@given(st.sampled_from([b"From", b"Subject", b"Date"]), HEADER_BYTES)
def test_inv09_ascii_safe_headers_never_crash_the_parser(name: bytes, value: bytes) -> None:
    assert_well_typed(parse(raw_message({name: value})))


@PROPERTY
@given(
    st.sampled_from([b"List-Id", b"List-Unsubscribe", b"Return-Path", b"Message-ID", b"X-Mailer"]),
    st.text(st.characters(min_codepoint=32, max_codepoint=126), max_size=40),
)
def test_inv09_ascii_list_headers_never_crash_the_parser(name: bytes, value: str) -> None:
    assert_well_typed(parse(raw_message({name: value.encode("ascii")})))


# INV-10 -----------------------------------------------------------------------


def _scan_with(raw: bytes) -> ScanResult:
    parsed = parse(raw)
    conn = MagicMock()
    conn.__enter__.return_value = conn
    conn.__exit__.return_value = None
    conn.discover_mailboxes.return_value = MailboxDiscovery((), None, None, ())

    def fetch(**kwargs):
        headers = []
        if parsed is not None:
            parsed.account_key = None
            parsed.mailbox_name = "INBOX"
            parsed.uidvalidity = 70
            parsed.uid = 1
            headers.append(parsed)
        # The production fetch loop counts a delivered but unparseable message
        # and still reports the batch complete.
        conn.last_fetch_complete = True
        conn.last_fetch_skipped_unparseable = 0 if parsed is not None else 1
        conn.last_fetch_uidvalidity = 70
        conn.last_fetch_highest_uid = 1
        return iter(headers)

    conn.fetch_marketing_emails.side_effect = fetch
    config = Config(scan_junk=False, accounts={"main": AccountConfig("gmail", "me@example.com")})
    with patch("nothx.scanner.IMAPConnection", return_value=conn):
        return scan_inbox(config)


def test_inv10_clean_message_checkpoints_the_mailbox(isolated_state: Path) -> None:
    del isolated_state
    _scan_with(raw_message({}))
    assert db.get_mailbox_state("me@example.com", "INBOX")["last_uid"] == 1


@pytest.mark.parametrize(
    "name", [b"List-Id", b"List-Unsubscribe", b"Return-Path", b"Message-ID", b"Precedence"]
)
def test_inv10_one_malformed_message_cannot_stall_the_mailbox(
    isolated_state: Path, name: bytes
) -> None:
    del isolated_state
    result = _scan_with(raw_message({name: b"<" + EIGHT_BIT + b".example.com>"}))
    state = db.get_mailbox_state("me@example.com", "INBOX")
    assert state is not None and state["last_uid"] == 1
    assert result.skipped_invalid_senders == (1 if name == b"List-Unsubscribe" else 0)
