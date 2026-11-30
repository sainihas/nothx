"""Batched and memoized fast paths must return exactly what the slow paths return."""

import random
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from nothx import db
from nothx.cli import _stored_folder_evidence, _stored_folder_evidence_many
from nothx.models import EmailHeader, _sender_address


@pytest.fixture
def database() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "speed.db"
        with patch("nothx.db.get_db_path", return_value=path):
            db.init_db()
            yield path


def _populate(seed: int) -> list[int]:
    rng = random.Random(seed)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    ids: list[int] = []
    uid = 0
    for index in range(12):
        address = f"sender{index}@shop{index}.example.com"
        subscription = db.upsert_subscription("me@example.com", "from", address)
        ids.append(int(subscription["id"]))
        refs = []
        for _ in range(rng.randrange(0, 6)):
            uid += 1
            role = rng.choice(["inbox", "junk", "custom"])
            refs.append(
                db.upsert_message_ref(
                    int(subscription["id"]),
                    "me@example.com",
                    "Junk" if role == "junk" else "INBOX",
                    role,
                    7,
                    uid,
                    message_id=rng.choice([f"<{uid}@example.com>", ""]),
                    from_address=address,
                    received_at=now - timedelta(hours=uid),
                    flags=rng.sample(["\\Seen", "$Junk", "$NotJunk", "$Phishing", "spam"], 2),
                    auth_evidence=rng.choice(
                        [
                            {},
                            {"trusted": True, "spf": "fail", "dkim": "fail", "dmarc": "fail"},
                            {"trusted": True, "spf": "pass", "dkim": "pass", "dmarc": "pass"},
                        ]
                    ),
                    bulk_evidence={"cleanup_identity": f"header-sha256:{uid}"},
                    provider_verdict=rng.choice([None, "junk", "phishing"]),
                )
            )
        if refs and rng.random() < 0.6:
            operation, _ = db.claim_unsubscribe_operation(
                int(subscription["id"]),
                f"cleanup-{index}",
                "owner",
                kind="block",
                affects_subscription=False,
            )
            for ref in refs[: rng.randrange(1, len(refs) + 1)]:
                db.record_mailbox_action(
                    int(subscription["id"]),
                    int(ref["id"]),
                    f"move-{ref['id']}",
                    action="move_to_junk",
                    outcome=rng.choice(["moved", "partial", "failed"]),
                    source_mailbox=ref["mailbox"],
                    target_mailbox="Junk",
                    operation_id=int(operation["id"]),
                    claim_owner="owner",
                )
    return ids


@pytest.mark.parametrize("seed", range(8))
def test_batched_folder_evidence_matches_per_subscription_reads(database, seed):
    ids = _populate(seed)
    batched = _stored_folder_evidence_many(ids + [10_000])
    for subscription_id in ids + [10_000]:
        assert batched[subscription_id] == _stored_folder_evidence(subscription_id)


@pytest.mark.parametrize(
    "sender",
    [
        "Shop <news@shop.example.com>",
        "news@shop.example.com",
        '"First, Second\r\n Team" <bulletin@example.com>',
        "broken\rheader <x@example.com>",
        "no address here",
        "",
        "<>",
        "a@b",
        "Name <UPPER@Example.COM>",
    ],
)
def test_memoized_sender_address_matches_uncached_parse(sender):
    expected = _sender_address.__wrapped__(sender)
    assert _sender_address(sender) == expected
    assert _sender_address(sender) == expected
    header = EmailHeader(
        sender=sender, subject="", date=datetime(2026, 1, 1, tzinfo=UTC), message_id=""
    )
    assert header.sender_address == expected


def test_identity_normalization_still_raises_for_invalid_values_every_time():
    for _ in range(2):
        with pytest.raises(ValueError):
            db._normalize_identity("from", "not an address")
    assert db._normalize_identity("from", "A <Me@Example.com>") == "me@example.com"
