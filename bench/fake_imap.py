"""Deterministic in-memory IMAP server for benchmarks.

Every address uses reserved example domains. The fake answers only the
commands nothx issues while scanning (LOGIN, CAPABILITY, LIST, SELECT,
UID SEARCH, UID FETCH, LOGOUT); anything that would change a mailbox raises.
"""

from __future__ import annotations

import random
import re
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

_NOW = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
_UIDVALIDITY = 4242

_MARKETING_SUBJECTS = (
    "Weekend sale: 30% off everything",
    "Your weekly digest",
    "New arrivals just for you",
    "Last chance: free shipping ends tonight",
    "Our spring newsletter",
    "Exclusive offer inside",
)
_PROTECTED_SUBJECTS = (
    "Your statement is ready",
    "Security alert for your account",
    "Your order has shipped",
    "Password reset requested",
)
_PERSONAL_SUBJECTS = ("Lunch tomorrow?", "Re: notes from today", "Photos from the trip")


def _message(rng: random.Random, uid: int, kind: str, sender_index: int) -> bytes:
    when = _NOW - timedelta(minutes=uid * 7)
    lines: list[str]
    if kind == "marketing":
        domain = f"shop{sender_index}.example.com"
        lines = [
            f"From: Shop {sender_index} <news@{domain}>",
            f"Subject: {rng.choice(_MARKETING_SUBJECTS)}",
            f"List-Unsubscribe: <https://{domain}/u/{uid}>, <mailto:unsub@{domain}>",
            "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
            f"List-Id: Shop {sender_index} <promo.{domain}>",
            "Precedence: bulk",
            f"Feedback-ID: {sender_index}:campaign:esp",
            "X-SG-EID: synthetic",
            f"DKIM-Signature: v=1; a=rsa-sha256; d={domain}; s=s1; "
            "h=from:subject:list-unsubscribe:list-unsubscribe-post; b=AAAA",
            f"Authentication-Results: mx.google.com; dkim=pass header.i=@{domain} "
            f"header.s=s1; spf=pass smtp.mailfrom={domain}; dmarc=pass header.from={domain}",
            f"Return-Path: <bounce@mail.{domain}>",
        ]
    elif kind == "newsletter":
        domain = f"letters{sender_index}.example.org"
        lines = [
            f"From: Letter {sender_index} <editor@{domain}>",
            f"Subject: Issue #{uid % 300}: {rng.choice(_MARKETING_SUBJECTS)}",
            f"List-Unsubscribe: <mailto:leave@{domain}?subject=unsubscribe>",
            f"List-Id: <issues.{domain}>",
            f"Authentication-Results: mx.google.com; dkim=pass header.i=@{domain}; "
            f"spf=pass smtp.mailfrom={domain}; dmarc=pass header.from={domain}",
        ]
    elif kind == "protected":
        domain = f"bank{sender_index}.example.net"
        lines = [
            f"From: Bank {sender_index} <alerts@{domain}>",
            f"Subject: {rng.choice(_PROTECTED_SUBJECTS)}",
            f"Authentication-Results: mx.google.com; dkim=pass header.i=@{domain}; "
            f"spf=pass smtp.mailfrom={domain}; dmarc=pass header.from={domain}",
        ]
    elif kind == "junk":
        domain = f"spam{sender_index}.example"
        lines = [
            f"From: Winner <prize@{domain}>",
            "Subject: You have won a prize",
            f"Authentication-Results: mx.google.com; dkim=fail header.i=@{domain}; "
            f"spf=fail smtp.mailfrom={domain}; dmarc=fail header.from={domain}",
        ]
    else:
        domain = f"friends{sender_index % 40}.example.com"
        lines = [
            f"From: Person {sender_index} <person{sender_index}@{domain}>",
            f"Subject: {rng.choice(_PERSONAL_SUBJECTS)}",
            f"Authentication-Results: mx.google.com; dkim=pass header.i=@{domain}; "
            f"spf=pass smtp.mailfrom={domain}; dmarc=pass header.from={domain}",
        ]
    lines += [
        f"Date: {format_datetime(when)}",
        f"Message-ID: <{uid}.{kind}@{domain}>",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def build_mailboxes(
    inbox_messages: int, junk_messages: int, seed: int = 7
) -> dict[str, list[tuple[int, datetime, bytes, bool]]]:
    """Return {mailbox: [(uid, internaldate, header bytes, seen)]}."""
    rng = random.Random(seed)
    kinds = ("marketing",) * 55 + ("newsletter",) * 15 + ("protected",) * 10 + ("personal",) * 20
    senders = {"marketing": 900, "newsletter": 250, "protected": 60, "personal": 400}
    inbox = []
    for uid in range(1, inbox_messages + 1):
        kind = rng.choice(kinds)
        sender = rng.randrange(senders[kind])
        inbox.append(
            (
                uid,
                _NOW - timedelta(minutes=uid * 7),
                _message(rng, uid, kind, sender),
                rng.random() < 0.3,
            )
        )
    junk = []
    for uid in range(1, junk_messages + 1):
        kind = "junk" if rng.random() < 0.7 else "marketing"
        sender = rng.randrange(300)
        junk.append(
            (uid, _NOW - timedelta(minutes=uid * 11), _message(rng, uid, kind, sender), False)
        )
    return {"INBOX": inbox, "Junk": junk}


class FakeIMAP4_SSL:
    """Stand-in for imaplib.IMAP4_SSL; class attribute ``mailboxes`` is the data."""

    mailboxes: dict[str, list[tuple[int, datetime, bytes, bool]]] = {}
    capabilities: tuple[str, ...] = ("IMAP4REV1", "SPECIAL-USE", "MOVE", "UIDPLUS")

    def __init__(self, host: str = "", port: int = 993, timeout: float | None = None, **_: object):
        self.host = host
        self._selected: str | None = None
        self._untagged: dict[str, list[bytes]] = {}

    def login(self, user: str, password: str):
        return "OK", [b"LOGIN completed"]

    def capability(self):
        return "OK", [b" ".join(c.encode() for c in self.capabilities)]

    def list(self, directory: str = '""', pattern: str = "*"):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren \\Junk) "/" "Junk"']

    def select(self, mailbox: str = "INBOX", readonly: bool = False):
        if not readonly:
            raise AssertionError("benchmark fake is read-only")
        name = mailbox.strip('"')
        if name not in self.mailboxes:
            return "NO", [b"no such mailbox"]
        self._selected = name
        messages = self.mailboxes[name]
        uidnext = (messages[-1][0] + 1) if messages else 1
        self._untagged = {
            "UIDVALIDITY": [str(_UIDVALIDITY).encode()],
            "UIDNEXT": [str(uidnext).encode()],
        }
        return "OK", [str(len(messages)).encode()]

    def response(self, code: str):
        return code, self._untagged.get(code, [None])

    def uid(self, command: str, *args: object):
        assert self._selected is not None
        messages = self.mailboxes[self._selected]
        command = command.upper()
        if command == "SEARCH":
            uids = [m[0] for m in messages]
            if len(args) >= 3 and args[1] == "UID":
                low = int(str(args[2]).split(":")[0])
                uids = [u for u in uids if u >= low]
            return "OK", [" ".join(map(str, uids)).encode()]
        if command == "FETCH":
            wanted = {int(v) for v in str(args[0]).split(",")}
            by_uid = {m[0]: m for m in messages if m[0] in wanted}
            out: list[object] = []
            for uid in sorted(by_uid):
                _uid, when, raw, seen = by_uid[uid]
                flags = "\\Seen" if seen else ""
                date = when.strftime("%d-%b-%Y %H:%M:%S +0000")
                meta = (
                    f'{uid} (UID {uid} INTERNALDATE "{date}" FLAGS ({flags}) '
                    f"BODY[HEADER.FIELDS (FROM)] {{{len(raw)}}}"
                ).encode()
                out.append((meta, raw))
                out.append(b")")
            return "OK", out
        raise AssertionError(f"benchmark fake refuses UID {command}")

    def logout(self):
        return "BYE", [b"logout"]

    def __getattr__(self, name: str):
        if re.fullmatch(r"(store|copy|move|expunge|append|create|delete|rename)", name):
            raise AssertionError(f"benchmark fake refuses {name}")
        raise AttributeError(name)
