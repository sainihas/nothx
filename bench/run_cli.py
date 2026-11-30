"""Run one benchmark scenario in a sandboxed process and print its timing as JSON.

The caller sets HOME to a throwaway directory. This process refuses every
network connection and replaces imaplib's SSL client with the in-memory fake.
"""

from __future__ import annotations

import hashlib
import json
import pickle
import socket
import sys
import time
from pathlib import Path


def _refuse_network(*_args: object, **_kwargs: object) -> None:
    raise OSError("network disabled in benchmark")


def main() -> int:
    if not str(Path.home()).startswith(("/tmp", "/private/", "/var/folders")):
        raise SystemExit("refusing to run outside a throwaway HOME")
    socket.socket.connect = _refuse_network  # type: ignore[method-assign]
    socket.create_connection = _refuse_network  # type: ignore[assignment]
    socket.getaddrinfo = _refuse_network  # type: ignore[assignment]

    scenario, mailbox_file, *args = sys.argv[1:]
    sys.path.insert(0, str(Path(__file__).parent))
    import fake_imap

    with open(mailbox_file, "rb") as handle:
        fake_imap.FakeIMAP4_SSL.mailboxes = pickle.load(handle)

    started = time.perf_counter()
    import nothx.cli
    import nothx.imap

    nothx.imap.imaplib.IMAP4_SSL = fake_imap.FakeIMAP4_SSL  # type: ignore[misc]
    imported = time.perf_counter()

    if scenario == "cli":
        try:
            nothx.cli.main(args, standalone_mode=False)
        except SystemExit:
            pass
    elif scenario == "scan":
        from nothx import db
        from nothx.config import Config
        from nothx.scanner import scan_inbox

        db.init_db()
        result = scan_inbox(
            Config.load(), full_history="--full-history" in args, rescan="--rescan" in args
        )
        assert result.subscription_stats, "scan produced no subscriptions"
        digest = hashlib.sha256(
            repr(sorted(result.subscription_stats.items())).encode()
            + repr(sorted(result.sender_stats.items())).encode()
        ).hexdigest()
        with db.get_db() as conn:
            tables = [
                r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            ]
            counts = {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in tables}
        print(json.dumps({"digest": digest, "rows": counts}, sort_keys=True))
    else:
        raise SystemExit(f"unknown scenario {scenario}")
    finished = time.perf_counter()
    print(
        "BENCH_RESULT "
        + json.dumps({"import_s": imported - started, "command_s": finished - imported}),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
