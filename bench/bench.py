"""Reproducible nothx benchmark on a synthetic fixture mailbox.

Usage (from the repository root, inside the dev environment):

    python bench/bench.py [--messages 20000] [--junk 2000] [--repeat 3] [--json out.json]

Every scenario runs in a fresh subprocess with HOME pointed at a throwaway
directory, all network access refused, and imaplib replaced by the in-memory
fake in bench/fake_imap.py. It never reads or writes the real ~/.nothx.

For each scenario the report gives the median wall time of the subprocess and
a digest of its output, so before/after runs can prove identical results.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pickle
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNNER = HERE / "run_cli.py"
_SECRET_ENV = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "NOTHX_API_KEY",
    "NOTHX_MICROSOFT_CLIENT_ID",
)


def _env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV}
    env.update(HOME=str(home), COLUMNS="120", NO_COLOR="1", TERM="dumb", PYTHONHASHSEED="0")
    return env


def _make_home(root: Path, name: str) -> Path:
    home = root / name
    home.mkdir()
    code = (
        "from nothx.config import Config, AccountConfig\n"
        "c = Config()\n"
        "c.accounts['main'] = AccountConfig(provider='gmail', email='owner@example.com',"
        " password='bench-only')\n"
        "c.ai.provider = 'none'\n"
        "c.save()\n"
    )
    subprocess.run([sys.executable, "-c", code], env=_env(home), check=True)
    return home


def _run(home: Path, mailboxes: Path, *args: str) -> tuple[float, str]:
    started = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(RUNNER), *args[:1], str(mailboxes), *args[1:]],
        env=_env(home),
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - started
    if proc.returncode != 0:
        raise RuntimeError(f"{args} failed:\n{proc.stdout}\n{proc.stderr}")
    return elapsed, proc.stdout


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--messages", type=int, default=20_000)
    parser.add_argument("--junk", type=int, default=2_000)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--json", type=Path)
    options = parser.parse_args()

    sys.path.insert(0, str(HERE))
    import fake_imap

    root = Path(tempfile.mkdtemp(prefix="nothx-bench-"))
    results: dict[str, dict[str, object]] = {}
    try:
        mailboxes = root / "mailboxes.pkl"
        with open(mailboxes, "wb") as handle:
            pickle.dump(fake_imap.build_mailboxes(options.messages, options.junk), handle)

        def record(name: str, samples: list[tuple[float, str]]) -> None:
            digests = {_digest(out) for _, out in samples}
            if len(digests) != 1:
                raise RuntimeError(f"{name}: output differs between repeats")
            times = [t for t, _ in samples]
            results[name] = {
                "median_s": round(statistics.median(times), 4),
                "min_s": round(min(times), 4),
                "runs": len(times),
                "digest": digests.pop(),
            }
            print(
                f"{name:<22} {results[name]['median_s']:>9.3f}s  digest {results[name]['digest']}"
            )

        empty = _make_home(root, "empty")
        record(
            "cli_help",
            [_run(empty, mailboxes, "cli", "--help") for _ in range(options.repeat * 2 + 1)],
        )

        samples = []
        for i in range(options.repeat):
            home = _make_home(root, f"dry{i}")
            samples.append(_run(home, mailboxes, "cli", "run", "--dry-run", "--auto"))
        record("run_dry_empty_db", samples)

        first, again = [], []
        homes = []
        for i in range(options.repeat):
            home = _make_home(root, f"scan{i}")
            homes.append(home)
            first.append(_run(home, mailboxes, "scan", "--full-history"))
            again.append(_run(home, mailboxes, "scan", "--rescan"))
        record("scan_persist_first", first)
        record("scan_persist_rescan", again)

        populated = homes[0]
        record(
            "run_dry_populated_db",
            [
                _run(populated, mailboxes, "cli", "run", "--dry-run", "--auto")
                for _ in range(options.repeat)
            ],
        )
        record(
            "status", [_run(populated, mailboxes, "cli", "status") for _ in range(options.repeat)]
        )
        record(
            "senders_json",
            [_run(populated, mailboxes, "cli", "senders", "--json") for _ in range(options.repeat)],
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)

    if options.json:
        options.json.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
