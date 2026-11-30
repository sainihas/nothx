# Bug fixes and their property tests

Every bug fix in the history of `main`, the property that guards it, and whether the test was
seen failing on the code just before the fix. Tests live in `tests/test_bug_properties.py`;
each is named after the pull request it guards.

## How "red before the fix" was checked

For each test, the `nothx/` package was exported from the fix commit's parent
(`git archive <fix>^ nothx`) and from the fix commit itself, and the current test was run
against each copy with `PYTHONPATH` pointing at that copy. "yes" means the test failed on the
parent for the reason the bug describes (shown below) and passed on the fix commit.

Example counts default to 50 per property; set `NOTHX_PROPERTY_EXAMPLES` for more.

## Tested fixes

| PR / commit | Bug | Property | Red before fix |
|---|---|---|---|
| #25 e728584 | Welcome greeting printed two spaces after the emoji | For every hour and user name, exactly one space follows the emoji | yes (`🌙  Hey there!`) |
| #27 21d8dcd | STARTTLS was sent before EHLO | For any mailto recipient on a STARTTLS provider, `ehlo` precedes `starttls` | yes (`starttls` first) |
| #29 606f336 | List-Unsubscribe split on commas, truncating URLs that contain commas | Any bracketed HTTPS URI (beside an optional mailto) round-trips whole | yes (`https://a.com/0` for `…/0,0`) |
| #29 606f336 | `<user@domain> extra` resolved to domain `unknown`, bypassing protected-domain checks | Text after the bracketed address never changes the domain | yes |
| #29 606f336 | `validate_confidence` let NaN through | For every float, the result is a finite value in [0, 1] | yes (`nan`) |
| #29 606f336 | Caps pattern ran case-insensitively on lowercased subjects, so every 5-letter word scored as spam | Lowercase neutral subjects leave the score unchanged | yes (40 vs 35) |
| #29 606f336 | Heuristic scores past the threshold produced confidences below the auto-act gate | For any thresholds and gates, a score past a threshold yields a confidence at or above its gate (unsub and keep) | yes (0.51 < gate) |
| #29 606f336 | AI JSON extraction by `find('[')`/`rfind(']')` broke on brackets in trailing prose | Every item of an array followed by bracketed prose is parsed | yes (empty result) |
| #29 606f336 | A mailto with `%2C` or a display name could send to an extra recipient | Two-recipient and display-name mailto payloads never reach SMTP | yes (SMTP called) |
| #29 606f336 | IMAP SINCE dates used the locale's month names | Under a French/German locale the date still uses English month abbreviations | no: the fix created `_imap_date`; the old logic was inline. Mutation-checked: a `strftime('%b')` body fails (`01-janv.-2000`) |
| #29 606f336 | SSRF guard admitted carrier-grade NAT (100.64.0.0/10) | Every non-global IPv4/IPv6 address, and its IPv4-mapped form, is refused | no: `safefetch` and this fix landed in the same squash commit. Mutation-checked: dropping `not ip.is_global` fails on `100.64.0.0` |
| #31 56aba7c | Anthropic responses with a thinking block first crashed (`content[0].text`) | The text block is returned after any number of non-text blocks | yes (`AttributeError`) |
| #33 7430bcf | Automation consent defaulted to 0, so every block/unsubscribe was skipped | Any stored consent value except an explicit revoke (-1), including a missing key, permits actions | yes (missing key denied) |
| #36 d891379 | One-click rejected the RFC 8058 `<mailto:…>, <https://…>` form | One HTTPS target with any number of mailto targets, in any position, is accepted | yes (`None`) |
| #36 d891379 | Gmail's `header.i`-only Authentication-Results never correlated DKIM | With `header.i` (domain or subdomain) and `header.s`, a matching signature covering both list headers is aligned and covering | yes |
| #36 d891379 | A null or numeric field in the AI JSON crashed the whole chunk | Arbitrary scalar values in any field never raise; confidences stay in [0, 1] | yes (`AttributeError: 'NoneType' … 'lower'`) |
| #36 d891379 | GET verification read 4 KiB and any `<script>` vetoed success | A success phrase after 4–60 KiB of head content, with or without a script, is success | yes |
| #38 0c6f9df | `update` ran pip inside pipx venvs | A pipx venv (metadata file or legacy `pipx/venvs/nothx` layout) upgrades with `pipx upgrade nothx` | yes (pip command) |
| #39 6a9c956 | Hardcoded `__version__` drifted from `pyproject.toml` | `__version__` equals the installed package metadata (example test) | yes (`0.1.9` vs installed) |
| #40 5711881 | Review crashed on aware timestamps; future stamps weighed more than 1 | Naive or aware stamps at any offset, past or future, give a weight in [0, 1] | yes (`TypeError`, weight 2.9) |
| #45 e71cb2a | Reasoning models were sent `max_tokens` | gpt-5/gpt-6/o-series model names send `max_completion_tokens` only | yes |
| #46 74ec4b5 | Raw UTF-8 From/Subject headers came back as `Header` objects | Any non-ASCII display name and subject parse to text with the right address | yes (`Header` object) |
| #48 5019e0d | Folded whitespace in a quoted display name dropped the sender | CRLF/LF folds inside the quotes keep the address | yes (`''`) |
| #50 4ca1c71 | An invalid AI content type could still yield unsubscribe or block | An unknown type never produces UNSUB or BLOCK | yes (UNSUB) |
| #54 7e8c41a | A sender-specific URL exception let a generic Confirm submit without opt-out wording | Without opt-out wording, no URL host/path/query authorizes a submission (the generator includes the old exception) | yes |
| #60 c76c54d | Protected subject words matched inside brand names (1Password) | A protected word embedded in a longer token is not protected; the bare word is | yes |
| #60 c76c54d | "Welcome to …" counted as protected | Welcome and sign-up subjects are not protected | yes |
| #61 0162511 | Selector-less DKIM results (Microsoft) never correlated | With `header.d` and no `header.s`, coverage holds exactly when one signature carries the domain | yes |
| #62 c8485d5 | iCloud's unflagged `Junk` folder was never found | An iCloud account finds `Junk` among any other folders | yes (`None`) |
| #16 (pre-history) | Open rates of 25–50% fell through the scoring ladder | Higher engagement never raises the spam score | no: the fix predates the first commit on `main` (5e23b50); not mutation-checked against the original gap |

## Fixes without a property test

| PR / commit | Bug | Why not |
|---|---|---|
| #1–#17 | Fixes inside PRs merged before `Initial release v0.1.2` (5e23b50) | Pre-fix code is not in the history; only #16 is covered above |
| #22 a8ccbf6 | Crashes on `UnsafeUnsubscribeError`/`IMAPError` in CLI loops; Outlook IMAP host; missing SDK fallback | CLI loop behaviour and a constant; the host was changed again later |
| #27 21d8dcd | Correction logged without an AI recommendation; domain lookup scanned one account | Interactive CLI and live-IMAP flows; no pure seam |
| #29 606f336 | Dry-run wrote to the database; review retry marked failed unsubscribes as done; RateLimiter not thread-safe; GET 204; user rules deferred by the min-email guard; confirm mode prompted under `--auto` | End-to-end CLI/DB flows or within-squash fixes; existing example tests cover them |
| #36 d891379 | One-click POST redirect treated as unsafe; retryable provider errors not retried | Transport and retry loops; existing example tests cover them |
| #40 5711881 | Blocks parked behind missing consent could never drain | Database queue lifecycle |
| #46–#53, #55–#59 | Inbox coverage, policy provenance, review picker, resolution lifecycle, move reconciliation, Junk/Inbox conflict, Gmail-imported authentication | Multi-step database and mailbox state machines; covered by the large example suites (`test_cli_overhaul.py`, `test_db_v2.py`, `test_thorough_cleanup.py`) |
| #62 c8485d5 | `block` refused repeat sweeps because the claim key was the newest UID | Database claim lifecycle |
| #35, #37, #42 | CI formatting drift, publish workflow, draft-PR CI policy | Not runtime code |
