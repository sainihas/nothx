# Implicit invariants

Properties the code relies on but does not state, each with the place that relies
on it and an honest status:

- **proven**: an argument that covers every input, written out here. Where it is
  an exhaustive bounded check, the reduction that makes the bound complete is
  stated. A proof that leans on the standard library says so.
- **tested**: property-based tests (Hypothesis) found no counterexample. This is
  evidence, not proof. Default runs use 200 examples per property; the numbers
  below are from one run with `NOTHX_INVARIANT_EXAMPLES=5000`.
- **FIXED**: a concrete input used to break it (the counterexample is kept
  below), the code now holds the invariant, and the counterexample is a normal
  passing test.

Tests: `tests/test_invariants_identity.py`, `tests/test_invariants_parsing.py`,
`tests/test_invariants_policy.py`, `tests/test_invariants_network.py`,
`tests/test_invariants_state.py`, settings in `tests/invariant_support.py`.
Every test uses a temporary `HOME` and database and replaces every network,
SMTP and IMAP seam with an in-memory recorder.

```bash
pytest tests/test_invariants_*.py                                   # ~10 s
NOTHX_INVARIANT_EXAMPLES=5000 pytest tests/test_invariants_*.py     # ~2.5 min
```

## Summary

| ID | Invariant | Status |
|----|-----------|--------|
| [INV-01](#inv-01) | `sender_address` is total and returns `""` or a well-formed address | tested (shape proven) |
| [INV-02](#inv-02) | `domain` is the address suffix or `"unknown"` | proven |
| [INV-03](#inv-03) | Every identity the scanner keeps can be stored unchanged | **FIXED** |
| [INV-04](#inv-04) | `SubscriptionIdentity.key` is injective | proven |
| [INV-05](#inv-05) | Unsubscribe targets are clean | proven |
| [INV-06](#inv-06) | `normalized_list_id` is a storable fixed point | tested |
| [INV-07](#inv-07) | Aggregate counts are bounded and consistent | proven |
| [INV-08](#inv-08) | Aggregate counts ignore message order | proven |
| [INV-09](#inv-09) | Parsed header fields are `str` | **FIXED** |
| [INV-10](#inv-10) | One malformed message cannot stall a mailbox | **FIXED** |
| [INV-11](#inv-11) | Heuristic score in 0..100; confidence clears the threshold it crossed | proven |
| [INV-12](#inv-12) | An executable UNSUB meets every safety precondition | proven |
| [INV-13](#inv-13) | The action policy never escalates | proven |
| [INV-14](#inv-14) | Automatic BLOCK needs block evidence; the policy is idempotent | **FIXED** (proven by the exhaustive check) |
| [INV-15](#inv-15) | Single and batch classification agree | tested |
| [INV-16](#inv-16) | Learned preferences stay in range | proven |
| [INV-17](#inv-17) | One pattern language for rules and safety lists | **FIXED** |
| [INV-18](#inv-18) | Authentication-Results trust boundary | proven |
| [INV-19](#inv-19) | DKIM alignment is same domain or subdomain | proven |
| [INV-20](#inv-20) | Auth domain normalization is idempotent | tested |
| [INV-21](#inv-21) | `safe_fetch` only allows global unicast addresses | proven (stdlib table) |
| [INV-22](#inv-22) | Every connection goes to a validated address | proven |
| [INV-23](#inv-23) | Refusal evidence means zero outbound contact | tested |
| [INV-24](#inv-24) | Unsubscribe method discipline | tested |
| [INV-25](#inv-25) | Confirmation requests stay on the page origin; parser is total | proven / **FIXED** (totality) |
| [INV-26](#inv-26) | Footer candidates are bounded, safe, unique; extraction is total | tested / **FIXED** (totality) |
| [INV-27](#inv-27) | The mailbox cursor never moves back within one UIDVALIDITY | tested / **FIXED** (API only) |
| [INV-28](#inv-28) | Subscription first/last seen merge monotonically | proven |
| [INV-29](#inv-29) | A manual keep/block survives automatic upserts | tested |
| [INV-30](#inv-30) | Config round-trips; environment secrets never reach disk | tested / **FIXED** (secrets) |
| [INV-31](#inv-31) | `ensure_utc` is idempotent and keeps aware instants | tested |
| [INV-32](#inv-32) | A terminal unsubscribe/block outcome never regresses; late writes are no-ops | **FIXED** |

Totals: 14 proven, 8 tested, 10 fixed after a counterexample (4 of those were a
secondary clause of an otherwise proven or tested invariant). No invariant has
an open counterexample.

---

## Parsing and identity

### INV-01

**`EmailHeader.sender_address` never raises and returns either `""` or an address
that is lowercase, at most 320 characters, has exactly one `@`, no whitespace or
control characters, a non-empty local part and a dotted domain without a leading
or trailing dot.**

Relied on by: `scanner.scan_inbox` (drops `""` senders, then treats every other
value as a valid From identity), `domain`, `subscription_identity`.

Status: **shape proven, totality tested.** The shape follows from the final
filter in `sender_address`, which every non-empty return passes through. That
the function never raises is tested: 5,000 cases over a header-hostile alphabet
(quotes, brackets, folding, NUL, `ß`, `ſ`, Kelvin sign, `İ`) and arbitrary text.

### INV-02

**`domain == sender_address.rsplit("@", 1)[1]` when the address is non-empty,
otherwise `"unknown"`; the domain never contains `@`.**

Relied on by: domain grouping in `scan_inbox`, `_persist_headers`
(`sender_domain`), safety pattern matching.

Status: **proven** by definition (INV-01 guarantees exactly one `@`). Tested too.

### INV-03

**Every header the scanner keeps (non-empty `sender_address`) yields an identity
that `db.upsert_subscription` accepts and stores unchanged, with the
`from_address` the scanner passes alongside it.**

Relied on by: `scanner._persist_headers`, which calls `upsert_subscription`
outside any `try`; `resolution.refresh_sources`, which compares a fresh
`subscription_identity` with the stored row.

Status: **FIXED.** Counterexamples found before the fix:

- `From: "x;y@example.com"` (the whole address quoted). `sender_address` strips
  the quotes and returns `x;y@example.com`; `db._normalize_identity` re-parses
  that with `parseaddr`, gets nothing, and raises `ValueError`.
- `From: straße@example.de`. The identity value is `casefold()`ed
  (`strasse@example.de`) while `from_address` is only `lower()`ed
  (`straße@example.de`); `upsert_subscription` raises
  `ValueError("from_address must match the subscription identity")`. Any
  character whose casefold differs from its lowercase does the same (`ſ`, `ﬁ`,
  final sigma, `µ`).

Impact before the fix: the `ValueError` escaped `scan_inbox`, so `nothx`
aborted for every account, before the mailbox cursor was saved, on every run
until the message left the mailbox.

Fix: `sender_address` returns `""` for an address whose casefold differs from
its lowercase or that does not survive the database's re-parse, so the scanner
leaves the message unchanged and counts it with the invalid From senders, and
the cursor advances. Tests: `test_inv03_unstorable_sender_identities_are_left_alone`,
`test_inv03_storable_sender_identities_are_kept`,
`test_inv03_every_kept_sender_identity_is_storable` (header-hostile alphabet),
`test_inv03_one_hostile_from_header_does_not_abort_the_scan`. Plain ASCII
dot-atom addresses are tested to round-trip (5,000 cases).

### INV-04

**`SubscriptionIdentity.key` is equal for two identities exactly when their
casefolded account, kind and casefolded value are equal.**

Relied on by: `ScanResult.subscription_emails`, `SenderStats.classification_key`,
which key every classification result.

Status: **proven** for components without NUL or lone surrogates. The key is
SHA-256 of `account \0 kind \0 value`. With NUL-free parts the encoding is
injective (split on the two NULs), UTF-8 is injective, and SHA-256 collisions
are assumed infeasible. Every reachable component is NUL-free: addresses reject
`ord < 33`, List-Ids are limited to an ASCII set, `kind` is a constant. The parser
turns 8-bit bytes into exact UTF-8 text or U+FFFD (INV-09), never a surrogate.
A lone surrogate would make `key` raise `UnicodeEncodeError`; nothing reachable
produces one today. Tested: 5,000 cases.

### INV-05

**Every `list_unsubscribe_targets` entry starts with `https://`, `http://` or
`mailto:` (any case) and contains no whitespace.**

Relied on by: `unsubscriber` method selection, `_endpoint_fingerprints`, footer
admission (`_has_usable_header_method`).

Status: **proven** from the code: the comprehension keeps only whitespace-stripped
URIs with an allowed prefix. Tested: 5,000 cases.

### INV-06

**`normalized_list_id`, when not `None`, is accepted by
`db._normalize_identity("list_id", ...)` unchanged, and normalizing `<value>`
again gives the same value.**

Relied on by: `_persist_headers` (identity value and `list_id`),
`refresh_sources` (comparison with stored rows).

Status: **tested**, 5,000 cases, including the Kelvin sign that casefolds to
ASCII `k`. The argument: the value matches an ASCII-only pattern after casefold,
and `lower()` of ASCII is the identity, so the database check accepts it as is.
The parser half is covered by INV-09.

### INV-07

**For `scanner._stats_for_emails`: `0 <= seen <= total`, so `open_rate` is in
`[0, 100]`; every per-message count is in `[0, total]`;
`clean_inbox_emails <= inbox_emails`; `junk_emails <= junk_keyword_emails`;
`first_seen <= last_seen`; at most five distinct sample senders.**

Relied on by: heuristic scoring (open-rate bands), engine prechecks such as
`authentication_failed_emails >= total_emails > 0`, CLI summaries.

Status: **proven.** Each count is a sum of 0/1 indicators over the same list, so
it lies between 0 and `len(emails)`. `clean_inbox` is a conjunction that includes
the `inbox` indicator. A message counted in `junk_emails` (role junk, not locally
cleaned) satisfies `server_junk`. min ≤ max. Every datetime compared is aware UTC:
`_parse_header` normalizes `Date`, and `_parse_internaldate` rejects naive
values, so `min` and `sorted` cannot raise on mixed awareness. Tested: 5,000 cases.

### INV-08

**Count, flag and min/max fields of `_stats_for_emails` do not depend on message
order.**

Relied on by: scanner grouping, which appends in IMAP fetch order.

Status: **proven**: sums, `any`, `min`, `max` and `_agg_verdict` are
order-independent. Sample subjects, sample senders, `list_id`/`esp_name` ties and
the fallback identity (`sorted_emails[0]`) do depend on input order when delivery
times tie. That is display-only, except the fallback identity; `scan_inbox`
always passes the identity explicitly. Tested: 5,000 cases.

### INV-09

**`IMAPConnection._parse_header` either returns `None` or an `EmailHeader` whose
text fields are `str` and whose derived properties do not raise.**

Relied on by: everything downstream. The dataclass declares these fields
`str | None`, and `normalized_list_id`, `list_unsubscribe_targets`,
`return_path_mismatch` and the database writes assume `str`.

Status: **FIXED.** `email.message_from_bytes` uses the compat32 policy,
and `msg.get()` returns an `email.header.Header` object, not a `str`, when a
header holds raw 8-bit bytes. Before the fix only `From` and `Subject` went
through `_decode_header_value`. Minimal input: `List-Id: <caf\xe9.example.com>`.
Before the fix:

- `List-Id`, `List-Unsubscribe`, `Return-Path`, `Message-ID`, `X-Mailer`,
  `Feedback-ID` keep a `Header` object. Later, `normalized_list_id` raises
  `TypeError`, `list_unsubscribe_targets` raises `TypeError`,
  `return_path_mismatch` raises `AttributeError`, and `message_id` reaches
  SQLite as an unsupported type.
- `Precedence` and `Auto-Submitted` raise `AttributeError` inside
  `_parse_header`, which drops the message (`None`).

Fix: `_parse_header` reads every header through `_header_text`. UTF-8 bytes
(RFC 6532) decode exactly; other bytes become U+FFFD, which no identity, List-Id
or URL check accepts. `List-Unsubscribe` and `List-Unsubscribe-Post` are
contacted verbatim, so bytes there that are not UTF-8 make the message
unparseable (`None`, skipped and counted by INV-10) instead of a guessed target.
ASCII values never fail: 5,000 cases per header, and arbitrary bytes in
`From`/`Subject`/`Date` also pass. Tests:
`test_inv09_eight_bit_list_headers_parse_to_text`,
`test_inv09_unsubscribe_headers_are_never_guessed`,
`tests/test_imap_incremental.py::test_eight_bit_header_bytes_reach_the_scanner_as_text`.

### INV-10

**A single malformed message cannot stop an account's mailbox from being
checkpointed, and so cannot block automatic actions for the account.**

Relied on by: the scanner comment "Leaving message with invalid From unchanged".
Invalid senders are deliberately skipped while the cursor advances, and the CLI
turns every UNSUB/BLOCK into review for an account with an incomplete mailbox
(`scan_policy`).

Status: **FIXED.** Before the fix (follows from INV-09), with the 8-bit header
of INV-09:

- `List-Id`, `List-Unsubscribe`, `Return-Path`: the scan raises
  (`TypeError`/`AttributeError`) and aborts the whole run.
- `Message-ID`: the SQLite write fails and aborts the run.
- `Precedence`: the message is dropped, so `last_fetch_complete` is false. The
  mailbox is never checkpointed, and every automatic action for that account
  becomes "Incomplete mailbox scan; retry before applying this action", on every
  run.

Fix: besides INV-09, the IMAP fetch loop counts a message the server delivered
(UID and INTERNALDATE present) whose headers still cannot be parsed in
`last_fetch_skipped_unparseable` and treats its UID as accounted for, so the
batch stays checkpointable; the scanner adds the count to
`skipped_invalid_senders`. Omitted UIDs, failed fetches and missing
INTERNALDATE still leave the mailbox incomplete. Tests:
`test_inv10_one_malformed_message_cannot_stall_the_mailbox`; a clean message
checkpoints (`test_inv10_clean_message_checkpoints_the_mailbox`);
`tests/test_imap_incremental.py::test_delivered_message_with_unparseable_headers_is_counted_and_checkpointable`,
`test_non_utf8_unsubscribe_header_is_skipped_not_guessed`.

## Classification policy

### INV-11

**`HeuristicScorer.score` is in `[0, 100]`. When `classify` returns UNSUB/BLOCK
(score ≥ unsub threshold) its confidence is ≥ `unsub_confidence`; when it returns
KEEP its confidence is ≥ `keep_confidence`.**

Relied on by: the engine and CLI, which compare confidence with the same
thresholds. The code comment says scores 75–79 "produce classifications nothing
acts on" otherwise.

Status: **proven.** The score is clamped with `max(0, min(100, ·))` after any
weights. The learned weights are finite (INV-16), so `int()` cannot fail.
Confidence is `min(ceiling, c + d/100)` with `ceiling = max(0.95, c) >= c` and
`d >= 0`. IEEE-754 addition of a non-negative number never decreases a value, so
both terms are ≥ c. Also checked exhaustively: every score 0..100 × 11 unsub
thresholds × 6 keep thresholds × 5 × 3 confidences. Clamping is also tested:
5,000 cases with arbitrary scoring weights from −1000 to 1000.

### INV-12

**A classification that leaves the engine as UNSUB has: a domain outside
`never_unsub_domains` and `always_confirm_domains`; an email type that is not
transactional or security; `has_unsubscribe`; authenticated mail or a
`$CanUnsubscribe` verdict; and, unless it came from a user rule, no
engaged-marketing or cold-outreach engagement exception. A non-user-rule BLOCK
is never for a protected domain or a transactional/security type.**

Relied on by: the CLI's `to_unsub` list and the project rule "never auto-unsubscribe
protected domains".

Status: **proven.**
1. *Every UNSUB passes through `_apply_action_policy`.* In `classify` and
   `classify_batch`, the only other returns are prechecks that produce
   REVIEW/BLOCK/KEEP, `_uncertain_ai_result` (REVIEW) and the review fallback.
2. *`_apply_action_policy` meets the postcondition for every input.* It reads
   only: action, email type, whether `source` or `original_source` is
   `"user_rule"`,
   `authenticated_emails <= 0`, the truthiness of `provider_threat`,
   `phishing_emails`, `junk_emails`, `junk_keyword_emails`,
   `can_unsubscribe_emails` and `has_unsubscribe`, `open_rate >= 25`, the domain's
   membership in the two pattern lists, and `review_engaged_marketing`. Each
   integer is used only through one of those predicates, so two values per
   predicate cover every integer. The test enumerates all 4 × 6 × 2 × 2⁸ × 2 × 3 × 2
   = 73,728 combinations and checks the postcondition on each.

End to end, `classify`/`classify_batch` on generated senders also never return
UNSUB for a protected domain, without `has_unsubscribe`, or with a failed
authentication (tested, 2,500 cases).

### INV-13

**`_apply_action_policy` never escalates: the output action is the input action
or REVIEW, except UNSUB may become BLOCK. Confidence is unchanged, and a user
rule's KEEP/BLOCK is returned as is.**

Relied on by: user rules being authoritative, and the CLI's later safety passes,
which assume they only ever lower an action.

Status: **proven** by the same 73,728-case exhaustive check and reduction as INV-12.

### INV-14

**(a) A BLOCK not from a user rule has block evidence: authenticated mail, or a
provider threat, phishing or junk verdict. The first branch of
`_apply_action_policy` enforces this for every BLOCK it receives. (b) Applying
the policy twice equals applying it once.**

Relied on by: the policy's own first branch (BLOCK without authentication
becomes REVIEW).

Status: **FIXED**, checked on all 73,728 cases. Before the fix (12 of the
73,728 cases failed), minimal input: an AI
classification `UNSUB/MARKETING` for a sender with `authenticated_emails = 0`,
`can_unsubscribe_emails = 1` (server `$CanUnsubscribe`), `has_unsubscribe =
False`. The UNSUB path admits it on the `$CanUnsubscribe` verdict, finds no
usable method, and returns BLOCK (`method_policy`). The same sender classified
BLOCK directly would get REVIEW ("authentication is unknown"). Applying the
policy again turns that BLOCK into REVIEW, so (b) fails as well.
Impact was low: it needed a server `$CanUnsubscribe` keyword on a message whose
List-Unsubscribe yields no target, and suppressed mail locally without the
evidence the block branch requires.

Fix: with no usable method and no block evidence the result is REVIEW
(`auth_policy`, recommended action kept), for user rules too, which the earlier
auth check already sends to review when authentication is unknown. For (b), a
classification whose `original_source` is `user_rule` keeps the rule's
exemptions, so a rule's own `method_policy` block is stable when the policy runs
again. Tests: `test_inv14_automatic_block_always_has_block_evidence`,
`test_inv14_can_unsubscribe_without_a_method_goes_to_review`.

A provider junk or phishing verdict is block evidence except for a protected
sender (From domain or List-Id in `never_unsub_domains` or
`always_confirm_domains`): there the verdict alone gives REVIEW, and a block
also needs failed authentication (every delivery strongly failed, or none
authenticated and DMARC, DKIM or SPF failed). Test:
`test_provider_junk_from_a_protected_sender_needs_failed_auth_to_block`.

### INV-15

**With AI unavailable, `classify(sender)` and
`classify_batch([...])[sender.classification_key]` give the same action and
source.**

Relied on by: `nothx` uses the batch path and other commands use the single path;
the user should see one verdict.

Status: **tested**, 2,500 generated batches of up to four senders. The two paths
run the same precheck sequence by construction. Reasoning strings differ, and
nothing compares them.

### INV-16

**After any sequence of `update_from_action`: keyword keep-rates are in `[0, 1]`,
`open_rate_weight` and `volume_weight` are in `[0.2, 1.5]`, confidences are in
`(0, 1)`, and `keyword_boost` is in `[-30, 30]`.**

Relied on by: `HeuristicScorer.score` (multiplies by weights).

Status: **proven** by induction. The first value is 0, 1, 0.95 or 1.0. A keyword
update is a convex combination `(v·n + x·w)/(n + w)` with `v, x ∈ [0, 1]`,
`n ≥ 1`, `w = e^(−days/30) ∈ [0, 1]`, so `n + w > 0`. Weight updates are clamped
to `[0.2, 1.5]`. Confidence is `1 − e^(−n/3)` with `n ≥ 1`, and the boost is
clamped. This holds while the database only holds values this code wrote. Tested:
500 action sequences of up to 25 steps with timestamps ±11 years from now.
Note: `RECENCY_HALF_LIFE_DAYS = 30` is used as an e-folding time, so the actual
half-life is about 21 days.

### INV-17

**A domain pattern means the same set of domains everywhere it is used.**

Relied on by: users writing patterns once. `nothx rule` patterns go through
`classifier.utils.matches_pattern`; `never_unsub_domains` and
`always_confirm_domains` went through `fnmatch` (`engine._is_protected`,
`unsubscriber._matches_domain_patterns`, `unsubscriber._is_protected_domain`,
the CLI's stop list).

Status: **FIXED.** Before the fix, `matches_pattern("securebrand.example", "*.securebrand.example")`
was true (the base domain is included by design), but
`fnmatch("securebrand.example", "*.securebrand.example")` was false, so with
`never_unsub_domains = ["*.securebrand.example"]` mail from `alerts@securebrand.example` was not
protected.

Fix: every safety-list check uses `classifier.utils.matches_safety_pattern`,
which is the rule matcher with the old glob kept as a fallback, so protection
only widens: a pattern such as `*.*` or `bank?.com`, which the rule matcher
reads differently, still protects everything it did. The defaults (`*.gov`,
`*bank*`, `*health*`) are unaffected. Tests:
`test_inv17_one_pattern_language_for_rules_and_safety_lists`,
`test_inv17_safety_lists_only_widen_protection`.

## Trust boundaries

### INV-18

**`parse_authentication_results`: for an unknown provider nothing is trusted;
untrusted results never produce a verdict; only the first header whose
authserv-id belongs to the provider counts, so headers after it cannot change
the result; it never raises.**

Relied on by: every policy that reads `authentication.trusted`, `dkim_pass`,
`dmarc_pass`.

Status: **proven** from the code: the provider lookup returns the default
verdicts for unknown providers, `next(...)` selects the first matching header,
and later headers are never read. The function only uses regexes, `str` methods
and dict lookups on `str`, so it does not raise. Tested: 5,000 cases from a
header-token alphabet and arbitrary text (including NUL and unbalanced comments).
`_strip_comments` terminates: every changing pass removes at least one `(`.

### INV-19

**`_dkim_domain_aligned(s, f)` implies that, after normalization, `s == f` or
`s` ends with `"." + f`. So `evilexample.com` never aligns with `example.com`.**

Relied on by: `has_aligned_dkim_pass`, `dkim_covers_unsubscribe`, one-click
eligibility.

Status: **proven**: it is the literal return expression. Tested: 5,000 cases,
with the look-alike examples pinned.

### INV-20

**`authres._normalize_domain` is idempotent and returns lowercase ASCII.**

Relied on by: alignment comparisons that normalize both sides at different times.

Status: **tested**, 5,000 cases. Not proven, because IDNA round-tripping of
`xn--` labels depends on the codec.

### INV-21

**An address `safefetch._forbidden_ip` allows is global unicast, judged after
unwrapping IPv4-mapped IPv6.**

Relied on by: SSRF protection for every sender-supplied URL.

Status: **proven relative to the standard library**: the predicate begins with
`not ip.is_global`. Checked on Python 3.11, 3.12 and 3.15 for the NAT64, 6to4,
Teredo and IPv4-compatible forms of loopback and metadata addresses (all
blocked). Tested: 5,000 random IPv4/IPv6/mapped addresses against an independent
copy of the IANA special-purpose registry, so a future stdlib change would show.

### INV-22

**Every request `safe_fetch` opens uses an HTTPS URL and a pinned address set
that equals the host's full resolution (or the literal IP) and contains no
forbidden address; there are at most `max_redirects + 1` requests; a 302 after a
POST continues as GET.**

Relied on by: the DNS-rebinding claim in the module docstring.

Status: **proven** from the code: `_open_request` refuses a request without the
`_nothx_validated_addresses` marker, which `safe_fetch` sets only after
`_validate_url` and `_validate_host` pass. `_validate_host` rejects the whole host
if any resolved address is forbidden. The pinned connection classes connect only
to those addresses. Every redirect re-enters the loop. Tested: 5,000 redirect
chains over public, mixed, private and credential-bearing hops with a recording
resolver and opener. The other outbound HTTP calls (`ollama_provider`, `msauth`,
the PyPI check in `cli`) use configured URLs, not sender-supplied ones.

### INV-23

**`unsubscribe_subscription` makes no outbound call when any source message is
provider junk or phishing, fails DKIM/DMARC or strongly fails authentication;
when unsubscribe consent is revoked; or, for automatic runs, when any message's
From domain or List-Id matches `never_unsub_domains`.**

Relied on by: the protected-domain rule and the "spam must not receive
unsubscribe traffic" comment.

Status: **tested**, 5,000 cases (about a third reach the contact path; the rest
must be refusals). The order of the early returns makes this structural too, but
the executors are only reached through the planning loops, so it is recorded as
tested.

### INV-24

**When contact is allowed: at most `MAX_TARGET_ATTEMPTS` calls, all to distinct
endpoints; ONE_CLICK only to a strict RFC 8058 target of one of the three newest
messages; GET/MAILTO never to an endpoint any of those messages declared as
one-click, and only to `https://` or `mailto:`; nothing after an accepted
request.**

Relied on by: the RFC 8058 "never downgrade POST to GET" rule and footer safety
("footer URLs are never POST targets").

Status: **tested**, 5,000 cases with executors that record calls and accept or
reject at random.

### INV-25

**(a) A request returned by `confirmation_request` is HTTPS, has the page's exact
hostname and port, and carries no credentials. (b) `confirmation_request` never
raises.**

Relied on by: `unsubscriber._execute_get`, which submits the returned request.

Status: (a) **proven**: the candidate is appended only after the explicit
`scheme == "https"`, same `(hostname, port)` and no-userinfo check (tested, 5,000
cases). (b) **FIXED**: a form `action="https://[shop.example/u"` made `urljoin`
raise `ValueError: Invalid IPv6 URL`, which `_execute_get`'s catch-all recorded
as a "Transport failure (ValueError)" and retried. `urljoin` and `urlsplit` are
now inside the per-form `try`, so that form is left alone and the other forms
on the page are still considered. Tests:
`test_inv25_malformed_form_action_is_left_alone`,
`test_inv25_malformed_form_action_does_not_hide_a_valid_form`. Arbitrary page
text does not trigger it (5,000 cases).

### INV-26

**(a) `extract_footer_candidates` returns at most `max_candidates` distinct
candidates, each `https://` without userinfo or `mailto:`. (b) It never raises,
so one bad link cannot discard the good ones.**

Relied on by: the footer scanner and unsubscribe tier 3.

Status: (a) **tested**, 5,000 cases mixing plain-text and HTML footers, forms,
HTTP links, credential URLs and multi-recipient mailto. (b) **FIXED**:
`_candidate` called `urlsplit(uri)` outside a `try`, so a footer line such as
`Unsubscribe: https://[example.com/unsubscribe` raised `ValueError` and
`fetch_footer_candidates` returned `()`, dropping every candidate in that
message. `_candidate` now rejects just that link. Test:
`test_inv26_one_malformed_footer_link_does_not_discard_the_others`.

## Durable state

### INV-27

**`upsert_mailbox_state` never lowers `last_uid` while the stored UIDVALIDITY is
unchanged, unless `allow_uid_regression` is set; a changed UIDVALIDITY resets it.**

Relied on by: incremental scans (`since_uid`). The function's docstring states it.

Status: **tested** for every value the scanner passes (5,000 sequences mixing
two UIDVALIDITYs). **FIXED at the API level**: `uidvalidity=None` with a stored
UIDVALIDITY of 70 took the "UIDVALIDITY changed" branch (`70 IS NOT NULL`) and
rewound `last_uid` to the supplied value, while `COALESCE` kept 70 stored. It was
unreachable from `scan_inbox`. The reset branch now requires a known new
UIDVALIDITY, so `None` follows the monotonic rule (an explicit
`allow_uid_regression` still regresses). Test:
`test_inv27_unknown_uidvalidity_does_not_rewind_the_cursor`.

### INV-28

**Across any sequence of `upsert_subscription` calls, stored `first_seen` is the
minimum and `last_seen` the maximum of everything supplied, so
`first_seen <= last_seen`.**

Relied on by: dormant-sender detection and review ordering.

Status: **proven.** SQL compares the stored ISO strings lexicographically. Every
value passes through `_iso_timestamp`, which yields
`YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00` with a four-digit year and a fixed `+00:00`
suffix. Fields are fixed-width and most-significant first. The only
variable-width part is the fraction: `+` (0x2B) sorts before `.` (0x2E), so a
whole second sorts before any fraction of the same second, which matches time
order. Tested: 1,250 sequences with mixed offsets, 1990–2090.

### INV-29

**A manual `keep` or `block` policy changes only through another manual
decision; automatic upserts cannot overwrite it.**

Relied on by: the CLI's "Durable account/list policy wins on future scans".

Status: **tested** together with INV-28 (any mix of manual and automatic
keep/block/unsub/review).

### INV-30

**(a) `Config.save()` then `Config.load()` returns an equal config, saved 0600.
(b) API keys taken from the environment are never written to `config.json`.**

Relied on by: every `config` subcommand. The comment on (b) in `Config.load`:
"This allows secure deployment without storing secrets in config files."

Status: (a) **tested**, 1,250 configs. (b) **FIXED**: `Config.load()` copies
`ANTHROPIC_API_KEY`/`NOTHX_API_KEY` (and the OpenAI and Gemini variables for
those providers) into `config.ai.api_key`, and before the fix the next `save()`
persisted it, e.g. `nothx config --ai off` wrote it to `~/.nothx/config.json`.
`load()` now remembers the environment key and the key the file held, and
`save()` writes the file's key back while the in-memory key is still the
environment's. A key already in the file stays; a key the user enters or clears
is saved. `NOTHX_MICROSOFT_CLIENT_ID` (not a secret) is still persisted as
before. Tests: `test_inv30_environment_secrets_are_never_written_to_disk`
(all five variables), `test_inv30_file_key_stays_when_the_environment_overrides_it`,
`test_inv30_a_key_the_user_enters_is_saved_despite_the_environment`.

### INV-31

**`ensure_utc` returns an aware UTC datetime, is idempotent, keeps the instant of
an aware value, and reads a naive value as UTC.**

Relied on by: every timestamp nothx persists or compares (`timeutil` docstring).

Status: **tested**, 5,000 cases with fixed offsets (every datetime nothx parses
has a numeric offset). Values within a day of `datetime.min`/`max` overflow when
shifted; nothing reachable produces them.

### INV-32

**Once an unsubscribe or block operation is `verified_quiet` or `blocked`,
`update_unsubscribe_operation_outcome` never changes its outcome. A later write
of another outcome, or one from an executor whose claim the terminal write
already cleared, is a no-op that returns the stored row (logged at debug).**

Relied on by: every outcome writer in `cli.py` (unsubscribe execution, delivery
verification, Junk moves, consent parking and draining), which records results
without first rereading the operation.

Status: **FIXED.** A late write raised `ValueError: Cannot regress terminal
outcome blocked` and aborted the run. Counterexample: an operation keyed
`block-consent-v1` already `blocked`; `_record_persisted_block_needs_consent`
for the same sender wrote `needs_user` to it. The guard now returns the stored
row instead. Non-terminal rules are unchanged: a foreign claim still raises, and
`requested` still cannot fall back to `needs_user` or `failed`. **Tested**: 1,250
sequences of up to ten writes, claimed and unclaimed, both kinds, checked against
a model of those rules. Tests: `test_inv32_terminal_operation_outcomes_never_regress`,
`test_inv32_block_consent_on_a_terminal_operation_does_not_crash`.
