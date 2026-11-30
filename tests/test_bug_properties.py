"""Property tests for bugs fixed in earlier releases.

Each test names the pull request whose fix it guards; docs/bug-properties.md
records the bug, the property and whether the test was seen failing on the code
before the fix. Imports sit inside the tests so a single test can be run
against an older checkout of the package.

Nothing here touches a real mailbox, network or the user's ~/.nothx state:
HOME and the database path point at a temporary directory for the module, and
every SMTP, HTTP and AI client is replaced by a fake.

Example counts stay modest for CI; raise them with NOTHX_PROPERTY_EXAMPLES.
"""

from __future__ import annotations

import email
import importlib.metadata
import json
import math
import os
import tempfile
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import quote

import pytest
from hypothesis import assume, example, given, settings
from hypothesis import strategies as st

EXAMPLES = settings(
    max_examples=int(os.environ.get("NOTHX_PROPERTY_EXAMPLES", "50")),
    deadline=None,
)


@pytest.fixture(scope="module", autouse=True)
def _isolated_state():
    """Keep every config, database and token path inside a temporary HOME."""
    with tempfile.TemporaryDirectory() as home:
        db_path = Path(home) / "props.db"
        patches = [
            patch.dict(os.environ, {"HOME": home}),
            patch("nothx.db.get_db_path", return_value=db_path),
        ]
        for active in patches:
            active.start()
        try:
            from nothx import db
            from nothx.classifier.learner import reset_learner

            db.init_db()
            reset_learner()
            yield
        finally:
            for active in reversed(patches):
                active.stop()


# Shared strategies -------------------------------------------------------

_LABEL = st.from_regex(r"[a-z][a-z0-9]{0,9}", fullmatch=True)
DOMAINS = st.builds(
    lambda labels, tld: ".".join([*labels, tld]),
    st.lists(_LABEL, min_size=1, max_size=3),
    # Reserved namespaces only (RFC 2606 / AGENTS.md): no real registrable domain.
    st.sampled_from(["example", "example.com", "example.org", "example.net"]),
)
LOCAL_PARTS = st.from_regex(r"[a-z][a-z0-9._+-]{0,14}[a-z0-9]", fullmatch=True).filter(
    lambda value: ".." not in value
)
ADDRESSES = st.builds(lambda local, domain: f"{local}@{domain}", LOCAL_PARTS, DOMAINS)
NEUTRAL_WORDS = st.sampled_from(
    ["garden", "river", "maple", "quiet", "stone", "notes", "winter", "harbor", "pencil", "violet"]
)
URL_PATHS = st.lists(
    st.from_regex(r"[A-Za-z0-9_.~-]{1,8}(,[A-Za-z0-9_.~-]{1,8})?", fullmatch=True),
    min_size=1,
    max_size=4,
)


def _header(**overrides):
    from nothx.models import EmailHeader

    values = {
        "sender": "News <news@example.com>",
        "subject": "Hello",
        "date": datetime(2026, 1, 1, tzinfo=UTC),
        "message_id": "<props@example.com>",
    }
    values.update(overrides)
    return EmailHeader(**values)


def _scorer(**thresholds):
    from nothx.classifier.heuristics import HeuristicScorer
    from nothx.config import ThresholdConfig

    return HeuristicScorer(threshold_config=ThresholdConfig(**thresholds))


# #29 Security & correctness audit ---------------------------------------


@EXAMPLES
@given(
    domain=DOMAINS,
    path=URL_PATHS,
    query=st.lists(st.from_regex(r"[a-z]{1,5}=[a-z0-9,]{1,8}", fullmatch=True), max_size=3),
    mailto=st.none() | ADDRESSES,
)
def test_pr29_list_unsubscribe_urls_keep_their_commas(domain, path, query, mailto):
    """A comma inside a bracketed URI is part of the URI, not a separator."""
    url = f"https://{domain}/" + "/".join(path) + ("?" + "&".join(query) if query else "")
    assume("," in url)
    groups = [f"<{url}>"] if mailto is None else [f"<mailto:{mailto}>", f"<{url}>"]
    header = _header(list_unsubscribe=", ".join(groups))

    targets = header.list_unsubscribe_targets
    assert [t for t in targets if t.lower().startswith(("https://", "http://"))] == [url]
    if mailto is not None:
        assert [t for t in targets if t.lower().startswith("mailto:")] == [f"mailto:{mailto}"]


@EXAMPLES
@given(
    address=ADDRESSES,
    trailing=st.from_regex(r"[A-Za-z][A-Za-z ]{0,20}", fullmatch=True),
)
def test_pr29_sender_domain_ignores_text_after_the_address(address, trailing):
    """'<user@domain> extra' still resolves to domain for protected-domain checks."""
    header = _header(sender=f"<{address}> {trailing}")

    assert header.domain == address.rsplit("@", 1)[1]


@EXAMPLES
@given(value=st.floats(allow_nan=True, allow_infinity=True))
def test_pr29_validated_confidence_is_always_a_probability(value):
    """NaN slipped through the range clamp and was stored as a confidence."""
    from nothx.errors import validate_confidence

    confidence = validate_confidence(value)

    assert not math.isnan(confidence)
    assert 0.0 <= confidence <= 1.0


@EXAMPLES
@given(subjects=st.lists(st.lists(NEUTRAL_WORDS, min_size=1, max_size=6), min_size=1, max_size=5))
def test_pr29_lowercase_words_are_not_excessive_caps(subjects):
    """The caps pattern ran case-insensitively on lowercased text and hit every long word."""
    from nothx.models import SenderStats

    scorer = _scorer()
    base = SenderStats(domain="example.com", total_emails=5, seen_emails=2)
    with_subjects = SenderStats(
        domain="example.com",
        total_emails=5,
        seen_emails=2,
        sample_subjects=[" ".join(words) for words in subjects],
    )

    assert scorer.score(with_subjects) == scorer.score(base)


@EXAMPLES
@given(
    unsub_threshold=st.integers(min_value=51, max_value=100),
    keep_threshold=st.integers(min_value=0, max_value=49),
    unsub_confidence=st.floats(min_value=0.5, max_value=1.0),
    keep_confidence=st.floats(min_value=0.5, max_value=1.0),
    offset=st.integers(min_value=0, max_value=100),
)
def test_pr29_heuristic_decisions_clear_their_confidence_gate(
    unsub_threshold, keep_threshold, unsub_confidence, keep_confidence, offset
):
    """A score past a threshold must yield a confidence the auto-act gate accepts."""
    from nothx.models import Action, SenderStats

    scorer = _scorer(
        unsub_confidence=unsub_confidence,
        keep_confidence=keep_confidence,
        unsub_score_threshold=unsub_threshold,
        keep_score_threshold=keep_threshold,
    )
    sender = SenderStats(domain="example.com", total_emails=5)

    scorer.score = lambda _sender: min(100, unsub_threshold + offset)
    unsub = scorer.classify(sender)
    assert unsub is not None and unsub.action is not Action.KEEP
    assert unsub.confidence >= unsub_confidence

    scorer.score = lambda _sender: max(0, keep_threshold - offset)
    keep = scorer.classify(sender)
    assert keep is not None and keep.action is Action.KEEP
    assert keep.confidence >= keep_confidence


_AI_ITEMS = st.lists(
    st.fixed_dictionaries(
        {
            "domain": DOMAINS,
            "type": st.sampled_from(["marketing", "newsletter", "transactional", "security"]),
            "action": st.sampled_from(["keep", "unsub", "block", "review"]),
            "confidence": st.floats(min_value=0, max_value=1),
            "reasoning": st.text(alphabet="abc ", max_size=20),
        }
    ),
    min_size=1,
    max_size=5,
    unique_by=lambda item: item["domain"],
)
_PROSE = st.text(alphabet=st.characters(whitelist_categories=("Ll", "Zs")), max_size=30)


@EXAMPLES
@given(
    items=_AI_ITEMS,
    before=_PROSE,
    after=_PROSE,
    trailer=st.sampled_from(["[1]", "see [note]", "]", "[", "(a) [b] c"]),
)
def test_pr29_ai_json_survives_brackets_in_trailing_prose(items, before, after, trailer):
    """find('[')/rfind(']') slicing broke when prose after the array held a bracket."""
    from nothx.classifier.ai import AIClassifier
    from nothx.config import Config

    response = f"{before}\n{json.dumps(items)}\n{after} {trailer}"
    results, _errors = AIClassifier(Config())._parse_response(response)

    assert {key.lower() for key in results} == {item["domain"] for item in items}


@EXAMPLES
@given(
    first=ADDRESSES,
    second=ADDRESSES,
    form=st.sampled_from(["comma", "display-name"]),
)
def test_pr29_mailto_never_sends_to_more_than_one_recipient(first, second, form):
    """'mailto:a%2Cb' and display-name payloads must not reach SMTP."""
    from nothx.config import AccountConfig, Config
    from nothx.unsubscriber import _execute_mailto

    assume(first != second)
    payload = (
        f"{first}%2C{second}" if form == "comma" else quote(f"Unsubscribe <{second}>", safe="")
    )
    account = AccountConfig(provider="gmail", email="me@example.com", password="test-only")
    with patch("smtplib.SMTP") as smtp, patch("smtplib.SMTP_SSL") as smtp_ssl:
        result = _execute_mailto(f"mailto:{payload}", account, Config())

    assert not result.success
    assert not smtp.called and not smtp_ssl.called


@EXAMPLES
@given(
    address=st.one_of(
        st.ip_addresses(v=4, network="100.64.0.0/10"),
        st.ip_addresses(v=4, network="10.0.0.0/8"),
        st.ip_addresses(v=4, network="127.0.0.0/8"),
        st.ip_addresses(v=4, network="169.254.0.0/16"),
        st.ip_addresses(v=4, network="192.168.0.0/16"),
        st.ip_addresses(v=6, network="fc00::/7"),
        st.ip_addresses(v=6, network="fe80::/10"),
        st.ip_addresses(v=6),
        st.ip_addresses(v=4),
    )
)
def test_pr29_unsubscribe_fetches_refuse_every_non_global_address(address):
    """Carrier-grade NAT (100.64/10) was neither private nor reserved and passed."""
    from nothx.safefetch import _forbidden_ip

    if not address.is_global:
        assert _forbidden_ip(str(address))
        if address.version == 4:
            assert _forbidden_ip(f"::ffff:{address}")


@EXAMPLES
@given(day=st.dates(min_value=datetime(1990, 1, 1).date(), max_value=datetime(2100, 1, 1).date()))
def test_pr29_imap_search_dates_use_english_month_names(day):
    """strftime('%b') follows the process locale; IMAP SEARCH needs English months."""
    import locale

    from nothx.imap import _imap_date

    previous = locale.setlocale(locale.LC_TIME)
    for candidate in ("fr_FR.UTF-8", "de_DE.UTF-8"):
        try:
            locale.setlocale(locale.LC_TIME, candidate)
            break
        except locale.Error:
            continue
    try:
        formatted = _imap_date(datetime(day.year, day.month, day.day))
    finally:
        locale.setlocale(locale.LC_TIME, previous)

    english = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    assert formatted == f"{day.day:02d}-{english[day.month - 1]}-{day.year}"


# #31 Anthropic responses with non-text blocks ---------------------------


@EXAMPLES
@given(
    leading=st.lists(st.sampled_from(["thinking", "redacted_thinking", "tool_use"]), max_size=3),
    text=st.text(min_size=1, max_size=40),
)
def test_pr31_anthropic_text_is_found_after_non_text_blocks(leading, text):
    """response.content[0].text crashed when a thinking block came first."""
    from nothx.classifier.providers.anthropic_provider import AnthropicProvider

    blocks = [SimpleNamespace(type=kind, thinking="...") for kind in leading]
    blocks.append(SimpleNamespace(type="text", text=text))
    response = SimpleNamespace(
        content=blocks, usage=SimpleNamespace(input_tokens=1, output_tokens=1)
    )
    provider = AnthropicProvider(api_key="test-only")
    provider._client = MagicMock()
    provider._client.messages.create.return_value = response

    assert provider.complete("classify").text == text


# #33 Automation consent ---------------------------------------------------


@EXAMPLES
@given(
    stored=st.dictionaries(
        st.sampled_from(["unsubscribe_consent_version", "mailbox_mutation_consent_version"]),
        st.integers(min_value=-1, max_value=5),
    )
)
def test_pr33_only_an_explicit_revoke_disables_automation(stored):
    """Consent defaulted to 0 and nothing granted it, so every action was skipped."""
    from nothx.config import Config, get_config_path

    get_config_path().write_text(json.dumps(stored))
    config = Config.load()

    assert config.permits_unsubscribe == (stored.get("unsubscribe_consent_version") != -1)
    assert config.permits_mailbox_mutation == (stored.get("mailbox_mutation_consent_version") != -1)


# #36 Automatic unsubscribe on real-world mail ----------------------------


@EXAMPLES
@given(
    domain=DOMAINS,
    path=st.from_regex(r"[a-z0-9/]{0,20}", fullmatch=True),
    mailtos=st.lists(ADDRESSES, max_size=3),
    position=st.integers(min_value=0, max_value=3),
    brackets=st.booleans(),
)
def test_pr36_one_click_accepts_mailto_beside_one_https_target(
    domain, path, mailtos, position, brackets
):
    """RFC 8058 allows mailto URIs beside the single HTTPS URI."""
    from nothx.unsubscriber import _strict_one_click_target

    url = f"https://{domain}/{path}"
    targets = [f"mailto:{address}" for address in mailtos]
    targets.insert(min(position, len(targets)), url)
    if brackets:
        value = ", ".join(f"<{target}>" for target in targets)
    else:
        assume(len(targets) == 1)
        value = url
    header = _header(
        list_unsubscribe=value,
        list_unsubscribe_post="List-Unsubscribe=One-Click",
        list_unsubscribe_count=1,
        list_unsubscribe_post_count=1,
    )

    assert _strict_one_click_target(header) == url


@EXAMPLES
@given(
    domain=DOMAINS,
    subdomain=st.none() | _LABEL,
    selector=_LABEL,
    extra_headers=st.lists(st.sampled_from(["subject", "date", "to", "message-id"]), max_size=3),
)
def test_pr36_gmail_header_i_identifies_the_signing_domain(
    domain, subdomain, selector, extra_headers
):
    """Gmail omits header.d; the header.i AUID domain must correlate the signature."""
    from nothx.authres import (
        dkim_covers_unsubscribe,
        has_aligned_dkim_pass,
        parse_authentication_results,
    )

    auid = f"{subdomain}.{domain}" if subdomain else domain
    results = (
        f"mx.google.com; dkim=pass header.i=@{auid} header.s={selector} header.b=abc123; "
        f"spf=pass smtp.mailfrom=bounce@{domain}; dmarc=pass header.from={domain}"
    )
    signed = ":".join(["from", *extra_headers, "list-unsubscribe", "list-unsubscribe-post"])
    signature = f"v=1; a=rsa-sha256; d={domain}; s={selector}; h={signed}; bh=x; b=y"
    verdicts = parse_authentication_results([results], "gmail")

    assert has_aligned_dkim_pass(verdicts.evidence, domain)
    assert dkim_covers_unsubscribe([signature], verdicts, domain)


_JSON_SCALARS = st.none() | st.integers() | st.floats(allow_nan=False) | st.booleans()


@EXAMPLES
@given(
    items=st.lists(
        st.fixed_dictionaries(
            {},
            optional={
                "domain": _JSON_SCALARS | DOMAINS,
                "type": _JSON_SCALARS | st.sampled_from(["marketing", "transactional"]),
                "action": _JSON_SCALARS | st.sampled_from(["unsub", "keep"]),
                "confidence": _JSON_SCALARS | st.text(max_size=5),
                "reasoning": _JSON_SCALARS | st.text(max_size=10),
                "key": _JSON_SCALARS,
            },
        ),
        max_size=5,
    )
)
def test_pr36_ai_parse_degrades_null_and_numeric_fields(items):
    """A null or numeric field raised AttributeError and lost the whole chunk."""
    from nothx.classifier.ai import AIClassifier
    from nothx.config import Config

    results, _errors = AIClassifier(Config())._parse_response(json.dumps(items))

    for classification in results.values():
        assert 0.0 <= classification.confidence <= 1.0


_SUCCESS_PHRASES = st.sampled_from(
    [
        "You have been unsubscribed.",
        "You've been unsubscribed from this list.",
        "You have been successfully unsubscribed.",
    ]
)


@EXAMPLES
@given(
    padding=st.integers(min_value=4_200, max_value=60_000),
    phrase=_SUCCESS_PHRASES,
    script=st.booleans(),
)
def test_pr36_get_success_is_read_past_the_page_head(padding, phrase, script):
    """Only 4 KiB was read and any <script> vetoed success, so real pages never confirmed."""
    from nothx import unsubscriber

    page = (
        "<html><head><title>Preferences</title>"
        + ("<script>window.dataLayer = [];</script>" if script else "")
        + "<style>/*"
        + ("x" * padding)
        + "*/</style></head>"
        + f"<body><main><h1>{phrase}</h1></main></body></html>"
    )

    def fake_fetch(url, **kwargs):
        body = page[: kwargs.get("max_body", 4096)]
        return SimpleNamespace(
            status=200, body=body, final_url=url, redirects=0, content_type="text/html", headers={}
        )

    with (
        patch.object(unsubscriber, "safe_fetch", fake_fetch),
        patch.object(unsubscriber, "_rate_limited", lambda _method: None),
    ):
        result = unsubscriber._execute_get("https://unsubscribe.example.com/u/123")

    assert result.success


# #38 pipx-aware update ----------------------------------------------------


@EXAMPLES
@given(
    layout=st.sampled_from(["metadata", "legacy-pipx-home"]),
    home=st.sampled_from([".local/pipx", "pipx", ".local/share/pipx"]),
)
def test_pr38_pipx_installs_are_upgraded_with_pipx(layout, home):
    """pip inside a pipx venv desynchronised pipx's metadata."""
    from click.testing import CliRunner

    from nothx import cli

    with tempfile.TemporaryDirectory() as root:
        prefix = Path(root, home, "venvs", "nothx")
        prefix.mkdir(parents=True)
        if layout == "metadata":
            (prefix / "pipx_metadata.json").write_text("{}")
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"info": {"version": "999.0.0"}}
        ).encode()
        run = MagicMock(return_value=SimpleNamespace(returncode=0, stderr=""))
        with (
            patch("sys.prefix", str(prefix)),
            patch("urllib.request.urlopen", return_value=response),
            patch("subprocess.run", run),
            patch("shutil.which", return_value="/opt/pipx/bin/pipx"),
            patch.object(cli, "_styled_confirm", return_value=True, create=True),
            patch("click.confirm", return_value=True),
        ):
            CliRunner().invoke(cli.main, ["update"], catch_exceptions=False)

    assert run.called
    command = run.call_args.args[0]
    assert command[1:] == ["upgrade", "nothx"]


# #39 Version from package metadata ----------------------------------------


def test_pr39_version_comes_from_package_metadata():
    """A hardcoded __version__ drifted from pyproject.toml in 0.1.10."""
    import nothx

    assert nothx.__version__ == importlib.metadata.version("nothx")


# #40 Review crash on mixed naive and aware timestamps ---------------------


@EXAMPLES
@given(
    moment=st.datetimes(
        min_value=datetime(2000, 1, 1), max_value=datetime(2100, 1, 1), timezones=st.none()
    ),
    offset_minutes=st.none() | st.integers(min_value=-14 * 60, max_value=14 * 60),
)
def test_pr40_recency_weight_accepts_naive_and_aware_stamps(moment, offset_minutes):
    """Aware stamps raised TypeError; future stamps weighed more than the present."""
    from nothx.classifier.learner import PreferenceLearner

    stamp = (
        moment
        if offset_minutes is None
        else moment.replace(tzinfo=timezone(timedelta(minutes=offset_minutes)))
    )
    weight = PreferenceLearner()._recency_weight(stamp)

    assert 0.0 <= weight <= 1.0


# #45 OpenAI reasoning models ----------------------------------------------


@EXAMPLES
@given(
    family=st.sampled_from(["gpt-5", "gpt-6", "o1", "o3", "o4"]),
    suffix=st.from_regex(r"(-[a-z0-9.]{1,8})?", fullmatch=True),
    max_tokens=st.integers(min_value=1, max_value=8192),
)
def test_pr45_reasoning_models_get_max_completion_tokens(family, suffix, max_tokens):
    """Reasoning models reject max_tokens on Chat Completions."""
    from nothx.classifier.providers.openai_provider import OpenAIProvider

    provider = OpenAIProvider(api_key="test-only", model=family + suffix)
    provider._client = MagicMock()
    provider._client.chat.completions.create.return_value = SimpleNamespace(
        usage=None, choices=[SimpleNamespace(message=SimpleNamespace(content="[]"))]
    )
    with patch.dict("sys.modules", {"openai": MagicMock()}):
        provider.complete("classify", max_tokens=max_tokens)

    kwargs = provider._client.chat.completions.create.call_args.kwargs
    assert kwargs.get("max_completion_tokens") == max_tokens
    assert "max_tokens" not in kwargs


# #46 Raw UTF-8 and unknown-charset headers --------------------------------

_DISPLAY_TEXT = st.text(
    alphabet=st.characters(
        whitelist_categories=("L", "Nd"), min_codepoint=0x41, max_codepoint=0x2FFF
    ),
    min_size=1,
    max_size=12,
)


@EXAMPLES
@given(name=_DISPLAY_TEXT, subject=_DISPLAY_TEXT, address=ADDRESSES)
def test_pr46_raw_utf8_headers_parse_to_text(name, subject, address):
    """A raw UTF-8 From header came back as a Header object and crashed the scan."""
    from nothx.config import AccountConfig
    from nothx.imap import IMAPConnection

    raw = f"From: {name} <{address}>\r\nSubject: {subject}\r\n\r\n".encode()
    connection = IMAPConnection(
        AccountConfig(provider="gmail", email="me@example.com", password="test-only")
    )
    connection.conn = MagicMock()
    parsed = connection._parse_header(email.message_from_bytes(raw), is_seen=False)

    assert parsed is not None
    assert isinstance(parsed.sender, str)
    assert parsed.sender_address == address
    assert parsed.subject == subject


# #48 Folded display names --------------------------------------------------


@EXAMPLES
@given(
    words=st.lists(st.from_regex(r"[A-Za-z]{1,8}", fullmatch=True), min_size=2, max_size=4),
    fold=st.sampled_from(["\r\n ", "\r\n\t", "\n ", "\r\n  "]),
    address=ADDRESSES,
)
def test_pr48_folded_quoted_display_names_keep_the_sender(words, fold, address):
    """Folding whitespace inside a quoted display name dropped valid senders."""
    sender = '"' + fold.join(words) + f'" <{address}>'

    assert _header(sender=sender).sender_address == address


# #50 Malformed AI content types --------------------------------------------


@EXAMPLES
@given(
    domain=DOMAINS,
    label=st.text(min_size=1, max_size=12).filter(
        lambda value: (
            value.lower()
            not in {"marketing", "transactional", "security", "newsletter", "cold_outreach"}
        )
    ),
    action=st.sampled_from(["unsub", "block"]),
    confidence=st.floats(min_value=0, max_value=1),
)
def test_pr50_unknown_content_type_never_yields_a_destructive_action(
    domain, label, action, confidence
):
    """An invalid model label could still produce unsubscribe or block."""
    from nothx.classifier.ai import AIClassifier
    from nothx.config import Config
    from nothx.models import Action

    response = json.dumps(
        [{"domain": domain, "type": label, "action": action, "confidence": confidence}]
    )
    results, _errors = AIClassifier(Config())._parse_response(response)

    assert results
    for classification in results.values():
        assert classification.action not in {Action.UNSUB, Action.BLOCK}


# #54 Confirmation pages ----------------------------------------------------


@EXAMPLES
@example(
    host="mailer-q7m4.example",
    path="/account/change_setting.rvt",
    query={"target": "newsletter", "action": "never"},
    label="Confirm",
)
@given(
    host=st.sampled_from(["mailer-q7m4.example", "news.example.com"]),
    path=st.sampled_from(["/account/change_setting.rvt", "/prefs"]),
    query=st.fixed_dictionaries(
        {
            "target": st.sampled_from(["newsletter", "offers"]),
            "action": st.sampled_from(["never", "weekly"]),
        },
        optional={"id": st.sampled_from(["1", "abc"])},
    ),
    label=st.sampled_from(["Confirm", "Yes", "Submit", "Save"]),
)
def test_pr54_query_parameters_never_authorize_a_generic_confirm(host, path, query, label):
    """A page without opt-out wording was submitted because of its URL parameters."""
    from nothx.confirmation import confirmation_request

    url = f"https://{host}{path}?" + "&".join(f"{key}={value}" for key, value in query.items())
    body = (
        "<html><body><p>Update your email settings.</p>"
        f'<form method="post" action="{path}"><input type="hidden" name="t" value="1">'
        f'<button type="submit">{label}</button></form></body></html>'
    )

    assert confirmation_request(body, url) is None


# #60 Protected subject words -----------------------------------------------

_PROTECTED_WORDS = st.sampled_from(
    ["password", "verify", "security", "login", "receipt", "invoice", "statement", "billing"]
)


@EXAMPLES
@given(
    word=_PROTECTED_WORDS,
    prefix=st.from_regex(r"[0-9]{1,3}", fullmatch=True),
    suffix=st.from_regex(r"[0-9]{0,3}", fullmatch=True),
    before=st.lists(NEUTRAL_WORDS, max_size=3),
    after=st.lists(NEUTRAL_WORDS, max_size=3),
)
def test_pr60_protected_words_match_only_whole_words(word, prefix, suffix, before, after):
    """'1Password' made every product announcement a protected security notice."""
    from nothx.classifier.heuristics import has_protected_subject

    brand = prefix + word.capitalize() + suffix
    subject = " ".join([*before, brand, *after])

    assert not has_protected_subject(subject)
    assert has_protected_subject(" ".join([*before, word, *after]))


@EXAMPLES
@given(brand=st.from_regex(r"[A-Z][a-z]{2,10}", fullmatch=True), tail=st.lists(NEUTRAL_WORDS))
def test_pr60_welcome_mail_is_not_protected(brand, tail):
    """One welcome email kept a sender's later sales mail out of cleanup."""
    from nothx.classifier.heuristics import has_protected_subject

    # A brand that is itself protected wording ("Receipt", "Invoice", "Verify") is
    # protected on its own; the property is about the welcome wording alone.
    assume(not has_protected_subject(brand))
    for opener in ("Welcome to", "Thanks for signing up for"):
        assert not has_protected_subject(" ".join([opener, brand, *tail]))


# #61 Selector-less DKIM correlation ----------------------------------------


@EXAMPLES
@given(domain=DOMAINS, signatures=st.integers(min_value=1, max_value=3), selector=_LABEL)
def test_pr61_selectorless_dkim_correlates_only_a_unique_signature(domain, signatures, selector):
    """Microsoft imports omit header.s; header.d must correlate only when unambiguous."""
    from nothx.authres import dkim_covers_unsubscribe, parse_authentication_results

    results = f"spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; dmarc=pass"
    covered = "from:list-unsubscribe:list-unsubscribe-post"
    raw = [
        f"v=1; a=rsa-sha256; d={domain}; s={selector}{index}; h={covered}; bh=x; b=y"
        for index in range(signatures)
    ]
    verdicts = parse_authentication_results([results], "outlook")

    assert dkim_covers_unsubscribe(raw, verdicts, domain) == (signatures == 1)


# #62 iCloud Junk folder -----------------------------------------------------


@EXAMPLES
@given(
    others=st.lists(
        st.sampled_from(["Archive", "Drafts", "Sent Messages", "Deleted Messages", "Notes"]),
        unique=True,
    )
)
def test_pr62_icloud_finds_its_plain_junk_folder(others):
    """iCloud lists Junk without SPECIAL-USE, so every iCloud block failed."""
    from nothx.config import AccountConfig
    from nothx.imap import IMAPConnection

    names = ["INBOX", "Junk", *others]
    client = MagicMock()
    client.capabilities = ("IMAP4REV1",)
    client.list.return_value = (
        "OK",
        [f'(\\HasNoChildren) "/" "{name}"'.encode() for name in names],
    )
    connection = IMAPConnection(
        AccountConfig(provider="icloud", email="me@icloud.com", password="test-only")
    )
    connection.conn = client

    discovery = connection.discover_mailboxes()

    assert discovery.junk is not None and discovery.junk.name == "Junk"


# #25 Welcome greeting -------------------------------------------------------


@EXAMPLES
@given(hour=st.integers(min_value=0, max_value=23), user=st.none() | _LABEL)
def test_pr25_greeting_has_one_space_after_the_emoji(hour, user):
    """The welcome greeting printed two spaces between emoji and text."""
    from nothx import cli

    class _Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 1, 1, hour, tzinfo=tz)

    env = {var: "" for var in ("USER", "USERNAME", "LOGNAME")}
    if user:
        env["USER"] = user
    with patch.object(cli, "datetime", _Clock), patch.dict(os.environ, env):
        greeting = cli._get_greeting()

    emoji, rest = greeting.split(" ", 1)
    assert emoji and not rest.startswith(" ")


# #27 STARTTLS handshake -----------------------------------------------------


@EXAMPLES
@given(recipient=ADDRESSES)
def test_pr27_starttls_greets_before_upgrading(recipient):
    """starttls() before ehlo() failed on strict SMTP servers."""
    from nothx.config import AccountConfig, Config
    from nothx.unsubscriber import _execute_mailto

    account = AccountConfig(provider="icloud", email="me@icloud.com", password="test-only")
    with patch("smtplib.SMTP") as smtp, patch("smtplib.SMTP_SSL"):
        smtp.return_value.__enter__.return_value = smtp.return_value
        _execute_mailto(f"mailto:{recipient}", account, Config())

    calls = [name for name, *_ in smtp.return_value.method_calls]
    assert "starttls" in calls
    assert "ehlo" in calls[: calls.index("starttls")]


# #16 Open-rate scoring (fix predates the repository history) ---------------


@EXAMPLES
@given(
    total=st.integers(min_value=10, max_value=40),
    first=st.integers(min_value=0, max_value=40),
    second=st.integers(min_value=0, max_value=40),
)
def test_pr16_more_engagement_never_raises_the_spam_score(total, first, second):
    """Open rates of 25-50% fell through a gap in the scoring ladder."""
    from nothx.models import SenderStats

    low, high = sorted((min(first, total), min(second, total)))
    scorer = _scorer()
    less = SenderStats(domain="example.com", total_emails=total, seen_emails=low)
    more = SenderStats(domain="example.com", total_emails=total, seen_emails=high)

    assert scorer.score(more) <= scorer.score(less)
