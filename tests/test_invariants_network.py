"""Trust-boundary invariants for authentication, fetching and unsubscribing.

docs/invariants.md, INV-18..26. Every network and SMTP seam is replaced by an
in-memory recorder; nothing here can reach a real host.
"""

import ipaddress
import urllib.error
from datetime import timedelta
from email.message import Message
from unittest.mock import patch

from hypothesis import event, example, given
from hypothesis import strategies as st

from nothx import authres, safefetch, unsubscriber
from nothx.config import AccountConfig, Config
from nothx.confirmation import confirmation_request
from nothx.footer import FooterLimits, InlineTextPart, extract_footer_candidates
from nothx.models import (
    AuthenticationEvidence,
    AuthResult,
    EmailHeader,
    FooterUnsubscribeCandidate,
    UnsubMethod,
    UnsubResult,
)

from .invariant_support import FIXED_DATE, PROPERTY

# INV-18 -----------------------------------------------------------------------

AR_TOKENS = st.sampled_from(
    [
        "mx.google.com",
        "evil.example",
        "spf=pass",
        "dkim=pass",
        "dkim=fail",
        "dmarc=pass",
        "arc=none",
        "header.d=example.com",
        "header.i=@example.com",
        "header.s=s1",
        "smtp.mailfrom=example.com",
        ";",
        " ",
        "(",
        ")",
        "=",
        "\r\n ",
        "\x00",
    ]
)
AR_HEADER = st.lists(AR_TOKENS, max_size=12).map("".join) | st.text(max_size=40)
PROVIDERS = st.sampled_from(["gmail", "outlook", "yahoo", "icloud", "custom", ""])


@PROPERTY
@given(st.lists(AR_HEADER, max_size=4), st.lists(AR_HEADER, max_size=3), PROVIDERS)
def test_inv18_authentication_results_trust_boundary(headers, tail, provider) -> None:
    verdicts = authres.parse_authentication_results(headers, provider)
    if provider not in authres.PROVIDER_AUTHSERV_IDS:
        assert verdicts == authres.AuthVerdicts()
    if not verdicts.evidence.trusted:
        assert (verdicts.dkim, verdicts.spf, verdicts.dmarc) == (None, None, None)
    # Only the first header from the provider's own authserv-id counts.
    patterns = authres.PROVIDER_AUTHSERV_IDS.get(provider, ())
    parsed = authres._parse_headers(headers)
    if any(authres._authserv_matches(authserv, patterns) for authserv, _ in parsed):
        assert authres.parse_authentication_results([*headers, *tail], provider) == verdicts


# INV-19 / INV-20 ---------------------------------------------------------------

LABEL = st.text("abcxyz019-", min_size=1, max_size=6)
DOMAIN = st.lists(LABEL, min_size=1, max_size=4).map(".".join) | st.text(max_size=20)


@PROPERTY
@given(DOMAIN, DOMAIN)
@example("evilexample.com", "example.com")
@example("example.com.evil.org", "example.com")
def test_inv19_dkim_alignment_is_same_domain_or_subdomain(signing: str, sender: str) -> None:
    if authres._dkim_domain_aligned(signing, sender):
        s = authres._normalize_domain(signing)
        f = authres._normalize_domain(sender)
        assert s is not None and f is not None
        assert s == f or s.endswith("." + f)


@PROPERTY
@given(DOMAIN | st.text(max_size=30))
def test_inv20_authres_domain_normalization_is_idempotent(value: str) -> None:
    once = authres._normalize_domain(value)
    if once is not None:
        assert authres._normalize_domain(once) == once
        assert once == once.casefold() and once.isascii()


# INV-21 -----------------------------------------------------------------------

# Independent copy of the IANA special-purpose registries (IPv4 and IPv6) plus
# multicast, kept here so the test does not trust the stdlib table it checks.
SPECIAL_PURPOSE = [
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]


@PROPERTY
@given(
    st.ip_addresses(v=4)
    | st.ip_addresses(v=6)
    | st.ip_addresses(v=4).map(lambda ip: ipaddress.IPv6Address(f"::ffff:{ip}"))
)
def test_inv21_allowed_addresses_are_global_unicast(ip) -> None:
    allowed = not safefetch._forbidden_ip(str(ip))
    if not allowed:
        return
    judged = ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip
    assert judged.is_global and not judged.is_multicast
    # 192.0.0.9 and 192.0.0.10 are the registry's globally reachable exceptions.
    if str(judged) in ("192.0.0.9", "192.0.0.10"):
        return
    assert not any(judged in net for net in SPECIAL_PURPOSE if net.version == judged.version)


# INV-22 -----------------------------------------------------------------------

HOSTS = {
    "a.example": ["93.184.216.34"],
    "b.example": ["2606:2800:220:1::1"],
    "c.example": ["93.184.216.35", "10.0.0.1"],
    "d.example": ["127.0.0.1"],
    "e.example": ["169.254.169.254"],
}
HOP = st.sampled_from(
    [
        "https://a.example/u",
        "https://b.example/u",
        "https://c.example/u",
        "https://d.example/u",
        "https://e.example/u",
        "http://a.example/u",
        "https://93.184.216.34/u",
        "https://[::1]/u",
        "https://user:pw@a.example/u",
        "ftp://a.example/u",
        "/relative",
        "//d.example/x",
    ]
)


class _Redirect(urllib.error.HTTPError):
    pass


@PROPERTY
@given(st.lists(HOP, min_size=1, max_size=8), st.integers(0, 4), st.sampled_from(["GET", "POST"]))
def test_inv22_every_connection_is_to_a_validated_address(chain, max_redirects, method) -> None:
    opened: list[tuple[str, tuple[str, ...], str]] = []

    def resolve(host: str) -> list[str]:
        return list(HOSTS.get(host, ["93.184.216.34"]))

    def open_request(request, timeout):
        addresses = request._nothx_validated_addresses
        opened.append((request.full_url, addresses, request.get_method()))
        index = len(opened)
        if index < len(chain):
            headers = Message()
            headers["Location"] = chain[index]
            raise _Redirect(request.full_url, 302, "Found", headers, None)

        class Response:
            headers = Message()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                return b"ok"

            def getcode(self):
                return 200

        return Response()

    with (
        patch.object(safefetch, "_resolve", side_effect=resolve),
        patch.object(safefetch, "_open_request", side_effect=open_request),
    ):
        try:
            safefetch.safe_fetch(
                chain[0],
                method=method,
                data=b"x" if method == "POST" else None,
                max_redirects=max_redirects,
            )
        except (safefetch.SSRFBlockedError, ValueError):
            pass

    assert len(opened) <= max_redirects + 1
    for url, addresses, _method in opened:
        assert url.lower().startswith("https://")
        assert addresses and not any(safefetch._forbidden_ip(a) for a in addresses)
        host = safefetch.urllib.parse.urlsplit(url).hostname
        expected = [host] if host and _is_ip(host) else resolve(host)
        assert set(addresses) == set(expected)
    for _url, _addresses, used_method in opened[1:]:
        assert used_method == "GET"  # 302 never replays a POST body


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# INV-23 / INV-24 ---------------------------------------------------------------

TRUSTED_PASS = AuthenticationEvidence(
    spf=AuthResult.PASS, dkim=AuthResult.PASS, dmarc=AuthResult.PASS, trusted=True
)
UNSUB_FIELDS = st.sampled_from(
    [
        "<https://example.com/one>",
        "<mailto:leave@example.com>, <https://example.com/one>",
        "<https://example.com/one>, <https://example.com/two>",
        "<http://example.com/plain>",
        "<mailto:leave@example.com>",
        "",
    ]
)
FOOTERS = st.lists(
    st.sampled_from(
        [
            "https://example.com/one",
            "https://example.com/footer",
            "mailto:footer@example.com",
        ]
    ),
    max_size=2,
)


@st.composite
def unsub_header(draw) -> EmailHeader:
    unsubscribe = draw(UNSUB_FIELDS)
    header = EmailHeader(
        sender=draw(
            st.sampled_from(
                ["news@example.com", "news@example.com", "alerts@mybank.example", "x@irs.gov"]
            )
        ),
        subject="Weekly",
        date=FIXED_DATE + timedelta(minutes=draw(st.integers(0, 100))),
        message_id="",
        list_unsubscribe=unsubscribe or None,
        list_unsubscribe_post=draw(st.sampled_from([None, "List-Unsubscribe=One-Click"])),
        list_unsubscribe_count=draw(st.integers(0, 2)) if unsubscribe else 0,
        list_unsubscribe_post_count=draw(st.integers(0, 1)),
        keywords=draw(
            st.sampled_from([(), (), (), ("$CanUnsubscribe",), ("$Junk",), ("$Phishing",)])
        ),
        dkim_pass=draw(st.sampled_from([None, True, True, True, False])),
        dmarc_pass=draw(st.sampled_from([None, True, True, True, False])),
        authentication=draw(st.sampled_from([AuthenticationEvidence(), TRUSTED_PASS])),
        dkim_covers_unsubscribe=draw(st.booleans()),
        footer_unsubscribe_candidates=tuple(
            FooterUnsubscribeCandidate(uri, "footer_html") for uri in draw(FOOTERS)
        ),
        footer_requires_user=draw(st.booleans()),
        mailbox_role=draw(st.sampled_from(["inbox", "inbox", "inbox", "junk"])),
    )
    if draw(st.booleans()):
        # Half the messages carry no refusal evidence, so the contact path is exercised.
        header.sender = "news@example.com"
        header.keywords = tuple(k for k in header.keywords if k == "$CanUnsubscribe")
        header.dkim_pass = header.dmarc_pass = True
        header.mailbox_role = "inbox"
    return header


@PROPERTY
@given(
    st.lists(unsub_header(), min_size=1, max_size=3),
    st.booleans(),
    st.sampled_from([False, False, False, True]),
    st.lists(st.booleans(), min_size=6, max_size=6),
)
def test_inv23_inv24_unsubscribe_contact_discipline(headers, automatic, revoked, outcomes):
    calls: list[tuple[UnsubMethod, str]] = []

    def executor(method):
        def run(target, *args, **kwargs):
            calls.append((method, target))
            success = outcomes[len(calls) % len(outcomes)]
            return UnsubResult(success=success, method=method)

        return run

    config = Config()
    config.safety.never_unsub_domains = ["*bank*", "*.gov"]
    if revoked:
        config.unsubscribe_consent_version = -1
    with (
        patch.object(
            unsubscriber, "_execute_one_click", side_effect=executor(UnsubMethod.ONE_CLICK)
        ),
        patch.object(unsubscriber, "_execute_get", side_effect=executor(UnsubMethod.GET)),
        patch.object(unsubscriber, "_execute_mailto", side_effect=executor(UnsubMethod.MAILTO)),
    ):
        result = unsubscriber.unsubscribe_subscription(
            headers, config, AccountConfig("gmail", "me@example.com"), automatic=automatic
        )

    ordered = sorted(headers, key=unsubscriber._message_date_key, reverse=True)
    plans = ordered[: unsubscriber.MAX_MESSAGE_PLANS]
    forbidden = (
        revoked
        or any(unsubscriber.contact_suppression_reason(h) for h in headers)
        or (
            automatic
            and any(
                unsubscriber._header_matches_patterns(h, config.safety.never_unsub_domains)
                for h in headers
            )
        )
    )
    event("refused" if forbidden else f"contacted {min(len(calls), 2)}+ endpoints")
    if forbidden:
        assert calls == []  # INV-23
        assert result.success is False
        return
    strict = {unsubscriber._strict_one_click_target(h) for h in plans} - {None}
    declared = {t for h in plans for t in unsubscriber.declared_one_click_targets(h)}
    assert len(calls) <= unsubscriber.MAX_TARGET_ATTEMPTS
    assert len({target for _, target in calls}) == len(calls)
    for index, (method, target) in enumerate(calls):
        if method is UnsubMethod.ONE_CLICK:
            assert target in strict
        else:
            assert target not in declared
            assert target.lower().startswith(("https://", "mailto:"))
        if outcomes[(index + 1) % len(outcomes)]:
            assert index == len(calls) - 1  # nothing after an accepted request


# INV-25 -----------------------------------------------------------------------

FORM_ACTIONS = st.sampled_from(
    [
        "",
        "/u",
        "https://shop.example/u",
        "https://shop.example:8443/u",
        "http://shop.example/u",
        "//evil.example/u",
        "https://evil.example/u",
        "https://user@shop.example/u",
        "javascript:alert(1)",
    ]
)


@PROPERTY
@given(
    FORM_ACTIONS,
    st.sampled_from(["get", "post", "put", ""]),
    st.sampled_from(["Unsubscribe", "Confirm", "Yes, unsubscribe", "Cancel"]),
    st.sampled_from(["https://shop.example/page", "https://shop.example:443/page"]),
    st.text(max_size=30),
)
def test_inv25_confirmation_requests_stay_on_the_page_origin(action, method, label, page, noise):
    body = (
        f"<html><body><p>Unsubscribe from this list {noise}</p>"
        f'<form action="{action}" method="{method}">'
        f'<input type="hidden" name="t" value="1">'
        f'<button type="submit" name="go" value="1">{label}</button>'
        f"</form></body></html>"
    )
    request = confirmation_request(body, page)
    if request is None:
        return
    target, verb, _ = request
    dest = safefetch.urllib.parse.urlsplit(target)
    source = safefetch.urllib.parse.urlsplit(page)
    assert dest.scheme == "https" and verb in ("GET", "POST")
    assert (dest.hostname, dest.port) == (source.hostname, source.port)
    assert dest.username is None and dest.password is None


@PROPERTY
@given(st.text(max_size=200), st.sampled_from(["https://shop.example/p", "notaurl"]))
def test_inv25_confirmation_parser_is_total(body: str, page: str) -> None:
    confirmation_request(body, page)


def test_inv25_malformed_form_action_is_left_alone() -> None:
    body = (
        "<p>Unsubscribe from this list</p>"
        '<form action="https://[shop.example/u" method="post">'
        '<button type="submit">Unsubscribe</button></form>'
    )
    assert confirmation_request(body, "https://shop.example/page") is None


def test_inv25_malformed_form_action_does_not_hide_a_valid_form() -> None:
    body = (
        "<p>Unsubscribe from this list</p>"
        '<form action="https://[shop.example/u" method="post">'
        '<button type="submit">Unsubscribe</button></form>'
        '<form action="/confirm" method="post">'
        '<input type="hidden" name="t" value="1">'
        '<button type="submit">Unsubscribe</button></form>'
    )
    request = confirmation_request(body, "https://shop.example/page")
    assert request is not None
    assert request[:2] == ("https://shop.example/confirm", "POST")


# INV-26 -----------------------------------------------------------------------

FOOTER_PIECES = st.sampled_from(
    [
        "Unsubscribe here: https://example.com/unsub?id=1 ",
        "opt out https://example.com/opt-out. ",
        "unsubscribe mailto:leave@example.com?subject=stop ",
        "unsubscribe http://example.com/plain ",
        "unsubscribe https://user:pw@example.com/u ",
        "manage preferences https://example.com/prefs ",
        '<a href="https://example.com/u2">Unsubscribe</a>',
        '<a href="mailto:a@example.com,b@example.com">unsubscribe</a>',
        "<form action=/x><input></form>",
        "\n",
    ]
)


@PROPERTY
@given(
    st.lists(FOOTER_PIECES, max_size=12).map("".join),
    st.sampled_from(["text/plain", "text/html"]),
    st.integers(1, 6),
)
def test_inv26_footer_candidates_are_bounded_safe_and_unique(text, content_type, cap) -> None:
    part = InlineTextPart(section="1", content_type=content_type, content=text)
    extraction = extract_footer_candidates([part], limits=FooterLimits(max_candidates=cap))
    uris = [candidate.uri for candidate in extraction.candidates]
    assert len(uris) <= cap
    assert len(set(uris)) == len(uris)
    for uri in uris:
        assert uri.lower().startswith(("https://", "mailto:"))
        if uri.lower().startswith("https://"):
            assert "@" not in safefetch.urllib.parse.urlsplit(uri).netloc


def test_inv26_one_malformed_footer_link_does_not_discard_the_others() -> None:
    text = (
        "Unsubscribe: https://example.com/unsubscribe?id=1\n"
        "Unsubscribe (mirror): https://[example.com/unsubscribe\n"
    )
    part = InlineTextPart(section="1", content_type="text/plain", content=text)
    extraction = extract_footer_candidates([part])
    assert [c.uri for c in extraction.candidates] == ["https://example.com/unsubscribe?id=1"]
