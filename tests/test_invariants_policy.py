"""Classification policy invariants (docs/invariants.md, INV-11..17)."""

import fnmatch
import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from nothx import db
from nothx.classifier.engine import ClassificationEngine
from nothx.classifier.heuristics import HeuristicScorer
from nothx.classifier.learner import PreferenceLearner
from nothx.classifier.utils import matches_pattern, matches_safety_pattern
from nothx.config import Config, SafetyConfig, ScoringConfig, ThresholdConfig
from nothx.models import Action, Classification, EmailType, SenderStats, UserAction
from nothx.unsubscriber import _is_protected_domain, _matches_domain_patterns

from .invariant_support import EXAMPLES, PROPERTY, isolated_state

__all__ = ["isolated_state"]

PROTECTED = "irs.gov"
CONFIRM = "billing.confirm.example.org"
PLAIN = "news.example.com"
GUARDED_TYPES = {EmailType.TRANSACTIONAL, EmailType.SECURITY}


def engine_config(review_engaged: bool = True) -> Config:
    config = Config(review_engaged_marketing=review_engaged)
    config.ai.enabled = False
    config.ai.provider = "none"
    config.safety.always_confirm_domains = ["*.confirm.example.org"]
    return config


def has_block_evidence(sender: SenderStats) -> bool:
    return bool(
        sender.authenticated_emails > 0
        or sender.provider_threat
        or sender.phishing_emails
        or sender.junk_emails
        or sender.junk_keyword_emails
    )


# INV-11 -----------------------------------------------------------------------


def test_inv11_heuristic_confidence_clears_the_threshold_it_crossed() -> None:
    sender = SenderStats(domain=PLAIN, sample_subjects=["Weekly news"])
    for unsub_threshold, keep_threshold, unsub_conf, keep_conf in itertools.product(
        range(26, 101, 7), range(0, 26, 5), (0.5, 0.8, 0.95, 0.99, 1.0), (0.5, 0.8, 0.97)
    ):
        scorer = HeuristicScorer(
            threshold_config=ThresholdConfig(
                unsub_confidence=unsub_conf,
                keep_confidence=keep_conf,
                unsub_score_threshold=unsub_threshold,
                keep_score_threshold=keep_threshold,
            )
        )
        for score in range(0, 101):
            with patch.object(scorer, "score", return_value=score):
                result = scorer.classify(sender)
            if score >= unsub_threshold:
                assert result is not None and result.action in (Action.UNSUB, Action.BLOCK)
                assert result.confidence >= unsub_conf
            elif score <= keep_threshold:
                assert result is not None and result.action is Action.KEEP
                assert result.confidence >= keep_conf
            else:
                assert result is None


SUBJECTS = st.lists(
    st.sampled_from(
        [
            "50% off everything",
            "Your receipt",
            "Quick question about your team",
            "Password reset",
            "FREE GIFT!!!",
            "Weekly digest",
            "",
        ]
    ),
    max_size=5,
)
SENDERS = st.lists(
    st.sampled_from(["marketing@shop.example", "security@bank.example", "a@b.example"]),
    max_size=3,
)


@PROPERTY
@given(
    total=st.integers(0, 500),
    seen=st.integers(0, 500),
    subjects=SUBJECTS,
    senders=SENDERS,
    flags=st.lists(st.booleans(), min_size=6, max_size=6),
    weights=st.tuples(st.floats(0.2, 1.5), st.floats(0.2, 1.5), st.integers(-10_000, 10_000)),
    scoring=st.lists(st.integers(-1000, 1000), min_size=8, max_size=8),
)
def test_inv11_heuristic_score_is_clamped(total, seen, subjects, senders, flags, weights, scoring):
    sender = SenderStats(
        domain=PLAIN,
        total_emails=total,
        seen_emails=min(seen, total),
        sample_subjects=subjects,
        sample_senders=senders,
        bulk_precedence=flags[0],
        auto_submitted=flags[1],
        has_feedback_id=flags[2],
        esp_name="sendgrid" if flags[3] else None,
        list_id="<l.example.com>" if flags[4] else None,
        return_path_mismatch=flags[5],
    )
    config = ScoringConfig(
        base_score=scoring[0],
        open_rate_never_opened=scoring[1],
        volume_high=scoring[2],
        subject_spam_pattern=scoring[3],
        subject_safe_pattern=scoring[4],
        domain_spam_pattern=scoring[5],
        bulk_signal_max=scoring[6],
        keyword_boost_max=abs(scoring[7]),
    )
    scorer = HeuristicScorer(scoring_config=config)
    adjustments = {
        "open_rate_weight": weights[0],
        "volume_weight": weights[1],
        "keyword_boost": weights[2],
    }
    with patch.object(scorer._learner, "get_preference_adjustments", return_value=adjustments):
        assert 0 <= scorer.score(sender) <= 100


# INV-12 / INV-13 -------------------------------------------------------------

POLICY_INPUTS = list(
    itertools.product(
        list(Action),
        list(EmailType),
        ("user_rule", "ai"),
        (0, 1),  # authenticated_emails
        (False, True),  # provider_threat
        (0, 1),  # phishing_emails
        (0, 1),  # junk_emails
        (0, 1),  # junk_keyword_emails
        (0, 1),  # can_unsubscribe_emails
        (False, True),  # has_unsubscribe
        (0, 1),  # seen of 4 -> open rate 0% / 25%
        (PLAIN, PROTECTED, CONFIRM),
        (False, True),  # review_engaged_marketing
    )
)


def _policy_case(values, engines) -> tuple[SenderStats, Classification, ClassificationEngine]:
    (
        action,
        email_type,
        source,
        authenticated,
        threat,
        phishing,
        junk,
        junk_keyword,
        can_unsub,
        has_unsub,
        seen,
        domain,
        review_engaged,
    ) = values
    sender = SenderStats(
        domain=domain,
        total_emails=4,
        seen_emails=seen,
        authenticated_emails=authenticated,
        provider_threat=threat,
        phishing_emails=phishing,
        junk_emails=junk,
        junk_keyword_emails=junk_keyword,
        can_unsubscribe_emails=can_unsub,
        has_unsubscribe=has_unsub,
    )
    classification = Classification(email_type, action, 0.9, "r", source)
    return sender, classification, engines[review_engaged]


def _engines() -> dict[bool, ClassificationEngine]:
    return {flag: ClassificationEngine(engine_config(flag)) for flag in (False, True)}


def test_inv12_inv13_action_policy_exhaustive(isolated_state: Path) -> None:
    """Exhaustive over every predicate the policy reads (see the doc for the reduction)."""
    del isolated_state
    engines = _engines()
    for values in POLICY_INPUTS:
        sender, given_class, engine = _policy_case(values, engines)
        result = engine._apply_action_policy(sender, given_class)
        protected = sender.domain in (PROTECTED, CONFIRM)
        # INV-13: never escalates; the only change of kind is UNSUB -> BLOCK.
        assert result.action in (given_class.action, Action.REVIEW) or (
            given_class.action is Action.UNSUB and result.action is Action.BLOCK
        ), values
        assert result.confidence == given_class.confidence
        if given_class.source == "user_rule" and given_class.action in (Action.KEEP, Action.BLOCK):
            assert result is given_class
        # INV-12: an executable UNSUB satisfies every safety precondition.
        if result.action is Action.UNSUB:
            assert not protected, values
            assert result.email_type not in GUARDED_TYPES, values
            assert sender.has_unsubscribe, values
            assert sender.authenticated_emails > 0 or sender.can_unsubscribe_emails > 0, values
            assert given_class.source == "user_rule" or not (
                sender.open_rate >= 25
                and (
                    result.email_type is EmailType.COLD_OUTREACH
                    or (
                        engine.config.review_engaged_marketing
                        and result.email_type in (EmailType.MARKETING, EmailType.NEWSLETTER)
                    )
                )
            ), values
        if result.action is Action.BLOCK and given_class.source != "user_rule":
            assert not protected, values
            assert result.email_type not in GUARDED_TYPES, values


def test_inv14_automatic_block_always_has_block_evidence(isolated_state: Path) -> None:
    del isolated_state
    engines = _engines()
    for values in POLICY_INPUTS:
        sender, given_class, engine = _policy_case(values, engines)
        result = engine._apply_action_policy(sender, given_class)
        if result.action is Action.BLOCK and given_class.source != "user_rule":
            assert has_block_evidence(sender), values
        again = engine._apply_action_policy(sender, result)
        assert again.action is result.action, values


def test_inv14_can_unsubscribe_without_a_method_goes_to_review(isolated_state: Path) -> None:
    del isolated_state
    engine = ClassificationEngine(engine_config())
    sender = SenderStats(
        domain=PLAIN,
        total_emails=4,
        authenticated_emails=0,
        can_unsubscribe_emails=1,
        has_unsubscribe=False,
    )
    for source in ("ai", "user_rule"):
        given_class = Classification(EmailType.MARKETING, Action.UNSUB, 0.9, "r", source)
        result = engine._apply_action_policy(sender, given_class)
        assert result.action is Action.REVIEW
        assert result.recommended_action is Action.UNSUB

    authenticated = SenderStats(domain=PLAIN, total_emails=4, seen_emails=1, authenticated_emails=1)
    rule = Classification(EmailType.MARKETING, Action.UNSUB, 0.9, "r", "user_rule")
    blocked = engine._apply_action_policy(authenticated, rule)
    assert blocked.action is Action.BLOCK and blocked.source == "method_policy"
    assert engine._apply_action_policy(authenticated, blocked) == blocked


# INV-15 -----------------------------------------------------------------------

STATS = st.builds(
    SenderStats,
    domain=st.sampled_from([PLAIN, PROTECTED, CONFIRM, "shop.example.net"]),
    total_emails=st.integers(1, 60),
    seen_emails=st.integers(0, 1),
    sample_subjects=SUBJECTS,
    sample_senders=SENDERS,
    has_unsubscribe=st.booleans(),
    list_id=st.none() | st.just("<l.example.com>"),
    bulk_precedence=st.booleans(),
    has_feedback_id=st.booleans(),
    authenticated_emails=st.integers(0, 2),
    authentication_failed_emails=st.integers(0, 1),
    junk_emails=st.integers(0, 1),
    junk_keyword_emails=st.integers(0, 1),
    clean_inbox_emails=st.integers(0, 1),
    phishing_emails=st.integers(0, 1),
    provider_threat=st.booleans(),
    can_unsubscribe_emails=st.integers(0, 1),
    protected_subject_emails=st.integers(0, 1),
    dkim_pass=st.none() | st.booleans(),
)


@settings(parent=PROPERTY, max_examples=max(EXAMPLES // 2, 20))
@given(st.lists(STATS, min_size=1, max_size=4, unique_by=lambda s: s.domain))
def test_inv12_inv15_single_and_batch_classification_agree_and_stay_safe(
    isolated_state: Path, senders: list[SenderStats]
) -> None:
    del isolated_state
    for sender in senders:
        sender.seen_emails = min(sender.seen_emails, sender.total_emails)
    engine = ClassificationEngine(engine_config())
    batch = engine.classify_batch(senders, persist=False)
    for sender in senders:
        single = engine.classify(sender, persist=False)
        grouped = batch[sender.classification_key]
        assert (single.action, single.source) == (grouped.action, grouped.source), sender
        if single.action is Action.UNSUB:
            assert sender.domain not in (PROTECTED, CONFIRM)
            assert sender.has_unsubscribe
            assert not sender.authentication_failed_emails


# INV-16 -----------------------------------------------------------------------

USER_ACTION = st.builds(
    UserAction,
    domain=st.sampled_from(["deals.shop.com", "news-letters.example.io", "bank.example.org"]),
    action=st.sampled_from([Action.KEEP, Action.UNSUB, Action.BLOCK]),
    timestamp=st.integers(-4000, 4000).map(
        lambda days: datetime(2026, 7, 1, tzinfo=UTC) + timedelta(days=days)
    ),
    open_rate=st.none() | st.floats(0, 100),
    email_count=st.none() | st.integers(0, 500),
)


@settings(parent=PROPERTY, max_examples=max(EXAMPLES // 10, 10))
@given(st.lists(USER_ACTION, min_size=1, max_size=25))
def test_inv16_learned_preferences_stay_in_range(
    isolated_state: Path, actions: list[UserAction]
) -> None:
    del isolated_state
    with db.get_db() as conn:
        conn.execute("DELETE FROM user_preferences")
    learner = PreferenceLearner()
    for action in actions:
        learner.update_from_action(action)
        for pref in db.get_all_preferences():
            assert 0.0 < pref.confidence < 1.0
            if pref.feature.startswith("keyword:"):
                assert 0.0 <= pref.value <= 1.0, pref
            else:
                assert 0.2 <= pref.value <= 1.5, pref
    adjustments = learner.get_preference_adjustments(SenderStats(domain="deals.shop.com"))
    assert -30 <= adjustments["keyword_boost"] <= 30


# INV-17 -----------------------------------------------------------------------


def test_inv17_one_pattern_language_for_rules_and_safety_lists(isolated_state: Path) -> None:
    del isolated_state
    domain, pattern = "securebrand.example", "*.securebrand.example"
    config = engine_config()
    config.safety.never_unsub_domains = [pattern]
    engine = ClassificationEngine(config)
    assert engine._is_protected(domain) == matches_pattern(domain, pattern)
    config.safety.never_unsub_domains = []
    config.safety.always_confirm_domains = [pattern]
    assert ClassificationEngine(config)._always_confirm(domain)
    assert _matches_domain_patterns(domain, [pattern])
    assert _is_protected_domain(domain, SafetyConfig(never_unsub_domains=[pattern]))


SAFETY_PATTERN = st.text(st.sampled_from(list("abc.*?[]!-")), max_size=8)
SAFETY_DOMAIN = st.text(st.sampled_from(list("abc.-")), min_size=1, max_size=10)


@PROPERTY
@given(SAFETY_DOMAIN, SAFETY_PATTERN)
def test_inv17_safety_lists_only_widen_protection(domain: str, pattern: str) -> None:
    if matches_pattern(domain, pattern) or fnmatch.fnmatch(domain, pattern):
        assert matches_safety_pattern(domain, pattern)
    else:
        assert not matches_safety_pattern(domain, pattern)


@pytest.mark.parametrize(
    ("evidence", "auth", "expected"),
    [
        ({"junk_keyword_emails": 1}, {"authenticated_emails": 4, "dmarc_pass": True}, "review"),
        ({"phishing_emails": 1}, {"authenticated_emails": 4}, "review"),
        ({"provider_threat": True}, {}, "review"),  # unknown authentication is not a failure
        ({"junk_keyword_emails": 1}, {"authenticated_emails": 0, "dmarc_pass": False}, "block"),
        ({"phishing_emails": 1}, {"authenticated_emails": 0, "spf_pass": False}, "block"),
        ({"junk_emails": 1}, {"authentication_failed_emails": 4}, "block"),
        # Some deliveries authenticated: mixed failures are not spoof evidence.
        (
            {"junk_keyword_emails": 1},
            {"authenticated_emails": 2, "authentication_failed_emails": 2, "dkim_pass": False},
            "review",
        ),
    ],
)
def test_provider_junk_from_a_protected_sender_needs_failed_auth_to_block(
    isolated_state: Path, evidence: dict, auth: dict, expected: str
) -> None:
    del isolated_state
    config = engine_config()
    config.safety.never_unsub_domains = ["*bank*", "*.securebrand.example"]
    engine = ClassificationEngine(config)
    for domain in ("alerts.mybank.example", "securebrand.example", "news.example.com"):
        sender = SenderStats(domain=domain, total_emails=4, **evidence, **auth)
        single = engine.classify(sender, persist=False)
        batch = engine.classify_batch([sender])[sender.classification_key]
        want = Action.BLOCK if domain == "news.example.com" else Action(expected)
        assert single.action is want, (domain, single)
        assert batch.action is want, (domain, batch)
        if want is Action.REVIEW:
            assert single.recommended_action is Action.BLOCK
