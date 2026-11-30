"""High-recall spam policy and raw-header regression coverage."""

from __future__ import annotations

import email
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from nothx import db
from nothx.authres import dkim_covers_unsubscribe, parse_authentication_results
from nothx.classifier.engine import ClassificationEngine
from nothx.config import AccountConfig, Config
from nothx.imap import IMAPConnection
from nothx.models import (
    Action,
    AuthResult,
    Classification,
    EmailHeader,
    EmailType,
    SenderStats,
)
from nothx.provider_signals import parse_provider_signals
from nothx.scanner import _stats_for_emails
from nothx.unsubscriber import _strict_one_click_target

FIXTURES = Path(__file__).parent / "fixtures" / "headers"


def _parsed_fixture(name: str, provider: str = "gmail") -> EmailHeader:
    raw = (FIXTURES / name).read_bytes()
    message = email.message_from_bytes(raw)
    connection = IMAPConnection(
        AccountConfig(provider=provider, email="owner@example.com", password="test")
    )
    parsed = connection._parse_header(message, is_seen=False)
    assert parsed is not None
    parsed.account_key = "owner@example.com"
    parsed.uidvalidity = 10
    parsed.uid = 1
    return parsed


@pytest.fixture
def policy_engine(tmp_path: Path):
    with patch("nothx.db.get_db_path", return_value=tmp_path / "policy.db"):
        db.init_db()
        config = Config()
        config.ai.enabled = False
        yield ClassificationEngine(config)


def test_authenticated_raw_subscription_has_strict_one_click_evidence():
    header = _parsed_fixture("authenticated_subscription.eml")

    assert header.normalized_list_id == "daily.news.example"
    assert header.authentication.dkim is AuthResult.PASS
    assert header.authentication.dmarc is AuthResult.PASS
    assert header.dkim_covers_unsubscribe is True
    assert _strict_one_click_target(header) is not None


def test_forwarded_broken_authentication_is_not_a_strong_failure():
    header = _parsed_fixture("forwarded_broken.eml")

    assert header.authentication.arc is AuthResult.PASS
    assert header.dkim_pass is False
    assert header.strongly_failed_authentication is False


def test_forwarded_broken_authentication_is_reviewed_before_ai(policy_engine):
    header = _parsed_fixture("forwarded_broken.eml")
    stats = _stats_for_emails(header.domain, [header])
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock()

    result = policy_engine.classify(stats)

    assert result.action is Action.REVIEW
    assert result.source == "auth_policy"
    policy_engine.ai.classify_single.assert_not_called()


def test_outlook_threat_header_blocks_even_a_protected_looking_sender(policy_engine):
    header = _parsed_fixture("phishing_outlook.eml", provider="outlook")
    stats = _stats_for_emails(header.domain, [header])

    result = policy_engine.classify(stats)

    assert header.provider_threat == "PHSH"
    assert result.action is Action.BLOCK
    assert result.source == "provider_policy"


def test_transactional_bulk_signal_never_implies_automatic_unsubscribe(policy_engine):
    header = _parsed_fixture("transactional_bulk.eml")
    stats = _stats_for_emails(header.domain, [header])
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock()

    result = policy_engine.classify(stats)

    assert stats.bulk_precedence is True
    assert stats.authenticated_emails == 1
    assert result.action is Action.KEEP
    assert result.source == "transactional_policy"
    policy_engine.ai.classify_single.assert_not_called()


def test_transactional_bulk_headers_never_reach_batch_ai(policy_engine):
    header = _parsed_fixture("transactional_bulk.eml")
    stats = _stats_for_emails(header.domain, [header])
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_batch = Mock(return_value={})

    results = policy_engine.classify_batch([stats], persist=False)

    assert results[stats.classification_key].action is Action.KEEP
    policy_engine.ai.classify_batch.assert_not_called()


def test_unauthenticated_transactional_sender_requires_review(policy_engine):
    sender = SenderStats(
        domain="paypal-lookalike.example",
        total_emails=1,
        sample_subjects=["Security alert: verify your login"],
        sample_senders=["security@paypal-lookalike.example"],
        authenticated_emails=0,
    )

    result = policy_engine.classify(sender)

    assert result.email_type is EmailType.SECURITY
    assert result.action is Action.REVIEW
    assert result.source == "transactional_policy"


def test_authenticated_cold_outreach_without_a_method_is_locally_blocked(policy_engine):
    header = _parsed_fixture("cold_outreach.eml")
    stats = _stats_for_emails(header.domain, [header])

    result = policy_engine.classify(stats)

    assert result.action is Action.BLOCK
    assert result.email_type is EmailType.COLD_OUTREACH


def test_cold_outreach_is_resolved_before_ai(policy_engine):
    header = _parsed_fixture("cold_outreach.eml")
    stats = _stats_for_emails(header.domain, [header])
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock()

    result = policy_engine.classify(stats)

    assert result.action is Action.BLOCK
    policy_engine.ai.classify_single.assert_not_called()


def test_lone_meeting_word_is_not_cold_outreach(policy_engine):
    sender = SenderStats(
        domain="colleague.example",
        total_emails=1,
        seen_emails=0,
        sample_subjects=["Meeting tomorrow"],
        authenticated_emails=1,
    )

    result = policy_engine.classify(sender)

    assert result.action is not Action.BLOCK
    assert result.email_type is not EmailType.COLD_OUTREACH


def test_protected_domain_is_review_not_a_terminal_keep(policy_engine):
    header = _parsed_fixture("protected_bank_marketing.eml")
    stats = _stats_for_emails(header.domain, [header])
    recommendation = Classification(
        email_type=EmailType.MARKETING,
        action=Action.UNSUB,
        confidence=0.95,
        reasoning="unwanted marketing",
        source="ai",
    )

    result = policy_engine._apply_action_policy(stats, recommendation)

    assert result.action is Action.REVIEW
    assert result.source == "safety_policy"


def test_malformed_duplicate_unsubscribe_headers_cannot_be_one_click():
    header = _parsed_fixture("malformed_unsubscribe.eml")

    assert header.normalized_list_id is None
    assert header.subscription_identity.kind == "from"
    assert header.list_unsubscribe_count == 2
    assert header.list_unsubscribe_post_count == 2
    assert _strict_one_click_target(header) is None


def test_account_and_list_id_are_both_part_of_identity():
    base = EmailHeader(
        sender="news@example.com",
        subject="News",
        date=datetime.now(UTC),
        message_id="one",
        account_key="first@example.net",
        list_id="List <one.example.com>",
    )
    other_list = EmailHeader(**{**base.__dict__, "list_id": "List <two.example.com>"})
    other_account = EmailHeader(**{**base.__dict__, "account_key": "second@example.net"})

    assert (
        len(
            {
                base.subscription_identity.key,
                other_list.subscription_identity.key,
                other_account.subscription_identity.key,
            }
        )
        == 3
    )


def test_gmail_and_standard_flags_are_consumed_with_conflict_visible():
    header = _parsed_fixture("authenticated_subscription.eml")
    header.keywords = ("$Junk", "$NotJunk", "$canunsubscribe")
    header.gmail_labels = (r"\Spam",)

    assert header.server_junk is True
    assert header.server_not_junk is True
    assert header.server_can_unsubscribe is True


def test_conflicting_junk_flags_defer_to_content(policy_engine):
    sender = SenderStats(
        domain="mixed.example",
        total_emails=1,
        junk_keyword_emails=1,
        not_junk_emails=1,
    )

    result = policy_engine.classify(sender)

    assert result.action is not Action.BLOCK
    assert result.source != "provider_policy"


def test_complete_auth_results_preserve_aligned_instances():
    verdicts = parse_authentication_results(
        [
            "mx.google.com; "
            "dkim=pass header.d=a.example header.s=one; "
            "dkim=pass header.d=b.example header.s=two; "
            "spf=softfail smtp.mailfrom=bounce@a.example; "
            "dmarc=temperror header.from=a.example"
        ],
        "gmail",
    )

    assert [item.result for item in verdicts.evidence.results] == [
        AuthResult.PASS,
        AuthResult.PASS,
        AuthResult.SOFTFAIL,
        AuthResult.TEMPERROR,
    ]
    assert verdicts.evidence.results[0].domain == "a.example"
    assert verdicts.evidence.results[0].selector == "one"
    # Do not cross-pair a passing domain from one result with another selector.
    signature = "v=1; d=a.example; s=two; h=from:list-unsubscribe:list-unsubscribe-post; bh=x; b=x"
    assert dkim_covers_unsubscribe([signature], verdicts) is False


def test_microsoft_scl_is_trusted_only_for_outlook():
    message = email.message_from_string("X-Forefront-Antispam-Report: CAT:NONE;SCL:6;BCL:7;\n\n")

    assert parse_provider_signals(message, "outlook").threat == "SCL:6"
    assert parse_provider_signals(message, "gmail").threat is None

    standalone = email.message_from_string("X-MS-Exchange-Organization-SCL: 9\n\n")
    assert parse_provider_signals(standalone, "outlook").threat == "SCL:9"


def test_unrelated_personal_headers_never_reach_ai(policy_engine):
    sender = SenderStats(
        domain="friend.example",
        total_emails=2,
        seen_emails=2,
        sample_subjects=["Dinner next week?"],
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_batch = Mock(return_value={})

    policy_engine.classify_batch([sender], persist=False)

    policy_engine.ai.classify_batch.assert_not_called()


@pytest.mark.parametrize(
    "subject",
    [
        "Quick question about tomorrow",
        "Following up on the design",
        "Demo notes",
        "Job offer details",
        "Newsletter draft review",
        "Garage sale planning",
    ],
)
def test_subject_only_personal_headers_need_bulk_evidence_for_ai(policy_engine, subject):
    sender = SenderStats(
        domain="colleague.example",
        total_emails=1,
        seen_emails=1,
        sample_subjects=[subject],
        authenticated_emails=1,
    )

    assert policy_engine._is_ai_candidate(sender) is False

    sender.bulk_precedence = True
    assert policy_engine._is_ai_candidate(sender) is True


def test_non_persistent_ai_candidate_makes_no_provider_call(policy_engine):
    sender = SenderStats(
        domain="updates.example",
        total_emails=1,
        seen_emails=1,
        sample_subjects=["Weekly highlights"],
        has_unsubscribe=True,
        authenticated_emails=1,
    )
    policy_engine.config.ai.enabled = True
    assert policy_engine.ai._provider_initialized is False

    with patch("nothx.classifier.ai.get_provider") as provider_factory:
        results = policy_engine.classify_batch([sender], persist=False)
        direct_results = policy_engine.ai.classify_batch([sender], persist=False)

    assert results[sender.classification_key].source in ("heuristics", "uncertain")
    assert direct_results == {}
    provider_factory.assert_not_called()
    assert policy_engine.ai._provider_initialized is False


def test_non_persistent_single_candidate_makes_no_provider_call(policy_engine):
    sender = SenderStats(
        domain="updates.example",
        total_emails=1,
        sample_subjects=["Weekly highlights"],
        has_unsubscribe=True,
        authenticated_emails=1,
    )
    policy_engine.config.ai.enabled = True
    assert policy_engine.ai._provider_initialized is False

    with patch("nothx.classifier.ai.get_provider") as provider_factory:
        result = policy_engine.classify(sender, persist=False)
        direct_result = policy_engine.ai.classify_single(sender, persist=False)

    assert result.source in ("heuristics", "uncertain")
    assert direct_result is None
    provider_factory.assert_not_called()
    assert policy_engine.ai._provider_initialized is False


def test_authenticated_messages_outweigh_one_authentication_failure(policy_engine):
    sender = SenderStats(
        domain="mixed-auth.example",
        total_emails=4,
        seen_emails=2,
        sample_subjects=["A normal update"],
        authenticated_emails=3,
        authentication_failed_emails=1,
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock()

    result = policy_engine.classify(sender)

    assert result.action is Action.REVIEW
    assert result.source == "auth_policy"
    policy_engine.ai.classify_single.assert_not_called()


def test_dominant_authentication_failures_cannot_condemn_authenticated_mail(policy_engine):
    sender = SenderStats(
        domain="spoofed.example",
        total_emails=3,
        authenticated_emails=1,
        authentication_failed_emails=2,
    )

    result = policy_engine.classify(sender)

    assert result.action is Action.REVIEW
    assert result.source == "auth_policy"


def test_ai_block_with_unknown_authentication_is_review_only(policy_engine):
    sender = SenderStats(
        domain="bulk.example",
        total_emails=10,
        has_unsubscribe=True,
        list_id="list.bulk.example",
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock(
        return_value=Classification(
            email_type=EmailType.MARKETING,
            action=Action.BLOCK,
            confidence=0.99,
            reasoning="unwanted",
            source="ai",
        )
    )

    result = policy_engine.classify(sender)

    assert result.action is Action.REVIEW
    assert result.source == "auth_policy"


def test_ai_transactional_keep_with_unknown_authentication_is_review_only(policy_engine):
    sender = SenderStats(
        domain="bulk.example",
        total_emails=10,
        has_unsubscribe=True,
        list_id="list.bulk.example",
    )
    ai_result = Classification(
        email_type=EmailType.TRANSACTIONAL,
        action=Action.KEEP,
        confidence=0.99,
        reasoning="wanted transaction",
        source="ai",
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock(return_value=ai_result)

    single = policy_engine.classify(sender)

    assert single.action is Action.REVIEW
    assert single.source == "auth_policy"
    assert single.recommended_action is Action.KEEP

    policy_engine.ai.classify_batch = Mock(return_value={sender.classification_key: ai_result})
    batch = policy_engine.classify_batch([sender])

    assert batch[sender.classification_key].action is Action.REVIEW
    assert batch[sender.classification_key].source == "auth_policy"


def test_policy_transformation_preserves_original_ai_recommendation(policy_engine):
    sender = SenderStats(
        domain="marketing.example",
        total_emails=10,
        has_unsubscribe=True,
    )
    ai_result = Classification(
        email_type=EmailType.MARKETING,
        action=Action.UNSUB,
        confidence=0.97,
        reasoning="unwanted",
        source="ai",
        recommended_action=Action.UNSUB,
        original_source="ai",
    )

    result = policy_engine._apply_action_policy(sender, ai_result)

    assert result.action is Action.REVIEW
    assert result.recommended_action is Action.UNSUB
    assert result.original_source == "ai"


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize(
    "subjects",
    [
        ["50% of budget reached", "90% of budget reached"],
        ["Upcoming revision to the terms of use"],
        ["Our privacy notice changes next month"],
        ["Revised terms and conditions of sale"],
        ["[Action Required] Renew test API credentials"],
        ["Re: [example/project] Routine update (PR #123)", "[example/project] PR run failed: CI"],
        ["Re: [example/project] Quick question (PR #123)"],
        ["Service K7P4 developer agreement updated"],
        ["Case R8M2: notice of class action settlement"],
        ["Service Z9N3 pricing update"],
        ["Updates to Service P4Q8 terms"],
        ["Upcoming changes to Service V6R2 pricing"],
        ["Booking C8N4 journey cancellation notice"],
    ],
)
def test_operational_notifications_are_never_automatically_suppressed(
    policy_engine, batch, subjects
):
    sender = SenderStats(
        domain="service.example",
        total_emails=10,
        sample_subjects=subjects,
        sample_senders=["notifications@service.example"],
        has_unsubscribe=True,
        bulk_precedence=True,
        authenticated_emails=10,
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock()
    policy_engine.ai.classify_batch = Mock()
    result = (
        policy_engine.classify_batch([sender])[sender.classification_key]
        if batch
        else policy_engine.classify(sender)
    )
    assert result.action is Action.REVIEW
    assert result.source == "transactional_policy"
    policy_engine.ai.classify_single.assert_not_called()
    policy_engine.ai.classify_batch.assert_not_called()


@pytest.mark.parametrize("batch", [False, True])
def test_mixed_inbox_and_junk_defers_to_content_without_explicit_threat(policy_engine, batch):
    sender = SenderStats(
        domain="service.example",
        total_emails=5,
        inbox_emails=1,
        clean_inbox_emails=1,
        junk_emails=4,
        authenticated_emails=5,
    )
    result = (
        policy_engine.classify_batch([sender])[sender.classification_key]
        if batch
        else policy_engine.classify(sender)
    )
    assert result.source not in {"provider_policy", "uncertain"}
    sender.provider_threat = True
    assert policy_engine.classify(sender).action is Action.REVIEW
    sender.clean_inbox_emails = 0
    assert policy_engine.classify(sender).action is Action.BLOCK


@pytest.mark.parametrize("junk_count", [1, 3])
def test_real_header_aggregation_preserves_clean_inbox_conflict(policy_engine, junk_count):
    headers = [EmailHeader("news@sender.example", "Offer", datetime.now(UTC), "<inbox>")]
    headers.extend(
        EmailHeader(
            "news@sender.example",
            "Offer",
            datetime.now(UTC),
            f"<junk-{i}>",
            mailbox_role="junk",
        )
        for i in range(junk_count)
    )
    stats = _stats_for_emails("sender.example", headers)
    assert stats.clean_inbox_emails == 1
    assert stats.junk_keyword_emails == junk_count
    assert stats.has_junk_conflict
    assert policy_engine.classify(stats).action is Action.REVIEW


def test_ai_preview_keeps_personal_and_operational_headers_local(policy_engine):
    marketing = SenderStats(
        domain="letters.example",
        total_emails=8,
        has_unsubscribe=True,
        sample_subjects=["Summer offers"],
        authenticated_emails=8,
    )
    personal = SenderStats(
        domain="personal.example", total_emails=1, sample_subjects=["Dinner on Friday"]
    )
    operational = SenderStats(
        domain="service.example",
        total_emails=4,
        has_unsubscribe=True,
        sample_subjects=["[Action Required] Renew test API credentials"],
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_batch = Mock(return_value={})
    policy_engine.classify_batch([marketing, personal, operational], persist=False, allow_ai=True)
    policy_engine.ai.classify_batch.assert_called_once_with(
        [marketing], persist=False, allow_egress=True
    )


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("action", [Action.KEEP, Action.REVIEW, Action.UNSUB, Action.BLOCK])
def test_ai_uncertainty_cannot_become_a_destructive_heuristic_fallback(
    policy_engine, batch, action
):
    sender = SenderStats(
        domain="letters.example",
        total_emails=30,
        has_unsubscribe=True,
        sample_subjects=["SPECIAL SALE!"],
        authenticated_emails=30,
    )
    uncertain = Classification(
        email_type=EmailType.MARKETING,
        action=action,
        confidence=0.6,
        reasoning="Mixed evidence",
        source="ai",
    )
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_single = Mock(return_value=uncertain)
    policy_engine.ai.classify_batch = Mock(return_value={sender.classification_key: uncertain})
    policy_engine.heuristics.classify = Mock(
        return_value=Classification(
            email_type=EmailType.MARKETING,
            action=Action.UNSUB,
            confidence=0.99,
            reasoning="Keyword score",
            source="heuristics",
        )
    )
    result = (
        policy_engine.classify_batch([sender])[sender.classification_key]
        if batch
        else policy_engine.classify(sender)
    )
    assert result.action is Action.REVIEW
    assert result.source == "ai"
    assert result.recommended_action is action
    assert "review required" in result.reasoning


@pytest.mark.parametrize("email_type", [EmailType.TRANSACTIONAL, EmailType.SECURITY])
def test_ai_cannot_automatically_block_protected_content_types(policy_engine, email_type):
    sender = SenderStats(domain="notices.example", total_emails=20, authenticated_emails=20)
    recommendation = Classification(
        email_type=email_type,
        action=Action.BLOCK,
        confidence=0.99,
        reasoning="Model recommendation",
        source="ai",
    )
    result = policy_engine._apply_action_policy(sender, recommendation)
    assert result.action is Action.REVIEW
    assert result.recommended_action is Action.BLOCK
    assert result.source == "safety_policy"


@pytest.mark.parametrize("action", [Action.UNSUB, Action.BLOCK])
def test_engaged_marketing_requires_preference_review_unless_enabled(policy_engine, action):
    sender = SenderStats(
        domain="letters.example",
        total_emails=20,
        seen_emails=10,
        authenticated_emails=20,
        has_unsubscribe=True,
    )
    recommendation = Classification(
        email_type=EmailType.MARKETING,
        action=action,
        confidence=0.99,
        reasoning="Promotional content",
        source="ai",
    )
    assert policy_engine._apply_action_policy(sender, recommendation).action is Action.REVIEW
    policy_engine.config.review_engaged_marketing = False
    assert policy_engine._apply_action_policy(sender, recommendation).action is action
    policy_engine.config.review_engaged_marketing = True
    recommendation.source = "user_rule"
    assert policy_engine._apply_action_policy(sender, recommendation).action is action


@pytest.mark.parametrize("batch", [False, True])
def test_one_flagged_security_message_cannot_block_the_clean_sender_group(policy_engine, batch):
    sender = SenderStats(
        domain="security.example",
        total_emails=12,
        inbox_emails=12,
        clean_inbox_emails=11,
        phishing_emails=1,
        authenticated_emails=12,
        sample_subjects=["Security settings changed"],
    )
    result = (
        policy_engine.classify_batch([sender])[sender.classification_key]
        if batch
        else policy_engine.classify(sender)
    )
    assert result.action is Action.REVIEW
    assert result.source == "provider_policy"


@pytest.mark.parametrize("known_passes", [0, 1])
def test_failed_authentication_mixed_with_pass_or_unknown_is_reviewed(policy_engine, known_passes):
    sender = SenderStats(
        domain="letters.example",
        total_emails=10,
        authenticated_emails=known_passes,
        authentication_failed_emails=3,
        authentication_unknown_emails=7 - known_passes,
    )
    assert policy_engine.classify(sender).action is Action.REVIEW
    sender.authentication_failed_emails = 10
    sender.authenticated_emails = sender.authentication_unknown_emails = 0
    assert policy_engine.classify(sender).action is Action.BLOCK


def test_engaged_cold_outreach_still_needs_review_when_promotions_are_allowed(policy_engine):
    sender = SenderStats(
        domain="letters.example",
        total_emails=5,
        seen_emails=5,
        authenticated_emails=5,
        sample_subjects=["Following up about a meeting"],
    )
    policy_engine.config.review_engaged_marketing = False
    assert policy_engine.classify(sender).action is Action.REVIEW


def test_batch_progress_counts_only_cloud_eligible_groups(policy_engine):
    marketing = SenderStats(
        domain="letters.example",
        total_emails=8,
        has_unsubscribe=True,
        sample_subjects=["Summer offers"],
        authenticated_emails=8,
    )
    personal = SenderStats(
        domain="personal.example", total_emails=1, sample_subjects=["Dinner on Friday"]
    )
    operational = SenderStats(
        domain="service.example",
        total_emails=4,
        has_unsubscribe=True,
        sample_subjects=["Privacy policy update"],
    )
    provider = Mock()
    provider.name = "fake"
    provider.model = "synthetic-model"
    provider.is_available.return_value = True
    provider.complete.return_value.text = "[]"
    policy_engine.config.ai.enabled = True
    policy_engine.ai._provider = provider
    policy_engine.ai._provider_initialized = True
    progress = []
    results = policy_engine.classify_batch(
        [marketing, personal, operational],
        persist=False,
        allow_ai=True,
        on_ai_progress=lambda *counts: progress.append(counts),
    )
    assert progress == [(0, 1), (1, 1)]
    assert len(results) == 3
    prompt = provider.complete.call_args.args[0]
    assert "letters.example" in prompt
    assert "personal.example" not in prompt
    assert "service.example" not in prompt


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("list_id", [None, "<shared.sender.example>"])
@pytest.mark.parametrize(
    "notice",
    [
        "Privacy policy update",
        "Your password was changed",
        "SECURITY ALERT: new login",
        "Receipt for your payment",
        "Your order confirmation",
    ],
)
def test_old_protected_notice_outside_latest_subject_sample_prevents_group_block(
    policy_engine, batch, list_id, notice
):
    headers = [
        EmailHeader(
            sender="alerts@sender.example",
            subject=notice if index == 1 else "Quick question about your company",
            date=datetime(2026, 1, index, tzinfo=UTC),
            message_id=f"<{index}@sender.example>",
            list_id=list_id,
            account_key="owner@example.com",
            mailbox_role="inbox",
            uidvalidity=1,
            uid=index,
        )
        for index in range(1, 9)
    ]
    from nothx.models import AuthenticationEvidence

    for header in headers:
        header.authentication = AuthenticationEvidence(
            trusted=True,
            dkim=AuthResult.PASS,
            dmarc=AuthResult.PASS,
            dkim_domains=("sender.example",),
        )
    sender = _stats_for_emails("sender.example", headers)
    assert notice not in sender.sample_subjects
    assert sender.protected_subject_emails == 1
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_batch = Mock()
    policy_engine.ai.classify_single = Mock()
    result = (
        policy_engine.classify_batch([sender], persist=False)[sender.classification_key]
        if batch
        else policy_engine.classify(sender, persist=False)
    )
    assert result.action is Action.REVIEW
    assert result.source == "transactional_policy"
    policy_engine.ai.classify_batch.assert_not_called()
    policy_engine.ai.classify_single.assert_not_called()


def test_promotional_subject_with_transactional_word_does_not_create_protected_history():
    from nothx.classifier.heuristics import has_protected_subject

    assert has_protected_subject("Your order confirmation")
    assert not has_protected_subject("SALE: order now for 50% off")
    assert not has_protected_subject("Quick question about your account")


@pytest.mark.parametrize(
    "subject",
    [
        "Examplepass for Teams is live!",
        "1Password for Teams is live!",
        "Welcome to Example.dev",
        "Thanks for signing up — here is 20% off",
        "Our accountability report",
    ],
)
def test_brand_and_onboarding_words_are_not_protected_notices(subject):
    from nothx.classifier.heuristics import has_protected_subject

    assert not has_protected_subject(subject)


@pytest.mark.parametrize(
    "subject",
    [
        "Reset your password",
        "Your payments are due",
        "New login to your account",
        "Orders shipped",
        "Your eStatement is now ready!",
        "Your e-receipt",
        'Ordered: "Example USB-C cable..."',
    ],
)
def test_whole_word_notices_stay_protected(subject):
    from nothx.classifier.heuristics import has_protected_subject

    assert has_protected_subject(subject)


@pytest.mark.parametrize("notice", ["SECURITY ALERT: new login", "PAYMENT RECEIPT #123456"])
@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("aggregated", [False, True])
@pytest.mark.parametrize("sender_address", ["alerts@sender.example", "news@sender.example"])
def test_uppercase_protected_notices_stay_local_even_when_every_subject_is_protected(
    policy_engine, batch, aggregated, sender_address, notice
):
    from nothx.models import AuthenticationEvidence

    headers = [
        EmailHeader(
            sender=sender_address,
            subject=notice,
            date=datetime(2026, 1, index, tzinfo=UTC),
            message_id=f"<{index}@sender.example>",
            list_id="<alerts.sender.example>",
            list_unsubscribe="<https://sender.example/unsub>",
            account_key="owner@example.com",
            mailbox_role="inbox",
            uidvalidity=1,
            uid=index,
            authentication=AuthenticationEvidence(
                trusted=True,
                dkim=AuthResult.PASS,
                dmarc=AuthResult.PASS,
                dkim_domains=("sender.example",),
            ),
        )
        for index in range(1, 9)
    ]
    sender = _stats_for_emails("sender.example", headers)
    assert sender.protected_subject_emails == 8
    if not aggregated:
        sender.protected_subject_emails = 0
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_batch = Mock()
    policy_engine.ai.classify_single = Mock()
    result = (
        policy_engine.classify_batch([sender], persist=False, allow_ai=True)[
            sender.classification_key
        ]
        if batch
        else policy_engine.classify(sender)
    )
    assert result.action is (Action.KEEP if sender_address.startswith("alerts@") else Action.REVIEW)
    policy_engine.ai.classify_batch.assert_not_called()
    policy_engine.ai.classify_single.assert_not_called()


@pytest.mark.parametrize(
    "subject",
    [
        "Your coupon is waiting",
        "New arrivals for autumn",
        "Black Friday starts now",
        "Save up to 30% this weekend",
        "Use promo code Q7M4",
        "Weekly roundup: design stories",
    ],
)
def test_full_history_promotions_remain_discoverable_without_suppressing_service_mail(
    policy_engine, subject
):
    from nothx.cli import _is_marketing_candidate
    from nothx.models import AuthenticationEvidence

    headers = [
        EmailHeader(
            sender="news@mixed.example",
            subject=subject if index == 1 else f"Your order confirmation #{10000 + index}",
            date=datetime(2026, 1, index, tzinfo=UTC),
            message_id=f"<{index}@mixed.example>",
            list_unsubscribe="<https://mixed.example/unsubscribe>",
            account_key="owner@example.com",
            authentication=AuthenticationEvidence(trusted=True, dmarc=AuthResult.PASS),
        )
        for index in range(1, 9)
    ]
    sender = _stats_for_emails("mixed.example", headers)
    assert subject not in sender.sample_subjects
    assert sender.promotional_subject_emails == 1
    assert sender.promotional_sample_subjects == [subject]
    policy_engine.ai.is_available = Mock(return_value=True)
    policy_engine.ai.classify_batch = Mock()
    result = policy_engine.classify_batch([sender])[sender.classification_key]
    assert result.action is Action.REVIEW
    assert result.source == "transactional_policy"
    assert _is_marketing_candidate(sender, result)
    policy_engine.ai.classify_batch.assert_not_called()


@pytest.mark.parametrize(
    "subject",
    [
        "Your free storage is nearly full",
        "Urgent security notice",
        "Your payment went through",
        "Out of office",
        "Revised terms and conditions of sale",
        "Your parcel needs customs clearance",
        'Someone shared "40-SALE-Design.zip" with you',
        "Coupon Design",
        "Newsletter names",
        "Your package is out for delivery",
        "Dinner tomorrow?",
    ],
)
def test_service_and_personal_subjects_do_not_create_promotional_history(subject):
    from nothx.classifier.heuristics import has_promotional_subject

    assert not has_promotional_subject(subject)


def test_promotional_history_keeps_latest_distinct_examples_bounded():
    headers = [
        EmailHeader("news@shop.example", subject, datetime(2026, 1, i, tzinfo=UTC), str(i))
        for i, subject in enumerate(
            ["Sale one", "Sale two", "Sale three", "Sale four", "Sale four"], 1
        )
    ]
    sender = _stats_for_emails("shop.example", headers)
    assert sender.promotional_subject_emails == 5
    assert sender.promotional_sample_subjects == ["Sale four", "Sale three", "Sale two"]


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("Trade-in weekend: 25% bonus credit", True),
        ("Can we trade in our meeting time?", False),
        ("Annual bonus payment receipt", False),
        ("Account security: password reset", False),
    ],
)
def test_authenticated_explicit_offer_admitted_without_bulk_headers(
    policy_engine, subject, expected
):
    from nothx.scanner import _footer_eligible

    header = _parsed_fixture("authenticated_subscription.eml")
    header.subject = subject
    header.list_id = None
    header.list_unsubscribe = None
    header.list_unsubscribe_post = None
    header.esp = None
    header.precedence = None
    header.feedback_id = None
    header.provider_bulk = False
    sender = SenderStats(
        domain="sales.example", total_emails=1, authenticated_emails=1, sample_subjects=[subject]
    )
    assert policy_engine._is_ai_candidate(sender) is expected
    assert _footer_eligible(header) is expected


def test_offer_from_personal_mail_provider_stays_local(policy_engine):
    from nothx.scanner import _footer_eligible

    header = _parsed_fixture("authenticated_subscription.eml")
    header.sender = "Friend <person@personal.example>"
    header.subject = "Trade-in weekend: 25% bonus credit"
    header.list_id = header.list_unsubscribe = header.precedence = header.esp = (
        header.feedback_id
    ) = None
    header.provider_bulk = False
    stats = _stats_for_emails(header.domain, [header])
    with (
        patch("nothx.classifier.engine.PERSONAL_MAIL_DOMAINS", {"personal.example"}),
        patch("nothx.scanner.PERSONAL_MAIL_DOMAINS", {"personal.example"}),
    ):
        assert not policy_engine._is_ai_candidate(stats)
        assert not _footer_eligible(header)


def test_stored_inbox_history_turns_current_junk_into_a_content_decision(policy_engine):
    sender = SenderStats(
        domain="orders.example",
        total_emails=3,
        junk_emails=3,
        authenticated_emails=3,
        sample_subjects=["Your order receipt", "Your order receipt", "Your order receipt"],
    )
    assert policy_engine.classify(sender).source == "provider_policy"
    sender.stored_inbox_evidence = True
    result = policy_engine.classify(sender)
    assert result.source != "provider_policy"
    assert result.action is not Action.BLOCK
