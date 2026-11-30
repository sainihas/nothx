"""End-to-end Outlook sign-in against an in-process Microsoft identity platform and IMAP server.

Nothing here reaches the network: the identity endpoints are served by a fake ``urlopen``
and the IMAP server listens on a loopback socket owned by the test.
"""

from __future__ import annotations

import base64
import imaplib
import io
import json
import socketserver
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from nothx import msauth
from nothx.config import AccountConfig, Config
from nothx.errors import ErrorCode, IMAPError, OAuthError
from nothx.imap import IMAPConnection
from nothx.imap import test_account as check_account

EMAIL = "reader@outlook.example"
CLIENT_ID = "00000000-0000-0000-0000-00000000c1d0"


# --- Fake Microsoft identity platform -------------------------------------------------


@dataclass
class FakeIdentityPlatform:
    """Answers /devicecode and /token like the consumers tenant does."""

    pending_polls: int = 1
    granted_scope: str | None = f"{msauth.IMAP_SCOPE} {msauth.SMTP_SCOPE}"
    device_error: dict[str, str] | None = None
    issued: int = 0
    requests: list[tuple[str, dict[str, str]]] = field(default_factory=list)

    def access_token(self) -> str:
        return f"access-{self.issued}"

    def urlopen(self, request: urllib.request.Request, timeout: float = 0) -> Any:
        assert request.get_method() == "POST"
        body = request.data
        assert isinstance(body, bytes)
        params = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
        url = request.full_url
        self.requests.append((url, params))
        assert params["client_id"] == CLIENT_ID
        if url == msauth.DEVICE_CODE_URL:
            if self.device_error:
                return self._error(400, self.device_error)
            assert params["scope"].split() == list(msauth.REQUIRED_SCOPES)
            return self._ok(
                {
                    "device_code": "device-code-1",
                    "user_code": "ABCD1234",
                    "verification_uri": "https://www.microsoft.com/link",
                    "expires_in": 900,
                    "interval": 1,
                    "message": "To sign in, use a web browser.",
                }
            )
        assert url == msauth.TOKEN_URL
        grant = params["grant_type"]
        if grant == msauth.DEVICE_CODE_GRANT:
            assert params["device_code"] == "device-code-1"
            if self.pending_polls > 0:
                self.pending_polls -= 1
                return self._error(400, {"error": "authorization_pending"})
        else:
            assert grant == "refresh_token"
            assert params["refresh_token"] == f"refresh-{self.issued}"
            assert params["scope"].split() == list(msauth.REQUIRED_SCOPES)
        self.issued += 1
        payload: dict[str, Any] = {
            "token_type": "Bearer",
            "expires_in": 3600,
            "access_token": self.access_token(),
            "refresh_token": f"refresh-{self.issued}",
        }
        if self.granted_scope is not None:
            payload["scope"] = self.granted_scope
        return self._ok(payload)

    @staticmethod
    def _ok(payload: dict[str, Any]) -> Any:
        return io.BytesIO(json.dumps(payload).encode())

    @staticmethod
    def _error(status: int, payload: dict[str, str]) -> Any:
        raise urllib.error.HTTPError(
            msauth.TOKEN_URL,
            status,
            "Bad Request",
            Message(),
            io.BytesIO(json.dumps(payload).encode()),
        )


# --- Fake Outlook IMAP server ---------------------------------------------------------


@dataclass
class FakeOutlookIMAP:
    """Speaks just enough IMAP4rev1 for nothx's connection check.

    ``unconnected`` lists the per-connection outcome of Outlook.com's
    "User is authenticated but not connected" fault: "auth" fails AUTHENTICATE,
    "command" fails the first command after it.
    """

    valid_tokens: set[str] = field(default_factory=set)
    expected_user: str = EMAIL
    unconnected: list[str] = field(default_factory=list)
    error_challenge: bool = False
    connections: int = 0
    auth_lines: list[bytes] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def handler(self) -> type[socketserver.StreamRequestHandler]:
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def send(self, line: str) -> None:
                self.wfile.write(line.encode() + b"\r\n")
                self.wfile.flush()

            def handle(self) -> None:
                with fake.lock:
                    fake.connections += 1
                    fault = fake.unconnected.pop(0) if fake.unconnected else None
                self.send("* OK The Microsoft Exchange IMAP4 service is ready.")
                authenticated = False
                commands_after_auth = 0
                while raw := self.rfile.readline():
                    tag, _, rest = raw.decode().rstrip("\r\n").partition(" ")
                    command, _, argument = rest.partition(" ")
                    command = command.upper()
                    if command == "CAPABILITY":
                        if authenticated:
                            commands_after_auth += 1
                            if fault == "command" and commands_after_auth == 1:
                                self.send(f"{tag} BAD User is authenticated but not connected.")
                                continue
                            self.send("* CAPABILITY IMAP4 IMAP4rev1 MOVE UIDPLUS")
                        else:
                            self.send("* CAPABILITY IMAP4 IMAP4rev1 AUTH=XOAUTH2 SASL-IR")
                        self.send(f"{tag} OK CAPABILITY completed.")
                    elif command == "AUTHENTICATE":
                        assert argument.upper() == "XOAUTH2"
                        self.send("+ ")
                        line = self.rfile.readline().rstrip(b"\r\n")
                        fake.auth_lines.append(line)
                        user, token = fake.parse(line)
                        if fault == "auth":
                            self.send(f"{tag} NO User is authenticated but not connected.")
                        elif user == fake.expected_user and token in fake.valid_tokens:
                            authenticated = True
                            self.send(f"{tag} OK AUTHENTICATE completed.")
                        elif fake.error_challenge:
                            status = base64.b64encode(b'{"status":"401"}').decode()
                            self.send(f"+ {status}")
                            fake.auth_lines.append(self.rfile.readline().rstrip(b"\r\n"))
                            self.send(f"{tag} NO AUTHENTICATE failed.")
                        else:
                            self.send(f"{tag} NO AUTHENTICATE failed.")
                    elif command in {"SELECT", "EXAMINE"} and authenticated:
                        self.send("* 0 EXISTS")
                        self.send("* OK [UIDVALIDITY 7] UIDs valid")
                        self.send(f"{tag} OK [READ-ONLY] {command} completed.")
                    elif command == "LOGOUT":
                        self.send("* BYE Microsoft Exchange Server IMAP4 server signing off.")
                        self.send(f"{tag} OK LOGOUT completed.")
                        return
                    else:
                        self.send(f"{tag} BAD Command received in Invalid state.")

        return Handler

    @staticmethod
    def parse(line: bytes) -> tuple[str, str]:
        decoded = base64.b64decode(line, validate=True).decode()
        assert decoded.endswith("\x01\x01"), decoded
        user_part, auth_part = decoded[:-2].split("\x01")
        assert user_part.startswith("user=") and auth_part.startswith("auth=Bearer ")
        return user_part.removeprefix("user="), auth_part.removeprefix("auth=Bearer ")


@pytest.fixture
def token_dir(tmp_path: Path) -> Iterator[Path]:
    config_dir = tmp_path / ".nothx"
    config_dir.mkdir(mode=0o700)
    with patch("nothx.msauth.get_config_dir", return_value=config_dir):
        yield config_dir


@pytest.fixture
def identity() -> Iterator[FakeIdentityPlatform]:
    platform = FakeIdentityPlatform()
    with (
        patch("nothx.msauth.urllib.request.urlopen", side_effect=platform.urlopen),
        patch("nothx.msauth.time.sleep"),
    ):
        yield platform


@pytest.fixture
def imap_server() -> Iterator[FakeOutlookIMAP]:
    fake = FakeOutlookIMAP()
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), fake.handler())
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    port = server.server_address[1]

    def plain_imap(host: str, timeout: float | None = None) -> imaplib.IMAP4:
        assert host == "outlook.office365.com"
        return imaplib.IMAP4("127.0.0.1", port, timeout=timeout)

    try:
        with (
            patch("nothx.imap.imaplib.IMAP4_SSL", side_effect=plain_imap),
            patch("nothx.imap.time.sleep"),
        ):
            yield fake
    finally:
        server.shutdown()
        server.server_close()


def _account() -> AccountConfig:
    return AccountConfig(provider="outlook", email=EMAIL, auth="oauth", client_id=CLIENT_ID)


def _sign_in(identity: FakeIdentityPlatform) -> None:
    flow = msauth.start_device_flow(CLIENT_ID)
    token = msauth.poll_for_token(
        CLIENT_ID, flow["device_code"], flow["interval"], flow["expires_in"]
    )
    msauth.save_token(EMAIL, token, CLIENT_ID)


class TestDeviceSignInToInbox:
    def test_device_flow_then_imap_xoauth2(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        _sign_in(identity)
        imap_server.valid_tokens.add(identity.access_token())

        assert check_account(_account()) == (True, "Connection successful")
        assert imap_server.auth_lines == [
            base64.b64encode(f"user={EMAIL}\x01auth=Bearer access-1\x01\x01".encode())
        ]
        assert msauth.get_consent_status(EMAIL, CLIENT_ID).ready

    def test_scope_names_without_resource_uri_count(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        identity.granted_scope = "IMAP.AccessAsUser.All SMTP.Send"
        _sign_in(identity)
        imap_server.valid_tokens.add(identity.access_token())

        assert check_account(_account())[0]

    def test_omitted_scope_counts_as_the_requested_grant(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        identity.granted_scope = None
        _sign_in(identity)
        imap_server.valid_tokens.add(identity.access_token())

        assert msauth.get_consent_status(EMAIL, CLIENT_ID).ready
        assert check_account(_account())[0]

    def test_full_resource_scopes_also_count(self, token_dir: Path) -> None:
        full = f"{msauth.IMAP_SCOPE} {msauth.SMTP_SCOPE} offline_access"
        bare = "imap.accessasuser.all SMTP.Send"
        assert not msauth.missing_required_scopes(full)
        assert not msauth.missing_required_scopes(bare)
        assert msauth.missing_required_scopes("https://graph.microsoft.com/IMAP.AccessAsUser.All")

    def test_stale_access_token_is_refreshed_once(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        _sign_in(identity)
        imap_server.valid_tokens.add("access-2")

        assert check_account(_account())[0]
        assert imap_server.connections == 2
        cached = msauth.load_token(EMAIL)
        assert cached is not None
        assert cached["access_token"] == "access-2"
        assert cached["refresh_token"] == "refresh-2"

    @pytest.mark.parametrize("fault", ["auth", "command"])
    def test_unconnected_outlook_session_retries_without_refreshing(
        self,
        token_dir: Path,
        identity: FakeIdentityPlatform,
        imap_server: FakeOutlookIMAP,
        fault: str,
    ) -> None:
        _sign_in(identity)
        imap_server.valid_tokens.add(identity.access_token())
        imap_server.unconnected = [fault, fault, fault]

        conn = IMAPConnection(_account())
        assert conn.connect()
        assert conn.conn is not None
        assert "MOVE" in conn.conn.capabilities
        conn.disconnect()

        assert imap_server.connections == 4
        assert identity.issued == 1

    def test_persistent_unconnected_session_is_an_auth_failure_with_server_text(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        _sign_in(identity)
        imap_server.valid_tokens.add(identity.access_token())
        imap_server.unconnected = ["auth"] * 10

        with pytest.raises(IMAPError) as exc_info:
            IMAPConnection(_account()).connect()

        assert exc_info.value.code is ErrorCode.IMAP_AUTH_FAILED
        assert "authenticated but not connected" in str(exc_info.value)
        assert identity.issued == 1

    def test_rejected_token_answers_error_challenge_and_reports_auth_failure(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        _sign_in(identity)
        imap_server.error_challenge = True

        ok, message = check_account(_account())

        assert not ok
        assert "Authentication failed" in message
        assert "AUTHENTICATE failed" in message
        # Each attempt sent credentials once, then an empty reply to the error challenge.
        assert imap_server.auth_lines[1::2] == [b"", b""]
        assert identity.issued == 2

    def test_signed_in_as_another_mailbox_fails_auth(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        _sign_in(identity)
        imap_server.valid_tokens.add(identity.access_token())
        imap_server.expected_user = "someone-else@outlook.example"

        with pytest.raises(IMAPError) as exc_info:
            IMAPConnection(_account()).connect()

        assert exc_info.value.code is ErrorCode.IMAP_AUTH_FAILED


class TestAddOutlookAccount:
    def test_wizard_signs_in_and_checks_inbox(
        self, token_dir: Path, identity: FakeIdentityPlatform, imap_server: FakeOutlookIMAP
    ) -> None:
        from nothx import cli

        imap_server.valid_tokens.add("access-1")
        config = Config(microsoft_client_id=CLIENT_ID)
        with patch("nothx.cli.webbrowser.open", return_value=False):
            result = cli._add_outlook_account(config, EMAIL)

        assert result is not None
        _name, account = result
        assert (account.provider, account.auth, account.client_id) == (
            "outlook",
            "oauth",
            CLIENT_ID,
        )
        assert account.password == ""
        assert msauth.get_consent_status(EMAIL, CLIENT_ID).ready

    def test_public_client_flows_off_shows_the_fix(
        self, token_dir: Path, identity: FakeIdentityPlatform, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from nothx import cli

        identity.device_error = {
            "error": "invalid_client",
            "error_description": "AADSTS7000218: The request body must contain "
            "the following parameter: 'client_assertion' or 'client_secret'.",
        }
        config = Config(microsoft_client_id=CLIENT_ID)

        assert cli._add_outlook_account(config, EMAIL) is None
        assert "Allow public client flows" in capsys.readouterr().out


class TestSetupHint:
    @pytest.mark.parametrize(
        ("error", "description", "expected"),
        [
            ("invalid_client", "AADSTS7000218: client_assertion", "Allow public client flows"),
            (
                "unauthorized_client",
                "The client does not exist or is not enabled for consumers.",
                "personal Microsoft accounts",
            ),
            (
                "invalid_request",
                "AADSTS50020: User account from identity provider",
                "personal Microsoft accounts",
            ),
            ("authorization_declined", "", "Approve every requested permission"),
        ],
    )
    def test_known_setup_errors(self, error: str, description: str, expected: str) -> None:
        hint = msauth.setup_hint(
            OAuthError(
                code=ErrorCode.OAUTH_DEVICE_FLOW_FAILED,
                message=f"Microsoft sign-in failed: {error}",
                details={"error": error, "error_description": description},
            )
        )
        assert hint is not None and expected in hint

    def test_unknown_error_has_no_hint(self) -> None:
        error = OAuthError(code=ErrorCode.OAUTH_NETWORK_ERROR, message="Could not reach Microsoft")
        assert msauth.setup_hint(error) is None
