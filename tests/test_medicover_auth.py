from __future__ import annotations

import base64
import hashlib
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from medicover_bot.medicover.auth import (
    InvalidCredentialsError,
    MedicoverAuthenticator,
    MfaGateError,
    MfaLimitExceededError,
)
from medicover_bot.models import MedicoverUser


class FakeResponse:
    def __init__(
        self,
        status_code: int,
        *,
        text: str = "",
        headers: dict[str, str] | None = None,
        json_data: Any = None,
        url: str = "",
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self._json = json_data
        self.url = url

    def json(self) -> Any:
        return self._json


class FakeSession:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.cookies = self
        self.cookie_jar: dict[str, str] = {}
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def set(self, name: str, value: str, domain: str | None = None) -> None:
        self.cookie_jar[name] = value

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append(("GET", url, kwargs))
        return self.handler("GET", url, kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append(("POST", url, kwargs))
        return self.handler("POST", url, kwargs)


def _make_user() -> MedicoverUser:
    return MedicoverUser(
        id=1,
        username="1000001",
        password="secret-password",
        label="TestUser1",
        device_id="dev-uuid-1",
        user_agent="Mozilla/5.0 Chrome/133.0.0.0",
    )


@pytest.mark.asyncio
async def test_oidc_pkce_login_with_mfa_and_refresh() -> None:
    user = _make_user()
    persisted_snapshots: list[tuple[str, str | None, str | None]] = []
    captured_challenge: dict[str, str] = {}
    captured_mfa_submit: dict[str, Any] = {}

    async def persist(u: MedicoverUser) -> None:
        persisted_snapshots.append((u.auth_status, u.access_token, u.refresh_token))

    async def mfa_provider(u: MedicoverUser, channel: str) -> str:
        assert channel == "SMS"
        return "654321"

    def handler(method: str, url: str, kwargs: dict[str, Any]) -> FakeResponse:
        if "env-config.js" in url:
            return FakeResponse(200, text='window.__env__ = { VITE_VERSION: "3.46.0.0" }')
        if "/connect/authorize" in url and method == "GET" and "/callback" not in url:
            qs = parse_qs(urlparse(url).query)
            captured_challenge["challenge"] = qs["code_challenge"][0]
            return FakeResponse(
                302,
                headers={"Location": "https://login-online24.medicover.pl/Account/Login?ReturnUrl=%2Fconnect%2Fauthorize%2Fcallback%3Fabc%3D1"},
            )
        if "/Account/Login" in url and method == "GET":
            return FakeResponse(
                200,
                text='<form><input name="__RequestVerificationToken" value="csrf-login-1"/></form>',
            )
        if "/Account/Login" in url and method == "POST":
            data = kwargs["data"]
            assert data["Input.Username"] == "1000001"
            assert data["Input.Password"] == "secret-password"
            assert data["__RequestVerificationToken"] == "csrf-login-1"
            return FakeResponse(302, headers={"Location": "/Account/Mfa?ReturnUrl=%2Fconnect%2Fauthorize%2Fcallback"})
        if "/Account/Mfa" in url and method == "GET":
            return FakeResponse(
                200,
                url="https://login-online24.medicover.pl/Account/Mfa",
                text=(
                    '<form action="/Account/Mfa">'
                    '<input name="__RequestVerificationToken" value="csrf-mfa-1"/>'
                    '<input name="Input.ReturnUrl" value="/connect/authorize/callback"/>'
                    '<input name="Input.MfaCodeId" value="code-id-99"/>'
                    '<input name="Input.Channel" value="SMS"/>'
                    '<input name="Input.Operation" value="SIGN_IN"/>'
                    '<input name="Input.DeviceName" value="Chrome"/>'
                    "</form>"
                ),
            )
        if "/Account/Mfa" in url and method == "POST":
            captured_mfa_submit.update(kwargs["data"])
            assert kwargs["data"]["Input.MfaCode"] == "654321"
            assert kwargs["data"]["Input.IsTrustedDevice"] == "True"
            return FakeResponse(302, headers={"Location": "/connect/authorize/callback?x=1"})
        if "/connect/authorize/callback" in url and method == "GET":
            return FakeResponse(302, headers={"Location": "https://online24.medicover.pl/signin-oidc?code=AUTH_CODE_77"})
        if "/connect/token" in url and method == "POST":
            data = kwargs["data"]
            if data["grant_type"] == "authorization_code":
                expected_challenge = (
                    base64.urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest())
                    .decode()
                    .rstrip("=")
                )
                assert expected_challenge == captured_challenge["challenge"]
                assert data["code"] == "AUTH_CODE_77"
                return FakeResponse(
                    200,
                    json_data={"access_token": "ACC_1", "refresh_token": "REF_1", "expires_in": 1800},
                )
            if data["grant_type"] == "refresh_token":
                assert data["refresh_token"] == "REF_1"
                return FakeResponse(
                    200,
                    json_data={"access_token": "ACC_2", "refresh_token": "REF_2", "expires_in": 1800},
                )
        raise AssertionError(f"Unexpected HTTP call: {method} {url}")

    auth = MedicoverAuthenticator(
        user,
        mfa_code_provider=mfa_provider,
        token_persist_callback=persist,
        session_factory=lambda _dev: FakeSession(handler),
    )
    await auth.login()

    assert user.auth_status == "authenticated"
    assert user.access_token == "ACC_1"
    assert user.refresh_token == "REF_1"
    assert captured_mfa_submit["Input.IsTrustedDevice"] == "True"

    ok = await auth.refresh_access_token()
    assert ok is True
    assert user.access_token == "ACC_2"
    assert user.refresh_token == "REF_2"
    assert persisted_snapshots[-1] == ("authenticated", "ACC_2", "REF_2")


@pytest.mark.asyncio
async def test_auth_error_cases() -> None:
    # 1. Invalid credentials
    user1 = _make_user()

    def bad_creds_handler(method: str, url: str, _kwargs: dict[str, Any]) -> FakeResponse:
        if "env-config.js" in url:
            return FakeResponse(200, text='VITE_VERSION: "3.46.0.0"')
        if "/connect/authorize" in url:
            return FakeResponse(302, headers={"Location": "https://login-online24.medicover.pl/Account/Login?ReturnUrl=x"})
        if "/Account/Login" in url and method == "GET":
            return FakeResponse(200, text='<input name="__RequestVerificationToken" value="t"/>')
        if "/Account/Login" in url and method == "POST":
            return FakeResponse(200, text="INVALID_CREDENTIALS")
        raise AssertionError(url)

    auth1 = MedicoverAuthenticator(user1, session_factory=lambda _d: FakeSession(bad_creds_handler))
    with pytest.raises(InvalidCredentialsError):
        await auth1.login()
    assert user1.auth_status == "invalid_credentials"

    # 2. MFA gate
    user2 = _make_user()

    def mfa_gate_handler(method: str, url: str, _kwargs: dict[str, Any]) -> FakeResponse:
        if "env-config.js" in url:
            return FakeResponse(200, text='VITE_VERSION: "3.46.0.0"')
        if "/connect/authorize" in url:
            return FakeResponse(302, headers={"Location": "https://login-online24.medicover.pl/Account/Login?ReturnUrl=x"})
        if "/Account/Login" in url and method == "GET":
            return FakeResponse(200, text='<input name="__RequestVerificationToken" value="t"/>')
        if "/Account/Login" in url and method == "POST":
            return FakeResponse(302, headers={"Location": "/Account/MfaGate"})
        raise AssertionError(url)

    auth2 = MedicoverAuthenticator(user2, session_factory=lambda _d: FakeSession(mfa_gate_handler))
    with pytest.raises(MfaGateError):
        await auth2.login()
    assert user2.auth_status == "mfa_gate"

    # 3. MFA rate limit cooldown
    user3 = _make_user()

    def mfa_limit_handler(method: str, url: str, _kwargs: dict[str, Any]) -> FakeResponse:
        if "env-config.js" in url:
            return FakeResponse(200, text='VITE_VERSION: "3.46.0.0"')
        if "/connect/authorize" in url:
            return FakeResponse(302, headers={"Location": "https://login-online24.medicover.pl/Account/Login?ReturnUrl=x"})
        if "/Account/Login" in url and method == "GET":
            return FakeResponse(200, text='<input name="__RequestVerificationToken" value="t"/>')
        if "/Account/Login" in url and method == "POST":
            return FakeResponse(302, headers={"Location": "/Account/Mfa"})
        if "/Account/Mfa" in url and method == "GET":
            return FakeResponse(200, text="Przekroczyłeś limit wysyłki kodów jednorazowych")
        raise AssertionError(url)

    auth3 = MedicoverAuthenticator(
        user3,
        mfa_cooldown_seconds=3600,
        session_factory=lambda _d: FakeSession(mfa_limit_handler),
    )
    with pytest.raises(MfaLimitExceededError):
        await auth3.login()
    assert user3.auth_status == "mfa_cooldown"
    assert user3.mfa_cooldown_until is not None
    assert user3.mfa_cooldown_until > time.time()
