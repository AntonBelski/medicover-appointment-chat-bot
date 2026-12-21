from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import random
import re
import string
import time
import uuid
from collections.abc import Awaitable, Callable
from urllib.parse import parse_qs, urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

from medicover_bot.config import register_secret_for_redaction
from medicover_bot.models import MedicoverUser

logger = logging.getLogger(__name__)

MEDICOVER_LOGIN_URL = "https://login-online24.medicover.pl"
MEDICOVER_MAIN_URL = "https://online24.medicover.pl"
OIDC_REDIRECT_URI = "https://online24.medicover.pl/signin-oidc"
DEFAULT_APP_VERSION = "3.46.0.0"

DESKTOP_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
]


class MedicoverAuthError(Exception):
    """Base error for Medicover authentication failures."""


class InvalidCredentialsError(MedicoverAuthError):
    """Raised when username/password are rejected by Medicover."""


class MfaGateError(MedicoverAuthError):
    """Raised when Medicover enforces MFA enrollment on the web portal first."""


class MfaVerificationError(MedicoverAuthError):
    """Raised when 2FA/MFA code entry fails, times out, or is missing."""


class MfaLimitExceededError(MedicoverAuthError):
    """Raised when Medicover temporary MFA rate limit is active."""


class MfaDeferredError(MedicoverAuthError):
    """Raised when interactive MFA login is deferred (e.g. waiting for Telegram owner)."""


def pick_user_agent() -> str:
    return random.choice(DESKTOP_USER_AGENTS)


def detect_browser_name(user_agent: str) -> str:
    if "Firefox" in user_agent:
        return "Firefox"
    if "Edg" in user_agent:
        return "Edge"
    if "Chrome" in user_agent:
        return "Chrome"
    if "Safari" in user_agent:
        return "Safari"
    return "Chrome"


def _detect_platform(user_agent: str) -> str:
    if "Windows" in user_agent:
        return "Windows"
    if "Mac OS X" in user_agent or "Macintosh" in user_agent:
        return "macOS"
    return "Linux"


def build_browser_profile_headers(
    user_agent: str,
    *,
    mode: str = "navigation",
    referer: str | None = None,
    sec_fetch_site: str = "same-site",
) -> dict[str, str]:
    """
    Build internally coherent desktop browser headers matched to `user_agent`.
    Chromium Client Hints (Sec-Ch-Ua*) are emitted only for Chrome/Edge UAs.
    """
    browser = detect_browser_name(user_agent)
    platform = _detect_platform(user_agent)
    headers: dict[str, str] = {
        "User-Agent": user_agent,
        "Accept-Language": "en-US,en;q=0.9,pl;q=0.8",
    }
    if browser in ("Chrome", "Edge"):
        major = "133"
        match = re.search(r"(?:Edg|Chrome)/(\d+)", user_agent)
        if match:
            major = match.group(1)
        brand = "Microsoft Edge" if browser == "Edge" else "Google Chrome"
        headers["Sec-Ch-Ua"] = (
            f'"Not(A:Brand";v="99", "{brand}";v="{major}", "Chromium";v="{major}"'
        )
        headers["Sec-Ch-Ua-Mobile"] = "?0"
        headers["Sec-Ch-Ua-Platform"] = f'"{platform}"'

    if mode == "api":
        headers["Accept"] = "application/json, text/plain, */*"
        headers["Origin"] = MEDICOVER_MAIN_URL
        headers["Referer"] = referer or f"{MEDICOVER_MAIN_URL}/telemedicine"
        headers["Sec-Fetch-Dest"] = "empty"
        headers["Sec-Fetch-Mode"] = "cors"
        headers["Sec-Fetch-Site"] = sec_fetch_site
    else:
        headers["Accept"] = (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        )
        headers["Sec-Fetch-Dest"] = "document"
        headers["Sec-Fetch-Mode"] = "navigate"
        headers["Sec-Fetch-Site"] = sec_fetch_site
        headers["Sec-Fetch-User"] = "?1"
        headers["Upgrade-Insecure-Requests"] = "1"
        if referer:
            headers["Referer"] = referer
    return headers


def generate_code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def build_http_session(device_id: str) -> requests.Session:
    session = requests.Session()
    retry_strategy = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[502, 503, 504],
        allowed_methods=["GET", "POST"],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("https://", adapter)
    session.cookies.set("__mcc", device_id, domain=".medicover.pl")
    return session


MfaCodeProvider = Callable[[MedicoverUser, str], Awaitable[str | None]]
TokenPersistCallback = Callable[[MedicoverUser], Awaitable[None]]


class MedicoverAuthenticator:
    """Pure-HTTP OIDC PKCE authenticator for login-online24.medicover.pl."""

    def __init__(
        self,
        user: MedicoverUser,
        mfa_code_provider: MfaCodeProvider | None = None,
        token_persist_callback: TokenPersistCallback | None = None,
        mfa_cooldown_seconds: int = 3600,
        session_factory: Callable[[str], requests.Session] | None = None,
        request_timeout: int = 25,
        human_delay: bool = True,
    ) -> None:
        self.user = user
        self.mfa_code_provider = mfa_code_provider
        self.token_persist_callback = token_persist_callback
        self.mfa_cooldown_seconds = mfa_cooldown_seconds
        self._session_factory = session_factory or build_http_session
        self.request_timeout = request_timeout
        self.human_delay = human_delay
        self._cached_app_version: str | None = None
        self._app_version_fetched_at: float = 0.0
        self.session: requests.Session = self._session_factory(self.user.device_id)
        register_secret_for_redaction(self.user.password)

    async def _human_pause(self, min_s: float, max_s: float) -> None:
        if not self.human_delay:
            return
        await asyncio.sleep(random.uniform(min_s, max_s))

    def _base_headers(self, *, mode: str = "navigation", referer: str | None = None, sec_fetch_site: str = "same-site") -> dict[str, str]:
        return build_browser_profile_headers(
            self.user.user_agent,
            mode=mode,
            referer=referer,
            sec_fetch_site=sec_fetch_site,
        )

    async def _persist(self) -> None:
        if self.token_persist_callback is not None:
            await self.token_persist_callback(self.user)

    async def retrieve_app_version(self) -> str:
        if (
            self._cached_app_version
            and (time.time() - self._app_version_fetched_at) < 6 * 3600
        ):
            return self._cached_app_version
        url = f"{MEDICOVER_MAIN_URL}/env-config.js"
        try:
            resp = await asyncio.to_thread(
                self.session.get,
                url,
                headers=self._base_headers(mode="api", referer=f"{MEDICOVER_MAIN_URL}/", sec_fetch_site="same-origin"),
                timeout=self.request_timeout,
            )
            if resp.status_code == 200:
                match = re.search(r'VITE_VERSION:\s*"([^"]+)"', resp.text)
                if match:
                    self._cached_app_version = match.group(1)
                    self._app_version_fetched_at = time.time()
                    return self._cached_app_version
        except Exception as exc:
            logger.debug("Could not fetch env-config.js (%s); using fallback version %s", exc, DEFAULT_APP_VERSION)
        return self._cached_app_version or DEFAULT_APP_VERSION

    async def refresh_access_token(self) -> bool:
        """Attempt silent OAuth refresh_token exchange. Returns True if refreshed."""
        if not self.user.refresh_token:
            return False

        token_data = {
            "grant_type": "refresh_token",
            "refresh_token": self.user.refresh_token,
            "client_id": "web",
        }
        try:
            resp = await asyncio.to_thread(
                self.session.post,
                f"{MEDICOVER_LOGIN_URL}/connect/token",
                data=token_data,
                headers=self._base_headers(mode="api", referer=f"{MEDICOVER_MAIN_URL}/", sec_fetch_site="same-site"),
                timeout=self.request_timeout,
            )
        except requests.RequestException as exc:
            logger.warning("Network error refreshing token for %s: %s", self.user.display_name, exc)
            return False

        if resp.status_code == 200:
            payload = resp.json()
            self.user.access_token = payload.get("access_token")
            if payload.get("refresh_token"):
                self.user.refresh_token = payload["refresh_token"]
            expires_in = int(payload.get("expires_in") or 1800)
            self.user.token_expires_at = time.time() + max(30, expires_in - 20)
            self.user.auth_status = "authenticated"
            self.user.last_auth_error = None
            register_secret_for_redaction(self.user.access_token)
            register_secret_for_redaction(self.user.refresh_token)
            await self._persist()
            logger.info(
                "Refreshed access token silently for %s (expires_in=%ss)",
                self.user.display_name,
                expires_in,
            )
            return True

        if resp.status_code in (400, 401):
            logger.warning(
                "Refresh token rejected for %s (HTTP %s); falling back to trusted-device login.",
                self.user.display_name,
                resp.status_code,
            )
            self.user.refresh_token = None
            self.user.access_token = None
            self.user.token_expires_at = None
            self.user.auth_status = "pending"
            await self._persist()
            return False

        logger.warning(
            "Transient error refreshing token for %s (HTTP %s); keeping refresh_token.",
            self.user.display_name,
            resp.status_code,
        )
        return False

    async def _handle_mfa_verification(self, mfa_redirect_url: str) -> str:
        mfa_full_url = urljoin(MEDICOVER_LOGIN_URL, mfa_redirect_url)
        mfa_page = await asyncio.to_thread(
            self.session.get,
            mfa_full_url,
            headers=self._base_headers(),
            allow_redirects=True,
            timeout=self.request_timeout,
        )

        if (
            "Przekroczyłeś limit wysyłki kodów jednorazowych" in mfa_page.text
            or "exceeded the verification code number limit" in mfa_page.text.lower()
        ):
            self.user.mfa_cooldown_until = time.time() + self.mfa_cooldown_seconds
            self.user.auth_status = "mfa_cooldown"
            self.user.last_auth_error = "Medicover MFA code rate limit exceeded; cooling down for 1h."
            await self._persist()
            raise MfaLimitExceededError(self.user.last_auth_error)

        soup = BeautifulSoup(mfa_page.text, "html.parser")
        form = soup.find("form")
        if not form:
            raise MfaVerificationError("MFA page did not contain a form")

        form_action = str(form.get("action") or "")
        csrf_el = soup.find("input", {"name": "__RequestVerificationToken"})
        return_url_el = soup.find("input", {"name": "Input.ReturnUrl"})
        mfa_code_id_el = soup.find("input", {"name": "Input.MfaCodeId"})
        channel_el = soup.find("input", {"name": "Input.Channel"})
        operation_el = soup.find("input", {"name": "Input.Operation"})
        device_name_el = soup.find("input", {"name": "Input.DeviceName"})

        if not csrf_el or not return_url_el or not mfa_code_id_el:
            raise MfaVerificationError("Missing required MFA form fields")

        channel = str((channel_el.get("value") if channel_el else None) or "Email/SMS")
        browser_name = detect_browser_name(self.user.user_agent)

        if self.mfa_code_provider is None:
            self.user.auth_status = "mfa_required"
            self.user.last_auth_error = f"MFA code required via {channel}, but no provider is available."
            await self._persist()
            raise MfaVerificationError(self.user.last_auth_error)

        self.user.auth_status = "mfa_required"
        await self._persist()

        code = await self.mfa_code_provider(self.user, channel)
        if not code:
            raise MfaVerificationError("MFA verification timed out or was cancelled by user.")

        clean_code = code.strip()
        if not re.match(r"^\d{6}$", clean_code):
            raise MfaVerificationError("Invalid MFA code format; expected 6 digits.")

        submit_data = {
            "Input.MfaCodeId": str(mfa_code_id_el.get("value") or ""),
            "Input.ReturnUrl": str(return_url_el.get("value") or ""),
            "Input.DeviceName": str((device_name_el.get("value") if device_name_el else None) or browser_name),
            "Input.MfaCode": clean_code,
            "Input.IsTrustedDevice": "True",
            "Input.Channel": channel,
            "Input.Operation": str((operation_el.get("value") if operation_el else None) or "SIGN_IN"),
            "Input.Button": "confirm",
            "__RequestVerificationToken": str(csrf_el.get("value") or ""),
        }
        submit_headers = {
            **self._base_headers(),
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": MEDICOVER_LOGIN_URL,
            "Referer": getattr(mfa_page, "url", mfa_full_url),
        }
        endpoint = urljoin(MEDICOVER_LOGIN_URL, form_action)
        resp = await asyncio.to_thread(
            self.session.post,
            endpoint,
            data=submit_data,
            headers=submit_headers,
            allow_redirects=False,
            timeout=self.request_timeout,
        )
        if resp.status_code == 302 and resp.headers.get("Location"):
            logger.info("MFA verified for %s; device marked as trusted.", self.user.display_name)
            return resp.headers["Location"]

        raise MfaVerificationError(
            f"MFA code rejected by Medicover (HTTP {resp.status_code}). Code may be wrong or expired."
        )

    async def login(self, *, allow_interactive_mfa: bool = True) -> None:
        """Execute full OIDC PKCE login against login-online24.medicover.pl."""
        if self.user.mfa_cooldown_until and self.user.mfa_cooldown_until > time.time():
            remaining = max(1, int((self.user.mfa_cooldown_until - time.time()) / 60))
            raise MfaLimitExceededError(
                f"MFA cooldown active for {self.user.display_name}; retry in ~{remaining} min."
            )

        self.session = self._session_factory(self.user.device_id)
        app_version = await self.retrieve_app_version()
        browser_name = detect_browser_name(self.user.user_agent)

        state = "".join(random.choices(string.ascii_lowercase + string.digits, k=32))
        code_verifier = "".join(uuid.uuid4().hex for _ in range(3))
        code_challenge = generate_code_challenge(code_verifier)

        auth_params = (
            f"?client_id=web&redirect_uri={OIDC_REDIRECT_URI}&response_type=code"
            f"&scope=openid+offline_access+profile&state={state}&code_challenge={code_challenge}"
            f"&code_challenge_method=S256&response_mode=query&ui_locales=en&app_version={app_version}"
            f"&previous_app_version={app_version}&device_id={self.user.device_id}&device_name={browser_name}"
        )

        # 1. Start OIDC authorize flow
        auth_resp = await asyncio.to_thread(
            self.session.get,
            f"{MEDICOVER_LOGIN_URL}/connect/authorize{auth_params}",
            headers=self._base_headers(mode="navigation", referer=f"{MEDICOVER_MAIN_URL}/", sec_fetch_site="same-site"),
            allow_redirects=False,
            timeout=self.request_timeout,
        )
        location = auth_resp.headers.get("Location")
        if auth_resp.status_code != 302 or not location:
            raise MedicoverAuthError(f"Authorize step failed (HTTP {auth_resp.status_code})")

        await self._human_pause(0.5, 1.6)
        login_form_url = f"{urljoin(MEDICOVER_LOGIN_URL, location)}%26ts%3D{int(time.time() * 1000)}"

        # 2. Load login page and extract CSRF token
        form_page = await asyncio.to_thread(
            self.session.get,
            login_form_url,
            headers=self._base_headers(mode="navigation", referer=f"{MEDICOVER_MAIN_URL}/", sec_fetch_site="same-origin"),
            allow_redirects=False,
            timeout=self.request_timeout,
        )
        soup = BeautifulSoup(form_page.text, "html.parser")
        csrf_el = soup.find("input", {"name": "__RequestVerificationToken"})
        if not csrf_el:
            raise MedicoverAuthError(
                f"Could not find __RequestVerificationToken on login page (HTTP {form_page.status_code})"
            )
        csrf_token = str(csrf_el.get("value") or "")

        # 3. Submit credentials
        await self._human_pause(1.0, 2.6)
        login_data = {
            "Input.ReturnUrl": f"/connect/authorize/callback{auth_params}",
            "Input.LoginType": "FullLogin",
            "Input.Username": self.user.username,
            "Input.Password": self.user.password,
            "Input.Button": "login",
            "Input.IsSimpleAccessRegulationAccepted": "true",
            "__RequestVerificationToken": csrf_token,
        }
        post_resp = await asyncio.to_thread(
            self.session.post,
            login_form_url,
            data=login_data,
            headers={
                **self._base_headers(mode="navigation", referer=login_form_url, sec_fetch_site="same-origin"),
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": MEDICOVER_LOGIN_URL,
            },
            allow_redirects=False,
            timeout=self.request_timeout,
        )
        if "INVALID_CREDENTIALS" in post_resp.text:
            self.user.auth_status = "invalid_credentials"
            self.user.last_auth_error = "Invalid Medicover card number or password."
            await self._persist()
            raise InvalidCredentialsError(self.user.last_auth_error)

        if post_resp.status_code != 302:
            self.user.auth_status = "error"
            self.user.last_auth_error = (
                f"Unexpected login response (HTTP {post_resp.status_code}); "
                "Medicover may require accepting updated terms on online24.medicover.pl."
            )
            await self._persist()
            raise MedicoverAuthError(self.user.last_auth_error)

        next_url = post_resp.headers.get("Location") or ""
        if not next_url:
            raise MedicoverAuthError("Empty Location header after credential submission")

        # 4. Handle MFA gate / 2FA challenge if triggered
        if "mfagate" in next_url.lower():
            self.user.auth_status = "mfa_gate"
            self.user.last_auth_error = (
                "MFA setup is required on online24.medicover.pl before automated login can proceed."
            )
            await self._persist()
            raise MfaGateError(self.user.last_auth_error)

        if "mfa" in next_url.lower():
            if not allow_interactive_mfa:
                raise MfaDeferredError(
                    "MFA challenge required; interactive 2FA deferred."
                )
            next_url = await self._handle_mfa_verification(next_url)

        # 5. Follow authorize callback to obtain authorization code
        await self._human_pause(0.4, 1.1)
        callback_resp = await asyncio.to_thread(
            self.session.get,
            urljoin(MEDICOVER_LOGIN_URL, next_url),
            headers=self._base_headers(mode="navigation", referer=login_form_url, sec_fetch_site="same-origin"),
            allow_redirects=False,
            timeout=self.request_timeout,
        )
        callback_loc = callback_resp.headers.get("Location") or ""
        if not callback_loc:
            raise MedicoverAuthError(
                f"Missing authorization code redirect (HTTP {callback_resp.status_code})"
            )

        parsed_query = parse_qs(urlparse(callback_loc).query, keep_blank_values=True)
        code_list = parsed_query.get("code")
        if not code_list or not code_list[0]:
            raise MedicoverAuthError("Authorization code missing in OIDC redirect")
        auth_code = code_list[0]

        # 6. Exchange authorization code + PKCE verifier for bearer + refresh tokens
        await self._human_pause(0.4, 1.1)
        token_resp = await asyncio.to_thread(
            self.session.post,
            f"{MEDICOVER_LOGIN_URL}/connect/token",
            data={
                "grant_type": "authorization_code",
                "redirect_uri": OIDC_REDIRECT_URI,
                "code": auth_code,
                "code_verifier": code_verifier,
                "client_id": "web",
            },
            headers=self._base_headers(mode="api", referer=f"{MEDICOVER_MAIN_URL}/", sec_fetch_site="same-site"),
            timeout=self.request_timeout,
        )
        if token_resp.status_code != 200:
            raise MedicoverAuthError(f"Token exchange failed (HTTP {token_resp.status_code})")

        token_json = token_resp.json()
        self.user.access_token = token_json["access_token"]
        if token_json.get("refresh_token"):
            self.user.refresh_token = token_json["refresh_token"]
        expires_in = int(token_json.get("expires_in") or 1800)
        self.user.token_expires_at = time.time() + max(30, expires_in - 20)
        self.user.auth_status = "authenticated"
        self.user.last_auth_error = None
        self.user.mfa_cooldown_until = None
        register_secret_for_redaction(self.user.access_token)
        register_secret_for_redaction(self.user.refresh_token)
        await self._persist()
        logger.info(
            "Authenticated Medicover account %s successfully (expires_in=%ss).",
            self.user.display_name,
            expires_in,
        )
