from __future__ import annotations

import asyncio
import datetime as dt
import logging
import random
import time
from typing import Any

import requests

from medicover_bot.medicover.auth import (
    MEDICOVER_MAIN_URL,
    MedicoverAuthenticator,
    MfaDeferredError,
    build_browser_profile_headers,
)
from medicover_bot.models import AppointmentSlot, AppointmentWatch, ChatChannel, MedicoverUser

logger = logging.getLogger(__name__)

GATEWAY_URL = "https://api-gateway-online24.medicover.pl"
CHATS_URL = f"{GATEWAY_URL}/telemedicine/api/chats"
CHATS_EWT_URL = f"{GATEWAY_URL}/telemedicine/api/chats/ewt"
ASYNC_CHAT_TILES_URL = f"{GATEWAY_URL}/ask-doctor/api/v3/async-chat/tiles"
ASYNC_CHAT_LIMITS_URL = f"{GATEWAY_URL}/ask-doctor/api/v3/async-chat/limits"
INITIAL_FILTERS_URL = f"{GATEWAY_URL}/appointments/api/v2/search-appointments/filters/initial-filters"
FILTERS_URL = f"{GATEWAY_URL}/appointments/api/v2/search-appointments/filters"
SLOTS_V2_URL = f"{GATEWAY_URL}/appointments/api/v2/search-appointments/slots"
SLOTS_V1_URL = f"{GATEWAY_URL}/appointment-slots/api/v1/slots"
TELEMEDICINE_REFERER = f"{MEDICOVER_MAIN_URL}/telemedicine"
APPOINTMENTS_REFERER = f"{MEDICOVER_MAIN_URL}/appointments/search/results"

INTERNIST_SYNONYMS = (
    "internist",
    "internista",
    "internal medicine",
    "choroby wewnętrzne",
    "choroby wewnetrzne",
)


class RateLimitError(Exception):
    """Raised on HTTP 429 from Medicover API."""

    def __init__(self, retry_after: int | None = None) -> None:
        self.retry_after = retry_after
        super().__init__(f"Medicover API rate limited (retry_after={retry_after})")


class MedicoverAPIError(Exception):
    """Raised on non-success HTTP status from Medicover API."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"Medicover API HTTP {status_code}: {detail}")


def match_chat_channels(
    channels: list[ChatChannel],
    keyword: str = "internist",
    *,
    include_video: bool = False,
) -> list[ChatChannel]:
    """Return channels matching the target chat keyword (defaults to Internist chat)."""
    candidates = [
        ch
        for ch in channels
        if ch.source == "telemedicine_chat" and (include_video or not ch.is_video)
    ]
    cleaned = (keyword or "internist").strip().lower()
    if cleaned == "internist":
        return [
            ch
            for ch in candidates
            if any(
                syn in ch.title.lower() or syn in ch.availability_text.lower()
                for syn in INTERNIST_SYNONYMS
            )
        ]
    return [
        ch
        for ch in candidates
        if cleaned in ch.title.lower()
        or cleaned in ch.integration_id.lower()
        or cleaned in ch.availability_text.lower()
    ]


class MedicoverClient:
    """Async per-user client wrapping Medicover telemetry, chat, and appointment endpoints."""

    def __init__(self, user: MedicoverUser, authenticator: MedicoverAuthenticator) -> None:
        self.user = user
        self.authenticator = authenticator
        self._auth_lock = asyncio.Lock()
        self._chats_cache: list[dict[str, Any]] | None = None
        self._chats_cache_expires_at: float = 0.0

    def _api_headers(self, *, referer: str | None = None) -> dict[str, str]:
        headers = build_browser_profile_headers(
            self.user.user_agent,
            mode="api",
            referer=referer or TELEMEDICINE_REFERER,
            sec_fetch_site="same-site",
        )
        if self.user.access_token:
            headers["Authorization"] = f"Bearer {self.user.access_token}"
        return headers

    def _has_valid_token(self) -> bool:
        return bool(
            self.user.access_token
            and self.user.token_expires_at
            and self.user.token_expires_at > (time.time() + 10)
        )

    async def ensure_authenticated(
        self,
        *,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
    ) -> None:
        if self._has_valid_token():
            return
        async with self._auth_lock:
            if self._has_valid_token():
                return
            if self.user.refresh_token:
                if await self.authenticator.refresh_access_token():
                    return
            if not allow_login:
                raise MfaDeferredError(
                    f"No valid session token for {self.user.display_name}; login deferred."
                )
            await self.authenticator.login(allow_interactive_mfa=allow_interactive_mfa)

    async def _reauthenticate(
        self,
        failed_token: str | None,
        *,
        allow_login: bool,
        allow_interactive_mfa: bool,
    ) -> None:
        async with self._auth_lock:
            if self.user.access_token and self.user.access_token != failed_token and self._has_valid_token():
                return
            if self.user.refresh_token:
                if await self.authenticator.refresh_access_token():
                    return
            if not allow_login:
                raise MfaDeferredError(
                    f"Session expired for {self.user.display_name}; login deferred."
                )
            await self.authenticator.login(allow_interactive_mfa=allow_interactive_mfa)

    async def _api_get(
        self,
        url: str,
        params: dict[str, Any] | list[tuple[str, Any]] | None = None,
        *,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
        referer: str | None = None,
    ) -> tuple[int, Any]:
        await self.ensure_authenticated(
            allow_login=allow_login,
            allow_interactive_mfa=allow_interactive_mfa,
        )
        used_token = self.user.access_token

        resp = await asyncio.to_thread(
            self.authenticator.session.get,
            url,
            params=params,
            headers=self._api_headers(referer=referer),
            timeout=self.authenticator.request_timeout,
        )
        if resp.status_code == 401:
            logger.info("Medicover API returned 401 for %s; refreshing auth...", self.user.display_name)
            await self._reauthenticate(
                used_token,
                allow_login=allow_login,
                allow_interactive_mfa=allow_interactive_mfa,
            )
            resp = await asyncio.to_thread(
                self.authenticator.session.get,
                url,
                params=params,
                headers=self._api_headers(referer=referer),
                timeout=self.authenticator.request_timeout,
            )

        if resp.status_code == 429:
            retry_after_raw = resp.headers.get("Retry-After")
            retry_after = int(retry_after_raw) if retry_after_raw and retry_after_raw.isdigit() else None
            raise RateLimitError(retry_after=retry_after)

        if not (200 <= resp.status_code < 300):
            raise MedicoverAPIError(resp.status_code, resp.text[:300])

        try:
            return resp.status_code, resp.json()
        except ValueError:
            return resp.status_code, {}

    # --- Telemedicine / Chat with a Doctor ---

    async def get_telemedicine_chats(
        self,
        *,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
        include_async_tiles: bool = False,
        force_refresh_channels: bool = False,
    ) -> list[ChatChannel]:
        fetched_catalog = False
        if (
            force_refresh_channels
            or self._chats_cache is None
            or time.time() >= self._chats_cache_expires_at
        ):
            _, chats_payload = await self._api_get(
                CHATS_URL,
                allow_login=allow_login,
                allow_interactive_mfa=allow_interactive_mfa,
                referer=TELEMEDICINE_REFERER,
            )
            self._chats_cache = [
                item
                for item in ((chats_payload or {}).get("telemedicineChannels") or [])
                if isinstance(item, dict)
            ]
            self._chats_cache_expires_at = time.time() + random.uniform(25 * 60, 45 * 60)
            fetched_catalog = True

        if fetched_catalog and self.authenticator.human_delay:
            await asyncio.sleep(random.uniform(0.3, 1.0))

        _, ewt_data = await self._api_get(
            CHATS_EWT_URL,
            allow_login=allow_login,
            allow_interactive_mfa=allow_interactive_mfa,
            referer=TELEMEDICINE_REFERER,
        )
        ewt_payload: dict[str, Any] = ewt_data if isinstance(ewt_data, dict) else {}

        ewt_by_id: dict[str, dict[str, Any]] = {}
        for item in ewt_payload.get("estimatedWaitingTimes") or []:
            if isinstance(item, dict) and item.get("integrationId") is not None:
                ewt_by_id[str(item["integrationId"])] = item

        channels: list[ChatChannel] = []
        raw_channels = self._chats_cache or []
        for raw in raw_channels:
            if not isinstance(raw, dict):
                continue
            iid = str(raw.get("integrationId") or "")
            merged = {**raw, **ewt_by_id.get(iid, {})}
            raw_ewt = merged.get("ewtInMinutes")
            ewt_minutes = int(raw_ewt) if raw_ewt is not None else None
            raw_region = merged.get("regionId")
            region_id = int(raw_region) if raw_region is not None else None
            specialties = [str(s) for s in (merged.get("specialties") or [])]

            channels.append(
                ChatChannel(
                    integration_id=iid,
                    title=str(merged.get("title") or iid or "Doctor Chat"),
                    is_available=bool(merged.get("isAvailable", False)),
                    ewt_in_minutes=ewt_minutes,
                    availability_text=str(merged.get("availability") or "").strip(),
                    is_video=bool(merged.get("isVideo", False)),
                    specialties=specialties,
                    region_id=region_id,
                    source="telemedicine_chat",
                )
            )

        if include_async_tiles:
            channels.extend(
                await self._fetch_async_chat_tiles(
                    allow_login=allow_login,
                    allow_interactive_mfa=allow_interactive_mfa,
                )
            )

        return channels

    async def _fetch_async_chat_tiles(
        self,
        *,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
    ) -> list[ChatChannel]:
        try:
            _, tiles_payload = await self._api_get(
                ASYNC_CHAT_TILES_URL,
                allow_login=allow_login,
                allow_interactive_mfa=allow_interactive_mfa,
            )
        except Exception as exc:
            logger.debug("Optional async-chat tiles check skipped (%s)", exc)
            return []

        tiles = (tiles_payload or {}).get("tiles") or []
        if not tiles:
            return []

        specialty_ids: list[str] = []
        for tile in tiles:
            if isinstance(tile, dict):
                for sp in tile.get("specialties") or []:
                    specialty_ids.append(str(sp))

        available_specialties: set[str] = set()
        if specialty_ids:
            try:
                _, limits_payload = await self._api_get(
                    ASYNC_CHAT_LIMITS_URL,
                    params=[("specialtyId", sp) for sp in specialty_ids],
                    allow_login=allow_login,
                    allow_interactive_mfa=allow_interactive_mfa,
                )
                for sp in (limits_payload or {}).get("availableSpecialties") or []:
                    available_specialties.add(str(sp))
            except Exception as exc:
                logger.debug("Optional async-chat limits check skipped (%s)", exc)

        out: list[ChatChannel] = []
        for idx, tile in enumerate(tiles):
            if not isinstance(tile, dict):
                continue
            specs = [str(s) for s in (tile.get("specialties") or [])]
            is_avail = any(s in available_specialties for s in specs)
            out.append(
                ChatChannel(
                    integration_id=f"async-{idx}",
                    title=str(tile.get("tileTitle") or "Ask a doctor"),
                    is_available=is_avail,
                    ewt_in_minutes=None,
                    availability_text=str(tile.get("tileDescription") or "").strip(),
                    is_video=False,
                    specialties=specs,
                    region_id=None,
                    source="async_chat",
                )
            )
        return out

    # --- Appointments & Filters ---

    async def get_initial_filters(
        self,
        *,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
    ) -> dict[str, Any]:
        _, data = await self._api_get(
            INITIAL_FILTERS_URL,
            allow_login=allow_login,
            allow_interactive_mfa=allow_interactive_mfa,
            referer=APPOINTMENTS_REFERER,
        )
        return data if isinstance(data, dict) else {}

    async def get_filters(
        self,
        *,
        region_id: int | None = None,
        specialty_id: int | None = None,
        clinic_id: int | None = None,
        slot_search_type: int = 0,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"SlotSearchType": slot_search_type}
        if region_id is not None:
            params["RegionIds"] = region_id
        if specialty_id is not None:
            params["SpecialtyIds"] = specialty_id
        if clinic_id is not None:
            params["ClinicIds"] = clinic_id
        _, data = await self._api_get(
            FILTERS_URL,
            params=params,
            allow_login=allow_login,
            allow_interactive_mfa=allow_interactive_mfa,
            referer=APPOINTMENTS_REFERER,
        )
        return data if isinstance(data, dict) else {}

    async def search_appointments(
        self,
        watch: AppointmentWatch,
        *,
        allow_login: bool = True,
        allow_interactive_mfa: bool = True,
    ) -> list[AppointmentSlot]:
        today = dt.date.today()
        start_str = watch.date_from or today.isoformat()
        end_str = watch.date_to or (today + dt.timedelta(days=14)).isoformat()

        params: dict[str, Any] = {
            "RegionIds": watch.region_id,
            "SpecialtyIds": watch.specialty_id,
            "StartTime": start_str,
            "Page": 1,
            "PageSize": 5000,
            "SlotSearchType": watch.slot_search_type,
            "isOverbookingSearchDisabled": "false",
        }
        if watch.clinic_id is not None:
            params["ClinicIds"] = watch.clinic_id
        if watch.doctor_id is not None:
            params["DoctorIds"] = watch.doctor_id

        try:
            _, payload = await self._api_get(
                SLOTS_V2_URL,
                params=params,
                allow_login=allow_login,
                allow_interactive_mfa=allow_interactive_mfa,
                referer=APPOINTMENTS_REFERER,
            )
            raw_items = (payload or {}).get("items") or []
        except MedicoverAPIError as exc:
            if exc.status_code not in (404, 410):
                raise
            v1_params = {**params, "EndTime": end_str}
            _, payload = await self._api_get(
                SLOTS_V1_URL,
                params=v1_params,
                allow_login=allow_login,
                allow_interactive_mfa=allow_interactive_mfa,
                referer=APPOINTMENTS_REFERER,
            )
            raw_items = (payload or {}).get("slots") or (payload or {}).get("items") or []

        slots: list[AppointmentSlot] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            date_time_str = str(item.get("appointmentDate") or item.get("dateTime") or "").strip()
            if not date_time_str:
                continue

            date_part = date_time_str[:10]
            time_part = date_time_str[11:16] if len(date_time_str) >= 16 else ""
            if watch.date_from and date_part < watch.date_from:
                continue
            if watch.date_to and date_part > watch.date_to:
                continue
            if not watch.date_to and date_part > end_str:
                continue
            if watch.time_from and time_part and time_part < watch.time_from:
                continue
            if watch.time_to and time_part and time_part > watch.time_to:
                continue

            doc = item.get("doctor") or {}
            clinic = item.get("clinic") or {}
            spec = item.get("specialty") or {}

            doc_id = int(doc["id"]) if doc.get("id") is not None else None
            clinic_id = int(clinic["id"]) if clinic.get("id") is not None else None
            spec_id = int(spec["id"]) if spec.get("id") is not None else watch.specialty_id
            booking_str = item.get("bookingString")

            slots.append(
                AppointmentSlot(
                    slot_key=AppointmentSlot.make_slot_key(
                        date_time=date_time_str,
                        doctor_id=doc_id,
                        clinic_id=clinic_id,
                        specialty_id=spec_id,
                        booking_string=str(booking_str) if booking_str else None,
                    ),
                    date_time=date_time_str,
                    doctor_id=doc_id,
                    doctor_name=str(doc.get("name") or "Unknown doctor"),
                    clinic_id=clinic_id,
                    clinic_name=str(clinic.get("name") or "Unknown clinic"),
                    specialty_id=spec_id,
                    specialty_name=str(spec.get("name") or watch.specialty_name),
                    visit_type=str(item.get("visitType")) if item.get("visitType") else None,
                    booking_string=str(booking_str) if booking_str else None,
                )
            )

        slots.sort(key=lambda s: s.date_time)
        return slots
