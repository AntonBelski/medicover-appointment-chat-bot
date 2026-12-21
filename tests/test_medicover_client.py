from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from medicover_bot.medicover.auth import MedicoverAuthenticator
from medicover_bot.medicover.client import (
    MedicoverAPIError,
    MedicoverClient,
    match_chat_channels,
)
from medicover_bot.models import AppointmentWatch, MedicoverUser


class FakeResp:
    def __init__(self, status_code: int, json_data: Any = None, text: str = "", headers: dict[str, str] | None = None):
        self.status_code = status_code
        self._json = json_data
        self.text = text
        self.headers = headers or {}

    def json(self) -> Any:
        return self._json


class FakeSession:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.cookies = self

    def set(self, _k: str, _v: str, domain: str | None = None) -> None:
        pass

    def get(self, url: str, **kwargs: Any) -> FakeResp:
        return self.handler("GET", url, kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeResp:
        return self.handler("POST", url, kwargs)


def _authed_user() -> MedicoverUser:
    return MedicoverUser(
        id=1,
        username="1000001",
        password="pw",
        label="TestUser1",
        device_id="dev-1",
        user_agent="Mozilla/5.0 Chrome/133.0.0.0",
        access_token="TOKEN_VALID",
        refresh_token="REFRESH_1",
        token_expires_at=time.time() + 1800,
        auth_status="authenticated",
    )


@pytest.mark.asyncio
async def test_telemedicine_chats_merge_and_match() -> None:
    user = _authed_user()

    def handler(method: str, url: str, _kwargs: dict[str, Any]) -> FakeResp:
        if url.endswith("/telemedicine/api/chats"):
            return FakeResp(
                200,
                {
                    "telemedicineChannels": [
                        {
                            "integrationId": "int-1",
                            "title": "Chat with an internist",
                            "isAvailable": False,
                            "availability": "Mon-Fri 7:00-24:00",
                            "isVideo": False,
                            "specialties": ["10"],
                            "regionId": 204,
                        },
                        {
                            "integrationId": "vid-1",
                            "title": "Video consultation - Internist",
                            "isAvailable": True,
                            "isVideo": True,
                        },
                        {
                            "integrationId": "ped-1",
                            "title": "Chat with a pediatrician",
                            "isAvailable": True,
                            "isVideo": False,
                        },
                    ]
                },
            )
        if url.endswith("/telemedicine/api/chats/ewt"):
            return FakeResp(
                200,
                {
                    "estimatedWaitingTimes": [
                        {"integrationId": "int-1", "isAvailable": True, "ewtInMinutes": 8},
                        {"integrationId": "ped-1", "isAvailable": True, "ewtInMinutes": 4},
                    ]
                },
            )
        if url.endswith("/async-chat/tiles"):
            return FakeResp(404, {})
        raise AssertionError(url)

    auth = MedicoverAuthenticator(user, session_factory=lambda _d: FakeSession(handler), human_delay=False)
    client = MedicoverClient(user, auth)

    channels = await client.get_telemedicine_chats()
    assert len(channels) == 3

    matched = match_chat_channels(channels, keyword="internist")
    assert len(matched) == 1
    assert matched[0].integration_id == "int-1"
    assert matched[0].is_available is True
    assert matched[0].ewt_in_minutes == 8

    # Polish keyword match works too
    channels[0].title = "Czat z internistą"
    assert len(match_chat_channels(channels, keyword="internist")) == 1


@pytest.mark.asyncio
async def test_ewt_failure_is_not_swallowed() -> None:
    user = _authed_user()

    def handler(_m: str, url: str, _k: dict[str, Any]) -> FakeResp:
        if url.endswith("/telemedicine/api/chats"):
            return FakeResp(
                200,
                {"telemedicineChannels": [{"integrationId": "int-1", "title": "Internist", "isAvailable": False}]},
            )
        if url.endswith("/telemedicine/api/chats/ewt"):
            return FakeResp(503, text="Service Unavailable")
        raise AssertionError(url)

    auth = MedicoverAuthenticator(user, session_factory=lambda _d: FakeSession(handler), human_delay=False)
    client = MedicoverClient(user, auth)

    with pytest.raises(MedicoverAPIError) as exc_info:
        await client.get_telemedicine_chats()
    assert exc_info.value.status_code == 503


@pytest.mark.asyncio
async def test_chats_catalog_is_cached_on_routine_polls() -> None:
    user = _authed_user()
    counts = {"chats": 0, "ewt": 0}

    def handler(_m: str, url: str, kwargs: dict[str, Any]) -> FakeResp:
        assert kwargs["headers"]["Referer"] == "https://online24.medicover.pl/telemedicine"
        if url.endswith("/telemedicine/api/chats"):
            counts["chats"] += 1
            return FakeResp(
                200,
                {"telemedicineChannels": [{"integrationId": "int-1", "title": "Chat with an internist", "isAvailable": False}]},
            )
        if url.endswith("/telemedicine/api/chats/ewt"):
            counts["ewt"] += 1
            return FakeResp(
                200,
                {"estimatedWaitingTimes": [{"integrationId": "int-1", "isAvailable": (counts["ewt"] == 2), "ewtInMinutes": 5}]},
            )
        raise AssertionError(url)

    auth = MedicoverAuthenticator(user, session_factory=lambda _d: FakeSession(handler), human_delay=False)
    client = MedicoverClient(user, auth)

    res1 = await client.get_telemedicine_chats(include_async_tiles=False, force_refresh_channels=False)
    res2 = await client.get_telemedicine_chats(include_async_tiles=False, force_refresh_channels=False)
    assert counts["chats"] == 1
    assert counts["ewt"] == 2
    assert res1[0].is_available is False
    assert res2[0].is_available is True


@pytest.mark.asyncio
async def test_appointments_search_and_401_single_refresh() -> None:
    user = _authed_user()
    refresh_calls = 0

    def handler(method: str, url: str, kwargs: dict[str, Any]) -> FakeResp:
        nonlocal refresh_calls
        if "/connect/token" in url:
            refresh_calls += 1
            return FakeResp(
                200,
                {"access_token": "TOKEN_NEW", "refresh_token": "REFRESH_2", "expires_in": 1800},
            )
        if "/appointments/api/v2/search-appointments/slots" in url:
            auth_header = kwargs["headers"].get("Authorization")
            if auth_header == "Bearer TOKEN_VALID":
                return FakeResp(401, text="Unauthorized")
            return FakeResp(
                200,
                {
                    "items": [
                        {
                            "appointmentDate": "2026-12-20T09:30:00",
                            "doctor": {"id": 100, "name": "Dr Jan Kowalski"},
                            "clinic": {"id": 200, "name": "CM Mokotow"},
                            "specialty": {"id": 10, "name": "Internista"},
                            "bookingString": "bs-1",
                        },
                        {
                            "appointmentDate": "2026-12-20T18:30:00",
                            "doctor": {"id": 101, "name": "Dr Late"},
                            "clinic": {"id": 200, "name": "CM Mokotow"},
                            "specialty": {"id": 10, "name": "Internista"},
                            "bookingString": "bs-2",
                        },
                    ]
                },
            )
        raise AssertionError(f"{method} {url}")

    auth = MedicoverAuthenticator(user, session_factory=lambda _d: FakeSession(handler), human_delay=False)
    client = MedicoverClient(user, auth)
    watch = AppointmentWatch(
        id=1,
        user_id=1,
        enabled=True,
        name="Internist morning",
        region_id=204,
        region_name="Warszawa",
        specialty_id=10,
        specialty_name="Internista",
        date_from="2026-12-20",
        date_to="2026-12-21",
        time_from="08:00",
        time_to="12:00",
    )

    slots1, slots2 = await asyncio.gather(
        client.search_appointments(watch),
        client.search_appointments(watch),
    )
    assert refresh_calls == 1
    assert len(slots1) == 1
    assert len(slots2) == 1
    assert slots1[0].doctor_name == "Dr Jan Kowalski"
