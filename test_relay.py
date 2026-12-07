"""Tests for the push relay (run: pytest relay/)."""

from __future__ import annotations

import pytest

from relay import Settings, TokenBox, create_app

TOKEN = "ab" * 32


class FakeAPNs:
    def __init__(self) -> None:
        self.sent: list = []
        self.status = (200, "")

    async def send(self, device_token, sandbox, payload):
        self.sent.append((device_token, sandbox, payload))
        return self.status


@pytest.fixture
def settings() -> Settings:
    return Settings(
        team_id="ABCDE12345",
        key_id="KEY1234567",
        bundle_id="com.example.assistcall",
        private_key="unused",
        secret="x" * 40,
        public_url="https://relay.example.com",
    )


@pytest.fixture
async def client(aiohttp_client, settings):
    apns = FakeAPNs()
    c = await aiohttp_client(create_app(settings, apns))
    c.apns = apns
    return c


async def _register(client, sandbox=True) -> dict:
    resp = await client.post("/v1/register", json={"voip_token": TOKEN, "sandbox": sandbox})
    assert resp.status == 200
    return await resp.json()


async def test_register_and_call(client) -> None:
    reg = await _register(client)
    assert reg["push_url"] == "https://relay.example.com/v1/call"
    assert TOKEN not in reg["relay_token"]

    resp = await client.post(
        "/v1/call",
        json={
            "relay_token": reg["relay_token"],
            "call_id": "0" * 32,
            "caller": "Home Assistant",
            "ring_timeout": 999,
            "extra": "ignored",
        },
    )
    assert resp.status == 200
    assert client.apns.sent == [
        (TOKEN, True, {"call_id": "0" * 32, "caller": "Home Assistant", "ring_timeout": 120})
    ]


async def test_rejects_forged_or_raw_tokens(client) -> None:
    for bad in (TOKEN, "v1.AAAA", "v1." + "A" * 80, ""):
        resp = await client.post("/v1/call", json={"relay_token": bad, "call_id": "0" * 32})
        assert resp.status == 403
    assert client.apns.sent == []


async def test_other_secret_cannot_open(settings) -> None:
    sealed = TokenBox(settings.secret).seal(TOKEN, False)
    assert TokenBox("y" * 40).open(sealed) is None
    assert TokenBox(settings.secret).open(sealed) == (TOKEN, False)


async def test_rate_limit(client) -> None:
    reg = await _register(client)
    statuses = []
    for _ in range(12):
        resp = await client.post(
            "/v1/call", json={"relay_token": reg["relay_token"], "call_id": "1" * 32}
        )
        statuses.append(resp.status)
    assert statuses[:10] == [200] * 10
    assert statuses[10:] == [429, 429]


async def test_dead_token_reported(client) -> None:
    reg = await _register(client)
    client.apns.status = (400, "BadDeviceToken")
    resp = await client.post(
        "/v1/call", json={"relay_token": reg["relay_token"], "call_id": "2" * 32}
    )
    assert resp.status == 410


async def test_validation(client) -> None:
    resp = await client.post("/v1/register", json={"voip_token": "not-hex"})
    assert resp.status == 400
    reg = await _register(client)
    resp = await client.post(
        "/v1/call", json={"relay_token": reg["relay_token"], "call_id": "../etc"}
    )
    assert resp.status == 400
