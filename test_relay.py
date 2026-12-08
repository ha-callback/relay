"""Tests for the push relay (run: pytest relay/)."""

from __future__ import annotations

import pytest

from relay import Settings, TokenBox, create_app

TOKEN = "ab" * 32


class FakeSender:
    def __init__(self) -> None:
        self.sent: list = []
        self.status = (200, "")

    async def send(self, device_token, sandbox, payload, mac_alert=False):
        self.sent.append((device_token, sandbox, payload) + (("mac",) if mac_alert else ()))
        return self.status


@pytest.fixture
def settings() -> Settings:
    return Settings(
        team_id="ABCDE12345",
        key_id="KEY1234567",
        bundle_id="com.example.hacallback",
        private_key="unused",
        secret="x" * 40,
        public_url="https://relay.example.com",
    )


@pytest.fixture
async def client(aiohttp_client, settings):
    apns, fcm = FakeSender(), FakeSender()
    c = await aiohttp_client(create_app(settings, apns, fcm))
    c.apns, c.fcm = apns, fcm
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
    assert TokenBox(settings.secret).open(sealed) == (TOKEN, False, "ios")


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


FCM_TOKEN = "fGx1:APA91b" + "A" * 140


async def test_android_register_and_call(client) -> None:
    resp = await client.post(
        "/v1/register", json={"platform": "android", "fcm_token": FCM_TOKEN}
    )
    assert resp.status == 200
    relay_token = (await resp.json())["relay_token"]
    resp = await client.post(
        "/v1/call", json={"relay_token": relay_token, "call_id": "3" * 32}
    )
    assert resp.status == 200
    assert client.fcm.sent == [
        (FCM_TOKEN, False, {"call_id": "3" * 32, "caller": "Home Assistant", "ring_timeout": 30})
    ]
    assert client.apns.sent == []


async def test_platform_not_configured(aiohttp_client, settings) -> None:
    c = await aiohttp_client(create_app(settings, FakeSender(), None))
    c.app["senders"]["android"] = None
    resp = await c.post("/v1/register", json={"platform": "android", "fcm_token": FCM_TOKEN})
    assert resp.status == 503


async def test_fcm_sender_against_mock_google() -> None:
    """OAuth token exchange, message shape, and dead-token mapping."""
    import json as _json

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import httpx

    from relay import FCM

    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    sa = {"project_id": "demo", "client_email": "relay@demo.iam", "private_key": pem}
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "oauth2.googleapis.com":
            return httpx.Response(200, json={"access_token": "ya29.x", "expires_in": 3600})
        if b"dead" in request.content:
            return httpx.Response(
                404,
                json={"error": {"status": "NOT_FOUND", "details": [{"errorCode": "UNREGISTERED"}]}},
            )
        return httpx.Response(200, json={"name": "projects/demo/messages/1"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        fcm = FCM(sa, http)
        assert await fcm.send("live-token", False, {"call_id": "a", "ring_timeout": 30}) == (200, "")
        assert await fcm.send("dead-token", False, {"call_id": "a"}) == (410, "Unregistered")

    token_requests = [r for r in seen if r.url.host == "oauth2.googleapis.com"]
    assert len(token_requests) == 1  # access token is cached
    send = seen[1]
    assert send.url.path == "/v1/projects/demo/messages:send"
    assert send.headers["authorization"] == "Bearer ya29.x"
    body = _json.loads(send.content)["message"]
    assert body["token"] == "live-token"
    assert body["data"] == {"call_id": "a", "ring_timeout": "30"}
    assert body["android"] == {"priority": "HIGH", "ttl": "0s"}


async def test_macos_register_and_call(client) -> None:
    resp = await client.post(
        "/v1/register", json={"platform": "macos", "device_token": TOKEN, "sandbox": False}
    )
    assert resp.status == 200
    relay_token = (await resp.json())["relay_token"]
    resp = await client.post("/v1/call", json={"relay_token": relay_token, "call_id": "4" * 32})
    assert resp.status == 200
    assert client.apns.sent[-1][-1] == "mac"


def _request(**headers: str):
    from aiohttp.test_utils import make_mocked_request

    return make_mocked_request("POST", "/v1/register", headers=headers)


def test_client_ip_defaults_to_first_forwarded_hop(monkeypatch) -> None:
    from relay import _client_ip

    monkeypatch.delenv("CLIENT_IP_HEADER", raising=False)
    assert _client_ip(_request(**{"X-Forwarded-For": "1.2.3.4, 10.0.0.1"})) == "1.2.3.4"


def test_client_ip_header_is_used_when_configured(monkeypatch) -> None:
    from relay import _client_ip

    monkeypatch.setenv("CLIENT_IP_HEADER", "CF-Connecting-IP")
    request = _request(**{"CF-Connecting-IP": "5.6.7.8", "X-Forwarded-For": "1.2.3.4"})
    assert _client_ip(request) == "5.6.7.8"


def test_missing_key_file_turns_that_platform_off(monkeypatch, tmp_path) -> None:
    from relay import _env_or_file

    monkeypatch.delenv("APNS_PRIVATE_KEY", raising=False)
    monkeypatch.setenv("APNS_PRIVATE_KEY_FILE", str(tmp_path / "missing.p8"))
    assert _env_or_file("APNS_PRIVATE_KEY") is None
