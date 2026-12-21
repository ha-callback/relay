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


async def test_call_forwards_subject_and_home_id(client) -> None:
    reg = await _register(client)
    resp = await client.post(
        "/v1/call",
        json={
            "relay_token": reg["relay_token"],
            "call_id": "1" * 32,
            "caller": "Sunny Villa",
            "subject": "Q" * 80,
            "home_id": "0123456789abcdef0123456789abcdef",
        },
    )
    assert resp.status == 200
    assert client.apns.sent[-1][2] == {
        "call_id": "1" * 32,
        "caller": "Sunny Villa",
        "ring_timeout": 30,
        "subject": "Q" * 64,
        "home_id": "0123456789abcdef0123456789abcdef",
    }

    # A home_id that isn't an id is dropped, not forwarded.
    resp = await client.post(
        "/v1/call",
        json={"relay_token": reg["relay_token"], "call_id": "2" * 32, "home_id": "x y"},
    )
    assert resp.status == 200
    assert "home_id" not in client.apns.sent[-1][2]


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


# --- Stats -----------------------------------------------------------------

STATS_PASSWORD = "p" * 20


def _auth(password: str = STATS_PASSWORD) -> dict:
    import base64

    return {"Authorization": "Basic " + base64.b64encode(f"me:{password}".encode()).decode()}


@pytest.fixture
async def stats_client(aiohttp_client, settings):
    settings.stats_password = STATS_PASSWORD
    apns, fcm = FakeSender(), FakeSender()
    c = await aiohttp_client(create_app(settings, apns, fcm))
    c.apns, c.fcm = apns, fcm
    return c


async def _ring(client, relay_token: str, call_id: str = "5" * 32):
    return await client.post("/v1/call", json={"relay_token": relay_token, "call_id": call_id})


async def _stats(client, query: str = "") -> dict:
    resp = await client.get(f"/stats.json{query}", headers=_auth())
    assert resp.status == 200
    return await resp.json()


async def test_stats_are_off_without_a_password(client) -> None:
    resp = await client.get("/stats.json", headers=_auth())
    assert resp.status == 404


async def test_stats_page_is_off_without_a_password(client) -> None:
    resp = await client.get("/stats", headers=_auth())
    assert resp.status == 404


async def test_stats_ask_for_the_password(stats_client) -> None:
    resp = await stats_client.get("/stats")
    assert resp.status == 401
    assert resp.headers["WWW-Authenticate"].startswith("Basic ")


async def test_stats_refuse_a_wrong_password(stats_client) -> None:
    resp = await stats_client.get("/stats.json", headers=_auth("wrong" * 4))
    assert resp.status == 401


async def test_stats_stop_answering_after_many_wrong_passwords(stats_client) -> None:
    for _ in range(10):
        await stats_client.get("/stats.json", headers=_auth("wrong" * 4))
    resp = await stats_client.get("/stats.json", headers=_auth())
    assert resp.status == 429


async def test_stats_count_registrations(stats_client) -> None:
    await _register(stats_client)
    assert (await _stats(stats_client))["totals"]["registrations"] == {"ios": {"registered": 1}}


async def test_stats_count_invalid_registrations(stats_client) -> None:
    await stats_client.post("/v1/register", json={"voip_token": "not-hex"})
    assert (await _stats(stats_client))["totals"]["registrations"] == {"ios": {"invalid": 1}}


async def test_stats_count_rings_sent(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["totals"]["rings"] == {"ios": {"sent": 1}}


async def test_stats_count_todays_rings(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["day"]["rings"] == {"ios": {"sent": 1}}


async def test_stats_count_rings_sent_per_day(stats_client) -> None:
    from datetime import UTC, datetime

    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    days = (await _stats(stats_client))["rings_per_day"]
    assert days[datetime.now(UTC).date().isoformat()] == 1


async def test_stats_count_rings_sent_per_hour(stats_client) -> None:
    from datetime import UTC, datetime

    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    hours = (await _stats(stats_client))["day"]["rings_per_hour"]
    assert hours[f"{datetime.now(UTC).hour:02d}"] == {"ios": 1}


async def test_stats_count_each_phone_once(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["totals"]["phones_rung"] == 1


async def test_stats_count_dead_phones(stats_client) -> None:
    reg = await _register(stats_client)
    stats_client.apns.status = (400, "BadDeviceToken")
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["totals"]["rings"] == {"ios": {"unregistered": 1}}


async def test_stats_keep_why_apple_refused(stats_client) -> None:
    reg = await _register(stats_client)
    stats_client.apns.status = (400, "TopicDisallowed")
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["day"]["rejections"] == {"ios": {"TopicDisallowed": 1}}


async def test_stats_count_invalid_relay_tokens(stats_client) -> None:
    await _ring(stats_client, "v1.AAAA")
    assert (await _stats(stats_client))["totals"]["rings"] == {"unknown": {"invalid_relay_token": 1}}


async def test_stats_count_rate_limited_rings(stats_client) -> None:
    reg = await _register(stats_client)
    for _ in range(11):
        await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["totals"]["rings"]["ios"]["rate_limited"] == 1


async def test_stats_time_pushes(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client))["push_times"]["ios"]["pushes"] == 1


async def test_stats_say_which_platforms_are_on(stats_client) -> None:
    assert (await _stats(stats_client))["platforms"] == {"apple": True, "android": True}


async def test_stats_show_the_chosen_day(stats_client) -> None:
    assert (await _stats(stats_client, "?day=2026-11-30"))["day"]["date"] == "2026-11-30"


async def test_stats_chosen_day_has_its_own_counts(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    assert (await _stats(stats_client, "?day=2020-01-01"))["day"]["rings"] == {}


async def test_stats_refuse_a_malformed_day(stats_client) -> None:
    resp = await stats_client.get("/stats.json?day=yesterday", headers=_auth())
    assert resp.status == 400


async def test_stats_never_contain_tokens_or_callers(stats_client) -> None:
    reg = await _register(stats_client)
    await stats_client.post(
        "/v1/call", json={"relay_token": reg["relay_token"], "call_id": "6" * 32, "caller": "Front door"}
    )
    for path in ("/stats", "/stats.json"):
        text = await (await stats_client.get(path, headers=_auth())).text()
        assert TOKEN not in text
        assert reg["relay_token"] not in text
        assert "Front door" not in text
        assert "6" * 32 not in text


async def test_stats_page_shows_rings_sent(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    text = await (await stats_client.get("/stats", headers=_auth())).text()
    assert "<b>1</b>rings sent" in text


async def test_stats_page_links_each_day(stats_client) -> None:
    from datetime import UTC, datetime

    text = await (await stats_client.get("/stats", headers=_auth())).text()
    assert f"href='?day={datetime.now(UTC).date().isoformat()}'" in text


async def test_stats_page_is_not_cached(stats_client) -> None:
    resp = await stats_client.get("/stats", headers=_auth())
    assert resp.headers["Cache-Control"] == "no-store"


class Clock:
    def __init__(self, now: float = 1_796_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_stats_survive_a_restart(tmp_path) -> None:
    from relay import Stats

    path = str(tmp_path / "stats.sqlite3")
    first = Stats(path, key="k")
    first.sent("ios", TOKEN, 0.2)
    first.close()
    assert Stats(path, key="k").snapshot()["totals"]["rings"] == {"ios": {"sent": 1}}


def test_stats_file_has_no_push_tokens(tmp_path) -> None:
    from relay import Stats

    path = tmp_path / "stats.sqlite3"
    stats = Stats(str(path), key="k")
    stats.sent("ios", TOKEN, 0.2)
    stats.close()
    assert TOKEN.encode() not in b"".join(p.read_bytes() for p in tmp_path.iterdir())


def test_stats_forget_what_is_older_than_they_keep() -> None:
    from relay import Stats

    clock = Clock()
    stats = Stats(clock=clock, keep_days=10)
    stats.sent("ios", TOKEN, 0.2)
    clock.now += 11 * 86400
    stats.registered("ios", "registered")
    assert stats.snapshot()["totals"]["rings"] == {}


def test_stats_hours_follow_the_time_zone() -> None:
    from datetime import UTC, datetime
    from zoneinfo import ZoneInfo

    from relay import Stats

    # 23:30 UTC is 10:30 the next day in Sydney (summer time).
    clock = Clock(datetime(2026, 12, 8, 23, 30, tzinfo=UTC).timestamp())
    stats = Stats(clock=clock)
    stats.sent("ios", TOKEN, 0.2)
    day = stats.snapshot(ZoneInfo("Australia/Sydney"))["day"]
    assert (day["date"], day["rings_per_hour"]["10"]) == ("2026-12-09", {"ios": 1})


def test_stats_hours_stop_at_the_current_hour_today() -> None:
    from datetime import UTC, datetime

    from relay import Stats

    stats = Stats(clock=Clock(datetime(2026, 12, 9, 5, 10, tzinfo=UTC).timestamp()))
    assert list(stats.snapshot()["day"]["rings_per_hour"]) == ["00", "01", "02", "03", "04", "05"]


def test_stats_show_thirty_days() -> None:
    from relay import Stats

    assert len(Stats().snapshot()["rings_per_day"]) == 30


def test_percentile_is_nearest_rank() -> None:
    from relay import _percentile

    assert _percentile([0.1, 0.2, 0.3, 0.4], 50) == 0.2


def test_short_stats_password_is_refused(monkeypatch) -> None:
    from relay import _stats_password

    monkeypatch.setenv("STATS_PASSWORD", "short")
    with pytest.raises(SystemExit):
        _stats_password()


def test_unknown_stats_time_zone_is_refused(monkeypatch) -> None:
    from relay import _stats_timezone

    monkeypatch.setenv("STATS_TIMEZONE", "Mars/Olympus")
    with pytest.raises(SystemExit):
        _stats_timezone()


def test_stats_hours_split_by_platform() -> None:
    from datetime import UTC, datetime

    from relay import Stats

    stats = Stats(clock=Clock(datetime(2026, 12, 9, 5, 10, tzinfo=UTC).timestamp()))
    stats.sent("ios", TOKEN, 0.2)
    stats.sent("android", "fcm-token", 0.2)
    assert stats.snapshot()["day"]["rings_per_hour"]["05"] == {"ios": 1, "android": 1}


async def test_stats_page_colours_hours_by_platform(stats_client) -> None:
    reg = await _register(stats_client)
    await _ring(stats_client, reg["relay_token"])
    text = await (await stats_client.get("/stats", headers=_auth())).text()
    assert "<span class='seg ios'" in text


# --- Origin check (ORIGIN_HEADER / ORIGIN_SECRET) ----------------------------

PRIMARY = ("X-Origin-Primary", "a" * 32)
SECONDARY = ("X-Origin-Secondary", "b" * 32)


@pytest.fixture
async def origin_client(aiohttp_client, settings):
    settings.origin_checks = [PRIMARY, SECONDARY]
    c = await aiohttp_client(create_app(settings, FakeSender(), FakeSender()))
    return c


def _register_with(client, headers: dict):
    return client.post(
        "/v1/register", json={"voip_token": TOKEN, "sandbox": True}, headers=headers
    )


async def test_origin_check_refuses_requests_without_the_header(origin_client) -> None:
    resp = await _register_with(origin_client, {})
    assert resp.status == 403


async def test_origin_check_refuses_a_wrong_value(origin_client) -> None:
    resp = await _register_with(origin_client, {PRIMARY[0]: "c" * 32})
    assert resp.status == 403


async def test_origin_check_accepts_the_primary_pair(origin_client) -> None:
    resp = await _register_with(origin_client, {PRIMARY[0]: PRIMARY[1]})
    assert resp.status == 200


async def test_origin_check_accepts_the_secondary_pair(origin_client) -> None:
    resp = await _register_with(origin_client, {SECONDARY[0]: SECONDARY[1]})
    assert resp.status == 200


async def test_origin_check_refuses_one_pairs_value_under_the_other_header(
    origin_client,
) -> None:
    resp = await _register_with(origin_client, {PRIMARY[0]: SECONDARY[1]})
    assert resp.status == 403


async def test_origin_check_leaves_healthz_open(origin_client) -> None:
    resp = await origin_client.get("/healthz")
    assert resp.status == 200


async def test_origin_check_is_off_by_default(client) -> None:
    resp = await _register_with(client, {})
    assert resp.status == 200


def _clear_origin_env(monkeypatch) -> None:
    for suffix in ("", "_SECONDARY"):
        for name in (f"ORIGIN_HEADER{suffix}", f"ORIGIN_SECRET{suffix}"):
            monkeypatch.delenv(name, raising=False)
            monkeypatch.delenv(f"{name}_FILE", raising=False)


def test_origin_checks_read_both_pairs_primary_first(monkeypatch) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    monkeypatch.setenv("ORIGIN_HEADER", PRIMARY[0])
    monkeypatch.setenv("ORIGIN_SECRET", PRIMARY[1])
    monkeypatch.setenv("ORIGIN_HEADER_SECONDARY", SECONDARY[0])
    monkeypatch.setenv("ORIGIN_SECRET_SECONDARY", SECONDARY[1])
    assert _origin_checks() == [PRIMARY, SECONDARY]


def test_origin_checks_allow_only_the_secondary_pair(monkeypatch) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    monkeypatch.setenv("ORIGIN_HEADER_SECONDARY", SECONDARY[0])
    monkeypatch.setenv("ORIGIN_SECRET_SECONDARY", SECONDARY[1])
    assert _origin_checks() == [SECONDARY]


def test_origin_checks_are_empty_when_unset(monkeypatch) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    assert _origin_checks() == []


def test_origin_checks_need_a_value_with_a_header(monkeypatch) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    monkeypatch.setenv("ORIGIN_HEADER", PRIMARY[0])
    with pytest.raises(SystemExit):
        _origin_checks()


def test_origin_checks_refuse_a_short_secret(monkeypatch) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    monkeypatch.setenv("ORIGIN_HEADER", PRIMARY[0])
    monkeypatch.setenv("ORIGIN_SECRET", "short")
    with pytest.raises(SystemExit):
        _origin_checks()


def test_origin_checks_refuse_a_bad_header_name(monkeypatch) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    monkeypatch.setenv("ORIGIN_HEADER", "X Origin: Secret")
    monkeypatch.setenv("ORIGIN_SECRET", PRIMARY[1])
    with pytest.raises(SystemExit):
        _origin_checks()


def test_origin_checks_read_the_secret_from_a_file(monkeypatch, tmp_path) -> None:
    from relay import _origin_checks

    _clear_origin_env(monkeypatch)
    path = tmp_path / "origin_secret"
    path.write_text(PRIMARY[1] + "\n")
    monkeypatch.setenv("ORIGIN_HEADER", PRIMARY[0])
    monkeypatch.setenv("ORIGIN_SECRET_FILE", str(path))
    assert _origin_checks() == [PRIMARY]


# --- Version on the stats page (RELAY_VERSION / RELAY_COMMIT) -----------------


def test_version_text_shows_a_tagged_release() -> None:
    from relay import _version_text

    assert _version_text({"release": "1.0.1", "commit": "abc1234"}) == "Version 1.0.1 (abc1234)"


def test_version_text_counts_commits_since_the_tag() -> None:
    from relay import _version_text

    text = _version_text({"release": "1.0.1-2-gabc1234", "commit": "abc1234"})
    assert text == "Version 1.0.1 + 2 commits (abc1234)"


def test_version_text_without_a_tag_shows_only_the_commit() -> None:
    from relay import _version_text

    assert _version_text({"release": "abc1234", "commit": "abc1234"}) == "Version unknown (abc1234)"


def test_version_text_says_when_it_is_not_set() -> None:
    from relay import _version_text

    assert "not set" in _version_text({"release": "", "commit": ""})


def test_version_badge_shows_the_release() -> None:
    from relay import _version_badge

    assert ">v1.0.1<" in _version_badge({"release": "1.0.1", "commit": "abc1234"})


def test_version_badge_shows_commits_since_the_tag() -> None:
    from relay import _version_badge

    assert ">v1.0.1+2<" in _version_badge({"release": "1.0.1-2-gabc1234", "commit": "abc1234"})


def test_version_badge_says_when_it_is_not_set() -> None:
    from relay import _version_badge

    assert "version not set" in _version_badge({"release": "", "commit": ""})


async def test_stats_json_includes_the_version(aiohttp_client, settings) -> None:
    settings.stats_password = STATS_PASSWORD
    settings.version, settings.commit = "1.0.1", "abc1234"
    client = await aiohttp_client(create_app(settings, FakeSender(), FakeSender()))
    assert (await _stats(client))["version"] == {"release": "1.0.1", "commit": "abc1234"}


async def test_stats_page_shows_the_version(aiohttp_client, settings) -> None:
    settings.stats_password = STATS_PASSWORD
    settings.version, settings.commit = "1.0.1", "abc1234"
    client = await aiohttp_client(create_app(settings, FakeSender(), FakeSender()))
    page = await (await client.get("/stats", headers=_auth())).text()
    assert "<span class=version>v1.0.1</span>" in page


def test_settings_read_the_version_without_its_v(monkeypatch) -> None:
    from relay import Settings

    monkeypatch.setenv("RELAY_SECRET", "x" * 40)
    monkeypatch.setenv("PUBLIC_URL", "https://relay.example.com")
    monkeypatch.setenv("APNS_PRIVATE_KEY", "unused")
    monkeypatch.setenv("RELAY_VERSION", "v1.0.1")
    monkeypatch.setenv("RELAY_COMMIT", "abc1234")
    for name in ("ORIGIN_HEADER", "ORIGIN_SECRET", "ORIGIN_HEADER_SECONDARY", "ORIGIN_SECRET_SECONDARY",
                 "STATS_PASSWORD", "STATS_PASSWORD_FILE"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert (settings.version, settings.commit) == ("1.0.1", "abc1234")


# Keeping connections to Apple and Google open between rings.


def _apns_settings() -> Settings:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return Settings(
        team_id="ABCDE12345",
        key_id="KEY1234567",
        bundle_id="com.example.hacallback",
        private_key=pem,
        secret="x" * 40,
        public_url="https://relay.example.com",
    )


def _failing_then(errors: list, seen: list):
    """A transport that raises each error in turn, then answers 200."""
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if errors:
            raise errors.pop(0)
        return httpx.Response(200)

    return httpx.MockTransport(handler)


async def test_push_client_keeps_idle_connections_open_for_an_hour() -> None:
    from relay import push_client

    client = push_client()
    try:
        assert client._transport._pool._keepalive_expiry == 60 * 60
    finally:
        await client.aclose()


async def test_push_client_uses_http2() -> None:
    from relay import push_client

    client = push_client()
    try:
        assert client._transport._pool._http2
    finally:
        await client.aclose()


async def test_apns_retries_once_when_the_kept_connection_was_closed() -> None:
    import httpx

    from relay import APNs

    seen: list = []
    transport = _failing_then([httpx.RemoteProtocolError("closed")], seen)
    async with httpx.AsyncClient(transport=transport) as http:
        result = await APNs(_apns_settings(), http).send(TOKEN, False, {"call_id": "a"})

    assert result == (200, "")
    assert len(seen) == 2


async def test_apns_retries_once_when_it_cannot_connect() -> None:
    import httpx

    from relay import APNs

    seen: list = []
    transport = _failing_then([httpx.ConnectError("refused")], seen)
    async with httpx.AsyncClient(transport=transport) as http:
        result = await APNs(_apns_settings(), http).send(TOKEN, False, {"call_id": "a"})

    assert result == (200, "")
    assert len(seen) == 2


async def test_apns_gives_up_after_the_retry_fails_too() -> None:
    import httpx

    from relay import APNs

    seen: list = []
    errors = [httpx.RemoteProtocolError("closed"), httpx.RemoteProtocolError("closed")]
    async with httpx.AsyncClient(transport=_failing_then(errors, seen)) as http:
        with pytest.raises(httpx.RemoteProtocolError):
            await APNs(_apns_settings(), http).send(TOKEN, False, {"call_id": "a"})

    assert len(seen) == 2


async def test_apns_does_not_retry_a_timeout_so_a_phone_never_rings_twice() -> None:
    import httpx

    from relay import APNs

    seen: list = []
    async with httpx.AsyncClient(transport=_failing_then([httpx.ReadTimeout("slow")], seen)) as http:
        with pytest.raises(httpx.ReadTimeout):
            await APNs(_apns_settings(), http).send(TOKEN, False, {"call_id": "a"})

    assert len(seen) == 1


async def test_fcm_retries_once_when_the_kept_connection_was_closed() -> None:
    import httpx

    from relay import FCM

    fcm = FCM({"project_id": "demo", "client_email": "x", "private_key": "unused"}, None)
    fcm._token, fcm._token_expiry = "ya29.x", 10**12  # skip the token exchange
    seen: list = []
    transport = _failing_then([httpx.RemoteProtocolError("closed")], seen)
    async with httpx.AsyncClient(transport=transport) as http:
        fcm._client = http
        result = await fcm.send("live-token", False, {"call_id": "a"})

    assert result == (200, "")
    assert len(seen) == 2


async def test_fcm_token_exchange_retries_once_when_the_connection_was_closed() -> None:
    import httpx

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from relay import FCM

    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    seen: list = []
    errors = [httpx.RemoteProtocolError("closed")]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if errors:
            raise errors.pop(0)
        return httpx.Response(200, json={"access_token": "ya29.x", "expires_in": 3600})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        fcm = FCM({"project_id": "demo", "client_email": "x", "private_key": pem}, http)
        assert await fcm._access_token() == "ya29.x"

    assert len(seen) == 2
