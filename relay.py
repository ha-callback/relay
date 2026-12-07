"""Assist Call push relay.

Holds the APNs key for the App Store build of the app, so Home Assistant
servers never need it. It is stateless:

* POST /v1/register   (called by the app)
      {"voip_token": "<hex>", "sandbox": false}
  -> {"relay_token": "...", "push_url": "https://<relay>/v1/call"}

  The relay token is the phone's VoIP token encrypted (AES-GCM) with
  RELAY_SECRET. The app hands it to Home Assistant instead of the raw token.

* POST /v1/call       (called by Home Assistant)
      {"relay_token": "...", "call_id": "<32 hex>", "caller": "...", "ring_timeout": 30}
  -> 200 {"ok": true}
     410 {"reason": "Unregistered"}   the phone's token is dead: re-register
     429                                rate limited

The relay only ever sends the fixed call payload, never accepts a raw device
token for /v1/call, and limits how often each phone can be rung. A leaked
relay token can therefore only ring that one phone, a few times.

Configuration (environment variables):
  APNS_TEAM_ID, APNS_KEY_ID, APNS_BUNDLE_ID
  APNS_PRIVATE_KEY        contents of the .p8 file (or APNS_PRIVATE_KEY_FILE)
  RELAY_SECRET            long random string; changing it invalidates all
                          relay tokens (apps re-register on next launch)
  PUBLIC_URL              e.g. https://relay.example.com (used in push_url)
  PORT                    default 8080
"""

from __future__ import annotations

import base64
from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import json
import logging
import os
import re
import secrets
import time

from aiohttp import web
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import httpx
import jwt

_LOGGER = logging.getLogger("assist_call_relay")

TOKEN_PREFIX = "v1."
AAD = b"assist-call-relay-v1"
HEX_RE = re.compile(r"^[0-9a-f]{32,200}$")
CALL_ID_RE = re.compile(r"^[0-9a-f]{32}$")

# Rings per phone: at most CALL_LIMIT within CALL_WINDOW seconds.
CALL_LIMIT = 10
CALL_WINDOW = 600
# Registrations per client IP per hour.
REGISTER_LIMIT = 30
REGISTER_WINDOW = 3600

APNS_HOSTS = {
    False: "https://api.push.apple.com",
    True: "https://api.sandbox.push.apple.com",
}
DEAD_REASONS = {"BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic"}


@dataclass
class Settings:
    team_id: str
    key_id: str
    bundle_id: str
    private_key: str
    secret: str
    public_url: str

    @classmethod
    def from_env(cls) -> Settings:
        key = os.environ.get("APNS_PRIVATE_KEY")
        if not key and (path := os.environ.get("APNS_PRIVATE_KEY_FILE")):
            with open(path, encoding="utf-8") as f:
                key = f.read()
        secret = os.environ.get("RELAY_SECRET", "")
        if len(secret) < 32:
            raise SystemExit("RELAY_SECRET must be at least 32 characters")
        if not key:
            raise SystemExit("Set APNS_PRIVATE_KEY or APNS_PRIVATE_KEY_FILE")
        return cls(
            team_id=os.environ["APNS_TEAM_ID"],
            key_id=os.environ["APNS_KEY_ID"],
            bundle_id=os.environ["APNS_BUNDLE_ID"],
            private_key=key.strip(),
            secret=secret,
            public_url=os.environ["PUBLIC_URL"].rstrip("/"),
        )


class TokenBox:
    """Seal and open relay tokens."""

    def __init__(self, secret: str) -> None:
        self._aead = AESGCM(hashlib.sha256(secret.encode()).digest())

    def seal(self, voip_token: str, sandbox: bool) -> str:
        nonce = secrets.token_bytes(12)
        body = json.dumps({"t": voip_token, "s": sandbox, "i": int(time.time())})
        sealed = self._aead.encrypt(nonce, body.encode(), AAD)
        return TOKEN_PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode().rstrip("=")

    def open(self, relay_token: str) -> tuple[str, bool] | None:
        if not relay_token.startswith(TOKEN_PREFIX) or len(relay_token) > 1024:
            return None
        raw = relay_token[len(TOKEN_PREFIX) :]
        try:
            blob = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            body = json.loads(self._aead.decrypt(blob[:12], blob[12:], AAD))
        except (ValueError, InvalidTag):
            return None
        return body["t"], bool(body["s"])


class RateLimiter:
    """Sliding-window limiter, per process (good enough for one instance)."""

    def __init__(self, limit: int, window: float) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        if len(self._hits) > 100_000:  # crude memory bound
            self._hits.clear()
        return True


class APNs:
    """Send VoIP pushes."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient) -> None:
        self._s = settings
        self._client = client
        self._jwt: str | None = None
        self._jwt_at = 0.0

    def _token(self) -> str:
        if self._jwt is None or time.time() - self._jwt_at > 50 * 60:
            self._jwt_at = time.time()
            self._jwt = jwt.encode(
                {"iss": self._s.team_id, "iat": int(self._jwt_at)},
                self._s.private_key,
                algorithm="ES256",
                headers={"kid": self._s.key_id},
            )
        return self._jwt

    async def send(self, device_token: str, sandbox: bool, payload: dict) -> tuple[int, str]:
        resp = await self._client.post(
            f"{APNS_HOSTS[sandbox]}/3/device/{device_token}",
            headers={
                "authorization": f"bearer {self._token()}",
                "apns-topic": f"{self._s.bundle_id}.voip",
                "apns-push-type": "voip",
                "apns-priority": "10",
                "apns-expiration": "0",
            },
            content=json.dumps(payload).encode(),
        )
        if resp.status_code == 200:
            return 200, ""
        try:
            reason = resp.json().get("reason", "Unknown")
        except ValueError:
            reason = "Unknown"
        if reason in ("ExpiredProviderToken", "InvalidProviderToken"):
            self._jwt = None
        return resp.status_code, reason


def _client_ip(request: web.Request) -> str:
    # Behind a load balancer the first X-Forwarded-For hop is the client.
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() or (request.remote or "?")


async def _json(request: web.Request) -> dict:
    if request.content_length is not None and request.content_length > 4096:
        raise web.HTTPRequestEntityTooLarge(max_size=4096, actual_size=request.content_length)
    try:
        data = await request.json()
    except ValueError:
        raise web.HTTPBadRequest(text="invalid json") from None
    if not isinstance(data, dict):
        raise web.HTTPBadRequest(text="invalid json")
    return data


def create_app(settings: Settings, apns: APNs | None = None) -> web.Application:
    app = web.Application(client_max_size=4096)
    box = TokenBox(settings.secret)
    call_limit = RateLimiter(CALL_LIMIT, CALL_WINDOW)
    register_limit = RateLimiter(REGISTER_LIMIT, REGISTER_WINDOW)

    async def on_startup(app: web.Application) -> None:
        if apns is None:
            app["client"] = httpx.AsyncClient(http2=True, timeout=10)
            app["apns"] = APNs(settings, app["client"])
        else:
            app["apns"] = apns

    async def on_cleanup(app: web.Application) -> None:
        if "client" in app:
            await app["client"].aclose()

    async def register(request: web.Request) -> web.Response:
        if not register_limit.allow(_client_ip(request)):
            raise web.HTTPTooManyRequests()
        data = await _json(request)
        token = str(data.get("voip_token", "")).lower()
        if not HEX_RE.match(token):
            raise web.HTTPBadRequest(text="invalid voip_token")
        return web.json_response(
            {
                "relay_token": box.seal(token, bool(data.get("sandbox", False))),
                "push_url": f"{settings.public_url}/v1/call",
            }
        )

    async def call(request: web.Request) -> web.Response:
        data = await _json(request)
        opened = box.open(str(data.get("relay_token", "")))
        if opened is None:
            return web.json_response({"reason": "InvalidRelayToken"}, status=403)
        device_token, sandbox = opened

        call_id = str(data.get("call_id", ""))
        caller = str(data.get("caller", "Home Assistant"))[:64] or "Home Assistant"
        try:
            ring_timeout = min(max(int(data.get("ring_timeout", 30)), 10), 120)
        except (TypeError, ValueError):
            ring_timeout = 30
        if not CALL_ID_RE.match(call_id):
            raise web.HTTPBadRequest(text="invalid call_id")

        limit_key = hashlib.sha256(device_token.encode()).hexdigest()
        if not call_limit.allow(limit_key):
            return web.json_response({"reason": "TooManyCalls"}, status=429)

        payload = {"call_id": call_id, "caller": caller, "ring_timeout": ring_timeout}
        try:
            status, reason = await request.app["apns"].send(device_token, sandbox, payload)
        except httpx.HTTPError as err:
            _LOGGER.warning("APNs connection failed: %s", err)
            return web.json_response({"reason": "ApnsUnavailable"}, status=502)
        if status == 200:
            return web.json_response({"ok": True})
        if status == 410 or reason in DEAD_REASONS:
            return web.json_response({"reason": "Unregistered"}, status=410)
        _LOGGER.warning("APNs rejected push: %s %s", status, reason)
        return web.json_response({"reason": reason}, status=502)

    async def health(request: web.Request) -> web.Response:
        return web.Response(text="ok")

    app.router.add_post("/v1/register", register)
    app.router.add_post("/v1/call", call)
    app.router.add_get("/healthz", health)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    web.run_app(create_app(Settings.from_env()), port=int(os.environ.get("PORT", "8080")))
