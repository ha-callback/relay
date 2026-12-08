"""Callback push relay.

Holds the APNs key for the App Store build of the app, so Home Assistant
servers never need it. It is stateless:

* POST /v1/register   (called by the app)
      iPhone, iPad, Vision Pro: {"voip_token": "<hex>", "sandbox": false}
      Mac (native, no CallKit): {"platform": "macos", "device_token": "<hex>", "sandbox": false}
      Android: {"platform": "android", "fcm_token": "..."}
  -> {"relay_token": "...", "push_url": "https://<relay>/v1/call"}

  The relay token is the phone's push token encrypted (AES-GCM) with
  RELAY_SECRET. The app hands it to Home Assistant instead of the raw token.

* POST /v1/call       (called by Home Assistant)
      {"relay_token": "...", "call_id": "<32 hex>", "caller": "...", "ring_timeout": 30}
  -> 200 {"ok": true}
     410 {"reason": "Unregistered"}   the phone's token is dead: re-register
     429                                rate limited

The relay only ever sends the fixed call payload, never accepts a raw device
token for /v1/call, and limits how often each phone can be rung. A leaked
relay token can therefore only ring that one phone, a few times.

Configuration (environment variables). Configure iOS, Android or both:
  APNS_TEAM_ID, APNS_KEY_ID, APNS_BUNDLE_ID
  APNS_PRIVATE_KEY        contents of the .p8 file (or APNS_PRIVATE_KEY_FILE)
  FCM_SERVICE_ACCOUNT     Firebase service account JSON with the "Firebase
                          Cloud Messaging API Admin" role
                          (or FCM_SERVICE_ACCOUNT_FILE)
  RELAY_SECRET            long random string; changing it invalidates all
                          relay tokens (apps re-register on next launch)
  PUBLIC_URL              e.g. https://relay.example.com (used in push_url)
  PORT                    default 8080
  CLIENT_IP_HEADER        header with the real client IP set by your proxy,
                          e.g. CF-Connecting-IP behind a Cloudflare Tunnel
                          (default: the first X-Forwarded-For hop)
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

_LOGGER = logging.getLogger("callback_relay")

TOKEN_PREFIX = "v1."
AAD = b"ha-callback-relay-v1"
HEX_RE = re.compile(r"^[0-9a-f]{32,200}$")
FCM_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:\-]{32,4096}$")
FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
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


def _env_or_file(name: str) -> str | None:
    if value := os.environ.get(name):
        return value
    if path := os.environ.get(f"{name}_FILE"):
        if not os.path.exists(path):
            # e.g. only one platform's key in a mounted secrets folder.
            _LOGGER.warning("%s_FILE: %s doesn't exist; ignoring it", name, path)
            return None
        with open(path, encoding="utf-8") as f:
            return f.read()
    return None


@dataclass
class Settings:
    secret: str
    public_url: str
    team_id: str = ""
    key_id: str = ""
    bundle_id: str = ""
    private_key: str = ""  # APNs .p8; empty = iOS disabled
    fcm_service_account: dict | None = None  # empty = Android disabled

    @property
    def apns_enabled(self) -> bool:
        return bool(self.private_key)

    @classmethod
    def from_env(cls) -> Settings:
        secret = os.environ.get("RELAY_SECRET", "")
        if len(secret) < 32:
            raise SystemExit("RELAY_SECRET must be at least 32 characters")
        key = _env_or_file("APNS_PRIVATE_KEY")
        sa = _env_or_file("FCM_SERVICE_ACCOUNT")
        if not key and not sa:
            raise SystemExit("Configure APNs (iOS), FCM (Android), or both")
        return cls(
            secret=secret,
            public_url=os.environ["PUBLIC_URL"].rstrip("/"),
            team_id=os.environ.get("APNS_TEAM_ID", "") if key else "",
            key_id=os.environ.get("APNS_KEY_ID", "") if key else "",
            bundle_id=os.environ.get("APNS_BUNDLE_ID", "") if key else "",
            private_key=(key or "").strip(),
            fcm_service_account=json.loads(sa) if sa else None,
        )


class TokenBox:
    """Seal and open relay tokens."""

    def __init__(self, secret: str) -> None:
        self._aead = AESGCM(hashlib.sha256(secret.encode()).digest())

    def seal(self, push_token: str, sandbox: bool, platform: str = "ios") -> str:
        nonce = secrets.token_bytes(12)
        body = json.dumps(
            {"t": push_token, "s": sandbox, "p": platform, "i": int(time.time())}
        )
        sealed = self._aead.encrypt(nonce, body.encode(), AAD)
        return TOKEN_PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode().rstrip("=")

    def open(self, relay_token: str) -> tuple[str, bool, str] | None:
        """Return (push token, sandbox, platform)."""
        if not relay_token.startswith(TOKEN_PREFIX) or len(relay_token) > 1024:
            return None
        raw = relay_token[len(TOKEN_PREFIX) :]
        try:
            blob = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            body = json.loads(self._aead.decrypt(blob[:12], blob[12:], AAD))
        except (ValueError, InvalidTag):
            return None
        return body["t"], bool(body["s"]), body.get("p", "ios")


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

    async def send(
        self, device_token: str, sandbox: bool, payload: dict, mac_alert: bool = False
    ) -> tuple[int, str]:
        if mac_alert:
            # Native macOS has no CallKit / VoIP pushes: ring with a
            # time-sensitive notification with Answer / Decline buttons.
            payload = {
                "aps": {
                    "alert": {"title": payload["caller"], "body": "Incoming call"},
                    "sound": "default",
                    "interruption-level": "time-sensitive",
                    "category": "HA_CALLBACK",
                },
                **payload,
            }
        resp = await self._client.post(
            f"{APNS_HOSTS[sandbox]}/3/device/{device_token}",
            headers={
                "authorization": f"bearer {self._token()}",
                "apns-topic": self._s.bundle_id if mac_alert else f"{self._s.bundle_id}.voip",
                "apns-push-type": "alert" if mac_alert else "voip",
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


class FCM:
    """Send high-priority data messages through FCM HTTP v1."""

    def __init__(self, service_account: dict, client: httpx.AsyncClient) -> None:
        self._sa = service_account
        self._client = client
        self._token: str | None = None
        self._token_expiry = 0.0

    async def _access_token(self) -> str:
        if self._token and time.time() < self._token_expiry - 300:
            return self._token
        now = int(time.time())
        token_uri = self._sa.get("token_uri", "https://oauth2.googleapis.com/token")
        assertion = jwt.encode(
            {
                "iss": self._sa["client_email"],
                "scope": FCM_SCOPE,
                "aud": token_uri,
                "iat": now,
                "exp": now + 3600,
            },
            self._sa["private_key"],
            algorithm="RS256",
        )
        resp = await self._client.post(
            token_uri,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
        )
        resp.raise_for_status()
        body = resp.json()
        self._token = body["access_token"]
        self._token_expiry = now + int(body.get("expires_in", 3600))
        return self._token

    async def send(self, device_token: str, sandbox: bool, payload: dict) -> tuple[int, str]:
        url = (
            "https://fcm.googleapis.com/v1/projects/"
            f"{self._sa['project_id']}/messages:send"
        )
        message = {
            "message": {
                "token": device_token,
                # Data-only, so the app's service always handles it, even in
                # the background. All values must be strings.
                "data": {k: str(v) for k, v in payload.items()},
                "android": {"priority": "HIGH", "ttl": "0s"},
            }
        }
        resp = await self._client.post(
            url,
            json=message,
            headers={"authorization": f"Bearer {await self._access_token()}"},
        )
        if resp.status_code == 200:
            return 200, ""
        try:
            error = resp.json().get("error", {})
            codes = [
                d.get("errorCode")
                for d in error.get("details", [])
                if isinstance(d, dict) and d.get("errorCode")
            ]
            reason = codes[0] if codes else error.get("status", "Unknown")
        except ValueError:
            reason = "Unknown"
        if resp.status_code == 401:
            self._token = None
        if reason in ("UNREGISTERED", "INVALID_ARGUMENT") or resp.status_code == 404:
            return 410, "Unregistered"
        return resp.status_code, reason


def _client_ip(request: web.Request) -> str:
    # Behind a proxy that sets a trusted client IP header (Cloudflare Tunnel:
    # CF-Connecting-IP), use only that: other headers can be made up.
    if header := os.environ.get("CLIENT_IP_HEADER"):
        return request.headers.get(header, "").strip() or (request.remote or "?")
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


def create_app(
    settings: Settings, apns: APNs | None = None, fcm: FCM | None = None
) -> web.Application:
    app = web.Application(client_max_size=4096)
    box = TokenBox(settings.secret)
    call_limit = RateLimiter(CALL_LIMIT, CALL_WINDOW)
    register_limit = RateLimiter(REGISTER_LIMIT, REGISTER_WINDOW)

    async def on_startup(app: web.Application) -> None:
        app["client"] = httpx.AsyncClient(http2=True, timeout=10)
        app["senders"] = {
            "ios": apns
            or (APNs(settings, app["client"]) if settings.apns_enabled else None),
            "android": fcm
            or (
                FCM(settings.fcm_service_account, app["client"])
                if settings.fcm_service_account
                else None
            ),
        }

    async def on_cleanup(app: web.Application) -> None:
        if "client" in app:
            await app["client"].aclose()

    async def register(request: web.Request) -> web.Response:
        if not register_limit.allow(_client_ip(request)):
            raise web.HTTPTooManyRequests()
        data = await _json(request)
        platform = data.get("platform", "ios")
        if platform == "android":
            token = str(data.get("fcm_token", ""))
            if not FCM_TOKEN_RE.match(token):
                raise web.HTTPBadRequest(text="invalid fcm_token")
            sandbox = False
        elif platform in ("ios", "macos"):
            field = "voip_token" if platform == "ios" else "device_token"
            token = str(data.get(field, "")).lower()
            if not HEX_RE.match(token):
                raise web.HTTPBadRequest(text=f"invalid {field}")
            sandbox = bool(data.get("sandbox", False))
        else:
            raise web.HTTPBadRequest(text="invalid platform")
        sender_platform = "ios" if platform == "macos" else platform
        if request.app["senders"].get(sender_platform) is None:
            raise web.HTTPServiceUnavailable(text=f"{platform} is not configured")
        return web.json_response(
            {
                "relay_token": box.seal(token, sandbox, platform),
                "push_url": f"{settings.public_url}/v1/call",
            }
        )

    async def call(request: web.Request) -> web.Response:
        data = await _json(request)
        opened = box.open(str(data.get("relay_token", "")))
        if opened is None:
            return web.json_response({"reason": "InvalidRelayToken"}, status=403)
        device_token, sandbox, platform = opened
        sender = request.app["senders"].get("ios" if platform == "macos" else platform)
        if sender is None:
            return web.json_response({"reason": "PlatformDisabled"}, status=503)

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
            if platform == "macos":
                status, reason = await sender.send(
                    device_token, sandbox, payload, mac_alert=True
                )
            else:
                status, reason = await sender.send(device_token, sandbox, payload)
        except httpx.HTTPError as err:
            _LOGGER.warning("%s push failed: %s", platform, err)
            return web.json_response({"reason": "PushServiceUnavailable"}, status=502)
        if status == 200:
            return web.json_response({"ok": True})
        if status == 410 or reason in DEAD_REASONS:
            return web.json_response({"reason": "Unregistered"}, status=410)
        _LOGGER.warning("%s push rejected: %s %s", platform, status, reason)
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
    settings = Settings.from_env()
    _LOGGER.info(
        "Apple: %s, Android: %s, public URL: %s",
        f"on ({settings.bundle_id})" if settings.apns_enabled else "off",
        f"on ({settings.fcm_service_account['project_id']})"
        if settings.fcm_service_account
        else "off",
        settings.public_url,
    )
    web.run_app(create_app(settings), port=int(os.environ.get("PORT", "8080")))
