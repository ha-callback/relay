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
  STATS_PASSWORD          turns on GET /stats (a page) and /stats.json,
                          behind HTTP Basic auth with this password (any
                          user name); at least 16 characters
                          (or STATS_PASSWORD_FILE). Unset = no stats pages.
  ORIGIN_HEADER, ORIGIN_SECRET
                          only answer requests carrying this header with this
                          value (at least 32 characters), e.g. one added by a
                          Cloudflare rule, so nobody can go around the proxy.
                          Both are yours to choose; /healthz is always open.
                          (or ORIGIN_HEADER_FILE, ORIGIN_SECRET_FILE)
  ORIGIN_HEADER_SECONDARY, ORIGIN_SECRET_SECONDARY
                          a second pair that is also accepted, e.g. while
                          changing the secret or moving to another proxy.
                          Unset both pairs = no check.
  RELAY_VERSION, RELAY_COMMIT
                          set by the image build (git describe without the
                          "v", e.g. 1.0.0 or 1.0.0-2-g5848468, and the short
                          commit); shown on the stats page

Stats are counts and timings only (no tokens, addresses, call ids or caller
names), kept in memory since the relay started.
"""

from __future__ import annotations

import base64
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, timezone
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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
# A Home Assistant instance id (tells apps with several homes which one calls).
HOME_ID_RE = re.compile(r"^[0-9A-Za-z_-]{1,64}$")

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

# How long an idle connection to Apple or Google stays open. Calls are rare,
# and httpx's default (5 s) meant nearly every ring paid for a new TCP + TLS
# handshake from Singapore. Apple asks providers to keep connections open.
PUSH_KEEPALIVE = 60 * 60
# Errors where the push can't have been delivered (the connection was gone
# before Apple or Google answered), so trying once more on a fresh
# connection can't ring a phone twice. Timeouts aren't here: by then the
# push may have gone out.
RETRYABLE = (httpx.ConnectError, httpx.RemoteProtocolError)


def push_client() -> httpx.AsyncClient:
    """The one HTTP/2 client every push and token request shares."""
    return httpx.AsyncClient(
        http2=True, timeout=10, limits=httpx.Limits(keepalive_expiry=PUSH_KEEPALIVE)
    )


async def post_with_retry(client: httpx.AsyncClient, url: str, **kwargs) -> httpx.Response:
    """POST, trying once more if a kept-open connection turned out to be closed."""
    try:
        return await client.post(url, **kwargs)
    except RETRYABLE as err:
        _LOGGER.info("connection to %s was closed (%s); retrying", httpx.URL(url).host, err)
        return await client.post(url, **kwargs)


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
    stats_password: str = ""  # empty = no /stats
    stats_timezone: str = "UTC"  # days and hours on the stats page
    # (header, value) pairs; a request needs one of them. Empty = no check.
    origin_checks: list[tuple[str, str]] = field(default_factory=list)
    version: str = ""  # RELAY_VERSION, from the build; empty = not set
    commit: str = ""  # RELAY_COMMIT, from the build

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
            stats_password=_stats_password(),
            stats_timezone=str(_stats_timezone()),
            origin_checks=_origin_checks(),
            version=os.environ.get("RELAY_VERSION", "").strip().removeprefix("v"),
            commit=os.environ.get("RELAY_COMMIT", "").strip(),
        )


def _stats_password() -> str:
    password = (_env_or_file("STATS_PASSWORD") or "").strip()
    if password and len(password) < 16:
        raise SystemExit("STATS_PASSWORD must be at least 16 characters")
    return password


HEADER_NAME_RE = re.compile(r"[A-Za-z0-9-]{1,64}")


def _origin_checks() -> list[tuple[str, str]]:
    """The ORIGIN_HEADER / ORIGIN_SECRET pairs that are set (primary first)."""
    checks = []
    for suffix in ("", "_SECONDARY"):
        name = (_env_or_file(f"ORIGIN_HEADER{suffix}") or "").strip()
        value = (_env_or_file(f"ORIGIN_SECRET{suffix}") or "").strip()
        if not name and not value:
            continue
        if not name or not value:
            raise SystemExit(f"Set both ORIGIN_HEADER{suffix} and ORIGIN_SECRET{suffix}, or neither")
        if not HEADER_NAME_RE.fullmatch(name):
            raise SystemExit(f"ORIGIN_HEADER{suffix} must be letters, digits and hyphens")
        if len(value) < 32:
            raise SystemExit(f"ORIGIN_SECRET{suffix} must be at least 32 characters")
        checks.append((name, value))
    return checks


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

    def _recent(self, key: str) -> deque[float]:
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > self.window:
            hits.popleft()
        return hits

    def blocked(self, key: str) -> bool:
        """Whether `key` has used up its limit, without counting a hit."""
        return len(self._recent(key)) >= self.limit

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        hits = self._recent(key)
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        if len(self._hits) > 100_000:  # crude memory bound
            self._hits.clear()
        return True


# Stats are counted in 15-minute blocks (so any time zone's hours line up),
# kept in SQLite: STATS_DB, or in memory without it.
BUCKET_SECONDS = 15 * 60
# How long to keep stats, how many recent push times the timings use, and
# how many days the day chart shows.
STATS_KEEP_DAYS = 400
PUSH_TIMES_USED = 500
DAYS_SHOWN = 30
# Wrong stats passwords per client IP before it's refused for a while.
STATS_LOGIN_LIMIT = 10
STATS_LOGIN_WINDOW = 600

_SCHEMA = """
CREATE TABLE IF NOT EXISTS counts (
    bucket INTEGER NOT NULL,      -- unix time, start of a 15-minute block (UTC)
    kind TEXT NOT NULL,           -- registration, ring or rejection
    platform TEXT NOT NULL,       -- ios, macos, android or unknown
    outcome TEXT NOT NULL,        -- e.g. sent; for a rejection, Apple's / Google's reason
    n INTEGER NOT NULL,
    PRIMARY KEY (bucket, kind, platform, outcome)
);
CREATE TABLE IF NOT EXISTS push_times (
    at REAL NOT NULL,             -- unix time
    platform TEXT NOT NULL,
    seconds REAL NOT NULL         -- how long Apple / Google took to accept it
);
CREATE INDEX IF NOT EXISTS push_times_at ON push_times (at);
CREATE TABLE IF NOT EXISTS phones (
    bucket INTEGER NOT NULL,      -- as in counts
    phone TEXT NOT NULL,          -- keyed hash of the push token
    PRIMARY KEY (bucket, phone)
);
"""


class Stats:
    """What the relay has done: counts and timings only, never tokens,
    addresses, call ids or callers. Phones are told apart by a keyed hash of
    their push token, so the file can't be matched to tokens without the
    relay's secret."""

    def __init__(
        self,
        path: str = ":memory:",
        key: str = "",
        clock=time.time,
        keep_days: int = STATS_KEEP_DAYS,
    ) -> None:
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._key = hashlib.sha256(b"stats:" + key.encode()).digest()
        self._clock = clock
        self._keep = keep_days * 86400
        self._pruned = 0.0
        self.started = datetime.fromtimestamp(clock(), UTC)

    @classmethod
    def from_env(cls, secret: str) -> Stats:
        path = os.environ.get("STATS_DB", "")
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        return cls(path or ":memory:", key=secret)

    def close(self) -> None:
        self._db.close()

    # -- Recording --------------------------------------------------------

    def _bucket(self, at: float) -> int:
        return int(at // BUCKET_SECONDS * BUCKET_SECONDS)

    def _count(self, kind: str, platform: str, outcome: str) -> None:
        now = self._clock()
        self._db.execute(
            "INSERT INTO counts VALUES (?, ?, ?, ?, 1) ON CONFLICT DO UPDATE SET n = n + 1",
            (self._bucket(now), kind, platform, outcome[:64]),
        )
        if now - self._pruned > 3600:
            self._prune(now)

    def _prune(self, now: float) -> None:
        self._pruned = now
        oldest = now - self._keep
        for table, column in (("counts", "bucket"), ("push_times", "at"), ("phones", "bucket")):
            self._db.execute(f"DELETE FROM {table} WHERE {column} < ?", (oldest,))

    def registered(self, platform: str, outcome: str) -> None:
        self._count("registration", platform, outcome)

    def rang(self, platform: str, outcome: str) -> None:
        self._count("ring", platform, outcome)

    def rejected(self, platform: str, reason: str) -> None:
        self.rang(platform, "rejected")
        self._count("rejection", platform, reason)

    def sent(self, platform: str, device_token: str, seconds: float) -> None:
        """A push Apple / Google accepted."""
        self.rang(platform, "sent")
        now = self._clock()
        phone = hmac.new(self._key, device_token.encode(), hashlib.sha256).hexdigest()[:32]
        self._db.execute("INSERT INTO push_times VALUES (?, ?, ?)", (now, platform, seconds))
        self._db.execute(
            "INSERT OR IGNORE INTO phones VALUES (?, ?)", (self._bucket(now), phone)
        )

    # -- Reading ----------------------------------------------------------

    def snapshot(self, tz: ZoneInfo | timezone = UTC, day: date | None = None) -> dict:
        """Totals, the last DAYS_SHOWN days, and `day` (today by default) in
        detail, with days and hours in `tz`."""
        now = datetime.fromtimestamp(self._clock(), tz)
        today = now.date()
        day = day or today
        first = self._db.execute("SELECT MIN(bucket) FROM counts").fetchone()[0]

        def start_of(d: date) -> float:
            return datetime.combine(d, datetime.min.time(), tz).timestamp()

        def grouped(kind: str, start: float = 0, end: float = 1e12) -> dict:
            out: dict = {}
            for platform, outcome, n in self._db.execute(
                "SELECT platform, outcome, SUM(n) FROM counts WHERE kind = ? AND bucket >= ? "
                "AND bucket < ? GROUP BY platform, outcome ORDER BY platform, outcome",
                (kind, start, end),
            ):
                out.setdefault(platform, {})[outcome] = n
            return out

        def phones(start: float = 0, end: float = 1e12) -> int:
            return self._db.execute(
                "SELECT COUNT(DISTINCT phone) FROM phones WHERE bucket >= ? AND bucket < ?",
                (start, end),
            ).fetchone()[0]

        def timings(start: float = 0, end: float = 1e12) -> dict:
            out = {}
            platforms = [p for (p,) in self._db.execute("SELECT DISTINCT platform FROM push_times")]
            for platform in sorted(platforms):
                times = sorted(
                    s
                    for (s,) in self._db.execute(
                        "SELECT seconds FROM push_times WHERE platform = ? AND at >= ? AND at < ? "
                        "ORDER BY at DESC LIMIT ?",
                        (platform, start, end, PUSH_TIMES_USED),
                    )
                )
                if times:
                    out[platform] = {
                        "pushes": len(times),
                        "median_ms": round(_percentile(times, 50) * 1000),
                        "p95_ms": round(_percentile(times, 95) * 1000),
                        "max_ms": round(times[-1] * 1000),
                    }
            return out

        def sent_by(start: float, end: float, label) -> dict:
            """Rings sent between start and end, grouped by label(local time)."""
            out: dict = {}
            for bucket, n in self._db.execute(
                "SELECT bucket, SUM(n) FROM counts WHERE kind = 'ring' AND outcome = 'sent' "
                "AND bucket >= ? AND bucket < ? GROUP BY bucket",
                (start, end),
            ):
                key = label(datetime.fromtimestamp(bucket, tz))
                out[key] = out.get(key, 0) + n
            return out

        def sent_by_platform(start: float, end: float) -> dict:
            """Rings sent between start and end, by local hour, then by platform."""
            out: dict = {}
            for bucket, platform, n in self._db.execute(
                "SELECT bucket, platform, SUM(n) FROM counts WHERE kind = 'ring' AND outcome = 'sent' "
                "AND bucket >= ? AND bucket < ? GROUP BY bucket, platform",
                (start, end),
            ):
                hour = out.setdefault(datetime.fromtimestamp(bucket, tz).hour, {})
                hour[platform] = hour.get(platform, 0) + n
            return out

        days = [today - timedelta(days=i) for i in range(DAYS_SHOWN - 1, -1, -1)]
        per_day = sent_by(start_of(days[0]), start_of(today + timedelta(days=1)), lambda t: t.date().isoformat())
        day_start, day_end = start_of(day), start_of(day + timedelta(days=1))
        per_hour = sent_by_platform(day_start, day_end)
        hours = 24 if day != today else now.hour + 1
        return {
            "started": self.started.isoformat(timespec="seconds"),
            "uptime_seconds": int(self._clock() - self.started.timestamp()),
            "counting_since": (
                datetime.fromtimestamp(first, UTC).isoformat(timespec="seconds") if first else None
            ),
            "timezone": str(tz),
            "totals": {
                "rings": grouped("ring"),
                "registrations": grouped("registration"),
                "phones_rung": phones(),
            },
            "rings_per_day": {d.isoformat(): per_day.get(d.isoformat(), 0) for d in days},
            "push_times": timings(),
            "day": {
                "date": day.isoformat(),
                "rings": grouped("ring", day_start, day_end),
                "rejections": grouped("rejection", day_start, day_end),
                "registrations": grouped("registration", day_start, day_end),
                "phones_rung": phones(day_start, day_end),
                "push_times": timings(day_start, day_end),
                "rings_per_hour": {f"{h:02d}": per_hour.get(h, {}) for h in range(hours)},
            },
        }


def _percentile(ordered: list[float], percent: float) -> float:
    """Nearest-rank percentile of an ascending list."""
    if not ordered:
        return 0.0
    rank = max(1, -(-len(ordered) * percent // 100))  # ceil
    return ordered[int(rank) - 1]


def _stats_timezone() -> ZoneInfo:
    name = os.environ.get("STATS_TIMEZONE", "UTC")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise SystemExit(f"STATS_TIMEZONE: unknown time zone {name!r}") from None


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
                    "alert": {
                        "title": payload["caller"],
                        "body": payload.get("subject") or "Incoming call",
                    },
                    "sound": "default",
                    "interruption-level": "time-sensitive",
                    "category": "HA_CALLBACK",
                },
                **payload,
            }
        resp = await post_with_retry(
            self._client,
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
        resp = await post_with_retry(
            self._client,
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
        resp = await post_with_retry(
            self._client,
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
    settings: Settings,
    apns: APNs | None = None,
    fcm: FCM | None = None,
    stats: Stats | None = None,
) -> web.Application:
    @web.middleware
    async def check_origin(request: web.Request, handler):
        """Refuse requests that didn't come through the proxy (ORIGIN_*)."""
        if settings.origin_checks and request.path != "/healthz":
            if not any(
                secrets.compare_digest(
                    request.headers.get(name, "").encode(), value.encode()
                )
                for name, value in settings.origin_checks
            ):
                raise web.HTTPForbidden()
        return await handler(request)

    app = web.Application(client_max_size=4096, middlewares=[check_origin])
    box = TokenBox(settings.secret)
    call_limit = RateLimiter(CALL_LIMIT, CALL_WINDOW)
    register_limit = RateLimiter(REGISTER_LIMIT, REGISTER_WINDOW)
    stats_login_limit = RateLimiter(STATS_LOGIN_LIMIT, STATS_LOGIN_WINDOW)
    stats = stats or Stats(key=settings.secret)
    stats_tz = ZoneInfo(settings.stats_timezone)

    async def on_startup(app: web.Application) -> None:
        app["client"] = push_client()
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
            stats.registered("unknown", "rate_limited")
            raise web.HTTPTooManyRequests()
        try:
            data = await _json(request)
        except web.HTTPException:
            stats.registered("unknown", "invalid")
            raise
        platform = data.get("platform", "ios")
        if platform == "android":
            token = str(data.get("fcm_token", ""))
            if not FCM_TOKEN_RE.match(token):
                stats.registered(platform, "invalid")
                raise web.HTTPBadRequest(text="invalid fcm_token")
            sandbox = False
        elif platform in ("ios", "macos"):
            field_name = "voip_token" if platform == "ios" else "device_token"
            token = str(data.get(field_name, "")).lower()
            if not HEX_RE.match(token):
                stats.registered(platform, "invalid")
                raise web.HTTPBadRequest(text=f"invalid {field_name}")
            sandbox = bool(data.get("sandbox", False))
        else:
            stats.registered("unknown", "invalid")
            raise web.HTTPBadRequest(text="invalid platform")
        sender_platform = "ios" if platform == "macos" else platform
        if request.app["senders"].get(sender_platform) is None:
            stats.registered(platform, "platform_off")
            raise web.HTTPServiceUnavailable(text=f"{platform} is not configured")
        stats.registered(platform, "registered")
        return web.json_response(
            {
                "relay_token": box.seal(token, sandbox, platform),
                "push_url": f"{settings.public_url}/v1/call",
            }
        )

    async def call(request: web.Request) -> web.Response:
        try:
            data = await _json(request)
        except web.HTTPException:
            stats.rang("unknown", "invalid")
            raise
        opened = box.open(str(data.get("relay_token", "")))
        if opened is None:
            stats.rang("unknown", "invalid_relay_token")
            return web.json_response({"reason": "InvalidRelayToken"}, status=403)
        device_token, sandbox, platform = opened
        sender = request.app["senders"].get("ios" if platform == "macos" else platform)
        if sender is None:
            stats.rang(platform, "platform_off")
            return web.json_response({"reason": "PlatformDisabled"}, status=503)

        call_id = str(data.get("call_id", ""))
        caller = str(data.get("caller", "Home Assistant"))[:64] or "Home Assistant"
        try:
            ring_timeout = min(max(int(data.get("ring_timeout", 30)), 10), 120)
        except (TypeError, ValueError):
            ring_timeout = 30
        if not CALL_ID_RE.match(call_id):
            stats.rang(platform, "invalid")
            raise web.HTTPBadRequest(text="invalid call_id")

        limit_key = hashlib.sha256(device_token.encode()).hexdigest()
        if not call_limit.allow(limit_key):
            stats.rang(platform, "rate_limited")
            return web.json_response({"reason": "TooManyCalls"}, status=429)

        payload = {"call_id": call_id, "caller": caller, "ring_timeout": ring_timeout}
        # Optional (Callback 0.17+): what the call is about, and which home.
        if subject := str(data.get("subject") or "")[:64]:
            payload["subject"] = subject
        if HOME_ID_RE.match(home_id := str(data.get("home_id") or "")):
            payload["home_id"] = home_id
        started = time.perf_counter()
        try:
            if platform == "macos":
                status, reason = await sender.send(
                    device_token, sandbox, payload, mac_alert=True
                )
            else:
                status, reason = await sender.send(device_token, sandbox, payload)
        except httpx.HTTPError as err:
            _LOGGER.warning("%s push failed: %s", platform, err)
            stats.rang(platform, "unreachable")
            return web.json_response({"reason": "PushServiceUnavailable"}, status=502)
        if status == 200:
            stats.sent(platform, device_token, time.perf_counter() - started)
            return web.json_response({"ok": True})
        if status == 410 or reason in DEAD_REASONS:
            stats.rang(platform, "unregistered")
            return web.json_response({"reason": "Unregistered"}, status=410)
        _LOGGER.warning("%s push rejected: %s %s", platform, status, reason)
        stats.rejected(platform, reason or str(status))
        return web.json_response({"reason": reason}, status=502)

    async def health(request: web.Request) -> web.Response:
        return web.Response(text="ok")

    def _check_stats_login(request: web.Request) -> None:
        """HTTP Basic auth with STATS_PASSWORD; any user name."""
        if not settings.stats_password:
            raise web.HTTPNotFound()
        ip = _client_ip(request)
        if stats_login_limit.blocked(ip):
            raise web.HTTPTooManyRequests()
        password = ""
        header = request.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                password = base64.b64decode(header[6:]).decode().partition(":")[2]
            except ValueError:
                password = ""
        if not secrets.compare_digest(password.encode(), settings.stats_password.encode()):
            stats_login_limit.allow(ip)
            raise web.HTTPUnauthorized(
                headers={"WWW-Authenticate": 'Basic realm="Callback relay stats", charset="UTF-8"'}
            )

    def _platforms() -> dict:
        senders = app.get("senders", {})
        return {
            "apple": senders.get("ios") is not None,
            "android": senders.get("android") is not None,
        }

    def _snapshot(request: web.Request) -> dict:
        day = None
        if text := request.query.get("day"):
            try:
                day = date.fromisoformat(text)
            except ValueError:
                raise web.HTTPBadRequest(text="day must be YYYY-MM-DD") from None
        return {
            "version": {"release": settings.version, "commit": settings.commit},
            "platforms": _platforms(),
            **stats.snapshot(stats_tz, day),
        }

    async def stats_json(request: web.Request) -> web.Response:
        _check_stats_login(request)
        return web.json_response(_snapshot(request), headers={"Cache-Control": "no-store"})

    async def stats_page(request: web.Request) -> web.Response:
        _check_stats_login(request)
        page = _stats_html(_snapshot(request))
        return web.Response(
            text=page,
            content_type="text/html",
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                "X-Frame-Options": "DENY",
            },
        )

    app.router.add_post("/v1/register", register)
    app.router.add_post("/v1/call", call)
    app.router.add_get("/healthz", health)
    app.router.add_get("/stats", stats_page)
    app.router.add_get("/stats.json", stats_json)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


PLATFORM_ORDER = ("ios", "macos", "android")
PLATFORM_NAMES = {"ios": "iPhone, iPad, Vision Pro", "macos": "Mac", "android": "Android", "unknown": "Unknown"}
REGISTRATION_OUTCOMES = {
    "registered": "Registered",
    "invalid": "Invalid request",
    "rate_limited": "Too many from one address",
    "platform_off": "Platform not set up",
}
RING_OUTCOMES = {
    "sent": "Rang",
    "unregistered": "Phone no longer registered",
    "rate_limited": "Rung too often",
    "rejected": "Refused by Apple / Google",
    "unreachable": "Couldn't reach Apple / Google",
    "platform_off": "Platform not set up",
    "invalid_relay_token": "Invalid relay token",
    "invalid": "Invalid request",
}


DESCRIBE_RE = re.compile(r"(\d+\.\d+\.\d+)-(\d+)-g[0-9a-f]+")


def _version_text(version: dict) -> str:
    """'Version 1.0.0 (5848468)', '… + 2 commits …', or that it isn't set."""
    release, commit = version.get("release", ""), version.get("commit", "")
    if not release and not commit:
        return "Version not set (a build without RELAY_VERSION)"
    if release == commit or re.fullmatch(r"[0-9a-f]{7,40}", release):
        release = ""  # git describe --always without a tag: only the commit
    if m := DESCRIBE_RE.fullmatch(release):
        count = int(m[2])
        release = f"{m[1]} + {count} commit{'s' if count != 1 else ''}"
    text = f"Version {release}" if release else "Version unknown"
    return f"{text} ({commit})" if commit else text


def _version_badge(version: dict) -> str:
    """The release next to the page title: 'v1.0.1', or 'version not set'."""
    release = version.get("release", "")
    if release == version.get("commit") or re.fullmatch(r"[0-9a-f]{7,40}", release):
        release = ""
    if not release:
        return "<span class='version unset'>version not set</span>"
    if m := DESCRIBE_RE.fullmatch(release):
        release = f"{m[1]}+{m[2]}"
    return f"<span class=version>v{html.escape(release)}</span>"


def _duration(seconds: int) -> str:
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min"


def _when(iso: str, tz: str) -> str:
    """e.g. "Sat 5 Dec 2026, 09:14", in time zone `tz`."""
    t = datetime.fromisoformat(iso).astimezone(ZoneInfo(tz))
    return f"{t:%a} {t.day} {t:%b %Y, %H:%M}"


def _day(iso: str, year: bool = False) -> str:
    """e.g. "Tue 8 Dec" (or "Tue 8 Dec 2026")."""
    d = date.fromisoformat(iso)
    return f"{d:%a} {d.day} {d:%b}" + (f" {d.year}" if year else "")


def _table(title: str, counts: dict, outcomes: dict, heading: str = "h2") -> str:
    """Platforms down the side, outcomes across; only outcomes that happened."""
    e = html.escape
    used = [o for o in outcomes if any(o in c for c in counts.values())]
    if not used:
        return f"<{heading}>{e(title)}</{heading}><p class=muted>None.</p>"
    head = "".join(f"<th>{e(outcomes[o])}</th>" for o in used)
    rows = "".join(
        f"<tr><th>{e(PLATFORM_NAMES.get(p, p))}</th>"
        + "".join(f"<td>{c.get(o, 0)}</td>" for o in used)
        + "</tr>"
        for p, c in counts.items()
    )
    return f"<{heading}>{e(title)}</{heading}><div class=scroll><table><tr><th></th>{head}</tr>{rows}</table></div>"


def _stats_html(snap: dict) -> str:
    """The stats page: plain HTML and CSS, no scripts, refreshes every minute.
    Click a day in the day chart to see it hour by hour."""
    e = html.escape
    platforms = snap["platforms"]
    on = lambda enabled: "on" if enabled else "off"  # noqa: E731
    totals, day = snap["totals"], snap["day"]
    selected = day["date"]

    def sent(counts: dict) -> int:
        return sum(c.get("sent", 0) for c in counts.values())

    def registered(counts: dict) -> int:
        return sum(c.get("registered", 0) for c in counts.values())

    def rings(n: int) -> str:
        return f"{n} {'ring' if n == 1 else 'rings'}"

    def chart(columns: list[tuple[str, dict, str | None, bool]], label_every: int, stacked: bool = False) -> str:
        """Columns of (label, {platform: count}, link, highlighted), each stacked by
        platform; every label_every-th label shown."""
        most = max([sum(c.values()) for _, c, _, _ in columns] + [1])
        cols, labels = [], []
        for i, (label, counts, link, highlighted) in enumerate(columns):
            n = sum(counts.values())
            height = max(n * 100 // most, 2 if n else 1)
            parts = [p for p in PLATFORM_ORDER if counts.get(p)] + sorted(
                p for p in counts if p not in PLATFORM_ORDER and counts[p]
            )
            tip = f"{label}: {rings(n)}"
            if stacked and parts:
                tip += "".join(f"\n{PLATFORM_NAMES.get(p, p)}: {counts[p]}" for p in parts)
            tip = e(tip)
            if stacked and parts:
                segments = "".join(
                    f"<span class='seg {p if p in PLATFORM_ORDER else 'other'}' style='flex:{counts[p]}'></span>"
                    for p in reversed(parts)
                )
            else:
                segments = f"<span class='seg{' on' if highlighted else ''}' style='flex:1'></span>"
            bar = f"<span class=col style='height:{height}%'>{segments}</span>"
            cols.append(
                f"<a class=slot href='{e(link)}' title='{tip}'>{bar}</a>" if link
                else f"<span class=slot title='{tip}'>{bar}</span>"
            )
            labels.append(f"<span>{e(label) if i % label_every == 0 else ''}</span>")
        return f"<div class=chart>{''.join(cols)}</div><div class=axis>{''.join(labels)}</div>"

    day_columns = [
        (_day(d), {"all": n}, f"?day={quote(d)}", d == selected) for d, n in snap["rings_per_day"].items()
    ]
    hour_columns = [(f"{h}:00", c, None, False) for h, c in day["rings_per_hour"].items()]
    shown = {p for c in day["rings_per_hour"].values() for p, n in c.items() if n}
    legend = "".join(
        f"<span><i class='seg {p}'></i>{e(PLATFORM_NAMES[p])}</span>" for p in PLATFORM_ORDER if p in shown
    )
    legend = f"<div class=legend>{legend}</div>" if legend else ""

    def timing_table(times: dict) -> str:
        if not times:
            return "<p class=muted>No pushes.</p>"
        rows = "".join(
            f"<tr><th>{e(PLATFORM_NAMES.get(p, p))}</th><td>{t['median_ms']} ms</td>"
            f"<td>{t['p95_ms']} ms</td><td>{t['max_ms']} ms</td><td>{t['pushes']}</td></tr>"
            for p, t in times.items()
        )
        return (
            "<div class=scroll><table><tr><th></th><th>Median</th><th>95%</th>"
            f"<th>Slowest</th><th>Pushes</th></tr>{rows}</table></div>"
        )

    rejection_rows = "".join(
        f"<tr><th>{e(PLATFORM_NAMES.get(p, p))}</th><td>{e(reason)}</td><td>{n}</td></tr>"
        for p, reasons in day["rejections"].items()
        for reason, n in reasons.items()
    )
    rejections = (
        f"<h3>Why Apple / Google refused</h3><div class=scroll><table>{rejection_rows}</table></div>"
        if rejection_rows
        else ""
    )
    picked = date.fromisoformat(selected)
    days_shown = list(snap["rings_per_day"])
    previous = (picked - timedelta(days=1)).isoformat()
    following = (picked + timedelta(days=1)).isoformat()
    earlier = f"<a href='?day={quote(previous)}'>← {e(_day(previous))}</a>" if previous >= days_shown[0] else ""
    later = f"<a href='?day={quote(following)}'>{e(_day(following))} →</a>" if following <= days_shown[-1] else ""
    since = _when(snap["counting_since"], snap["timezone"]) if snap["counting_since"] else "now"
    return f"""<!DOCTYPE html>
<html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60">
<title>Callback relay stats</title>
<style>
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
body {{ max-width: 52rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.4; }}
h1 {{ margin-bottom: 0.2rem; display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem; }}
.version {{ font-size: 1rem; font-weight: 600; padding: 0.2rem 0.65rem; border-radius: 1rem; background: #03a9f4; color: #fff; }}
.version.unset {{ background: #9e9e9e; }} h2 {{ margin-top: 2.2rem; font-size: 1.25rem; }}
h3 {{ margin-top: 1.6rem; font-size: 1rem; }}
a {{ color: #03a9f4; }}
.muted {{ opacity: 0.65; }}
.scroll {{ overflow-x: auto; }}
.tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); gap: 0.75rem; margin-top: 1rem; }}
.tile {{ border: 1px solid #8884; border-radius: 0.6rem; padding: 0.75rem 1rem; }}
.tile b {{ display: block; font-size: 1.6rem; font-variant-numeric: tabular-nums; }}
table {{ border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums; }}
th, td {{ text-align: right; padding: 0.35rem 0.6rem; border-bottom: 1px solid #8883; white-space: nowrap; }}
tr:first-child th {{ white-space: normal; }}
th:first-child {{ text-align: left; font-weight: 600; white-space: nowrap; }}
.chart {{ display: flex; align-items: flex-end; gap: 3px; height: 9rem; border-bottom: 1px solid #8886; }}
.slot {{ flex: 1; height: 100%; display: flex; align-items: flex-end; }}
a.slot:hover .col {{ opacity: 0.75; }}
.col {{ width: 100%; display: flex; flex-direction: column; border-radius: 3px 3px 0 0; overflow: hidden; }}
.seg {{ background: #03a9f4; min-height: 1px; }}
.seg.on {{ background: #ff9800; }}
.seg.ios {{ background: #03a9f4; }}
.seg.macos {{ background: #9c6ade; }}
.seg.android {{ background: #4caf50; }}
.seg.other {{ background: #9e9e9e; }}
.legend {{ display: flex; flex-wrap: wrap; gap: 0.4rem 1rem; font-size: 0.85rem; margin: 0.2rem 0 0.5rem; }}
.legend i {{ display: inline-block; width: 0.7rem; height: 0.7rem; border-radius: 2px; margin-right: 0.35rem; vertical-align: -0.05rem; }}
.axis {{ display: flex; gap: 3px; font-size: 0.75rem; opacity: 0.65; margin-top: 0.25rem; }}
.axis span {{ flex: 1; white-space: nowrap; overflow: visible; }}
.nav {{ display: flex; justify-content: space-between; margin-top: 0.4rem; }}
</style></head><body>
<h1>Callback relay {_version_badge(snap["version"])}</h1>
<p class=muted>{e(_version_text(snap["version"]))}. Counting since {e(since)}. The relay last started {_duration(snap["uptime_seconds"])} ago.
Times are in {e(snap["timezone"])}. Counts only: no tokens, addresses or call details. Refreshes every minute.</p>
<div class=tiles>
<div class=tile><b>{sent(totals["rings"])}</b>rings sent</div>
<div class=tile><b>{totals["phones_rung"]}</b>phones rung</div>
<div class=tile><b>{registered(totals["registrations"])}</b>registrations</div>
<div class=tile><b>Apple {on(platforms["apple"])}</b>Android {on(platforms["android"])}</div>
</div>
<h2>Rings sent per day</h2>
<p class=muted>Click a day to see it hour by hour.</p>
{chart(day_columns, 5)}
<h2>{e(_day(selected, year=True))}</h2>
<div class=nav><span>{earlier}</span><span>{later}</span></div>
<div class=tiles>
<div class=tile><b>{sent(day["rings"])}</b>rings sent</div>
<div class=tile><b>{day["phones_rung"]}</b>phones rung</div>
<div class=tile><b>{registered(day["registrations"])}</b>registrations</div>
</div>
<h3>Rings sent by hour</h3>
{legend}
{chart(hour_columns, 3, stacked=True)}
{_table("Rings", day["rings"], RING_OUTCOMES, heading="h3")}
{rejections}
<h3>Time to hand a push to Apple / Google</h3>
{timing_table(day["push_times"])}
{_table("Registrations", day["registrations"], REGISTRATION_OUTCOMES, heading="h3")}
<h2>Since counting began</h2>
{_table("Rings", totals["rings"], RING_OUTCOMES, heading="h3")}
<h3>Time to hand a push to Apple / Google (last {PUSH_TIMES_USED})</h3>
{timing_table(snap["push_times"])}
{_table("Registrations", totals["registrations"], REGISTRATION_OUTCOMES, heading="h3")}
<p class=muted>The same numbers as JSON: <a href="stats.json?day={quote(selected)}">stats.json</a>.</p>
</body></html>
"""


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
    if settings.stats_password:
        _LOGGER.info("Stats: %s/stats", settings.public_url)
    _LOGGER.info("%s", _version_text({"release": settings.version, "commit": settings.commit}))
    if settings.origin_checks:
        _LOGGER.info("Origin check: on (%d header(s) accepted)", len(settings.origin_checks))
    stats = Stats.from_env(settings.secret)
    if path := os.environ.get("STATS_DB"):
        _LOGGER.info("Stats kept in %s", path)
    web.run_app(create_app(settings, stats=stats), port=int(os.environ.get("PORT", "8080")))
    stats.close()
