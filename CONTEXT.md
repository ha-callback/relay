# CONTEXT: relay

Handoff notes for picking this project up in a new session. Read this first,
then `README.md`. The other repos have their own `CONTEXT.md`.

## The project

**Callback for Home Assistant**: Home Assistant phones you. It rings the phone
like a real call (CallKit on Apple, Telecom on Android), speaks with Home
Assistant's text-to-speech, listens with its speech-to-text, and acts on the
answer. It can call one phone, several, or all paired phones.

Four repos in the GitHub org `ha-callback`, all MIT:

| Repo | What | Stack |
| --- | --- | --- |
| `integration` | Home Assistant custom integration, domain `callback` | Python 3.14, Home Assistant 2026.12+ |
| `ios` | One universal app: iPhone, iPad, Apple Vision Pro, plus a native macOS app (not Catalyst) | Swift / SwiftUI, XcodeGen |
| `android` | Android app | Kotlin / Jetpack Compose |
| `relay` | Stateless push relay, so the publisher's APNs/Firebase keys never ship in the apps | Python 3.13, aiohttp, Docker |

The apps are distributed through the App Store and Google Play; the integration
through Home Assistant's Marketplace (core 2026.12, the successor to HACS, which
still reads `hacs.json` and the `hacs/default` catalog).

Brand: "Callback for Home Assistant". URL scheme: `hacallback://`. Bundle and
application id are still the placeholder `com.example.hacallback`.

### How a call works

1. An automation runs `callback.announce`, `callback.ask_question` or
   `callback.start_conversation` (shown in the UI as "Call and ask a question
   (AI)"), or the standard `assist_satellite.*` actions on a phone's satellite
   entity.
2. The integration asks the relay to ring the phone: APNs VoIP push (iOS,
   iPadOS, visionOS), APNs time-sensitive alert (macOS), or FCM high-priority
   data message (Android). Relay tokens are the push token AES-GCM-encrypted
   with the relay's secret, so the relay has no database.
3. The phone rings, and connects a WebSocket to
   `/api/callback/calls/{call_id}/ws` on Home Assistant as soon as it rings
   (so other phones can be told "answered elsewhere").
4. On that socket, server to app: `audio_start`, binary 16 kHz 16-bit mono
   PCM (streamed as it's synthesized), `audio_end`, `tone`, `play_url`,
   `listen{tone}`, `stop_listening`, `stream_mic{enabled}`, `stop_playback`,
   `transcript`, `hangup`, `cancel`. App to server: `ringing`, `ready`,
   `played`, `decline{reason}`, `hangup`, `log{message}`, binary microphone
   audio.
5. Barge-in: with `stream_mic` the app streams its mic for the whole call
   (with echo cancellation). Home Assistant runs its micro VAD while audio
   plays. When the caller talks over it, it sends `stop_playback` and starts
   the caller's turn with a 0.6 s pre-roll, then `listen` with `tone: false`.
   Sensitivity is an integration option (1–5, default 2).
6. Audio never goes through the relay.

The protocol is specified in the integration repo: `spec/openapi.yaml` (HTTP)
and `spec/asyncapi.yaml` (WebSocket). `tests/test_spec_contract.py` checks the
code against them. Keep the spec, the integration and both apps in step.

Sign-in: **OAuth** with Home Assistant's own login page (IndieAuth
`client_id` = the Home Assistant origin + `/`, `redirect_uri` =
`<origin>/api/callback/oauth/redirect`, which forwards to
`hacallback://auth-callback`, PKCE S256). QR pairing was removed (integration
0.18, both apps).

### Working conventions

- Commit and push straight to `main` (no PRs so far). CI runs on every push;
  check it went green.
- Don't add model names to commits or code. Commits end with a
  `Co-Authored-By:` trailer.
- Bump the integration's `manifest.json` version for user-visible changes.
- Home Assistant APIs move fast. Check against the installed 2026.12 source,
  not memory (e.g. `async_accept_pipeline_from_satellite(..., context=...)`,
  `helpers.target`, object selector `fields`).

## This repo

One aiohttp app, `relay.py`, in one Docker container. API in `openapi.yaml`:
`POST /v1/register` (push token in, relay token out), `POST /v1/call` (relay
token in, ring), `GET /healthz`, and `GET /stats` (page) / `/stats.json`
when `STATS_PASSWORD` is set (HTTP Basic, any user name; 10 wrong passwords
per IP lock it for 10 minutes). `Stats` keeps counts and timings in SQLite
(`STATS_DB`, in memory without it; WAL; pruned after 400 days): counts per
15-minute bucket by kind / platform / outcome (so any `STATS_TIMEZONE` lines
up with hours), push times, and distinct phones as an HMAC of the push token
keyed from `RELAY_SECRET`. Never tokens, IPs, call ids or callers. The page
(no JS, strict CSP) shows totals, rings per day for 30 days (click a day, or
`?day=YYYY-MM-DD`), and the chosen day's tables plus rings by hour stacked
by platform (iPhone blue, Mac purple, Android green).

- Stateless: a relay token is the push token encrypted with AES-GCM under
  `RELAY_SECRET`.
- Sends one fixed message only: ring for `call_id` from `caller` for N
  seconds, plus optional `subject` (cut to 64) and `home_id` (dropped unless
  it matches `HOME_ID_RE`), both since Callback 0.17. The macOS alert's body
  is the subject. At most 10 rings per phone per 10 minutes.
- APNs VoIP pushes (iOS, iPadOS, visionOS), APNs time-sensitive alerts
  (macOS), FCM high-priority data messages (Android). It needs outbound HTTP/2
  for APNs, so it can't run on Cloudflare Workers.
- One shared HTTP/2 client (`push_client`) for every push and token request,
  keeping idle connections to Apple and Google open for an hour
  (`PUSH_KEEPALIVE`; httpx's default of 5 s meant nearly every ring paid for
  a new TCP + TLS handshake). If a kept connection turns out closed
  (`ConnectError`, `RemoteProtocolError`), `post_with_retry` tries once more;
  timeouts aren't retried, since the push may already have gone out.
- Home Assistant can't send the pushes itself with a token from the relay:
  Apple's provider token and Google's access token each let their holder
  push anything to every Callback phone for up to an hour.

Environment variables: `PUBLIC_URL`, `RELAY_SECRET`, `APNS_TEAM_ID`,
`APNS_KEY_ID`, `APNS_BUNDLE_ID`, `APNS_PRIVATE_KEY`, `FCM_SERVICE_ACCOUNT`,
`PORT`, `STATS_PASSWORD` (optional, 16+ characters), `STATS_DB`,
`STATS_TIMEZONE`. The secret ones can
also be given as `<NAME>_FILE`. Never commit
keys.

```bash
pip install -r requirements.txt -r requirements-dev.txt
```

```bash
pytest
```

CI (`.github/workflows/test.yml`) runs pytest on Python 3.13, then builds
the image for linux/amd64, arm64 and arm/v7 and, on main, publishes it to
`ghcr.io/ha-callback/relay` (`latest`, `sha-<commit>`). The repo is private,
so the package is too: pulling needs `docker login ghcr.io`. arm/v7 compiles
cffi (no wheel), so the Dockerfile installs gcc there in a build stage only.

Coverage: CI runs pytest with pytest-cov and writes the line coverage to the
run summary. On main it force-pushes `coverage.json` (a shields.io endpoint
file) to the `badges` branch, which the README's coverage badge reads. No
outside service or token. Locally: `pytest --cov=relay --cov-report=term`.

Fly.io (2026-12-16; the test relay moved off the Pi, whose copy is removed): `fly.toml` and
`Dockerfile.fly` (built from source, since the ghcr.io package isn't public;
starts as root to chown the volume at /data, then drops to 65532). One
always-on machine in `sin` (Singapore; Fly no longer provisions in syd) (`fly deploy --ha=false`; ring limits are in
memory), 1 GB volume for stats. Proxied by Cloudflare (orange cloud) for its
DDoS protection, so `CLIENT_IP_HEADER=CF-Connecting-IP`, and the relay is
locked to Cloudflare with ORIGIN_HEADER / ORIGIN_SECRET (Fly secrets; a
Cloudflare Transform Rule adds the header). Both the header name and value
are the operator's, never in the repo; unset = no check, for self-hosters.
A secondary pair (`…_SECONDARY`) is also accepted, for changing the secret
or moving hosts. Everything but /healthz (Fly's check) answers 403 without
it. The integration treats a 403 ring as a failure, not a dead phone.
App ha-callback-relay (ha-callback-relay.fly.dev; callback-relay was taken). Steps in README, "Fly.io".
`.github/workflows/deploy-fly.yml` deploys on pushes to main that touch
relay.py, requirements.txt, Dockerfile.fly, fly.toml or .dockerignore (docs
don't: one machine means each deploy restarts it briefly), and by hand. It
runs the tests first, deploys with --remote-only --ha=false, then checks
/healthz on the fly.dev name. Needs the repo secret FLY_API_TOKEN (a deploy
token for the app); without it the job only leaves a notice.
Hostname callback-relay.clouddotdot.com (DNS on Cloudflare, proxied CNAME
to the fly.dev name). The old test-relay.clouddotdot.com was removed on
2026-12-16 (without checking every phone had moved): a phone still holding
its push_url can't be rung until its app is opened and registers again.

Self-hosting (the user's plan, 2026-12-08): a Raspberry Pi 4 with Docker,
behind nginx, with Cloudflare proxied DNS and port 443 open. `compose.yaml`
runs the relay on 127.0.0.1:8080 with keys from `./secrets` (a missing file
turns that platform off) and `CLIENT_IP_HEADER=X-Real-IP`.
`deploy/nginx/callback-relay.conf` needs Cloudflare's origin certificate and
Authenticated Origin Pulls, and drops anything not from Cloudflare's ranges
(`deploy/nginx/update-cloudflare-ips.sh` writes them). Tested locally with
nginx 1.22 (Raspberry Pi OS's version) and fake Cloudflare certificates.

## Status

Stable; no changes since the rename to Callback and the MIT license. Before
launch (see `README.md`): consider App Attest / Play Integrity on
`/v1/register`, and deploy with the real bundle id once the placeholder
`com.example.hacallback` is replaced. The integration can also skip the relay
and push through APNs directly with the user's own key (the "own app" setup).

### Later (decided 2026-12-16)

Deploys to Fly have a short gap (about 10–30 s): one machine with a volume
is stopped before the new version starts, and the integration doesn't retry
a failed ring. Left as is for now. In a future release, move the stats and
the ring limits (both in memory / SQLite today) to a hosted Redis such as
Upstash. The machines then hold no state, so the volume goes, two or more
machines can run, and Fly can start the new version before stopping the
old. Considered and rejected: the new machine copying the stats from the old
one over Fly's private network (loses the last seconds of stats, resets the
limits, and adds Fly-only code). Also decided against: the integration
retrying a ring when the relay is unreachable or answers 502/503/504.

Done (1.0.1, 2026-12-16): the stats page shows the release as a badge next
to the title ("v1.0.1", or "v1.0.1+2" for 2 commits after the tag) and
"Version … (commit)" under it; /stats.json has `version: {release, commit}`.
They come from RELAY_VERSION (git describe, "v" dropped) and RELAY_COMMIT,
build arguments that both workflows pass (checkout with fetch-depth 0 for
the tags). A build without them says "version not set". Release = push the
tag `vX.Y.Z` before (or with) the commit on main, so the Fly deploy's
git describe finds it.
