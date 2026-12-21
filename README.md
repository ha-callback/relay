<p align="center">
  <img src="docs/logo.png" alt="Callback logo" width="240">
</p>

<h1 align="center">Callback push relay</h1>

<p align="center">
  <a href="https://github.com/ha-callback/relay/actions/workflows/test.yml"><img src="https://github.com/ha-callback/relay/actions/workflows/test.yml/badge.svg?branch=main" alt="Test"></a>
  <a href="https://github.com/ha-callback/relay/actions/workflows/test.yml"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fha-callback%2Frelay%2Fbadges%2Fcoverage.json" alt="Coverage"></a>
  <a href="https://github.com/ha-callback/relay/actions/workflows/deploy-fly.yml"><img src="https://github.com/ha-callback/relay/actions/workflows/deploy-fly.yml/badge.svg?branch=main" alt="Deploy to Fly.io"></a>
  <a href="https://github.com/ha-callback/relay/tags"><img src="https://img.shields.io/github/v/tag/ha-callback/relay?label=version&sort=semver" alt="Latest version"></a>
  <img src="https://img.shields.io/badge/Python-3.13-3776ab?logo=python&logoColor=white" alt="Python 3.13">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ha-callback/relay" alt="MIT licence"></a>
</p>

Rings phones for [Callback](https://github.com/ha-callback/integration)
on behalf of Home Assistant servers, so the publisher's Apple and Firebase keys
never ship with the apps or the integration.

- Stateless: a **relay token** is the phone's push token, encrypted
  (AES-GCM) with `RELAY_SECRET`. No database.
- Sends only one fixed message, "call `<call_id>` from `<caller>`, ring for N
  seconds", plus (Callback 0.17+) an optional `subject` (up to 64 characters,
  shown with the caller) and `home_id` (which Home Assistant is calling). It never accepts a raw device token for ringing, and each phone can
  be rung at most 10 times per 10 minutes. A leaked relay token can therefore
  ring only that one phone, a few times.
- Never sees call audio, which goes directly between the phone and Home Assistant.

| Device | Registers with | Rung by |
| --- | --- | --- |
| iPhone, iPad, Apple Vision Pro | `voip_token` | APNs VoIP push → CallKit |
| Mac (native) | `platform: macos`, `device_token` | APNs time-sensitive alert with Answer / Decline |
| Android | `platform: android`, `fcm_token` | FCM high-priority data message → Telecom |

API: [`openapi.yaml`](openapi.yaml).

## Deploy

It is a single Docker container: `ghcr.io/ha-callback/relay`, built for x86
and Raspberry Pis (64- and 32-bit) on every push to `main`. Any HTTPS host
works: a Raspberry Pi at home (below), Google Cloud Run, Fly.io, a VPS
behind Caddy, etc. (Cloudflare Workers can't be used, because APNs requires
outbound HTTP/2.)

To build it yourself instead:

```bash
docker build -t ghcr.io/ha-callback/relay:latest .
```

| Variable | Value |
| --- | --- |
| `RELAY_SECRET` | 32+ random characters (`openssl rand -base64 48`). Keep it stable: changing it invalidates every relay token until the phones re-open the app. |
| `PUBLIC_URL` | The relay's public HTTPS URL. |
| `APNS_TEAM_ID`, `APNS_KEY_ID`, `APNS_BUNDLE_ID` | Apple: your Team ID, the APNs key's ID, the app's bundle ID. |
| `APNS_PRIVATE_KEY` | Contents of the APNs `.p8` key (or `APNS_PRIVATE_KEY_FILE`). |
| `FCM_SERVICE_ACCOUNT` | Firebase service account JSON with the *Firebase Cloud Messaging API Admin* role (or `FCM_SERVICE_ACCOUNT_FILE`). |
| `STATS_PASSWORD` | Optional, 16+ characters (or `STATS_PASSWORD_FILE`). Turns on the stats page; see below. |
| `STATS_DB` | Optional. Where to keep the stats, e.g. `/data/stats.sqlite3`. Without it they're kept in memory. |
| `STATS_TIMEZONE` | Optional. Time zone for the stats page's days and hours, e.g. `Europe/London`. Default UTC. |
| `RELAY_VERSION`, `RELAY_COMMIT` | Set by the image build (the workflows pass `git describe` and the commit); shown on the stats page. Deploying by hand: `fly deploy --ha=false --build-arg RELAY_VERSION="$(git describe --tags --match 'v*' --always)" --build-arg RELAY_COMMIT="$(git rev-parse --short HEAD)"`. |
| `ORIGIN_HEADER`, `ORIGIN_SECRET` | Optional. A header name and a 32+ character value of your choosing (or `…_FILE`). When set, the relay refuses (`403`) any request without that header and value, except `/healthz`. Have your proxy add it (see Fly.io below), so nobody can reach the relay around the proxy. |
| `ORIGIN_HEADER_SECONDARY`, `ORIGIN_SECRET_SECONDARY` | Optional. A second pair that is also accepted: for changing the secret without downtime, or while moving to another proxy or host. |

Configure Apple, Android or both. A platform without credentials answers
`503` at registration. Keep the keys in your host's secret store, not in
plain environment files.

`GET /healthz` is the health check. The rate limiter is in memory, so run
one instance, or move it to Redis before scaling out.

### Stats

With `STATS_PASSWORD` set, `https://<relay>/stats` shows what the relay has
done, and `/stats.json` gives the same numbers as JSON.
Your browser asks for a user name and password: any user name, and
`STATS_PASSWORD`. Ten wrong passwords from one address lock it out for 10
minutes. Without the variable, both addresses answer `404`.

The page shows rings sent and phones rung; rings by platform and outcome
(rang, phone no longer registered, rung too often, refused by Apple / Google
and why, couldn't reach them, invalid relay token); how long Apple and
Google take to accept a push (median, 95%, slowest, over the last 500);
rings per day for 30 days; and registrations. Click a day (or add
`?day=YYYY-MM-DD`) to see that day on its own, with rings sent by hour,
coloured by device type. Days and hours follow `STATS_TIMEZONE`.

Stats are counts and timings only, never tokens, addresses, call IDs or
caller names; phones are counted by a keyed hash of their push token. With
`STATS_DB` set they're kept in a SQLite file, so they survive restarts, for
400 days; without it they start again from zero when the relay restarts. The
Compose file keeps the file in `./data`, which must belong to user 65532:

```bash
mkdir -p data && sudo chown 65532:65532 data
```

```bash
curl -su "stats:$STATS_PASSWORD" https://relay.example.com/stats.json
```

Behind a proxy, set `CLIENT_IP_HEADER` to the header your proxy fills in
with the visitor's address (`X-Real-IP` with the nginx setup below,
`CF-Connecting-IP` straight behind Cloudflare). Without it the relay uses
the first `X-Forwarded-For` address, which callers can make up.

### Fly.io

[`fly.toml`](fly.toml) runs the relay on one small, always-on machine
(about US$2 a month) with a 1 GB volume for the stats. It builds from
[`Dockerfile.fly`](Dockerfile.fly), so it doesn't need access to the image
on ghcr.io.

1. Install [flyctl](https://fly.io/docs/flyctl/install/) and run
   `fly auth login`.
2. Change `app` (the name must be free on Fly; it's also the address,
   `<app>.fly.dev`), `primary_region` and `PUBLIC_URL` in `fly.toml`, then
   create the app:

   ```bash
   fly apps create ha-callback-relay
   ```
3. Set the keys as Fly secrets (`--stage` keeps them until the first
   deploy). Moving an existing relay? Keep its `RELAY_SECRET`, or every
   phone has to register again.

   ```bash
   fly secrets set --stage RELAY_SECRET=… APNS_TEAM_ID=… APNS_KEY_ID=… APNS_BUNDLE_ID=… STATS_PASSWORD=… STATS_TIMEZONE=…
   fly secrets set --stage APNS_PRIVATE_KEY="$(cat AuthKey_XXXXXXXXXX.p8)"
   fly secrets set --stage FCM_SERVICE_ACCOUNT="$(cat service-account.json)"
   ```
4. Deploy one machine (Fly makes two by default; the ring limits are
   counted in memory, so keep one):

   ```bash
   fly deploy --ha=false
   ```
   `fly logs` shows which platforms are on, and
   `https://<app>.fly.dev/healthz` should answer.
5. Your own hostname, behind Cloudflare's proxy (for its DDoS protection):
   - `fly certs add relay.example.com`. It prints an `_acme-challenge`
     `CNAME`; add it in Cloudflare (DNS only), so Fly can get a certificate
     while Cloudflare is in front. `fly certs check relay.example.com`
     says when it's ready.
   - Add a `CNAME` from the hostname to `<app>.fly.dev`, **proxied**
     (orange cloud), and set SSL/TLS to **Full (strict)**.
   - Lock the relay to Cloudflare. Choose a header name and make a value
     (`openssl rand -base64 48`), and set both on Fly:

     ```bash
     fly secrets set ORIGIN_HEADER=X-Your-Header-Name ORIGIN_SECRET=…
     ```
     Then in Cloudflare: Rules → Transform Rules → **Modify Request
     Header** → set static header, with the same name and value, for
     requests to the relay's hostname. Requests straight to
     `<app>.fly.dev` now get `403`.
   - Changing the secret later: set the new pair as
     `ORIGIN_HEADER_SECONDARY` / `ORIGIN_SECRET_SECONDARY`, switch the
     Cloudflare rule to it, then move it to the primary pair and unset the
     secondary.

   Without Cloudflare's proxy (grey cloud), set `CLIENT_IP_HEADER` to
   `Fly-Client-IP` in `fly.toml` and leave the `ORIGIN_*` secrets unset.

Update it with `fly deploy --ha=false`, or let GitHub do it:
[`deploy-fly.yml`](.github/workflows/deploy-fly.yml) runs the tests and
deploys whenever `relay.py`, `requirements.txt`, `Dockerfile.fly` or
`fly.toml` change on `main` (and by hand from the Actions tab). It needs a
deploy token, limited to this one app, as the repository secret
`FLY_API_TOKEN`; this sets it without showing it:

```bash
fly tokens create deploy | gh secret set FLY_API_TOKEN --repo <owner>/relay
```

### Raspberry Pi behind nginx and Cloudflare

Cloudflare (proxied DNS) → port 443 on your router → nginx on the Pi → the
relay container, which only listens on the Pi itself. nginx accepts only
Cloudflare: its client certificate (Authenticated Origin Pulls) and its IP
ranges. Files: [`compose.yaml`](compose.yaml), [`.env.example`](.env.example),
[`deploy/nginx/`](deploy/nginx).

1. **Docker** on the Pi (64- or 32-bit Raspberry Pi OS), following
   [Docker's Debian guide](https://docs.docker.com/engine/install/debian/).
2. **The relay.** Make a folder with `compose.yaml` and `.env` (from
   `.env.example`; fill it in), and a `secrets` folder with `apns_key.p8`
   (Apple) and/or `fcm_service_account.json` (Android). While this
   repository is private, log in to GitHub's registry first with a token
   that has `read:packages`:

   ```bash
   docker login ghcr.io -u <your GitHub username>
   ```

   ```bash
   docker compose pull && docker compose up -d
   ```

   ```bash
   curl -s http://127.0.0.1:8080/healthz
   ```

   `docker compose logs relay` shows which platforms are on.
3. **Cloudflare** (your domain's dashboard):
   - DNS: an `A` record for the relay's hostname pointing at your home IP,
     **Proxied**. (A changing home IP needs a dynamic DNS updater.)
   - SSL/TLS → Overview: **Full (strict)**.
   - SSL/TLS → Origin Server → **Create certificate** for the hostname. Save
     it on the Pi as `/etc/ssl/cloudflare/relay.pem` and the key as
     `relay.key` (`chmod 600`).
   - SSL/TLS → Origin Server → turn on **Authenticated Origin Pulls**, and
     save [Cloudflare's origin pull CA](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/zone-level/)
     as `/etc/ssl/cloudflare/origin-pull-ca.pem`.
4. **Router**: forward TCP port 443 to the Pi.
5. **nginx** on the Pi:

   ```bash
   sudo apt install nginx
   ```

   Copy `deploy/nginx/callback-relay.conf` to
   `/etc/nginx/sites-available/callback-relay`, set `server_name` to the
   relay's hostname, and enable it:

   ```bash
   sudo ln -s /etc/nginx/sites-available/callback-relay /etc/nginx/sites-enabled/
   ```

   Then fetch Cloudflare's IP ranges (this also checks and reloads nginx).
   Run it again monthly, e.g. from root's crontab:

   ```bash
   sudo sh deploy/nginx/update-cloudflare-ips.sh
   ```

6. **Check** from anywhere:

   ```bash
   curl -s https://relay.example.com/healthz
   ```

7. **Use it**: set up Callback in Home Assistant for the App Store app, and
   put the relay's address in the integration's options ("Push relay").
   With your own keys ("My own build of the app") Home Assistant pushes
   directly and doesn't use a relay.

Update it with `docker compose pull && docker compose up -d`.

### Apple key

developer.apple.com → Certificates, IDs & Profiles → **Keys** → new key with
**Apple Push Notifications service (APNs)**. Download the `.p8` once and note
its Key ID. One key works for the iPhone, iPad, Vision Pro and Mac builds.

### Firebase

Firebase console → your project → Project settings → **Service accounts** →
Generate new private key. The Android app's `google-services.json` must come
from the same Firebase project.

## Test

```bash
pip install -r requirements.txt -r requirements-dev.txt
```

```bash
pytest
```

## Before launch

Anyone who knows a phone's raw push token could get a relay token for it.
Push tokens are not public, but consider requiring
[App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)
(Apple) and [Play Integrity](https://developer.android.com/google/play/integrity)
(Android) on `/v1/register`, so only your genuine apps can register.

## License

[MIT](LICENSE)
