# Callback push relay

Rings phones for [Callback](https://github.com/ha-callback/integration)
on behalf of Home Assistant servers, so the publisher's Apple and Firebase keys
never ship with the apps or the integration.

- Stateless: a **relay token** is the phone's push token, encrypted
  (AES-GCM) with `RELAY_SECRET`. No database.
- Sends only one fixed message, "call `<call_id>` from `<caller>`, ring for N
  seconds". It never accepts a raw device token for ringing, and each phone can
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

It is a single Docker container. Any HTTPS host works: Google Cloud Run,
Fly.io, a VPS behind Caddy, etc. (Cloudflare Workers can't be used, because
APNs requires outbound HTTP/2.)

```bash
docker build -t ha-callback-relay .
```

| Variable | Value |
| --- | --- |
| `RELAY_SECRET` | 32+ random characters (`openssl rand -base64 48`). Keep it stable: changing it invalidates every relay token until the phones re-open the app. |
| `PUBLIC_URL` | The relay's public HTTPS URL. |
| `APNS_TEAM_ID`, `APNS_KEY_ID`, `APNS_BUNDLE_ID` | Apple: your Team ID, the APNs key's ID, the app's bundle ID. |
| `APNS_PRIVATE_KEY` | Contents of the APNs `.p8` key (or `APNS_PRIVATE_KEY_FILE`). |
| `FCM_SERVICE_ACCOUNT` | Firebase service account JSON with the *Firebase Cloud Messaging API Admin* role (or `FCM_SERVICE_ACCOUNT_FILE`). |

Configure Apple, Android or both. A platform without credentials answers
`503` at registration. Keep the keys in your host's secret store, not in
plain environment files.

`GET /healthz` is the health check. The rate limiter is in memory, so run
one instance, or move it to Redis before scaling out.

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
