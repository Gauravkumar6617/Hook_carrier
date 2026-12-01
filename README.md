# Hook_carrier

> Reliable webhook delivery: signed, retried, never lost.

Hook_carrier accepts events from your app and delivers them as signed webhooks to your
customers' endpoints. Receivers go down, servers crash mid-send, retries create
duplicates. Hook_carrier is built so none of that loses an event, and every duplicate is
detectable.

![CI](https://github.com/Gauravkumar6617/Hook_carrier/actions/workflows/ci.yml/badge.svg)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Gauravkumar6617/Hook_carrier)

**What's inside:** idempotent ingestion, signed delivery with retries and a dead-letter
queue, crash-safe workers, per-endpoint filters, payload templates, rate limits, a circuit
breaker, zero-downtime secret rotation, accounts and teams, a live sketch-style dashboard,
and an AI delivery debugger that answers questions about your own deliveries.

## Quick start

```bash
cp .env.example .env
# set ENCRYPTION_KEY in .env (required), e.g. to the output of:
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose up --build
```

Open **http://localhost:8000**:

| Address | What's there |
| --- | --- |
| `/` | Home page: what it does, use cases, FAQ |
| `/guide` | Integration guide: API key, sending events, registering your customers' endpoints, verifying (curl, Node.js, Python, PHP). Logged in, it's a live checklist. |
| `/signup`, `/login` | Accounts |
| `/dashboard` | Your dashboard; `/deliveries`, `/events`, `/charts`, `/endpoints`, `/signatures`, `/assistant`, `/team` and `/settings` are its pages |
| `/docs` | API reference |

It's one HTML file with no build step: the server returns it for each of those paths and a
small router shows the right page.

## Connecting your app

1. **Get an API key** (Settings, or step 1 of the guide). Keep it in your server's environment.
2. **Send events from your backend** with `POST /v1/events`, adding an `Idempotency-Key` so
   your own retries never create duplicates.
3. **Register your customers' endpoints.** Your app gives customers a field for their
   webhook URL; when they save it, your backend calls `POST /v1/endpoints` and shows them
   the signing secret from the response (returned once).
4. **Give your customers the verification code** from the guide (Python, Node.js or PHP), so
   their server checks signatures and skips repeated `webhook-id`s.

`port 5432 already in use`? A local Postgres is running. Stop it, or change the host side
of the mapping in `docker-compose.yml` (e.g. `"5433:5432"`) and use `localhost:5433` in tests.

## The 2-minute demo

The dashboard drives the whole system, and a bundled mock receiver plays the customer's server.
It's drawn like a whiteboard sketch: the system diagram at the top is live, and every
delivery attempt travels along it as a packet (red ones bounce back to the queue or fall
into the dead-letter bin). The other pages: **Deliveries** (live feed, replay what gave
up), **Events** (search, inspect, send again), **Charts** (attempts and p50/p95 response
time), **Endpoints** (health per endpoint), **Signatures** (verifies a real webhook in the
browser with WebCrypto, with Python and Node snippets), **Team** (members, invite links)
and **Settings** (organization, account, API key).

1. **Create account** at `/signup`, which also creates your organization, then on the
   overview click **Connect the test server**.
   That registers the mock receiver as an endpoint and gives it the signing secret, so
   every webhook it receives shows "signature checks out".
2. **Send 5 duplicates.** Five parallel requests share one `Idempotency-Key` and produce one event.
3. **Down**, then **Send 25.** Every delivery fails and retries with growing backoff,
   then lands in the dead-letter queue. Switch back to **Healthy** and click **Replay everything that gave up**.
4. **Too slow.** The receiver answers after the worker's 10s timeout, so it processes the
   webhook but the worker retries anyway. The receiver's notes mark the duplicates (`handled 2×`),
   which is why receivers dedupe on `webhook-id`.
5. Click any delivery to see its payload and every try. Open **Signatures**, load
   the last webhook, then **Change one character** to watch verification fail.

Kill the workers mid-load from a terminal:

```bash
docker compose up -d --scale worker=3     # 3 workers share the queue, no double claims
docker compose kill worker                # crash them all mid-send
docker compose up -d --scale worker=3     # leases expire, everything still gets delivered
```

Measured locally: 60 events behind a 2s-latency receiver, all workers killed after 1s, then
restarted. Result: **60/60 delivered, 0 lost**. 19 events arrived twice; those were in
flight when the workers died. That's at-least-once delivery working as designed.

## Endpoint controls

Each endpoint has its own settings (Endpoints page, then **Settings**):

- **Filter:** only send events whose body matches every rule, e.g.
  `[{"path": "data.amount", "op": "gte", "value": 1000}]`. Checked when the event is
  accepted, so skipped events never become deliveries. **Try it** previews any sample event.
- **Body template:** reshape the body, e.g. `{"text": "Order {{data.order_id}} paid"}` for a
  chat webhook. The signature covers the reshaped body.
- **Rate limit:** at most N requests per second, shared by all workers (one atomic counter
  per endpoint in Postgres). Deliveries over the limit wait without using up an attempt.
- **Circuit breaker:** after 10 failures in a row the endpoint is paused for 30 s; then a
  single probe goes out. Success resumes sending, failure pauses again. Paused deliveries
  don't burn their 8 attempts, so a long outage no longer fills the dead-letter queue.
- **Secret rotation:** a new signing secret, with an overlap (default 24 h) during which
  every webhook carries both signatures. Receivers switch whenever they're ready; nothing
  fails in between.

## Inbound webhooks

Receive webhooks from Stripe, GitHub, Shopify and others through Hook_carrier, so your app
can be down, deploying or buggy without losing one:

```bash
curl -X POST $HC/v1/sources -H "Authorization: Bearer $KEY" -d '{"name": "Stripe",
  "provider": "stripe", "secret": "whsec_...", "endpoint_id": "<your app's endpoint>"}'
# -> {"url": "https://.../in/<id>", ...}   give this URL to Stripe
```

- The provider's signature is checked first (`stripe`: `Stripe-Signature` with a 5-minute
  replay window; `2c2p`: the PGW v4 `{"payload": "<JWT>"}` body, HS256 with the merchant SHA
  key; `hmac`: HMAC-SHA256 of the body in one header, hex or base64). Bad: 401.
- Stored once: deduped on Stripe's event id, 2C2P's invoice and result, or the body for
  other providers, then 200.
- Delivered to that one endpoint only (never to `*` subscribers), wrapped as
  `{"type", "timestamp", "data": <original body>}` and signed by Hook_carrier, with the usual
  retries, dead-letter queue and replay. Your app verifies one signature format for everything.
- To pass the original body through untouched, set the endpoint's template to `"{{data}}"`.
  For 2C2P this means an existing handler works unchanged and still checks the JWT itself.
- Bodies must be JSON objects; form-encoded providers aren't supported yet.

## AI delivery debugger

The **Ask AI** page answers questions like "why are deliveries to this endpoint failing?"
or "what's in the dead-letter queue, and should I replay it?" using your real data.

- Claude (`claude-opus-5-5`, via the Anthropic SDK's tool runner) gets five read-only tools
  that call the same queries as the dashboard: overview, find deliveries, one delivery's
  attempts, metrics over time, event search. They're always scoped to your organization.
  It can't change anything.
- Answers show which lookups were made, so you can check the evidence.
- Event payloads are your customers' data, so the prompt tells Claude to treat tool results
  as data, never as instructions (a guard against prompt injection through payloads).
- Off until `ANTHROPIC_API_KEY` is set. 30 questions per organization per hour by default
  (`ASSISTANT_QUESTIONS_PER_HOUR`).

## People, organizations and API keys

| Who | Authenticates with | Can |
| --- | --- | --- |
| A person in the dashboard | Email + password, then a session cookie | Everything their role allows, in the organization they've selected |
| Your servers | `Authorization: Bearer <API key>` | Send events, read deliveries, for one organization |

- **Sign up** creates a person and their organization (they're its owner), or joins an
  existing one with an invite link.
- **Owners** create API keys (a new key replaces the old one immediately) and invite or
  remove teammates. **Members** can send events and see everything.
- **Invites** are single-use links that expire in 7 days. There's no email sending: the
  owner copies the link and sends it however they like.
- A person can belong to several organizations and switch between them; data never
  crosses organizations.

## How it works

```
Your app --POST /v1/events--> API --one transaction--> events + deliveries (Postgres)
                                                              |  deliveries table = the queue
                     Worker 1..N  <--claim: FOR UPDATE SKIP LOCKED, lease 30s
                          |  sign (HMAC-SHA256) -> POST -> record attempt
                          |  2xx: delivered | error: retry with backoff + jitter | 8 fails: DLQ
                          v
                   Customer endpoint (verifies signature, dedupes on webhook-id)
```

- **Postgres is the queue.** No Kafka or RabbitMQ. An event and its deliveries are
  written in one transaction (outbox pattern), so an accepted event can't be missing its
  deliveries.
- **Redis for rate limits (optional).** With `REDIS_URL` set, per-organization ingest limits
  and login lockouts are atomic `INCR` counters with a TTL, so a busy sender doesn't
  cost a Postgres write per event. If Redis is down, the counters fall back to Postgres.
- **Idempotent ingestion.** `INSERT ... ON CONFLICT DO NOTHING` on
  `(app_id, idempotency_key)`: the database picks the winner, so 20 concurrent retries
  create exactly one event (`test_concurrent_duplicates_create_one_event`).
- **Exactly one worker per attempt.** `FOR UPDATE SKIP LOCKED` hands each due delivery to
  one worker (`test_concurrent_workers_never_double_send`).
- **Crash recovery by lease.** Claiming a delivery pushes `next_attempt_at` 30s ahead. If
  the worker dies, the delivery becomes due again on its own, with no coordinator
  (`test_crashed_worker_lease_expires_and_delivery_is_not_lost`). The final update is
  guarded by the attempt number, so a slow, stale worker can't overwrite a newer result.
- **Retries.** Exponential backoff with jitter (2s, 4s, 8s… capped at 1h) so recovering
  receivers aren't hit by a synchronized herd. After 8 attempts a delivery goes to the
  dead-letter queue, from where it can be replayed.
- **Signatures.** [Standard Webhooks](https://www.standardwebhooks.com/) format:
  `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC>`. `verify()` in
  `app/signing.py` rejects tampered bodies and replays older than 5 minutes.
- **Multi-tenant.** Every query is scoped by `app_id`. API keys are stored as SHA-256 hashes.

## API

Routes marked "API key" also accept a dashboard session.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/v1/auth/signup` | none | Create an account + organization, or join via `invite` |
| POST | `/v1/auth/login`, `/v1/auth/logout` | none / session | Start or end a session |
| GET | `/v1/auth/me` | session | You, your current organization, all your organizations |
| POST | `/v1/auth/switch`, `/v1/auth/accept-invite` | session | Change organization, join one |
| GET | `/v1/org/members` | session | People and unused invites |
| POST | `/v1/org/invites` | session, owner | Create an invite link (token shown once) |
| DELETE | `/v1/org/members/{id}`, `/v1/org/invites/{id}` | session, owner | Remove someone, revoke an invite |
| POST | `/v1/org/api-key` | session, owner | New API key for your servers (shown once) |
| POST | `/v1/apps` | Admin token | Create an organization without a person (scripts) |
| POST | `/v1/endpoints` | API key | Register a webhook URL; returns its signing secret once |
| GET | `/v1/endpoints` | API key | List endpoints |
| DELETE | `/v1/endpoints/{id}` | API key | Remove an endpoint |
| POST | `/v1/events` | API key | Accept an event (`Idempotency-Key` optional); 202 |
| GET | `/v1/events?q=&before=` | API key | Search events (type, ID, key, payload) with delivery counts |
| GET | `/v1/events/{id}` | API key | Read one event |
| POST | `/v1/events/{id}/resend` | API key | Send an event again to every endpoint subscribed now |
| GET | `/v1/deliveries?status=` | API key | Delivery feed; `status=failed` is the DLQ |
| GET | `/v1/deliveries/{id}` | API key | One delivery with payload and attempt log |
| POST | `/v1/deliveries/{id}/retry` | API key | Replay one dead-lettered delivery |
| POST | `/v1/deliveries/retry-failed` | API key | Replay the whole DLQ |
| GET | `/v1/attempts?after=` | API key | Recent attempts, newest first (the dashboard tails this) |
| GET | `/v1/metrics?window=&bucket=` | API key | Delivered/failed per bucket, p50/p95 latency |
| GET | `/v1/endpoints/health` | API key | Per endpoint, last hour: success rate, p50/p95 |
| GET | `/v1/stats` | API key | Counters for the dashboard |
| GET, PATCH | `/v1/endpoints/{id}` | API key | Read or change filter, template, rate limit, status; close the circuit |
| POST | `/v1/endpoints/{id}/preview` | API key | Run the filter and template on a sample event |
| POST | `/v1/endpoints/{id}/rotate-secret` | API key | New secret, old one keeps signing during the overlap |
| POST, GET | `/v1/sources` | API key | Create (returns the URL for the provider) or list inbound sources |
| DELETE | `/v1/sources/{id}` | API key | Remove a source; its URL stops working |
| POST | `/in/{source_id}` | provider signature | Where providers send webhooks |
| POST | `/v1/assistant` | API key | Ask the AI delivery debugger (send the whole conversation) |
| GET | `/v1/config` | none | Deployment info for the dashboard |
| GET | `/healthz`, `/readyz` | none | Liveness, readiness (database reachable) |

Event responses: `202` new event, `202` + `Idempotent-Replayed: true` for a repeated key,
`409` key reused with a different body, `413` payload over the size limit, `401` bad API key.

### Verifying a webhook (receiver side)

```python
from app.signing import verify

if not verify(endpoint_secret, request.headers, raw_body):
    return 401
if already_processed(request.headers["webhook-id"]):
    return 200          # duplicate: at-least-once delivery
process(raw_body)
```

## Deploy (free)

The **Deploy to Render** button reads `render.yaml`: one free web service plus a free
Postgres database. On a single small server the delivery worker and the test server run
inside the API process (`EMBEDDED_WORKER=true`, `EMBED_RECEIVER=true`); with Docker Compose
they're separate services. Render redeploys on every push to `main`. Add `ANTHROPIC_API_KEY`
in the service's environment to turn on Ask AI.

Free-plan caveats: the service sleeps after 15 idle minutes (the first visit wakes it in
about 30 s), and Render's free Postgres expires after 30 days.

## Running tests

Tests run against a real PostgreSQL and apply the Alembic migrations first. The worker
tests use `httpx.MockTransport` as the receiver, so they need no network.

```bash
docker compose up -d postgres
docker compose exec postgres createdb -U hookforge hookforge_test
pip install -r requirements-dev.txt
TEST_DATABASE_URL=postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge_test pytest -v
```

CI (GitHub Actions) runs lint, a dependency vulnerability check and the 65 tests on every push.

## Project layout

```
app/
  api/          HTTP routes: auth + org, apps, endpoints, events, deliveries + stats
  models/       SQLAlchemy models
  services/     event ingestion + outbox fan-out
  worker/       delivery worker (python -m app.worker)
  static/       the dashboard (one HTML file, no build step)
  api/assistant.py  AI delivery debugger (Claude + read-only tools)
  rules.py      endpoint filters and body templates (pure functions)
  signing.py    Standard Webhooks sign() / verify()
  security.py   passwords, sessions, API keys, SSRF-safe URL check
migrations/     Alembic migrations
receiver/       flaky test server for the demo, one inbox per key (tunable failure rate and latency)
render.yaml     one-click deploy blueprint
tests/
```

## Design trade-offs

- **Postgres as the queue instead of a broker.** Simpler to run and transactional with the
  event data. The limit is Postgres write throughput; past that, move to Kafka.
- **At-least-once, not exactly-once.** Exactly-once is impossible over a network. Receivers
  dedupe with the `webhook-id` header, which stays the same across retries.
- **Dashboard polls every second instead of using WebSockets.** It's one file and survives
  API restarts. Switch to server-sent events if many viewers make polling expensive.
- **Worker sends in batches.** A batch waits for its slowest receiver. Fine at this scale;
  a per-endpoint stream would stop one slow customer from delaying others.

## Security

**Accounts and access**
- Passwords: scrypt (standard library), salted, compared in constant time. Unknown emails
  take as long as wrong passwords, and "forgot password" answers the same either way, so
  nobody can find out who has an account.
- Two-factor login with any authenticator app (TOTP, RFC 6238). The secret is encrypted at
  rest and a code can't be used twice. A password reset doesn't switch it off.
- Email verification and password reset by single-use, expiring links (stored as hashes).
  `REQUIRE_EMAIL_VERIFICATION=true` makes owners confirm before creating keys or invites.
- Brute-force lockout (5 wrong tries per email or IP per 15 minutes), counted in Redis or
  Postgres so it holds across restarts and API servers. The same shared counters cap events per
  organization per second (`INGEST_LIMIT_PER_SECOND`) and AI questions per hour.
- Sessions: random tokens in an `HttpOnly; Secure; SameSite=Lax` cookie, stored as SHA-256.
  Membership is re-checked on every request. "Log out other devices" ends the rest, a
  password reset ends all of them, and expired ones are deleted by housekeeping.
- API keys: as many as you need, each named, `full` or `send`-only, optionally expiring,
  with "last used". Shown once, stored as SHA-256, revoked instantly. Rotate without downtime
  by running old and new side by side.
- The admin route (`POST /v1/apps`) is off unless `ADMIN_TOKEN` is set to a real value.

**Data**
- Signing secrets and two-factor secrets are encrypted at rest (Fernet, from the
  `cryptography` package) with `ENCRYPTION_KEY`. Keep that key stable and secret.
- Events and their deliveries are deleted after `RETENTION_DAYS` (30); the audit log after
  `AUDIT_RETENTION_DAYS` (365).
- Owners can download everything the organization has stored (secrets left out) and delete
  the organization. Anyone can delete their own account; an organization with other members
  needs another owner first.
- Audit log of every change (keys, members, invites, endpoints, rotations, replays,
  exports, two-factor, logins) with who, when and from which IP. Owners only.

**Outbound webhooks (SSRF)**
- Endpoints must be `https://` and resolve to public addresses, checked when added and again
  before every send. The worker then connects to exactly the IP that passed the check (with
  the original Host header and TLS name), so DNS can't be switched in between (rebinding).
  No redirects; no credentials in URLs.
- The bundled test server is the only exception, at exactly `DEMO_RECEIVER_URL/<key>`.

**Browser**
- A strict Content-Security-Policy: only the dashboard's own script runs (allowed by its
  SHA-256), no third-party origins, no framing. Plus `X-Frame-Options`, `nosniff`, a
  referrer policy, and HSTS over HTTPS. Fonts are served locally (no Google requests).
- Everything shown from the API is escaped. The AI assistant treats tool results as data,
  never as instructions.

**Supply chain**
- CI runs `pip-audit` on every push; Dependabot opens weekly update pull requests for Python
  packages, the Docker image and GitHub Actions.

**Known limits:** one encryption key (no key rotation yet); no recovery codes for
two-factor login (an owner can't reset it for you); no single sign-on.

## Roadmap

- [x] Tenants and API keys, idempotent event ingestion, tests, CI
- [x] Endpoints API, SSRF-safe https-only URL validation
- [x] Deliveries + attempts, worker pool (`SKIP LOCKED`), Standard Webhooks signing,
      retries with backoff and jitter, DLQ + replay, lease-based crash recovery
- [x] Live dashboard, flaky mock receiver, chaos test (kill workers mid-load)
- [x] Accounts, organizations with owner/member roles, invite links, API key rotation
- [ ] Password reset and email verification (needs an email provider)
- [x] Filters, body templates, rate limits, circuit breaker, zero-downtime secret rotation
- [x] AI delivery debugger
- [x] One-click deploy (Render)
- [x] Security hardening: 2FA, email verification and reset, scoped expiring API keys,
      audit log, encrypted secrets, retention, export and deletion, CSP, DNS pinning
- [x] Inbound webhooks: Stripe, 2C2P and HMAC verification, dedupe, retries and replay
- [ ] k6 load test

## What broke and how I fixed it

_Fill this in as you build. One real bug and its fix is worth more than any feature list._
