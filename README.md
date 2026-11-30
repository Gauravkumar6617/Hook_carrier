# Hookforge

> Reliable webhook delivery: signed, retried, never lost.

Hookforge accepts events from your app and delivers them as signed webhooks to your
customers' endpoints. Receivers go down, servers crash mid-send, retries create
duplicates. Hookforge is built so none of that loses or double-sends an event.

**Status:** Week 1 of 4. Event ingestion with idempotency is done; the delivery
workers (signing, retries, DLQ) are next. See the [roadmap](#roadmap).

> "Hookforge" is a working name. Check GitHub, PyPI and npm before renaming.

## Quick start

```bash
cp .env.example .env
docker compose up --build
```

API on http://localhost:8000, interactive docs on http://localhost:8000/docs.

`port 5432 already in use`? A local Postgres is running. Stop it, or change the host side
of the mapping in `docker-compose.yml` (e.g. `"5433:5432"`) and use `localhost:5433` in tests.

```bash
# 1. Create a tenant (returns its API key once)
curl -X POST localhost:8000/v1/apps \
  -H "Authorization: Bearer change-me" \
  -H "Content-Type: application/json" \
  -d '{"name": "Demo shop"}'

# 2. Send an event. Repeat it: same Idempotency-Key -> same event, never two.
curl -X POST localhost:8000/v1/events \
  -H "Authorization: Bearer <api_key>" \
  -H "Idempotency-Key: order-123-paid" \
  -H "Content-Type: application/json" \
  -d '{"event_type": "order.paid", "payload": {"order_id": 123}}'
```

## How it works

```
Your app --POST /v1/events--> API --one transaction--> PostgreSQL
                                                          |  deliveries table = the queue
                                     Worker pool <--claim (FOR UPDATE SKIP LOCKED)
                                          |  sign (HMAC) + send, retry with backoff
                                          v
                                   Customer endpoint
```

- **PostgreSQL is the queue.** No Kafka or RabbitMQ: fewer moving parts, and an event is
  saved together with its deliveries in one transaction (outbox pattern).
- **Idempotent ingestion.** `INSERT ... ON CONFLICT DO NOTHING` on
  `(app_id, idempotency_key)`: the database decides the winner, so even 20 concurrent
  retries create exactly one event (see `test_concurrent_duplicates_create_one_event`).
- **Multi-tenant.** Every query is scoped by `app_id`; API keys are stored as SHA-256 hashes.

## API (so far)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/v1/apps` | Admin token | Create a tenant; returns its API key once |
| POST | `/v1/events` | API key | Accept an event (`Idempotency-Key` optional); 202 |
| GET | `/v1/events/{id}` | API key | Read one of your events |
| GET | `/healthz` | none | Liveness |
| GET | `/readyz` | none | Readiness (database reachable) |

Responses: `202` new event, `202` + `Idempotent-Replayed: true` for a repeated key,
`409` key reused with a different body, `413` payload over the size limit,
`401` bad API key.

## Running tests

Tests run against a real PostgreSQL and apply the Alembic migrations first.

```bash
docker compose up -d postgres
docker compose exec postgres createdb -U hookforge hookforge_test
pip install -r requirements-dev.txt
TEST_DATABASE_URL=postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge_test pytest -v
```

CI (GitHub Actions) runs lint and tests on every push.

## Project layout

```
app/
  api/        HTTP routes (apps, events)
  models/     SQLAlchemy models
  services/   business logic (event ingestion)
  worker/     delivery workers (week 2)
  config.py   settings from environment variables
  security.py API keys, auth dependencies
migrations/   Alembic migrations
receiver/     mock receiver for tests and load tests (week 2)
tests/
```

## Design trade-offs

- **Postgres as the queue instead of a broker.** Simpler to run and transactional with the
  event data. The limit is Postgres write throughput; past that, move to Kafka.
- **At-least-once, not exactly-once.** Exactly-once is impossible over a network. Receivers
  dedupe with the `webhook-id` header.

## Security notes

- **HTTPS in, HTTPS out.** The API speaks plain HTTP; in production put TLS in front of it
  (load balancer, Caddy or nginx). Outbound webhooks must go to `https://` endpoints only.
- **Endpoint URLs are not validated yet.** `Endpoint.url` (`app/models/__init__.py`) is plain
  text. Until the endpoints API adds validation, nothing stops `http://` or internal
  addresses. Block private/loopback/link-local IPs at send time (re-check after DNS
  resolution) to prevent SSRF into your own network.
- **Change `ADMIN_TOKEN`.** The default `change-me` lets anyone create tenants.

## Roadmap

- [x] Week 1: project setup, tenants and API keys, idempotent event ingestion, tests, CI
- [ ] Week 1: endpoints CRUD with encrypted signing secrets, SSRF-safe URL validation,
      `https://` required (plain `http://` only for `localhost` in dev)
- [ ] Week 2: deliveries + attempts tables, worker pool (`SKIP LOCKED`), HMAC signing,
      retries with backoff and jitter, DLQ, lease-based crash recovery, Python `verify()`
- [ ] Week 3: replay endpoints, Prometheus metrics, deploy, k6 load test, publish SDK
- [ ] Week 4: chaos test (kill workers mid-load), demo video, circuit breaker or dashboard
- [ ] v2: durable multi-step outbound jobs with a shared rate limit and 429-aware scheduling

## What broke and how I fixed it

_Fill this in as you build. One real bug and its fix is worth more than any feature list._
