# Gatekeeper Performance Smoke Baseline

## Purpose

This dependency-free Python script measures latency and success rates for Gatekeeper health, login, identity, and authorization endpoints. It is a local smoke benchmark, not a production capacity test or service-level objective. Results vary with machine load, database state, and network conditions.

## Requirements

- A running Gatekeeper API, defaulting to `http://127.0.0.1:8003`.
- A dedicated, active benchmark account with valid credentials.
- Permission to authorize the selected permission, defaulting to `orders.read`.
- Python 3; no third-party Python packages are required.

Set `BENCH_EMAIL` and `BENCH_PASSWORD` in your shell. Do not commit real passwords. Run `python3 scripts/benchmark.py` for the default sequential baseline. Use `python3 scripts/benchmark.py --requests 20 --concurrency 5` and `python3 scripts/benchmark.py --requests 20 --concurrency 10` for concurrency smoke checks.

Options include `--base-url`, `--requests`, `--concurrency`, `--timeout`, and `--permission`. Environment overrides are `BENCH_BASE_URL` and `BENCH_PERMISSION`.

The script reports p50/p95/p99 latency, mean latency, approximate aggregate request rate, and failed/non-2xx requests. It exits nonzero if any measured request fails. Login requests create normal authentication records; use an isolated development/test environment and a dedicated account. Do not run against production without an approved test plan.

## Initial local measurements

These historical measurements were collected at `http://127.0.0.1:8003`. They are observations, not performance guarantees.

| Endpoint | Requests | p50 | p95 | p99 | Mean | Approx. req/s |
|---|---:|---:|---:|---:|---:|---:|
| `GET /health` | 50 | 1.91 ms | 2.46 ms | 2.50 ms | 1.92 ms | 520.82 |
| `POST /api/auth/login` | 8 | 47.10 ms | 57.80 ms | 57.80 ms | 48.98 ms | 20.42 |
| `GET /api/auth/me` | 30 | 3.90 ms | 8.20 ms | 8.34 ms | 4.50 ms | 222.25 |
| `POST /api/auth/authorize` | 30 | 4.01 ms | 4.68 ms | 5.24 ms | 4.09 ms | 244.68 |

A separate concurrency smoke check sent 20 requests per endpoint at concurrency 1, 5, and 10: 180 total requests, all returning HTTP 200. Repeat measurements under comparable conditions before comparing results.
