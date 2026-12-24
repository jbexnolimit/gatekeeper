#!/usr/bin/env python3
"""Dependency-free HTTP smoke benchmark for Gatekeeper."""
import argparse
import json
import os
import statistics
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor


def percentile(values, percent):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = max(0, min(len(ordered) - 1, int((len(ordered) - 1) * percent + 0.5)))
    return ordered[index]


def request(base, path, method="GET", payload=None, token=None, timeout=10):
    headers = {"Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        base.rstrip("/") + path, data=body, headers=headers, method=method
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            response.read()
            status = response.status
    except urllib.error.HTTPError as exc:
        exc.read()
        status = exc.code
    except Exception as exc:
        return time.perf_counter() - start, None, str(exc)
    return time.perf_counter() - start, status, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=os.getenv("BENCH_BASE_URL", "http://127.0.0.1:8003"))
    parser.add_argument("--requests", type=int, default=30, help="Samples per endpoint (default: 30)")
    parser.add_argument("--concurrency", type=int, default=1, help="Parallel workers (default: 1)")
    parser.add_argument("--timeout", type=float, default=10, help="Per-request timeout in seconds")
    parser.add_argument("--permission", default=os.getenv("BENCH_PERMISSION", "orders.read"))
    args = parser.parse_args()

    email = os.getenv("BENCH_EMAIL")
    password = os.getenv("BENCH_PASSWORD")
    if not email or not password:
        parser.error("Set BENCH_EMAIL and BENCH_PASSWORD to a dedicated benchmark account.")
    if args.requests < 1 or args.concurrency < 1 or args.timeout <= 0:
        parser.error("--requests and --concurrency must be positive; --timeout must be > 0")

    base = args.base_url.rstrip("/")
    _, status, error = request(
        base, "/api/auth/login", "POST",
        {"email": email, "password": password}, timeout=args.timeout
    )
    if error or status != 200:
        parser.error(f"Initial login failed (HTTP {status}): {error or 'unexpected status'}")

    def login():
        return request(
            base, "/api/auth/login", "POST",
            {"email": email, "password": password}, timeout=args.timeout
        )

    # Obtain a token for authenticated endpoint measurements.
    start = time.perf_counter()
    try:
        req = urllib.request.Request(
            base + "/api/auth/login",
            data=json.dumps({"email": email, "password": password}).encode(),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=args.timeout) as response:
            auth_data = json.loads(response.read())
        token = auth_data["access_token"]
    except Exception as exc:
        parser.error(f"Could not obtain an access token: {exc}")
    bootstrap_ms = (time.perf_counter() - start) * 1000

    endpoints = [
        ("GET /health", lambda: request(base, "/health", timeout=args.timeout)),
        ("POST /api/auth/login", login),
        ("GET /api/auth/me", lambda: request(
            base, "/api/auth/me", token=token, timeout=args.timeout
        )),
        ("POST /api/auth/authorize", lambda: request(
            base, "/api/auth/authorize", "POST",
            {"permission": args.permission}, token=token, timeout=args.timeout
        )),
    ]

    print(f"Base URL: {base}")
    print(f"Samples per endpoint: {args.requests}; concurrency: {args.concurrency}")
    print(f"Authorization permission: {args.permission}")
    print(f"Bootstrap token acquisition: {bootstrap_ms:.2f} ms (excluded from samples)")
    print()
    print(f"{'Endpoint':<29} {'OK':>5} {'Fail':>5} {'p50 ms':>9} {'p95 ms':>9} {'p99 ms':>9} {'mean ms':>9} {'req/s':>9}")

    failures = 0
    for name, run in endpoints:
        batch_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            results = list(executor.map(lambda _: run(), range(args.requests)))
        batch_elapsed = time.perf_counter() - batch_start

        latencies = [elapsed for elapsed, _, _ in results]
        successes = sum(status is not None and 200 <= status < 300 for _, status, _ in results)
        failed = len(results) - successes
        failures += failed
        throughput = len(results) / batch_elapsed if batch_elapsed else 0.0

        print(
            f"{name:<29} {successes:>5} {failed:>5} "
            f"{percentile(latencies, .50) * 1000:>9.2f} "
            f"{percentile(latencies, .95) * 1000:>9.2f} "
            f"{percentile(latencies, .99) * 1000:>9.2f} "
            f"{statistics.mean(latencies) * 1000:>9.2f} {throughput:>9.2f}"
        )
        for _, status, error in results:
            if error:
                print(f"  Request error: {error}")
            elif status is not None and not 200 <= status < 300:
                print(f"  Non-2xx response: HTTP {status}")

    print(f"\nResult: {'PASS' if failures == 0 else 'FAIL'} ({failures} failed/non-2xx requests)")
    raise SystemExit(0 if failures == 0 else 1)


if __name__ == "__main__":
    main()
