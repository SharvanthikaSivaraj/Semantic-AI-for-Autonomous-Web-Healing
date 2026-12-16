import argparse
from collections import Counter
import random
import time
from typing import List, Optional

import httpx


def run_normal_traffic(base_url: str, duration_seconds: float) -> Counter:
    counts: Counter = Counter()
    created_order_ids: List[int] = []
    deadline = time.monotonic() + duration_seconds

    with httpx.Client(base_url=base_url, timeout=5.0) as client:
        # Ensure at least one valid order exists before hitting GET /orders/{id}.
        try:
            resp = client.post("/orders", params={"product_id": 1, "quantity": 1})
            counts[f"POST /orders -> {resp.status_code}"] += 1
            if resp.status_code == 200 and "order_id" in resp.json():
                created_order_ids.append(resp.json()["order_id"])
        except Exception as exc:
            counts[f"error:{type(exc).__name__}"] += 1

        while time.monotonic() < deadline:
            choice = random.choice(["products", "create_order", "get_order", "report"])
            try:
                if choice == "products":
                    resp = client.get("/products")
                    counts[f"GET /products -> {resp.status_code}"] += 1
                elif choice == "create_order":
                    pid = random.randint(1, 10)
                    qty = random.randint(1, 3)
                    resp = client.post("/orders", params={"product_id": pid, "quantity": qty})
                    counts[f"POST /orders -> {resp.status_code}"] += 1
                    if resp.status_code == 200 and "order_id" in resp.json():
                        created_order_ids.append(resp.json()["order_id"])
                elif choice == "get_order" and created_order_ids:
                    oid = random.choice(created_order_ids)
                    resp = client.get(f"/orders/{oid}")
                    counts[f"GET /orders/{{id}} -> {resp.status_code}"] += 1
                else:
                    resp = client.get("/report")
                    counts[f"GET /report -> {resp.status_code}"] += 1
            except Exception as exc:
                counts[f"error:{type(exc).__name__}"] += 1

            # 2-5 req/s -> sleep between 0.2s and 0.5s.
            time.sleep(random.uniform(0.2, 0.5))

    return counts


def run_bug_traffic(base_url: str) -> Counter:
    counts: Counter = Counter()
    with httpx.Client(base_url=base_url, timeout=15.0) as client:
        for _ in range(2):
            for method, path, params in [
                ("POST", "/orders", {"product_id": 9999, "quantity": 1}),
                ("GET", "/orders/9999", None),
                ("GET", "/health-check", None),
            ]:
                try:
                    resp = client.request(method, path, params=params)
                    counts[f"{method} {path} -> {resp.status_code}"] += 1
                except Exception as exc:
                    counts[f"{method} {path} -> {type(exc).__name__}"] += 1
    return counts


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate normal or buggy traffic against demo_app.")
    parser.add_argument("--base-url", default="http://localhost:8000", help="Target app base URL.")
    parser.add_argument("--mode", choices=["normal", "bugs"], default="normal")
    parser.add_argument("--duration", type=float, default=900.0, help="Duration in seconds (normal mode).")
    args = parser.parse_args(argv)

    try:
        if args.mode == "normal":
            counts = run_normal_traffic(args.base_url, args.duration)
        else:
            counts = run_bug_traffic(args.base_url)
    except KeyboardInterrupt:
        print("\nTraffic generation interrupted.")
        return 0

    print("\nTraffic summary:")
    for key, val in sorted(counts.items()):
        print(f"  {key}: {val}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
