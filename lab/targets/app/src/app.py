"""Lab app (scan target only; never run). Reads its config from the environment, which is
fine. The leaks are in the files seed.sh generates next to it."""

import os

REGION = os.environ.get("AWS_REGION", "us-east-1")


def handler(event: dict) -> dict:
    return {"ok": True, "region": REGION}
