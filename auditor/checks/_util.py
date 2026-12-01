"""Small helpers shared by the check modules."""

from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError


def pages(client, operation: str, **kwargs) -> Iterator[dict]:
    """Yield every page of an AWS list call (uses the paginator when the operation has one)."""
    if client.can_paginate(operation):
        yield from client.get_paginator(operation).paginate(**kwargs)
    else:
        yield getattr(client, operation)(**kwargs)


def error_code(exc: ClientError) -> str:
    """Return the AWS error code of a ClientError."""
    return exc.response.get("Error", {}).get("Code", "")


def region_of(session) -> str:
    """Region the session is scanning (regional services are audited one region at a time)."""
    return session.region_name or "us-east-1"
