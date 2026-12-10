"""Evidence object store (MinIO / S3). Findings carry only the key, never the bytes."""

from __future__ import annotations

import asyncio
import hashlib
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

    from praetor.config.settings import Settings

_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def evidence_key(engagement_id: str, action_id: str, data: bytes, ext: str = "jsonl") -> str:
    """Content-addressed key: retries of the same action write the same object."""
    digest = hashlib.sha256(data).hexdigest()[:24]
    return f"{_SAFE.sub('_', engagement_id)}/{_SAFE.sub('_', action_id)}/{digest}.{ext}"


class ObjectStore:
    def __init__(self, client: S3Client, bucket: str) -> None:
        self.client = client
        self.bucket = bucket
        self._ready = False

    @classmethod
    def from_settings(cls, s: Settings) -> ObjectStore:
        import boto3

        client = boto3.client(
            "s3",
            endpoint_url=s.S3_ENDPOINT_URL,
            aws_access_key_id=s.S3_ACCESS_KEY_ID,
            aws_secret_access_key=s.S3_SECRET_ACCESS_KEY.get_secret_value(),
            region_name=s.S3_REGION,
        )
        return cls(client, s.S3_BUCKET)

    def _ensure_bucket(self) -> None:
        if self._ready:
            return
        try:
            self.client.head_bucket(Bucket=self.bucket)
        except Exception:
            self.client.create_bucket(Bucket=self.bucket)
        self._ready = True

    def _put(self, key: str, data: bytes, content_type: str) -> None:
        self._ensure_bucket()
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data, ContentType=content_type)

    async def put(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        await asyncio.to_thread(self._put, key, data, content_type)
        return key
