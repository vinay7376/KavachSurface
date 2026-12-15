"""Optional Serverless AWS Storage Adapter (DynamoDB On-Demand + Private Encrypted S3).

Activates automatically ONLY when both `SNAPSHOTS_TABLE` and `EVIDENCE_BUCKET` environment
variables are configured (matching deploy/aws-sam/template.yaml in ap-south-1).
Local development defaults strictly to SQLite (`backend/app/db.py`).
"""

import json
import os
from typing import Any, Dict, List, Optional

from .models import ScanSnapshot


def is_aws_storage_enabled() -> bool:
    return bool(os.getenv("SNAPSHOTS_TABLE", "").strip() and os.getenv("EVIDENCE_BUCKET", "").strip())


def _table_and_bucket():
    import boto3

    region = os.getenv("AWS_REGION", "ap-south-1").strip() or "ap-south-1"
    ddb = boto3.resource("dynamodb", region_name=region)
    s3 = boto3.client("s3", region_name=region)
    table = ddb.Table(os.getenv("SNAPSHOTS_TABLE", "").strip())
    bucket = os.getenv("EVIDENCE_BUCKET", "").strip()
    return table, s3, bucket


def _load_snapshot_from_s3(s3: Any, bucket: str, s3_key: str) -> Optional[ScanSnapshot]:
    if not s3_key:
        return None
    obj = s3.get_object(Bucket=bucket, Key=s3_key)
    raw = obj["Body"].read().decode("utf-8")
    return ScanSnapshot.model_validate_json(raw)


def aws_save_snapshot(snapshot: ScanSnapshot) -> None:
    table, s3, bucket = _table_and_bucket()
    dom = snapshot.target_domain.lower()
    s3_key = f"snapshots/{dom}/{snapshot.snapshot_id}.json"

    s3.put_object(
        Bucket=bucket,
        Key=s3_key,
        Body=snapshot.model_dump_json().encode("utf-8"),
        ContentType="application/json",
        ServerSideEncryption="AES256",
    )
    table.put_item(
        Item={
            "target_domain": dom,
            "created_at": snapshot.created_at,
            "snapshot_id": snapshot.snapshot_id,
            "mode": snapshot.mode,
            "s3_key": s3_key,
            "summary_json": json.dumps(snapshot.summary),
        }
    )


def aws_get_latest_snapshot(target_domain: Optional[str] = None) -> Optional[ScanSnapshot]:
    table, s3, bucket = _table_and_bucket()
    if target_domain:
        from boto3.dynamodb.conditions import Key

        res = table.query(
            KeyConditionExpression=Key("target_domain").eq(target_domain.lower()),
            ScanIndexForward=False,
            Limit=1,
        )
        items = res.get("Items", [])
    else:
        res = table.scan(Limit=20)
        items = sorted(res.get("Items", []), key=lambda x: x.get("created_at", ""), reverse=True)[:1]

    if not items:
        return None
    return _load_snapshot_from_s3(s3, bucket, items[0].get("s3_key", ""))


def aws_get_previous_snapshot(target_domain: str, exclude_id: str) -> Optional[ScanSnapshot]:
    from boto3.dynamodb.conditions import Key

    table, s3, bucket = _table_and_bucket()
    res = table.query(
        KeyConditionExpression=Key("target_domain").eq(target_domain.lower()),
        ScanIndexForward=False,
        Limit=5,
    )
    for item in res.get("Items", []):
        if item.get("snapshot_id") != exclude_id:
            return _load_snapshot_from_s3(s3, bucket, item.get("s3_key", ""))
    return None


def aws_get_snapshot_by_id(snapshot_id: str) -> Optional[ScanSnapshot]:
    from boto3.dynamodb.conditions import Attr, Key

    table, s3, bucket = _table_and_bucket()
    try:
        res = table.query(
            IndexName="SnapshotIdIndex",
            KeyConditionExpression=Key("snapshot_id").eq(snapshot_id),
            Limit=1,
        )
        items = res.get("Items", [])
    except Exception:
        res = table.scan(FilterExpression=Attr("snapshot_id").eq(snapshot_id), Limit=50)
        items = res.get("Items", [])

    if not items:
        return None
    return _load_snapshot_from_s3(s3, bucket, items[0].get("s3_key", ""))


def aws_list_snapshots(target_domain: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
    table, _, _ = _table_and_bucket()
    if target_domain:
        from boto3.dynamodb.conditions import Key

        res = table.query(
            KeyConditionExpression=Key("target_domain").eq(target_domain.lower()),
            ScanIndexForward=False,
            Limit=limit,
        )
        items = res.get("Items", [])
    else:
        res = table.scan(Limit=max(limit, 50))
        items = sorted(res.get("Items", []), key=lambda x: x.get("created_at", ""), reverse=True)[:limit]

    out: List[Dict[str, Any]] = []
    for item in items:
        out.append(
            {
                "snapshot_id": item.get("snapshot_id"),
                "target_domain": item.get("target_domain"),
                "mode": item.get("mode"),
                "created_at": item.get("created_at"),
                "summary": json.loads(item.get("summary_json") or "{}"),
            }
        )
    return out
