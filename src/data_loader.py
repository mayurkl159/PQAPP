
from __future__ import annotations
import json
from pathlib import Path
import pandas as pd

ALIASES = {
    "sender_id": ("sender_id", "senderId"),
    "sender_alias": ("sender_alias", "senderAlias"),
    "message_id": ("messageID", "message_id", "messageId", "msg_id"),
    "send_time": ("sendTime", "send_time"),
    "receive_time": ("rcvTime", "receive_time", "recvTime"),
    "sender_speed": ("spd", "sender_speed", "speed"),
    "sender_speed_noisy": ("spd_noise", "sender_speed_noisy"),
    "sender_acceleration": ("acl", "sender_acceleration", "acceleration"),
    "sender_acceleration_noisy": ("acl_noise",),
    "sender_heading": ("hed", "sender_heading", "heading"),
    "sender_heading_noisy": ("hed_noise",),
    "position": ("pos", "position"),
    "position_noisy": ("pos_noise",),
    "driver_profile": ("driversProfile", "driver_profile"),
}

def _read_json_records(path: Path):
    raw = path.read_text(encoding="utf-8-sig", errors="replace").strip()
    if not raw:
        return []
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        rows=[]
        for line in raw.splitlines():
            try:
                item=json.loads(line)
                if isinstance(item, dict): rows.append(item)
            except json.JSONDecodeError:
                continue
        return rows
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict)]
    if isinstance(obj, dict):
        for key in ("data", "records", "messages", "items"):
            if isinstance(obj.get(key), list):
                return [x for x in obj[key] if isinstance(x, dict)]
        return [obj]
    return []

def load_dataset(dataset_dir, max_records=None):
    """Return normalized InTAS rows and provenance metadata.

    InTAS records contain a sender identity but may not contain a receiver
    vehicle identity. The receiver is therefore NOT fabricated here; the
    experiment explicitly models the receiving endpoint as RSU_1.
    """
    root=Path(dataset_dir).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"InTAS dataset directory not found: {root}")
    files=sorted(p for p in root.rglob('*') if p.is_file() and p.suffix.lower() in {'.json','.jsonl','.csv'})
    if not files:
        raise ValueError(f"No JSON/JSONL/CSV files found under {root}")
    records=[]; file_counts={}; skipped=[]
    for path in files:
        try:
            if path.suffix.lower()=='.csv':
                batch=pd.read_csv(path).to_dict(orient='records')
            else:
                batch=_read_json_records(path)
            if batch:
                take=batch if max_records is None else batch[:max(0, int(max_records)-len(records))]
                records.extend(take)
                file_counts[str(path.relative_to(root))]=len(take)
            if max_records is not None and len(records)>=int(max_records):
                break
        except Exception as exc:
            skipped.append({"file":str(path.relative_to(root)),"error":str(exc)})
    if not records:
        raise ValueError("No usable InTAS records were loaded. Check the selected split and file formats.")
    raw=pd.DataFrame(records)
    normalized=pd.DataFrame(index=raw.index)
    for target, candidates in ALIASES.items():
        for col in candidates:
            if col in raw.columns:
                normalized[target]=raw[col]
                break
    if "sender_id" not in normalized or normalized["sender_id"].isna().all():
        raise ValueError("InTAS records do not contain a usable sender_id field; no substitute IDs will be generated.")
    if "message_id" not in normalized:
        # Keep the original row position as a provenance index, not as a fabricated message ID.
        normalized["source_row_index"]=range(len(normalized))
    else:
        normalized["source_row_index"]=range(len(normalized))
    normalized=normalized[normalized["sender_id"].notna()].copy()
    normalized["sender_id"]=normalized["sender_id"].astype(str)
    normalized.reset_index(drop=True, inplace=True)
    summary={
        "dataset_name":"InTAS_highway_2",
        "dataset_path":str(root),
        "records_loaded":int(len(normalized)),
        "distinct_sender_vehicle_ids":int(normalized['sender_id'].nunique()),
        "files_read":file_counts,
        "skipped_files":skipped,
        "original_columns":[str(c) for c in raw.columns],
        "normalized_columns":list(normalized.columns),
        "receiver_vehicle_id_in_source":False,
        "receiver_endpoint_used_by_experiment":"RSU_1",
        "synthetic_data_used":False,
        "synthetic_fallback_used":False,
    }
    return normalized, summary
