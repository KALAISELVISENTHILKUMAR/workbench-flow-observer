import base64
import binascii
import json

MAX_INPUT = 4_000_000

def input_text(payload):
    if not isinstance(payload, dict):
        raise ValueError("Provide a text input or one uploaded file.")
    raw, files = payload.get("text", ""), payload.get("files", [])
    if not isinstance(raw, str) or not isinstance(files, list) or len(files) > 1:
        raise ValueError("Provide UTF-8 text or one uploaded file.")
    if files:
        if raw.strip():
            raise ValueError("Provide either pasted text or one file, not both.")
        item = files[0]
        if not isinstance(item, dict) or not isinstance(item.get("base64"), str):
            raise ValueError("Expected a base64-encoded file.")
        data = item["base64"]
        if len(data) > ((MAX_INPUT + 2) // 3) * 4:
            raise ValueError("Input exceeds the 4 MB limit.")
        try:
            raw = base64.b64decode(data, validate=True).decode("utf-8-sig")
        except (UnicodeError, ValueError, binascii.Error) as exc:
            raise ValueError("File must contain valid UTF-8 text.") from exc
    try:
        if len(raw) > MAX_INPUT or len(raw.encode("utf-8")) > MAX_INPUT:
            raise ValueError("Input exceeds the 4 MB limit.")
    except UnicodeError as exc:
        raise ValueError("Input must contain valid UTF-8 text.") from exc
    if not raw.strip():
        raise ValueError("Provide input data before running the tool.")
    return raw.lstrip("\ufeff")

def read_json(text):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError("Invalid JSON input.") from exc

from collections import defaultdict
import csv
from datetime import datetime, timezone
import io
import math

INFO = {
    "title": "Flow Observation Review",
    "description": "Aggregate recorded flow or firewall traffic by link and event minute.",
    "input_help": "Paste UTF-8 CSV/JSONL with timestamp, source, destination, bytes; optional action. Canonical or Zeek endpoint names.",
    "source": "https://devpost.com/software/pingpoint-1sa0rf",
}

def instant(value):
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("Expected a timezone-aware ISO-8601 timestamp or UNIX seconds.")
    try:
        epoch = float(value)
        if not math.isfinite(epoch):
            raise ValueError
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        try:
            date = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if date.utcoffset() is not None:
                return date.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
    raise ValueError("Expected a timezone-aware ISO-8601 timestamp or UNIX seconds.")

def count(value):
    if type(value) is int:
        result = value
    elif isinstance(value, str) and 0 < len(value) <= 16 and value.isascii() and value.isdecimal():
        result = int(value)
    else:
        raise ValueError("Byte counts must be nonnegative integers.")
    if not 0 <= result <= 10**15:
        raise ValueError("Byte counts must be nonnegative integers no larger than 10^15.")
    return result

def field(row, *names):
    for name in names:
        val = row.get(name)
        if val is not None and val != "":
            return val
    return None

def label(value):
    if (not isinstance(value, str) or not value.strip() or len(value) > 128
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("Source and destination must be short printable labels.")
    return value.strip()

def records(text):
    if text.lstrip().startswith("{"):
        for line_no, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    yield line_no, read_json(line)
                except ValueError as exc:
                    raise ValueError(f"Invalid JSONL on line {line_no}.") from exc
    else:
        try:
            reader = csv.DictReader(io.StringIO(text), strict=True)
            if not reader.fieldnames:
                raise ValueError("Flow CSV needs a header row.")
            reader.fieldnames = [name.strip() for name in reader.fieldnames]
            if len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise ValueError("Flow CSV headers must be unique.")
            for row in reader:
                yield reader.line_num, row
        except csv.Error as exc:
            raise ValueError("Invalid CSV input.") from exc

def run(payload):
    text = input_text(payload)
    options = payload.get("options") or {}
    if not isinstance(options, dict):
        raise ValueError("Options must be an object.")
    top = options.get("top", 10)
    if type(top) is not int or not 1 <= top <= 50:
        raise ValueError("top must be an integer from 1 to 50.")
    links = defaultdict(lambda: [0, 0])
    minutes = defaultdict(lambda: [0, 0])
    actions = defaultdict(int)
    earliest = latest = None
    total, events = 0, 0
    for no, row in records(text):
        events += 1
        if events > 25_000:
            raise ValueError("At most 25,000 flow rows are supported.")
        try:
            if not isinstance(row, dict) or None in row:
                raise ValueError("Expected an object or a correctly sized CSV row.")
            at = instant(field(row, "timestamp", "ts"))
            source = label(field(row, "source", "src", "id.orig_h"))
            dst = label(field(row, "destination", "dst", "id.resp_h"))
            size_field = field(row, "bytes", "byte_count")
            if size_field is None:
                size = count(field(row, "orig_bytes")) + count(field(row, "resp_bytes"))
            else:
                size = count(size_field)
            action = row.get("action") or "unspecified"
            if not isinstance(action, str):
                raise ValueError("action must be text.")
            action = action.strip().lower()
            if action not in {"allow", "accept", "permit", "deny", "drop", "reject", "unspecified"}:
                action = "other"
        except ValueError as exc:
            raise ValueError(f"Row {no}: {exc}") from exc
        earliest = at if earliest is None else min(earliest, at)
        latest = at if latest is None else max(latest, at)
        pair = links[(source, dst)]
        pair[0] += size
        pair[1] += 1
        minute = minutes[at.replace(second=0, microsecond=0)]
        minute[0] += size
        minute[1] += 1
        actions[action] += 1
        total += size
    if not events:
        raise ValueError("No flow records found.")
    duration = (latest - earliest).total_seconds()
    return {"events": events, "total_bytes": total, "window_seconds": duration,
            "observed_bytes_per_second": round(total / duration, 3) if duration else None,
            "actions": dict(sorted(actions.items())),
            "top_links": [
                {"source": a, "destination": b, "bytes": nums[0], "events": nums[1]}
                for (a, b), nums in sorted(links.items(), key=lambda row: (-row[1][0], row[0]))[:top]
            ],
            "active_minutes": len(minutes),
            "recent_minutes": [{"minute_utc": minute.isoformat(), "bytes": n[0], "events": n[1]}
                               for minute, n in sorted(minutes.items())[-120:]]}
