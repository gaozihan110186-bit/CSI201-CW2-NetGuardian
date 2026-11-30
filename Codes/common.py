"""Small standard-library helpers shared by producers and evidence readers."""
import csv
import json
import math
import os
import time
from datetime import datetime, timezone
from pathlib import Path


def timestamp():
    return {"epoch": time.time(), "monotonic": time.monotonic(),
            "iso": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}


def write_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    os.replace(str(temporary), str(path))


def append_csv(path, fields, rows):
    """One writer per file. Readers ignore an unfinished trailing line."""
    path = Path(path)
    if path.exists() and path.stat().st_size:
        with path.open(newline="", encoding="utf-8") as handle:
            if next(csv.reader(handle), None) != fields:
                raise ValueError(f"CSV schema mismatch: {path}")
    else:
        with path.open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerow(fields)
    with path.open("a", newline="", encoding="utf-8") as handle:
        csv.DictWriter(handle, fieldnames=fields).writerows(rows)


def read_csv(path):
    path = Path(path)
    if not path.exists():
        return []
    content = path.read_text(encoding="utf-8")
    complete = content[:content.rfind("\n") + 1]
    reader = csv.DictReader(complete.splitlines())
    return [row for row in reader if None not in row and None not in row.values()]


def finite_positive(value):
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("Value must be finite and greater than zero")
    return value
