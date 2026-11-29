"""Read real bot CSV exports, including CSV files saved with a .txt suffix."""
import csv

from collection.preprocessing import content_hash

REQUIRED = {"record_id", "source_platform", "source_name", "original_text", "is_synthetic"}


def load_export(path):
    records = []
    seen = set()
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED.difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"Missing report columns: {', '.join(sorted(missing))}")
        for row in reader:
            flag = (row["is_synthetic"] or "").strip().casefold()
            if flag in {"true", "1"}:
                continue
            if flag not in {"false", "0"}:
                raise ValueError(f"Invalid is_synthetic at CSV line {reader.line_num}.")
            key, body = (row["record_id"] or "").strip(), (row["original_text"] or "").strip()
            if not body or not key or key in seen:
                raise ValueError(f"Empty or repeated report at CSV line {reader.line_num}.")
            seen.add(key)
            records.append({name: (row.get(name) or "").strip() for name in
                            ("source_platform", "source_name", "source_url", "published_at",
                             "collected_at", "language")} |
                           dict(record_id=key, original_text=body, is_synthetic=False,
                                content_hash=row.get("content_hash") or content_hash(body)))
    return records
