import hashlib
import ipaddress
import json
import re
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit

BENIGN = {"benign_cyber_discussion", "irrelevant"}
CHECKPOINT_CATEGORIES = BENIGN | {"credential_exposure_claim", "data_breach_claim", "phishing",
                       "planned_attack", "ransomware", "vulnerability_exploitation"}

CATEGORIES = CHECKPOINT_CATEGORIES | {"malware", "ddos", "access_sale", "vulnerability_disclosure"}

# Match the preprocessing used to train the supplied checkpoint.
def normalize_tunisian_text(text):
    text = re.sub(r'https?://\S+|www\.\S+', ' [URL] ', text)
    text = re.sub(r'@\w+', ' [USER] ', text)
    text = re.sub(r'\bch', 'sh', text, flags=re.IGNORECASE)
    text = re.sub(r'ou', 'u', text, flags=re.IGNORECASE)
    text = re.sub(r'(.)\1{2,}', r'\1\1', text)
    text = re.sub(r'[إأآا]', 'ا', text)
    text = re.sub(r'ى', 'ي', text)
    return re.sub(r'\s+', ' ', re.sub(r'ـ+', '', text)).strip()


@lru_cache(maxsize=1)
def load_classifier(model_path):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    if not Path(model_path).is_dir():
        raise FileNotFoundError(f"Upload and extract your fine-tuned folder at {model_path}, or run training.")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_path, local_files_only=True, use_safetensors=True
    ).to(device).eval()
    labels = model.config.id2label
    if set(labels.values()) != CHECKPOINT_CATEGORIES:
        raise ValueError("Use the eight-category threat checkpoint, not the sector checkpoint.")
    return torch, device, tokenizer, model, labels


def classify_reports(items, model_path, batch_size=16):
    torch, device, tokenizer, model, labels = load_classifier(Path(model_path).resolve())
    predictions = {}
    with torch.inference_mode():
        for start in range(0, len(items), batch_size):
            batch = items[start:start + batch_size]
            inputs = tokenizer(
                [normalize_tunisian_text(item["original_text"]) for item in batch],
                padding=True, truncation=True, max_length=160, return_tensors="pt"
            ).to(device)
            confidence, indices = model(**inputs).logits.softmax(dim=-1).max(dim=-1)
            for item, label, score in zip(batch, indices.tolist(), confidence.tolist()):
                predictions[item["record_id"]] = dict(
                    category=labels[label], classification_confidence=score,
                    model_name="DziriBERT",
                )
    return predictions

ALIASES = {
    "organization": ["Campus Noria", "Student Services Selune", "Library Miral",
                     "Learning Rivelle", "Admissions Aster", "بوابة نوريا", "منصّة ريفيل"],
    "software": ["Campus Forms", "Moodle", "OpenSSL", "WordPress"],
}
DOMAIN_PATTERN = r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:example|test|invalid|tn|com|org|net|edu|gov|io|fr|info|cloud|dev|app)\b"
PATTERNS = {
    "url": r"https?://[^\s<>\"']+",
    "domain": DOMAIN_PATTERN,
    "cve": r"\bCVE-\d{4}-\d{4,}\b",
    "ipv4": r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
    "date": r"\b\d{4}-\d{2}-\d{2}\b",
}


def extract_entities(text):
    observations = []
    for kind, pattern in PATTERNS.items():
        for match in re.finditer(pattern, text, re.IGNORECASE):
            value = match.group().rstrip(".,;:!?)]}")
            if kind == "ipv4":
                try:
                    ipaddress.IPv4Address(value)
                except ValueError:
                    continue
            observations.append(dict(
                entity_type=kind, value=value.lower() if kind == "domain" else value,
                supporting_text=value, start=match.start(), end=match.start() + len(value),
                method="regex", role="mentioned",
            ))
    for kind, names in ALIASES.items():
        for name in names:
            for match in re.finditer(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text, re.IGNORECASE):
                observations.append(dict(
                    entity_type=kind, value=name, supporting_text=match.group(),
                    start=match.start(), end=match.end(), method="dictionary", role="mentioned",
                ))
    return sorted(observations, key=lambda item: (item["start"], item["entity_type"]))

from collections import defaultdict


def group_evidence(reports, evidence):
    by_id = {row["record_id"]: row for row in reports}
    grouped = defaultdict(list)
    seen = set()
    for entry in evidence:
        report = by_id.get(entry["report_id"])
        key = entry["evidence_id"]
        if (not report or not key or key in seen or not entry["origin"].strip()
                or not entry["note"].strip() or entry["finding"] not in {"supports", "contradicts"}
                or any(type(entry[k]) is not bool for k in
                       ("analyst_reviewed", "independent", "is_synthetic"))
                or entry["is_synthetic"] != report["is_synthetic"]):
            raise ValueError(f"Invalid evidence entry: {key!r}")
        seen.add(key)
        grouped[entry["report_id"]].append(entry)
    return grouped


def assess_credibility(report, prediction, supplied):
    reviewed = [entry for entry in supplied if entry["analyst_reviewed"] and entry["independent"]
                and entry["origin"].strip().casefold() != report["source_name"].strip().casefold()]
    supporting = {entry["origin"].strip().casefold() for entry in reviewed if entry["finding"] == "supports"}
    contradicting = {entry["origin"].strip().casefold() for entry in reviewed if entry["finding"] == "contradicts"}
    if report["duplicate_of"]:
        return "repost_review_original"
    if contradicting:
        return "conflicting_evidence" if supporting else "contradicted"
    if supporting:
        status = "corroborated" if len(supporting) >= 2 else "partially_corroborated"
        return status + "_in_exercise" if report["is_synthetic"] else status
    if prediction["category"] in BENIGN:
        return "no_threat_claim_detected"
    return "unverified_claim"


def mark_reposts(items):
    by_fingerprint = {}
    by_id = {item["record_id"]: item for item in items}
    for item in items:
        parent = by_id.get(item["duplicate_of"])
        if parent and parent["is_synthetic"] != item["is_synthetic"]:
            raise ValueError("Duplicate reference crosses real and synthetic provenance.")
    for item in sorted(items, key=lambda row: (row["source_platform"] == "telegram", row["published_at"] or "", row["record_id"])):
        fingerprint = (item["is_synthetic"], " ".join(item["original_text"].casefold().split()))
        if not item["duplicate_of"]:
            item["duplicate_of"] = by_fingerprint.get(fingerprint)
        by_fingerprint.setdefault(fingerprint, item["duplicate_of"] or item["record_id"])

def campaign_candidates(records, max_days=3):
    index = defaultdict(list)
    for row in records:
        if (row["category"] in BENIGN or row["duplicate_of"] or not row["published_at"]
                or row["source_name"].strip().casefold() == "unknown"):
            continue
        domains = {obs["value"] for obs in row["entities"] if obs["entity_type"] == "domain"}
        publisher_domains = {"thehackernews.com", "bleepingcomputer.com", "group-ib.com",
                             "krebsonsecurity.com", "cert.cyber.gouv.fr", "cert.ssi.gouv.fr",
                             "cisa.gov", "t.me", "telegram.me"}
        try:
            publisher_domains.add((urlsplit(row.get("source_url") or "").hostname or "").removeprefix("www."))
        except ValueError:
            pass
        for domain in domains:
            if any(domain == host or domain.endswith("." + host) for host in publisher_domains):
                continue
            index[row["is_synthetic"], row["category"], domain].append(row)
    candidates = []
    for (synthetic, category, domain), items in sorted(index.items()):
        links = []
        for left, right in combinations(items, 2):
            if left["source_name"].strip().casefold() == right["source_name"].strip().casefold():
                continue
            gap = abs(datetime.fromisoformat(left["published_at"])
                      - datetime.fromisoformat(right["published_at"]))
            if gap.total_seconds() <= max_days * 86400:
                links.append(sorted([left["record_id"], right["record_id"]]))
        if links:
            links.sort()
            ids = sorted({key for pair in links for key in pair})
            key = hashlib.sha256(json.dumps([synthetic, category, domain, links]).encode()).hexdigest()
            candidates.append(dict(
                campaign_id=key, status="candidate", is_synthetic=synthetic,
                category=category, shared_domain=domain, max_days=max_days,
                report_ids=ids, supporting_pairs=links,
            ))
    return candidates

def write_results(output_dir, reports, evidence, campaigns):
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = dict(reports=reports, evidence=evidence, candidate_campaigns=campaigns)
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    run_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    db_path = output_dir / "objective1.sqlite3"
    json_path = output_dir / f"objective1_{run_id[:12]}.json"
    from contextlib import closing
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                run_id TEXT NOT NULL REFERENCES runs(run_id), record_id TEXT NOT NULL,
                category TEXT NOT NULL, credibility_status TEXT NOT NULL,
                is_synthetic INTEGER NOT NULL CHECK (is_synthetic IN (0, 1)),
                report_json TEXT NOT NULL, PRIMARY KEY (run_id, record_id)
            );
            CREATE TABLE IF NOT EXISTS evidence (
                run_id TEXT NOT NULL, record_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
                evidence_json TEXT NOT NULL, PRIMARY KEY (run_id, evidence_id),
                FOREIGN KEY (run_id, record_id) REFERENCES reports(run_id, record_id)
            );
            CREATE TABLE IF NOT EXISTS campaign_candidates (
                run_id TEXT NOT NULL REFERENCES runs(run_id), campaign_id TEXT NOT NULL,
                candidate_json TEXT NOT NULL, PRIMARY KEY (run_id, campaign_id)
            );
        """)
        with db:
            inserted = db.execute("INSERT OR IGNORE INTO runs VALUES (?, ?)",
                                  (run_id, datetime.now(timezone.utc).isoformat()))
            if inserted.rowcount:
                db.executemany("INSERT INTO reports VALUES (?, ?, ?, ?, ?, ?)", [
                    (run_id, row["record_id"], row["category"], row["credibility_status"],
                     int(row["is_synthetic"]), json.dumps(row, ensure_ascii=False))
                    for row in reports
                ])
                db.executemany("INSERT INTO evidence VALUES (?, ?, ?, ?)", [
                    (run_id, row["report_id"], row["evidence_id"], json.dumps(row, ensure_ascii=False))
                    for row in evidence
                ])
                db.executemany("INSERT INTO campaign_candidates VALUES (?, ?, ?)", [
                    (run_id, row["campaign_id"], json.dumps(row, ensure_ascii=False))
                    for row in campaigns
                ])
    json_path.write_text(json.dumps({"run_id": run_id, **payload}, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    return db_path, json_path
