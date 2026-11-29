"""Single-laptop, localhost-only demo server."""
import argparse
import json
import os
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import analysis_pipeline as pipeline
from collection.exports import load_export
from collection.preprocessing import detect_language
from collection.public_feeds import FEEDS, fetch, parse_date
from exposure import eligible_assets, rank
from incident_links import mark_article_reposts, product_mentions, related_incidents
from intelligence.classifier import classify

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "runtime"
PUBLIC = ROOT / "data" / "threat_reports.txt"
INVENTORY = ROOT / "data" / "inventory.json"
MODEL = Path(os.environ.get("THREATPULSE_MODEL", ROOT / "best_dziribert"))
LOCK = threading.Lock()
STATE_LOCK = threading.Lock()
STATE = {"busy": False, "sources": [], "error": None, "started_at": None, "finished_at": None}
PAYLOAD = {}
PREDICTIONS = {}
BOT_DB = None
OFFLINE = False


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def database():
    return sqlite3.connect(RUNTIME / "collection.sqlite3")


def save_raw(reports):
    with closing(database()) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS raw (id TEXT PRIMARY KEY, hash TEXT UNIQUE, payload TEXT)")
        db.executemany("INSERT OR IGNORE INTO raw VALUES (?, ?, ?)", [
            (row["record_id"], row["content_hash"], json.dumps(row, ensure_ascii=False)) for row in reports])
        return db.total_changes


def sync_bot_database():
    if BOT_DB is None:
        return 0, 0
    with closing(sqlite3.connect(BOT_DB.resolve().as_uri() + "?mode=ro", uri=True)) as source:
        source.row_factory = sqlite3.Row
        rows = source.execute("""
            SELECT record_id, source_platform, source_name, source_url, published_at,
                   collected_at, original_text, language, content_hash
            FROM raw_records WHERE is_synthetic = 0
        """)
        reports = [dict(row, is_synthetic=False) for row in rows]
        return len(reports), save_raw(reports)


def analyze():
    with closing(database()) as db:
        reports = [json.loads(row[0]) for row in db.execute("SELECT payload FROM raw ORDER BY id")]
    for row in reports:
        row["published_at"] = parse_date(row["published_at"])
        row["language"] = detect_language(row["original_text"])
        row.setdefault("duplicate_of", None)
    pipeline.mark_reposts(reports)
    evidence_path = ROOT / "data" / "reviewed_evidence.json"
    evidence = read_json(evidence_path) if evidence_path.exists() else []
    inventory = read_json(INVENTORY)
    pipeline.ALIASES["software"] = sorted(set(pipeline.ALIASES["software"]) |
        {tech for asset in inventory["assets"] for tech in asset["technologies"]})
    for row in reports:
        row["entities"] = pipeline.extract_entities(row["original_text"]) + list(product_mentions(row["original_text"]))
    mark_article_reposts(reports)
    by_report = pipeline.group_evidence(reports, evidence)
    missing = [row for row in reports if row["record_id"] not in PREDICTIONS]
    if missing and (MODEL is not None and MODEL.is_dir()):
        PREDICTIONS.update(pipeline.classify_reports(missing, MODEL))
    elif missing:
        for row in missing:
            guess = classify(row["original_text"])
            category = {"general_cybersecurity": "benign_cyber_discussion",
                        "credential_exposure": "credential_exposure_claim"}.get(guess["category"], guess["category"])
            if category == "vulnerability_exploitation" and not re.search(
                    r"actively exploited|under active exploitation|exploited in the wild|"
                    r"exploitation observed|has been exploited|exploitée activement|"
                    r"exploitation active|known exploited", row["original_text"], re.I):
                category = "vulnerability_disclosure"
            if category not in pipeline.CATEGORIES:
                raise ValueError(f"Unknown classification label: {category}")
            PREDICTIONS[row["record_id"]] = dict(
                category=category, classification_confidence=guess["confidence"],
                model_name="Bot lexicon", matched_terms=guess["matched_terms"])
    records = []
    for row in reports:
        key = row["record_id"]
        prediction = PREDICTIONS[key]
        supplied = by_report[key]
        records.append(dict(
            row, **prediction,
            credibility_status=pipeline.assess_credibility(row, prediction, supplied),
            evidence_ids=[item["evidence_id"] for item in supplied]))
    records.sort(key=lambda row: (row["published_at"] or "", row["record_id"]), reverse=True)
    campaigns = pipeline.campaign_candidates(records)
    _, export = pipeline.write_results(RUNTIME, records, evidence, campaigns)
    payload = dict(run_id=export.stem.removeprefix("objective1_"), reports=records,
                   evidence=evidence, candidate_campaigns=campaigns, inventory=inventory,
                   related_incidents=related_incidents(records),
                   eligible_assets={row["record_id"]: matches for row in records
                                    if (matches := eligible_assets(row, inventory["assets"]))})
    with STATE_LOCK:
        PAYLOAD.clear()
        PAYLOAD.update(payload)


def collect_source(source, url):
    try:
        return source, fetch(source, url), None
    except (OSError, ValueError, SyntaxError) as exc:
        return source, [], str(exc)


def update_state(**items):
    with STATE_LOCK:
        STATE.update(items)


def collect():
    try:
        feeds = {} if OFFLINE else FEEDS
        with ThreadPoolExecutor(max_workers=max(1, len(feeds))) as pool:
            jobs = [pool.submit(collect_source, name, url) for name, url in feeds.items()]
            outcomes = []
            for job in jobs:
                source, rows, error = job.result()
                added = save_raw(rows)
                outcomes.append(dict(source=source, received=len(rows), added=added, error=error))
                update_state(sources=list(outcomes))
        if BOT_DB is not None:
            received, added = sync_bot_database()
            update_state(sources=outcomes + [dict(source="bot_sqlite_import", received=received,
                                                   added=added, error=None)])
        analyze()
    except Exception as exc:
        update_state(error=str(exc))
    finally:
        update_state(busy=False, finished_at=datetime.now(timezone.utc).isoformat())
        LOCK.release()


def start_collection():
    if not LOCK.acquire(blocking=False):
        return False
    update_state(busy=True, sources=[], error=None, finished_at=None,
                 started_at=datetime.now(timezone.utc).isoformat())
    threading.Thread(target=collect, daemon=True).start()
    return True


class Handler(BaseHTTPRequestHandler):
    def send_data(self, content, media_type, status=200):
        self.send_response(status)
        self.send_header("Content-Type", media_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, content, status=200):
        self.send_data(json.dumps(content, ensure_ascii=False).encode(), "application/json; charset=utf-8", status)

    def do_GET(self):
        url = urlsplit(self.path)
        static = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
                  "/styles.css": ("styles.css", "text/css")}
        if url.path in static:
            name, media = static[url.path]
            self.send_data((ROOT / "static" / name).read_bytes(), f"{media}; charset=utf-8")
        elif url.path == "/api/dashboard":
            with STATE_LOCK:
                data = dict(PAYLOAD, collection=dict(STATE, offline=OFFLINE))
            self.send_json(data)
        elif url.path == "/api/exposure":
            query = parse_qs(url.query)
            key = query.get("report", [""])[0]
            asset_id = query.get("asset", [""])[0]
            with STATE_LOCK:
                report = next((r for r in PAYLOAD["reports"] if r["record_id"] == key), None)
                assets = PAYLOAD["inventory"]["assets"]
            asset = next((a for a in assets if a["id"] == asset_id), None)
            if report is None or asset is None:
                self.send_json({"error": "Select a report and an inventory asset."}, 404)
                return
            try:
                self.send_json({"ranking": rank(report, asset, assets)})
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 422)
        else:
            self.send_json({"error": "Page not found."}, 404)

    def do_POST(self):
        if self.path != "/api/collect":
            self.send_json({"error": "Endpoint not found."}, 404)
            return
        allowed = f"http://{self.headers.get('Host')}"
        if (self.headers.get("Origin", allowed) != allowed
                or self.headers.get("X-ThreatPulse") != "demo"):
            self.send_json({"error": "Open the local dashboard to start collection."}, 403)
            return
        started = start_collection()
        self.send_json({"started": started}, 202 if started else 409)


def main():
    global BOT_DB, MODEL, OFFLINE
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--interval", type=int, default=15, help="Collection interval in minutes (0 disables)")
    parser.add_argument("--bot-db", type=Path, help="Optional original bot SQLite file")
    parser.add_argument("--model", type=Path, help="Local fine-tuned DziriBERT checkpoint folder")
    parser.add_argument("--reports-file", type=Path, default=PUBLIC,
                        help="Real bot CSV export, including .txt files")
    parser.add_argument("--offline", action="store_true", help="Skip internet feeds")
    parser.add_argument("--rules", action="store_true", help="Use the lexicon without loading the checkpoint")
    args = parser.parse_args()
    OFFLINE = args.offline
    if args.rules:
        MODEL = None
    if args.model is not None:
        if args.rules:
            parser.error("Choose either --rules or --model.")
        MODEL = args.model
    if MODEL is not None and (args.model is not None or os.environ.get("THREATPULSE_MODEL") or MODEL.exists()):
        required = ("config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json")
        missing = [name for name in required if not (MODEL / name).is_file()]
        if missing:
            parser.error(f"Incomplete DziriBERT checkpoint at {MODEL}: missing {', '.join(missing)}.")
    BOT_DB = args.bot_db
    if args.interval < 0:
        parser.error("--interval must be zero or greater")
    RUNTIME.mkdir(exist_ok=True)
    save_raw(load_export(args.reports_file))
    sync_bot_database()
    if (MODEL is not None and MODEL.is_dir()):
        print("Loading DziriBERT and classifying saved reports...", flush=True)
    try:
        analyze()
    except ImportError as exc:
        if not (MODEL is not None and MODEL.is_dir()):
            raise
        parser.exit(1, f"DziriBERT dependencies could not load: {exc}. Install requirements-model.txt.\n")
    stop = threading.Event()

    def schedule():
        while not stop.wait(args.interval * 60):
            start_collection()

    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        if args.interval:
            threading.Thread(target=schedule, daemon=True).start()
        print(f"ThreatPulse AI → http://127.0.0.1:{args.port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            stop.set()


if __name__ == "__main__":
    main()
