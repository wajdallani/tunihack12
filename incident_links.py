"""Explainable links between reports on the same incident."""
import re
from collections import defaultdict
from datetime import datetime
from itertools import combinations
from urllib.parse import urlsplit

# Analyst-maintained product aliases for the monitored corpus.
PRODUCTS = {
    "pCloud Pass": r"\bpcloud\s+(?:pass(?:word manager)?|confirms\s+password manager)\b",
}
INCIDENT_TERMS = re.compile(r"\b(?:breach|hacked|hack|cyberattack|expos(?:ed|ure)|compromis\w*|incident)\b", re.I)


def product_mentions(text):
    for product, pattern in PRODUCTS.items():
        for match in re.finditer(pattern, text, re.I):
            yield dict(entity_type="software", value=product, supporting_text=match.group(),
                       start=match.start(), end=match.end(), method="dictionary", role="mentioned")


def article_key(value):
    url = urlsplit(value)
    if url.hostname and url.hostname not in {"t.me", "telegram.me"} and len(url.path.strip("/")) >= 12:
        return url.hostname.removeprefix("www.") + url.path.rstrip("/")
    return None


def report_articles(row):
    for value in [row.get("source_url"), *(e["value"] for e in row["entities"]
                                           if e["entity_type"] == "url")]:
        if value:
            try:
                key = article_key(value)
            except ValueError:
                continue
            if key:
                yield key


def mark_article_reposts(records):
    previous = {}
    for row in sorted(records, key=lambda r: (r["source_platform"] == "telegram",
                                              r["published_at"] or "", r["record_id"])):
        for article in sorted(set(report_articles(row))):
            key = (row["is_synthetic"], row["source_name"].strip().casefold(), article)
            first = previous.setdefault(key, row)
            if first["source_platform"] != row["source_platform"]:
                row["duplicate_of"] = row["duplicate_of"] or first["duplicate_of"] or first["record_id"]


def related_incidents(records):
    groups = defaultdict(list)
    for row in records:
        if not row["published_at"]:
            continue
        keys = {("Shared article", key) for key in report_articles(row)}
        for entity in row["entities"]:
            if row["duplicate_of"]:
                continue
            if entity["entity_type"] == "cve":
                keys.add(("Shared CVE", entity["value"].upper()))
            if (entity["entity_type"] == "software" and entity["value"] in PRODUCTS
                  and INCIDENT_TERMS.search(row["original_text"])):
                keys.add(("Product and incident wording", entity["value"]))
        for kind, key in keys:
            groups[row["is_synthetic"], kind, key].append(row)
    result = []
    for (_, kind, key), rows in sorted(groups.items()):
        pairs = []
        for a, b in combinations(rows, 2):
            delta = datetime.fromisoformat(a["published_at"]) - datetime.fromisoformat(b["published_at"])
            if abs(delta.total_seconds()) > 3 * 86400:
                continue
            distinct = a["source_name"].casefold() != b["source_name"].casefold()
            if distinct or kind == "Shared article":
                pairs.append([a["record_id"], b["record_id"]])
        if pairs:
            result.append(dict(reason=kind, value=key, pairs=pairs,
                               report_ids=sorted({item for pair in pairs for item in pair})))
    return result
