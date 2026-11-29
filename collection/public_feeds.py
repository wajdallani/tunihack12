"""Collect text from configured public RSS/Atom feeds, preserving bot provenance."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.request import Request, urlopen
from xml.etree import ElementTree

from collection.preprocessing import clean_text, content_hash, detect_language, is_usable

FEEDS = {
    "cert_fr_alerts": "https://www.cert.ssi.gouv.fr/alerte/feed/",
    "bleepingcomputer": "https://www.bleepingcomputer.com/feed/",
    "cisa_advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
}


def parse_date(value):
    if not value:
        return None
    try:
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            result = parsedate_to_datetime(value)
        return result.astimezone(timezone.utc).isoformat() if result.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


def parse_feed(body, source):
    root = ElementTree.fromstring(body)
    if root.tag.rsplit("}", 1)[-1].lower() not in {"rss", "feed", "rdf"}:
        raise ValueError("Response is not an RSS or Atom feed")
    for entry in (root.findall(".//{*}item") + root.findall(".//{*}entry"))[:50]:
        title = entry.findtext("{*}title", "")
        summary = (entry.findtext("{*}description") or entry.findtext("{*}summary")
                   or entry.findtext("{*}content") or "")
        original = clean_text(f"{title}. {summary}")
        if not is_usable(original):
            continue
        fingerprint = content_hash(original)
        links = [link for link in entry.findall("{*}link")
                 if link.get("rel", "alternate") == "alternate"]
        link = next((el.get("href") or el.text for el in links), None)
        yield dict(record_id=f"RSS_{fingerprint[:12]}", source_platform="rss",
                   source_name=source, source_url=link,
                   published_at=parse_date(entry.findtext("{*}pubDate") or
                                           entry.findtext("{*}published") or
                                           entry.findtext("{*}updated")),
                   collected_at=datetime.now(timezone.utc).isoformat(),
                   original_text=original, language=detect_language(original),
                   content_hash=fingerprint, is_synthetic=False)


def fetch(source, url):
    request = Request(url, headers={"User-Agent": "ThreatPulse-AI/1.0 (defensive student demo)"})
    with urlopen(request, timeout=8) as response:
        body = response.read(2_000_001)
    if len(body) > 2_000_000:
        raise ValueError("Feed exceeds the demo size limit")
    return list(parse_feed(body, source))
