"""Cleaning, language detection and duplicate hashing. Original text is never discarded."""
from __future__ import annotations

import hashlib
import re
import unicodedata

from html.parser import HTMLParser


class TextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

_ARABIC_DIACRITICS = re.compile(r"[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]")
_WS = re.compile(r"\s+")


def strip_html(text: str) -> str:
    if "<" in text and ">" in text:
        parser = TextParser()
        parser.feed(text)
        parser.close()
        text = " ".join(parser.parts)
    return text


def clean_text(text: str) -> str:
    """HTML removal + unicode normalisation + whitespace. Keeps IPs, URLs, CVEs, hashes intact."""
    text = strip_html(text or "")
    text = unicodedata.normalize("NFKC", text)
    return _WS.sub(" ", text).strip()


def normalize_arabic(text: str) -> str:
    """Normalisation used only for matching (diacritics, tatweel, alef variants)."""
    text = _ARABIC_DIACRITICS.sub("", text)
    return (text.replace("أ", "ا").replace("إ", "ا").replace("آ", "ا")
                .replace("ى", "ي").replace("ة", "ه"))


def content_hash(text: str) -> str:
    norm = _WS.sub(" ", normalize_arabic(clean_text(text)).lower()).strip()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def is_usable(text: str, min_chars: int = 20) -> bool:
    return len((text or "").strip()) >= min_chars


# ---- language detection (heuristic; fastText lid.176 can replace it) ---------
_EN = set("the of and to in is was for on with that this by from has have been attack attacker claims access via using site website".split())
_FR = set("le la les des du de un une et est été pour sur avec que qui par dans au aux ce cette affirme avoir attaquant site via".split())
_DERJA_AR = {"تاع", "برشا", "موش", "شنيا", "كيفاش", "ياسر", "توا", "باش", "علاش", "فما", "نجم"}
_ARABIZI_WORDS = {"mta3", "mt3", "barcha", "bech", "chna", "chnowa", "mouch", "yesser", "taw", "tawa", "3al", "w", "famma"}
_DIALECT_MARKERS = {"a7na", "na7ki", "7keya", "3andi", "3lech", "3lash", "ma3neha", "sa7bi", "5ater", "9olli"}
_NOISE = re.compile(r"https?://\S+|www\.\S+|\bCVE-\d{4}-\d+\b|@[\w.]+", re.I)


def detect_language(text: str) -> str:
    """Returns en | fr | ar | derja | arabizi | mixed | unknown."""
    text = _NOISE.sub(" ", text)
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return "unknown"
    arabic = sum(1 for c in letters if "\u0600" <= c <= "\u06FF")
    if arabic / len(letters) > 0.3:
        words = set(normalize_arabic(text).split())
        return "derja" if words & {normalize_arabic(w) for w in _DERJA_AR} else "ar"
    tokens = re.findall(r"[a-zà-ÿ0-9']+", text.lower())
    dialect = set(tokens) & ((_ARABIZI_WORDS - {"w", "taw"}) | _DIALECT_MARKERS)
    en = sum(1 for t in tokens if t in _EN)
    fr = sum(1 for t in tokens if t in _FR)
    if len(dialect) >= 2 and len(dialect) >= max(en, fr):
        return "arabizi"
    if en == 0 and fr == 0:
        return "unknown"
    if en and fr and min(en, fr) / max(en, fr) > 0.6:
        return "mixed"
    return "en" if en > fr else "fr"
