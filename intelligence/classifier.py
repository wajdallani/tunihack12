"""Transparent multilingual threat classifier (EN / FR / AR / Derja-Arabizi lexicon).

Every decision lists the terms that triggered it. If a labelled CSV is large enough you can
train the TF-IDF + Logistic Regression baseline (train_baseline) and compare it with this one.
No accuracy is claimed: measure it with evaluation/eval_real.py on unseen data.

v2 (after the first evaluation on real records):
  - 'general_cybersecurity' only wins when NO specific category matched
  - richer data_breach / phishing (vishing) / vulnerability vocabulary
  - 'malware' no longer matches inside product names (e.g. Malwarebytes)
  - tie-break: attack vector (phishing, malware...) before outcome (data breach, credentials)
"""
from __future__ import annotations

import re

from collection.preprocessing import normalize_arabic

CATEGORIES = [
    "vulnerability_exploitation", "ransomware", "data_breach_claim", "credential_exposure",
    "phishing", "malware", "ddos", "access_sale", "general_cybersecurity", "irrelevant",
]

# Latin terms are regex prefixes (auto-prefixed by a non-word boundary); Arabic terms are plain text.
LEXICON: dict[str, list[str]] = {
    "vulnerability_exploitation": [
        r"exploit", r"vulnerab", r"cve-\d{4}-\d+", r"outdated (?:version|plugin|component|module)",
        r"compromised (?:through|via|using)", r"remote code execution", r"\brce\b", r"sql injection",
        r"(?:breach(?:ed)?|compromis(?:ed|e)|hack(?:ed)?)\b.{0,80}?\b(?:using|through|via|exploiting|par)\b", r"\bxss\b", r"zero-?day", r"\b0day\b", r"unpatched",
        r"exploit[ée]e?s?", r"vuln[ée]rabilit", r"faille", r"obsol[èe]te", r"compromis (?:via|par|gr[aâ]ce)",
        r"compromis",                                   # NEW: compromised / compromise / compromission
        "استغلال", "ثغره", "ثغرة", "ثغرات", "قديمه", "قديمة", "اختراق عبر", "تم اختراق", "تهكير عبر",
    ],
    "ransomware": [r"ransomware", r"\bransom\b", r"encrypted (?:files|servers)", r"lockbit", r"conti\b",
                   r"ran[çc]ongiciel", r"ran[çc]on", "فديه", "فدية", "برمجيه الفديه", "برمجية الفدية"],
    "data_breach_claim": [r"data breach", r"\bleak(?:ed|s)?\b", r"database dump", r"exfiltrat", r"dumped",
                          r"fuite de donn", r"donn[ée]es vol[ée]es", r"fuite", "تسريب", "بيانات مسربه", "بيانات مسربة",
                          # NEW
                          r"breach(?:ed|es)?\b", r"stolen", r"(?:emails?|customer data|personal data) (?:was |were )?exposed", r"unauthori[sz]ed access", r"intrusion", r"data theft"],
    "credential_exposure": [r"credentials", r"passwords?", r"combo ?list", r"stealer logs", r"identifiants",
                            r"mots? de passe", "كلمات المرور", "كلمه المرور", "كلمة المرور"],
    "phishing": [r"phishing", r"smishing", r"fake login", r"hame[çc]onnage", r"lien frauduleux", "تصيد",
                 r"vishing", r"voice phishing"],        # NEW
    "malware": [r"malwares?\b", r"trojan", r"botnet", r"backdoor", r"infostealer", r"logiciel malveillant",
                "برمجيه خبيثه", "برمجية خبيثة", "فيروس"],   # 'malware' -> 'malwares?\b'
    "ddos": [r"ddos", r"denial[- ]of[- ]service", r"d[ée]ni de service", "حجب الخدمه", "حجب الخدمة"],
    "access_sale": [r"selling access", r"access for sale", r"initial access", r"rdp access", r"shell access",
                    r"vente d['’]acc[èe]s", "بيع وصول", "بيع صلاحيات"],
    "general_cybersecurity": [r"security", r"cyber", r"hack", r"attack", r"attaque", r"s[ée]curit[ée]",
                              r"advisory", r"patch", "امن", "أمن", "هجوم", "تهكير", "اختراق", "hacker"],
}
# Tie-break when scores are equal: attack vector before outcome, specific before general
PRIORITY = [
    "vulnerability_exploitation", "ransomware", "phishing", "malware", "ddos", "access_sale",
    "data_breach_claim", "credential_exposure", "general_cybersecurity", "irrelevant",
]

_COMPILED = {
    cat: [(t, re.compile(t if any(ord(c) > 0x600 for c in t) else r"(?<!\w)" + t, re.I)) for t in terms]
    for cat, terms in LEXICON.items()
}
_CLAIM_HINTS = re.compile(
    r"claims?|claimed|alleg|affirme|pr[ée]tend|aurait|selon un|يزعم|يدعي|زعم|ادعى|تزعم", re.I)


def classify(text: str) -> dict:
    """Returns {category, confidence, method, matched_terms, claim_type}."""
    norm = normalize_arabic(text)
    scores: dict[str, float] = {}
    matched: dict[str, list[str]] = {}
    for cat, pats in _COMPILED.items():
        hits = [raw for raw, rx in pats if rx.search(norm)]
        if hits:
            # general terms count less: they only decide when nothing more specific matched
            weight = 0.4 if cat == "general_cybersecurity" else 1.0
            scores[cat] = weight * len(hits)
            matched[cat] = hits
    if not scores:
        return {"category": "irrelevant", "confidence": 0.6, "method": "lexicon_no_match",
                "matched_terms": [], "claim_type": "report"}
    # NEW RULE: 'general_cybersecurity' is a fallback, never a competitor of a specific category
    specific = {c: s for c, s in scores.items() if c != "general_cybersecurity"}
    pool = specific or scores
    best = max(pool, key=lambda c: (pool[c], -PRIORITY.index(c)))
    total = sum(pool.values())
    conf = round(min(0.95, 0.4 + 0.5 * pool[best] / total * min(1.0, pool[best] / 2)), 2)
    return {
        "category": best, "confidence": conf, "method": "lexicon",
        "matched_terms": matched[best][:6],
        "claim_type": "claim" if _CLAIM_HINTS.search(norm) else "report",
    }


def train_baseline(csv_path: str):
    """Optional TF-IDF + Logistic Regression baseline (needs a few hundred labelled rows to mean anything)."""
    import pandas as pd  # noqa: F401  (lazy import)
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    df = pd.read_csv(csv_path)
    model = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), min_df=2),
                          LogisticRegression(max_iter=1000))
    model.fit(df["text"], df["category"])
    return model