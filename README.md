# ThreatPulse AI

**Multilingual cyber threat intelligence and cross-asset exposure prioritisation**

TuniHack 12.0 — Threat Intelligence Track | ENSI, Tunisia | 28–29 November 2026

Developed by **Shecurity** — Balkis Boufeid, Wajd Allani and Malek Majdoub.

## Overview

ThreatPulse AI is a defensive cybersecurity prototype that turns fragmented public threat reports into structured intelligence and helps security teams decide which digital assets to investigate first. It combines automated public-source monitoring, multilingual natural language processing (NLP), vulnerability enrichment, evidence assessment and graph-based exposure ranking.

Our motivation comes from the Tunisian education sector: online school registration (primary, middle and secondary schools), the Baccalaureate, and national competitive examinations such as entrance examinations for engineering schools and law-related competitions. Theft of student or candidate data, manipulation of records and tampering with examination results could undermine privacy, fairness and public trust. These are illustrative risks, not allegations of actual compromises.

Although education inspired the project, the architecture is sector-independent: it can support authorised asset inventories in government, healthcare, banking, e-commerce and other organisations.

## Objectives

**Objective 1 — Automated threat intelligence collection and analysis.** Collect public Telegram messages and RSS reports, enrich them with NVD and CISA KEV data, remove duplicates, classify threats, extract entities, assess evidence and suggest campaign relationships. The operational bot uses rules; the AI notebook uses fine-tuned DziriBERT for contextual multilingual classification (English, French, Arabic, Derja and Arabizi).

**Objective 2 — Cross-asset threat correlation and predictive exposure intelligence.** Use NetworkX dependency graphs to identify assets sharing technologies or infrastructure with a reported target. Rank their exposure using technology overlap (45%), dependency proximity (25%), sector alignment (15%) and criticality (15%). A separate experimental ML pipeline investigates 24-hour incident forecasting.

**Exposure scores are review priorities, not probabilities of future attacks.**

## Repository structure

| Directory / file | Purpose |
|---|---|
| `collection/` | Telegram, RSS, NVD and CISA collectors; scheduler |
| `intelligence/` | Classification, extraction, CVE matching and evidence scoring |
| `common/` | Configuration, database and shared schemas |
| `data/` | Offline examples and labelled test cases |
| `evaluation/` | Evaluation scripts and results |
| `tests/` | Automated pipeline tests |
| `config.yaml`, `.env.example` | Source and environment configuration |
| `requirements.txt` | Python dependencies |

Companion notebooks: `threatpulse_objective1-3.ipynb` (NLP and campaign correlation) and `ninja(1).ipynb` (exposure ranking and forecasting).

## Installation

Requires Python 3.11+, internet access for public feeds, and Telegram API credentials for Telegram collection. Run from the repository root:

```bash
python -m venv .venv
```

Activate on Windows PowerShell (`.\.venv\Scripts\Activate.ps1`) or Linux/macOS (`source .venv/bin/activate`), then install:

```bash
python -m pip install -r requirements.txt
```

Create a local `.env` with your own credentials from [my.telegram.org](https://my.telegram.org/):

```dotenv
TELEGRAM_API_ID=
TELEGRAM_API_HASH=
NVD_API_KEY=
THREATPULSE_DB=threatpulse.db
```

The NVD key is optional. Configure enabled sources and channels in `config.yaml`. Telegram is configured for The Hacker News and Group-IB, polling every 10 minutes with up to 50 messages per channel per run.

## Running the project

```bash
# Initialise storage
python -m common.db
# Authenticate Telegram (first run only)
python -m collection.telegram --login
# Collect and analyse all enabled sources once
python -m collection.scheduler --once
# Or monitor continuously
python -m collection.scheduler --daemon
```

To collect one Telegram channel and analyse its messages:

```bash
python -m collection.telegram --channel thehackernews
python -m intelligence.pipeline
```

Inspect database statistics:

```bash
python -c "from common import db; c=db.connect(); print(db.stats(c)); c.close()"
```

### AI notebooks

Export real Telegram records from SQLite's `raw_records` table (`source_platform = 'telegram'`, `is_synthetic = 0`). In Objective 1, load the fine-tuned `best_dziribert` checkpoint and set `INPUT_PATH` to the exported CSV. Objective 2 requires structured categories, entities, evidence status, timestamps and duplicate flags, plus an authorised asset inventory. Map the Objective 1 output to the Objective 2 schema. Forecasting additionally requires sufficient corroborated incident history.

The current project workflow uses public Telegram intelligence; the revised integrated notebook executions are not included in the collector archive. The historical benchmarks below remain separate from live-data results.

### Offline testing

Use a separate database and disable online CVE lookup in `config.yaml` (`analysis.online_cve_lookup: false`):

```bash
python -m common.db
python -m data.load_samples
python -m intelligence.pipeline
python -m pytest -q
```

## Evaluation and evidence

A previous collection run recorded **1,808 CISA KEV entries, 587 NVD CVEs and 50 Telegram messages**. A separate saved database contains **85 analysed RSS reports and 374 extracted observations**. These are collection counts, not confirmed incidents.

| Evaluation | Accuracy | Macro F1 |
|---|---:|---:|
| Rule-based bot — 25 synthetic cases | 92% | 0.95 |
| Rule-based bot — 115 public reports, before tuning | 77% | 0.50 |
| Rule-based bot — same reports, after tuning | 80% | 0.62 |
| TF-IDF + Logistic Regression — cross-validation | 78% ± 1% | 0.55 ± 0.01 |
| XLM-RoBERTa — synthetic held-out test | 98.40% | 0.9757 |
| DziriBERT — synthetic held-out test | 98.94% | 0.9840 |

The transformer benchmark uses 1,872 synthetic reports (1,497 train, 187 validation, 188 test), eight categories and four training epochs. Similar templates may occur across splits. The tuned bot reuses its evaluation records; neither result establishes independent real-world generalisation.

Objective 2's historical synthetic experiment retained 888 actionable events and constructed a graph of 70 assets, 85 nodes and 306 edges. The forecasting experiment did not establish useful predictive skill (lowest Brier score 0.2586; corresponding ROC AUC 0.4020).

**Observed failures:** defensive Linux security reporting was incorrectly flagged as exploitation; a French CERT-FR phishing alert was missed. The exposure-ranking fallback also incorrectly prioritised patched assets in an inventory-conflict scenario. The tuned bot recorded nine binary false alarms and one missed threat. See [evaluation results](evaluation/results.md), [public evaluation](evaluation/results_real_after.md) and [baseline comparison](evaluation/comparison.md).

## External resources

### Pretrained models

| Model | Use |
|---|---|
| [alger-ia/dziribert](https://huggingface.co/alger-ia/dziribert) | Fine-tuned multilingual threat classifier |
| [FacebookAI/xlm-roberta-base](https://huggingface.co/FacebookAI/xlm-roberta-base) | Comparative multilingual benchmark |

Additional locally trained algorithms: TF-IDF + Logistic Regression, Logistic Regression, Random Forest, Histogram Gradient Boosting and MLP. Sigmoid calibration is used in the forecasting experiment.

### APIs and public sources

| Resource | Purpose |
|---|---|
| [Telegram API](https://my.telegram.org/) / Telethon | Public-channel messages |
| [The Hacker News Telegram](https://t.me/thehackernews), [Group-IB Telegram](https://t.me/group_ib) | Configured public channels |
| [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVE metadata and affected versions |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploited vulnerabilities |
| [CERT-FR RSS](https://www.cert.ssi.gouv.fr/alerte/feed/) | Cybersecurity alerts |
| [BleepingComputer RSS](https://www.bleepingcomputer.com/feed/) | Security reporting |
| [KrebsOnSecurity RSS](https://krebsonsecurity.com/feed/) | Security reporting |
| [The Hacker News RSS](https://feeds.feedburner.com/TheHackersNews) | Security reporting |
| [Hugging Face Hub](https://huggingface.co/) | Pretrained weights and tokenizers |

### Datasets

- Real public Telegram messages and RSS reports, plus NVD and CISA KEV vulnerability data.
- `evaluation/real_to_label.csv`: public report evaluation workflow (115 labelled examples in saved results; team and AI-assisted draft labelling files are present).
- `threatpulse_synthetic_training_balanced.csv`: 1,872 synthetic multilingual reports across six sectors, used for initial training and controlled experiments; companion dataset, not packaged in the collector ZIP.
- `data/labelled_test_set.csv`: 25 team-authored synthetic cases.
- `data/sample_records.json` and `data/sample_vulns.json`: fictional offline fixtures.
- Six fictional campus reports and one fictional supporting-evidence record embedded in Objective 1 notebook.
- Generated asset inventory, software components and dependency graph used in Objective 2 controlled experiments.

### Technologies

Python, SQLite, Requests, Feedparser, BeautifulSoup4, PyYAML, python-dotenv, APScheduler, Telethon, pytest; PyTorch, Hugging Face Transformers, Datasets, Accelerate, pandas, NumPy, scikit-learn, NetworkX and Matplotlib in the analytical notebooks; Google Colab and Kaggle for experimentation.

## Limitations and responsible use

- Use permitted public sources and authorised asset inventories only. Never collect private conversations or perform unauthorised testing.
- Distinguish unverified claims from corroborated evidence; retain human review before escalation or attribution.
- Independent multilingual validation and version-aware exposure matching are still needed. Forecasting remains experimental and non-operational.
- Never commit `.env`, Telegram session files or credentials. Ensure `.env.example` contains empty placeholders and review Git history for exposed secrets.

## Future work

Validate the integrated Telegram-to-notebook workflow on independently labelled reports, incorporate authorised software inventories, correct exposure-ranking conflicts, and evaluate forecasting with longer incident histories and purged temporal splits.

## Team

**Shecurity** — Balkis Boufeid · Wajd Allani · Malek Majdoub

TuniHack 12.0 — Threat Intelligence Track.
