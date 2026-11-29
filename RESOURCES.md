## External Models, APIs and Datasets

### 1. External AI Models

| Model | Provider | Purpose |
|---|---|---|
| [DziriBERT](https://huggingface.co/alger-ia/dziribert) | Alger-IA / Hugging Face | Fine-tuned for multilingual cyber threat classification, with particular relevance to Maghrebi Arabic and Arabizi. |
| [XLM-RoBERTa Base](https://huggingface.co/FacebookAI/xlm-roberta-base) | Meta AI / Hugging Face | Multilingual transformer used for comparative benchmarking. |

### 2. Machine Learning Algorithms

The following algorithms were implemented and evaluated using scikit-learn:

- TF-IDF + Logistic Regression — baseline threat classification.
- Logistic Regression — incident forecasting.
- Random Forest — incident forecasting.
- Histogram Gradient Boosting — incident forecasting.
- Multi-Layer Perceptron (MLP) — neural-network-based incident forecasting.
- Sigmoid probability calibration — experimental forecast calibration.

NetworkX is used for dependency graph construction and cross-asset exposure prioritisation.

### 3. External APIs and Public Intelligence Sources

| API / Source | Purpose |
|---|---|
| [Telegram API](https://my.telegram.org/) | Automated extraction of messages from permitted public cybersecurity channels using Telethon. |
| [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | Retrieval of CVE records, vulnerability descriptions and affected software information. |
| [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Identification of vulnerabilities known to have been exploited in the wild. |
| [CERT-FR](https://www.cert.ssi.gouv.fr/alerte/feed/) | Public cybersecurity alerts and advisories through RSS. |
| [BleepingComputer](https://www.bleepingcomputer.com/feed/) | Cybersecurity news and incident reports through RSS. |
| [KrebsOnSecurity](https://krebsonsecurity.com/feed/) | Cybersecurity investigations and threat reports through RSS. |
| [The Hacker News](https://feeds.feedburner.com/TheHackersNews) | Cybersecurity news and vulnerability reports through RSS. |
| [Hugging Face Hub](https://huggingface.co/) | Access to pretrained model weights and tokenizers. |

#### Configured public Telegram channels

- [The Hacker News](https://t.me/thehackernews)
- [Group-IB](https://t.me/group_ib)

The Telegram collector is configured to poll every 10 minutes, with a maximum of 50 messages per channel per collection run.

### 4. Datasets

#### Real-world public threat intelligence

- Public cybersecurity messages collected from Telegram.
- Public vulnerability records retrieved from NVD.
- Known exploited vulnerabilities retrieved from CISA KEV.
- Public cybersecurity reports collected through RSS feeds.
- A labelled evaluation dataset containing 115 public cybersecurity reports, with team and AI-assisted draft annotations.

#### Synthetic datasets

- `threatpulse_synthetic_training_balanced.csv`
  - 1,872 synthetic cybersecurity reports.
  - Eight threat categories.
  - Six sectors.
  - English, French, Arabic, Tunisian Derja and Arabizi.
  - Training set: 1,497 records.
  - Validation set: 187 records.
  - Test set: 188 records.
  - Used for initial transformer fine-tuning, benchmarking and controlled cross-asset and temporal experiments.

- `data/labelled_test_set.csv`
  - 25 synthetic labelled cases.
  - Used for classification and technical entity extraction testing.

- `data/sample_*.json`
  - Synthetic threat intelligence examples for offline testing.

- Six fictional campus threat reports and one fictional evidence record.
  - Used to demonstrate entity extraction, credibility assessment, deduplication and campaign correlation.

The synthetic datasets were used for initial development and controlled evaluation. They are distinguished from the real public intelligence collected by the operational bot.

### 5. Frameworks and Libraries

**Artificial Intelligence and NLP**
- PyTorch
- Hugging Face Transformers
- Hugging Face Datasets
- Hugging Face Accelerate
- Scikit-learn

**Data Processing and Graph Analysis**
- Pandas
- NumPy
- NetworkX
- Matplotlib

**Automated Collection and Backend**
- Telethon
- Requests
- Feedparser
- BeautifulSoup4
- APScheduler
- SQLite
- PyYAML
- Python-dotenv

**Development and Testing**
- Python
- Google Colab
- Kaggle
- Pytest

### 6. Responsible Data Usage

ThreatPulse AI is a defensive cybersecurity solution.

- Only permitted public sources and synthetic datasets are used.
- Private Telegram conversations are not collected.
- No unauthorised scanning of third-party systems is performed.
- Unverified threat claims are distinguished from corroborated evidence.
- Exposure prioritisation scores are not presented as future attack probabilities.
- API credentials and authentication session files are excluded from the public repository.
