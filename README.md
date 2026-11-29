# ThreatPulse AI — Demo

## Run the presentation

On Windows, extract the ZIP into a fresh folder, double-click **Run-Demo.cmd**, then open [http://127.0.0.1:8000](http://127.0.0.1:8000). This uses Python 3.10+ and the standard library, starts offline and shows the rule-based classification. The equivalent command is:

```cmd
py -3 app.py --rules --offline --interval 0
```

1. In **Threat inbox**, search for **pCloud**. Open a report to see the category, extracted mentions and credibility status. Rule matches make no claim of independent verification.
2. In **Campaign candidates**, open **Related incident coverage** to show shared article, CVE, and product signals. Shared article links can connect reposts. The strict campaign rule also requires matching category, a shared non-publisher domain, separate sources, and dates within three days. The included export can produce zero strict candidates.
3. In **Cross-asset exposure**, click **Load WordPress scenario**. A real CERT-FR advisory maps to fictional campus infrastructure. The ranking shows shared products and documented dependencies. The score prioritizes follow-up and does not estimate compromise or exploitability.
4. **Collection sources** shows the stored report counts. The release includes the exact 215-record export with 115 RSS reports and 100 Telegram posts.

## Run with DziriBERT

Extract your existing checkpoint into `best_dziribert/` beside `app.py`. Use an active virtual environment and run:

```cmd
python -m pip install -r requirements-model.txt
python app.py --model best_dziribert --offline --interval 0
```

The original checkpoint provides eight model labels. The rules mode covers additional categories such as malware and vulnerability disclosures, and neither mode implies verified accuracy on this export. The checkpoint is separate from the demo ZIP. The application reads local weights and tokenizer files.

## Refresh from current sources

Launch without `--offline` for RSS. For Telegram, run the existing collector separately and pass `--bot-db "C:\path\to\threatpulse.db"` to the demo. The refresh button imports the saved database records. Source failures are shown in the dashboard. A feed can refuse access independently of the classifier. Use `--reports-file` to start from another compatible bot export.

## Real-data training

Open `training/Objective1_Real_Reports.ipynb` from the extracted demo. `training/review_labels.csv` contains draft rule categories and provisional event groups. Review and fill the empty label and split columns before training. Keep events intact across splits. The notebook preserves the existing eight checkpoint labels and reports a shared holdout comparison. Draft-only categories require a human taxonomy decision. A revised taxonomy would need its own checkpoint and corresponding demo integration. No newly trained checkpoint or validated real-world metric is included. Objective 2 uses inventory ranking for the demonstration.
