# Machine Learning Datasets

PhishLens does **not** bundle fabricated or proprietary datasets. To enable the ML classification module, download a publicly available, appropriately licensed dataset and format it as a CSV with two columns:

- `url`: Full HTTP/HTTPS URL string
- `label`: `0` for legitimate, `1` for phishing

## Recommended Public Sources

1. **Tranco List** (Legitimate top domains, CC-BY): https://tranco-list.eu/
2. **PhishTank Verified Phish** (Phishing URLs, free community feed): https://phishtank.org/developer_info.php
3. **OpenPhish Community Feed** (Phishing URLs): https://openphish.com/
4. **URLhaus** (Malicious URLs, CC0): https://urlhaus.abuse.ch/api/

## Training Command

From the repository root:

```bash
python -m ml.train --dataset ml/datasets/your_dataset.csv
```

This generates `ml/artifacts/model.joblib` and `ml/artifacts/metrics.json` using domain-aware `GroupShuffleSplit` so URLs from the same registered domain never leak between training and test sets.

If no trained model exists, PhishLens automatically disables ML predictions and displays a clear notice in the UI without fabricating metrics.
