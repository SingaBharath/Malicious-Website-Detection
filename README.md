<div align="center">

# Malicious Website Detection

**An AI-powered real-time URL threat detection system using Machine Learning**

[![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-ML-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![Vercel](https://img.shields.io/badge/Deployed-Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://vercel.com)

**Live Demo: [malicious-website-detection.vercel.app](https://malicious-website-detection.vercel.app)**

</div>

---

## About This Project

This project is an end-to-end **Malicious Website Detection System** that leverages Machine Learning to classify URLs in real-time. It was developed as part of original research exploring the effectiveness of different ML classifiers on URL-based threat detection.

The system analyzes a given URL using **lexical features** (structural properties of the URL string) and classifies it into one of four categories:

| Category | Description |
|----------|-------------|
| **Benign** | Safe website - no threats detected |
| **Phishing** | Designed to steal user credentials |
| **Malware** | Hosts or distributes malicious software |
| **Defacement** | Website content has been illegitimately altered |

---

## Research Paper

<table>
<tr>
<td>

**Title:** A Comparative Analysis of Machine Learning Classifiers for Malicious Website Detection via Lexical and Host Features

**Author:** SingaBharath

**Domain:** Cybersecurity | Machine Learning | Web Security

**Status:** `Research Work`

> This system is the practical implementation of the research. The notebook and paper evaluate multiple ML classifiers - **Random Forest** (92.73% test accuracy), **K-Nearest Neighbors** (91.97%), **Logistic Regression** (81.85%), and **Gaussian Naive Bayes** (76.26%) - on the large-scale Kaggle dataset of 650,000+ URLs, and the deployed production pipeline upgrades this to a lightweight **TF-IDF + Logistic Regression & HistGradientBoosting** hybrid ensemble.

</td>
</tr>
</table>

---

## How It Works

```
User inputs URL
      |
      v
+---------------------+
|  1. URL Validation  |  -- Accepts http(s) & bare domains; rejects invalid text
+----------+----------+
           |
           v
+---------------------+
|  2. Trusted Check   |  -- Verified official domains (excluding user-hosted subdomains)
+----------+----------+
           |
           v
+---------------------+
|  3. Pattern Rules   |  -- Brand impersonation, '@' auth tricks, IP executables, punycode
+----------+----------+
           |
           v
+---------------------+
|  4. ML Ensemble     |  -- TF-IDF + Logistic Regression & HistGradientBoosting (641K URLs)
+----------+----------+
           |
           v
+---------------------+
|  5. Live Check      |  -- DNS/HTTP reachability status & uncertainty calibration
+----------+----------+
           |
           v
    Final Result
```

---

## ML Model Details

### Notebook Baseline Comparison (`Malicious_website_Detection.ipynb`)

| Classifier | Training Accuracy | Testing Accuracy |
|------------|-------------------|------------------|
| **RandomForestClassifier** (Best Baseline) | 94.57% | **92.73%** |
| **KNeighborsClassifier** | 92.84% | 91.97% |
| **LogisticRegression** | 81.87% | 81.85% |
| **GaussianNB** | 76.43% | 76.26% |

### Production Model (`train_model.py` + `features.py`)

| Property | Value |
|----------|-------|
| **Algorithm** | Hybrid Ensemble: Token TF-IDF + `LogisticRegression` (0.40) & `HistGradientBoostingClassifier` (0.60) |
| **Dataset** | [Malicious URLs Dataset - Kaggle](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) |
| **Cleaned Records** | 641,027 unique URLs (repaired swapped tail labels & deduplicated) |
| **Model Accuracy** | **94.63%** (Macro F1: 0.93) |
| **Model Size** | 2.94 MB (GitHub & Vercel compatible) |
| **Features Used** | 55 scheme/`www.`-normalized lexical, structural, entropy, consonant-streak, public-suffix, and brand/phishing features + subdomain/domain/path token TF-IDF |

### Classification Report

| Class | Precision | Recall | F1-Score |
|-------|-----------|--------|----------|
| Benign | 0.94 | 0.99 | 0.96 |
| Defacement | 0.97 | 0.94 | 0.95 |
| Malware | 0.99 | 0.93 | 0.96 |
| Phishing | 0.96 | 0.76 | 0.85 |
| **Weighted Avg** | **0.95** | **0.95** | **0.94** |

---

## Project Structure

```
Malicious-Website-Detection/
|
|-- app.py                             # FastAPI backend with 5-layer detection
|-- features.py                        # Shared URL normalizer, 55-feature extractor & threat rules
|-- train_model.py                     # Dataset cleaner & hybrid ML ensemble training script
|-- Malicious_website_Detection.ipynb  # Full EDA + model comparison notebook
|-- requirements.txt                   # Python dependencies
|-- vercel.json                        # Vercel deployment config
|-- model.pkl                          # Trained hybrid ensemble bundle (2.94 MB)
|-- label_encoder.pkl                  # Class label encoder
|
+-- frontend/
    |-- index.html                     # Main UI
    |-- style.css                      # Styling
    +-- script.js                      # Frontend logic & validation
```

---

## Local Setup

```bash
# 1. Clone the repository
git clone https://github.com/SingaBharath/Malicious-Website-Detection.git
cd Malicious-Website-Detection/Downloads/Malicious_Website_Detection

# 2. Create virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. Download dataset from Kaggle and place malicious_phish.csv in root
# https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset

# 5. Train the model
python train_model.py

# 6. Run the app
python app.py
```

Open **http://localhost:8000** in your browser.

---

## API Reference

### `POST /api/predict`

**Request:**
```json
{
  "url": "https://suspicious-paypal-verify.tk/login"
}
```

**Response (Threat Detected):**
```json
{
  "url": "https://suspicious-paypal-verify.tk/login",
  "prediction": "phishing",
  "threat_score": 94.0,
  "is_safe": false,
  "class_probabilities": {
    "benign": 0.04,
    "phishing": 0.94,
    "defacement": 0.01,
    "malware": 0.01
  },
  "note": "Potential brand impersonation detected in domain or subdomain."
}
```

**Response (Safe Website):**
```json
{
  "url": "https://google.com",
  "prediction": "benign",
  "threat_score": 0.0,
  "is_safe": true,
  "note": "Verified trusted domain."
}
```

---

## Detection Layers

| Layer | Check | Purpose |
|-------|-------|---------|
| 1 | **URL Format Validation** | Accepts `http://`, `https://`, and bare `domain.tld` URLs; rejects plain text |
| 2 | **Trusted Domain Whitelist** | Verified official domains (excluding user-hosted subdomains) |
| 3 | **High-Precision Threat Rules** | Brand impersonation, `@` authority tricks, IP executables, suspicious TLDs + phish host, punycode |
| 4 | **ML Ensemble Classification** | Token TF-IDF + Logistic Regression & HistGradientBoosting on 641K cleaned URLs |
| 5 | **Live Reachability & Calibration** | Reports DNS/HTTP reachability status and calibrates low-risk borderline predictions |

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Python, FastAPI, Uvicorn |
| **ML** | scikit-learn, numpy, pandas, joblib |
| **HTTP Checks** | httpx |
| **Frontend** | HTML5, CSS3, Vanilla JavaScript |
| **Hosting** | Vercel |
| **Version Control** | GitHub |

---

## Google Colab Notebook

The model was originally trained and analyzed in Google Colab.

[Open in Google Colab](https://colab.research.google.com/drive/12yb-4tviLJBvU3bgDr_GPQMu7UYGIkDl?usp=sharing)

---

## License

This project is open source under the [MIT License](LICENSE).

---

<div align="center">

Made with love by [SingaBharath](https://github.com/SingaBharath)

Star this repo if you found it useful!

</div>
