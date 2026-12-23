"""Train the hybrid URL threat detection ensemble and save model artifacts."""

import gc
import os
import time
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from features import FEATURE_NAMES, _is_piracy_domain, extract_features, normalize_and_parse

warnings.filterwarnings("ignore")

SWAPPED_BLOCK_START = 555186
SWAPPED_BENIGN_START = 603182


def load_clean_dataset(csv_path: str = "malicious_phish.csv") -> pd.DataFrame:
    """
    Load malicious_phish.csv and repair the known swapped-label tail block:
    - Rows 0..555185: original multi-class labels.
    - Rows 555186..603181: phishing URLs mislabeled as 'benign' (+92 corrupted rows).
    - Rows 603182..end: benign DMOZ URLs mislabeled as 'phishing'.
    """
    raw_df = pd.read_csv(csv_path)

    # Guard against custom/different dataset files lacking the Kaggle tail structure
    if len(raw_df) > SWAPPED_BENIGN_START:
        part1 = raw_df.iloc[:SWAPPED_BLOCK_START].copy()

        part2 = raw_df.iloc[SWAPPED_BLOCK_START:SWAPPED_BENIGN_START].copy()
        part2 = part2[part2["type"] == "benign"].copy()
        part2["type"] = "phishing"

        part3 = raw_df.iloc[SWAPPED_BENIGN_START:].copy()
        part3 = part3[part3["type"] == "phishing"].copy()
        part3["type"] = "benign"

        df = pd.concat([part1, part2, part3], ignore_index=True)
        del part1, part2, part3
    else:
        df = raw_df.copy()

    del raw_df
    df = df.dropna(subset=["url", "type"]).drop_duplicates(subset=["url"]).reset_index(drop=True)

    # Relabel known high-risk cracked-software / piracy / warez domains mislabeled as 'benign'
    benign_mask = df["type"] == "benign"
    piracy_relabel_mask = benign_mask & df["url"].apply(
        lambda u: _is_piracy_domain(normalize_and_parse(u)[0])
    )
    relabeled_count = int(piracy_relabel_mask.sum())
    if relabeled_count > 0:
        df.loc[piracy_relabel_mask, "type"] = "malware"
        print(f"Relabeled {relabeled_count} known piracy/crack/warez URLs from benign -> malware")
    return df


def main() -> None:
    t0 = time.time()
    print("Loading and cleaning dataset...")
    df = load_clean_dataset("malicious_phish.csv")
    print(f"Clean unique records: {len(df)}")
    print(f"Class distribution: {df['type'].value_counts().to_dict()}")

    print("Extracting normalized lexical, structural, and token features...")
    t_feat = time.time()
    urls = df["url"].tolist()
    extracted = [extract_features(u) for u in urls]
    texts = [item[0] for item in extracted]
    x_num = np.array([item[1] for item in extracted], dtype=np.float32)
    del extracted, urls
    assert x_num.shape[1] == len(FEATURE_NAMES), (
        f"Feature count mismatch: {x_num.shape[1]} vs {len(FEATURE_NAMES)}"
    )
    print(f"Feature extraction complete: {x_num.shape} in {time.time() - t_feat:.1f}s")

    le = LabelEncoder()
    y = le.fit_transform(df["type"])
    joblib.dump(le, "label_encoder.pkl")
    print(f"Classes: {list(le.classes_)}")

    del df
    gc.collect()

    indices = np.arange(len(y))
    tr_idx, te_idx = train_test_split(
        indices, test_size=0.2, random_state=42, stratify=y
    )

    print("Fitting token TF-IDF + Logistic Regression...")
    vectorizer = TfidfVectorizer(
        token_pattern=r"[a-z0-9_]{2,}",
        ngram_range=(1, 2),
        max_features=35000,
        min_df=4,
        sublinear_tf=True,
        dtype=np.float32,
    )
    x_tr_txt = vectorizer.fit_transform([texts[i] for i in tr_idx])
    x_te_txt = vectorizer.transform([texts[i] for i in te_idx])
    del texts
    gc.collect()

    text_clf = LogisticRegression(
        max_iter=300,
        C=2.0,
        solver="saga",
        tol=1e-3,
        random_state=42,
    )
    text_clf.fit(x_tr_txt, y[tr_idx])
    p_lr = text_clf.predict_proba(x_te_txt)
    del x_tr_txt, x_te_txt
    gc.collect()

    print("Fitting HistGradientBoostingClassifier on normalized structural features...")
    num_clf = HistGradientBoostingClassifier(
        max_iter=380,
        max_depth=14,
        learning_rate=0.08,
        l2_regularization=1.0,
        random_state=42,
    )
    num_clf.fit(x_num[tr_idx], y[tr_idx])
    p_hgb = num_clf.predict_proba(x_num[te_idx])

    weights = (0.40, 0.60)
    p_ens = weights[0] * p_lr + weights[1] * p_hgb
    y_pred = p_ens.argmax(axis=1)

    accuracy = accuracy_score(y[te_idx], y_pred)
    print(f"\nEnsemble Accuracy: {accuracy * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y[te_idx], y_pred, target_names=le.classes_))

    bundle = {
        "version": 2,
        "vectorizer": vectorizer,
        "text_clf": text_clf,
        "num_clf": num_clf,
        "weights": weights,
        "feature_names": FEATURE_NAMES,
    }
    print("Saving model bundle...")
    joblib.dump(bundle, "model.pkl", compress=3)

    size_mb = os.path.getsize("model.pkl") / (1024 * 1024)
    print(f"Model saved! File size: {size_mb:.2f} MB (total time: {time.time() - t0:.1f}s)")
    if size_mb < 45:
        print(f"[OK] Model is {size_mb:.2f}MB - safe for GitHub, Vercel, and Render.")
    else:
        print(f"[WARNING] Model is {size_mb:.2f}MB - exceeds 45MB target.")


if __name__ == "__main__":
    main()
