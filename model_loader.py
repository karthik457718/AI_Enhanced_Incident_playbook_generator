"""
Two-Stage Model Loader
======================
Stage 1: Binary classifier (Attack vs Normal) - determines if traffic is malicious
Stage 2: Multi-class classifier (19 attack types) - identifies the specific attack

Both stages use TF-IDF + Random Forest (100 trees).
"""

import os
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier

# ------------------------------------------------------------------
# Load dataset
# ------------------------------------------------------------------
if os.path.exists("playbook_10k.csv"):
    df = pd.read_csv("playbook_10k.csv")
else:
    df = pd.read_csv("playbook.csv")

# Create combined input text
df["input_text"] = (
    df["initial_vector"].astype(str) + " " +
    df["tactics_techniques"].astype(str) + " " +
    df["detection_source"].astype(str) + " " +
    df["tags"].astype(str)
)

# ------------------------------------------------------------------
# Check if Normal class exists in dataset
# ------------------------------------------------------------------
has_normal_class = "Normal" in df["incident_type"].unique()

# ------------------------------------------------------------------
# Stage 1: Binary Classifier (Attack vs Normal)
# ------------------------------------------------------------------
if has_normal_class:
    df["binary_label"] = df["incident_type"].apply(
        lambda x: "Normal" if x == "Normal" else "Attack"
    )

    binary_vectorizer = TfidfVectorizer(stop_words="english", max_features=5000)
    X_binary = binary_vectorizer.fit_transform(df["input_text"])
    y_binary = df["binary_label"]

    binary_model = RandomForestClassifier(n_estimators=100, random_state=42)
    binary_model.fit(X_binary, y_binary)

    print(f"[Stage 1] Binary classifier trained: {len(df)} samples, "
          f"classes={list(binary_model.classes_)}")
else:
    binary_vectorizer = None
    binary_model = None
    print("[Stage 1] No Normal class in dataset - binary classifier skipped")

# ------------------------------------------------------------------
# Stage 2: Multi-Class Attack Type Classifier (attacks only)
# ------------------------------------------------------------------
df_attacks = df[df["incident_type"] != "Normal"].copy()

vectorizer = TfidfVectorizer(stop_words="english", max_features=5000)
X_attacks = vectorizer.fit_transform(df_attacks["input_text"])
y_attacks = df_attacks["incident_type"]

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_attacks, y_attacks)

print(f"[Stage 2] Attack classifier trained: {len(df_attacks)} samples, "
      f"{len(model.classes_)} attack classes")
