"""
Two-Stage ML Training & Evaluation Pipeline
=============================================
Stage 1: Binary Classifier   - Attack vs Normal (is this traffic malicious?)
Stage 2: Multi-Class Classifier - Which of 19 attack types? (runs only on attacks)

Both stages use TF-IDF vectorization + Random Forest ensemble.
Comparative benchmarks against Naive Bayes and Logistic Regression are included.
"""

import json

import numpy as np
import pandas as pd
from PIL import Image, ImageDraw
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB


FEATURE_COLS = ["initial_vector", "tactics_techniques", "detection_source", "tags"]
TARGET_COL = "incident_type"


def save_confusion_matrix_png(cm, labels, output_path, title="Confusion Matrix"):
    cell = 46
    left = 260
    top = 170
    right = 40
    bottom = 260
    width = left + cell * len(labels) + right
    height = top + cell * len(labels) + bottom
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)

    max_value = max(cm.max(), 1)
    draw.text((left, 35), title, fill="black")
    draw.text(
        (left + cell * len(labels) // 2 - 45, height - 55),
        "Predicted label",
        fill="black",
    )
    draw.text((25, top + cell * len(labels) // 2), "True label", fill="black")

    for row, label in enumerate(labels):
        y = top + row * cell
        draw.text((10, y + 14), label[:34], fill="black")

    for col, label in enumerate(labels):
        x = left + col * cell
        draw.text((x + 4, 65), label[:15], fill="black")

    for row in range(len(labels)):
        for col in range(len(labels)):
            value = int(cm[row, col])
            intensity = int(255 - (180 * value / max_value))
            color = (intensity, intensity, 255)
            x0 = left + col * cell
            y0 = top + row * cell
            x1 = x0 + cell
            y1 = y0 + cell
            draw.rectangle((x0, y0, x1, y1), fill=color, outline=(210, 210, 210))
            draw.text((x0 + 18, y0 + 15), str(value), fill="black")

    image.save(output_path)


def build_combined_text(df):
    """Merge feature columns into a single text field for TF-IDF."""
    return (
        df[FEATURE_COLS[0]].fillna("").astype(str)
        + " "
        + df[FEATURE_COLS[1]].fillna("").astype(str)
        + " "
        + df[FEATURE_COLS[2]].fillna("").astype(str)
        + " "
        + df[FEATURE_COLS[3]].fillna("").astype(str)
    )


def evaluate_model(name, model, X_train, X_test, y_train, y_test, stage_label=""):
    """Train a model and return its metrics dict + predictions."""
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision_macro": precision_score(
            y_test, y_pred, average="macro", zero_division=0
        ),
        "recall_macro": recall_score(
            y_test, y_pred, average="macro", zero_division=0
        ),
        "f1_macro": f1_score(
            y_test, y_pred, average="macro", zero_division=0
        ),
        "precision_weighted": precision_score(
            y_test, y_pred, average="weighted", zero_division=0
        ),
        "recall_weighted": recall_score(
            y_test, y_pred, average="weighted", zero_division=0
        ),
        "f1_weighted": f1_score(
            y_test, y_pred, average="weighted", zero_division=0
        ),
    }

    prefix = f"[{stage_label}] " if stage_label else ""
    print(f"\n=== {prefix}{name} ===")
    print(f"Accuracy: {metrics['accuracy']:.4f}")
    print(f"Precision (macro): {metrics['precision_macro']:.4f}")
    print(f"Recall (macro): {metrics['recall_macro']:.4f}")
    print(f"F1-score (macro): {metrics['f1_macro']:.4f}")
    print(f"Precision (weighted): {metrics['precision_weighted']:.4f}")
    print(f"Recall (weighted): {metrics['recall_weighted']:.4f}")
    print(f"F1-score (weighted): {metrics['f1_weighted']:.4f}")
    print("\nClassification report:\n")
    print(classification_report(y_test, y_pred, zero_division=0))

    return metrics, y_pred


def main():
    # ------------------------------------------------------------------
    # Load dataset (use the 10K dataset if available, else the smaller one)
    # ------------------------------------------------------------------
    import os
    if os.path.exists("playbook_10k.csv"):
        df = pd.read_csv("playbook_10k.csv")
        print(f"Loaded playbook_10k.csv ({len(df)} rows)")
    else:
        df = pd.read_csv("playbook.csv")
        print(f"Loaded playbook.csv ({len(df)} rows)")

    df["combined_text"] = build_combined_text(df)

    # ------------------------------------------------------------------
    # Check if Normal class exists
    # ------------------------------------------------------------------
    has_normal = "Normal" in df[TARGET_COL].unique()
    print(f"\nDataset classes: {sorted(df[TARGET_COL].unique())}")
    print(f"Normal class present: {has_normal}")
    print(f"Class distribution:\n{df[TARGET_COL].value_counts()}\n")

    all_results = {}

    # ==================================================================
    # STAGE 1: Binary Classification (Attack vs Normal)
    # ==================================================================
    if has_normal:
        print("\n" + "=" * 70)
        print("STAGE 1: BINARY CLASSIFICATION (Attack vs Normal)")
        print("=" * 70)

        df["binary_label"] = df[TARGET_COL].apply(
            lambda x: "Normal" if x == "Normal" else "Attack"
        )

        X_train_text, X_test_text, y_train_bin, y_test_bin = train_test_split(
            df["combined_text"],
            df["binary_label"],
            test_size=0.2,
            random_state=42,
            stratify=df["binary_label"],
        )

        tfidf_bin = TfidfVectorizer(stop_words="english", max_features=5000)
        X_train_bin = tfidf_bin.fit_transform(X_train_text)
        X_test_bin = tfidf_bin.transform(X_test_text)

        binary_models = {
            "Random Forest": RandomForestClassifier(
                n_estimators=100, random_state=42,
            ),
            "Naive Bayes": MultinomialNB(),
            "Logistic Regression": LogisticRegression(
                max_iter=1000, random_state=42,
            ),
        }

        binary_results = {}
        binary_predictions = {}

        for name, mdl in binary_models.items():
            metrics, y_pred = evaluate_model(
                name, mdl, X_train_bin, X_test_bin, y_train_bin, y_test_bin,
                stage_label="Stage 1 Binary"
            )
            binary_results[name] = metrics
            binary_predictions[name] = y_pred

        # Save Stage 1 confusion matrix
        binary_labels = sorted(df["binary_label"].unique())
        cm_bin = confusion_matrix(
            y_test_bin, binary_predictions["Random Forest"], labels=binary_labels
        )
        save_confusion_matrix_png(
            cm_bin, binary_labels, "confusion_matrix_binary.png",
            title="Stage 1: Attack vs Normal - Random Forest"
        )
        print("\nBinary confusion matrix saved as 'confusion_matrix_binary.png'")

        all_results["Stage1_Binary"] = {
            name: {m: float(v) for m, v in scores.items()}
            for name, scores in binary_results.items()
        }

    # ==================================================================
    # STAGE 2: Multi-Class Attack Type Classification (attacks only)
    # ==================================================================
    print("\n" + "=" * 70)
    print("STAGE 2: MULTI-CLASS ATTACK TYPE CLASSIFICATION")
    print("=" * 70)

    # Filter out Normal rows for attack-type classification
    df_attacks = df[df[TARGET_COL] != "Normal"].copy()
    print(f"Attack-only subset: {len(df_attacks)} rows, "
          f"{len(df_attacks[TARGET_COL].unique())} classes")

    X_train_text_mc, X_test_text_mc, y_train_mc, y_test_mc = train_test_split(
        df_attacks["combined_text"],
        df_attacks[TARGET_COL],
        test_size=0.2,
        random_state=42,
        stratify=df_attacks[TARGET_COL],
    )

    tfidf_mc = TfidfVectorizer(stop_words="english", max_features=5000)
    X_train_mc = tfidf_mc.fit_transform(X_train_text_mc)
    X_test_mc = tfidf_mc.transform(X_test_text_mc)

    mc_models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100, random_state=42,
        ),
        "Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(
            max_iter=1000, random_state=42,
        ),
    }

    mc_results = {}
    mc_predictions = {}

    for name, mdl in mc_models.items():
        metrics, y_pred = evaluate_model(
            name, mdl, X_train_mc, X_test_mc, y_train_mc, y_test_mc,
            stage_label="Stage 2 Multi-Class"
        )
        mc_results[name] = metrics
        mc_predictions[name] = y_pred

    # Save Stage 2 confusion matrix
    mc_labels = sorted(df_attacks[TARGET_COL].unique())
    cm_mc = confusion_matrix(
        y_test_mc, mc_predictions["Random Forest"], labels=mc_labels
    )
    save_confusion_matrix_png(
        cm_mc, mc_labels, "confusion_matrix.png",
        title="Stage 2: Attack Classification - Random Forest"
    )
    print("\nMulti-class confusion matrix saved as 'confusion_matrix.png'")

    # Save labels
    with open("confusion_matrix_labels.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(mc_labels))
    print("Labels saved to 'confusion_matrix_labels.txt'")

    # Save CSV confusion matrix
    pd.DataFrame(cm_mc).to_csv("confusion_matrix.csv", header=False, index=False)

    all_results["Stage2_MultiClass"] = {
        name: {m: float(v) for m, v in scores.items()}
        for name, scores in mc_results.items()
    }

    # ------------------------------------------------------------------
    # Save all metrics
    # ------------------------------------------------------------------
    with open("model_metrics.json", "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2)
    print("\nAll metrics saved to 'model_metrics.json'")

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print("\n" + "=" * 70)
    print("PIPELINE SUMMARY")
    print("=" * 70)
    if has_normal:
        rf_bin = all_results["Stage1_Binary"]["Random Forest"]
        print(f"Stage 1 (Attack vs Normal) - Random Forest:")
        print(f"  Accuracy:  {rf_bin['accuracy']:.4f}")
        print(f"  F1 Macro:  {rf_bin['f1_macro']:.4f}")
        print(f"  Precision: {rf_bin['precision_macro']:.4f}")
        print(f"  Recall:    {rf_bin['recall_macro']:.4f}")
    rf_mc = all_results["Stage2_MultiClass"]["Random Forest"]
    print(f"\nStage 2 (Attack Type) - Random Forest:")
    print(f"  Accuracy:  {rf_mc['accuracy']:.4f}")
    print(f"  F1 Macro:  {rf_mc['f1_macro']:.4f}")
    print(f"  Precision: {rf_mc['precision_macro']:.4f}")
    print(f"  Recall:    {rf_mc['recall_macro']:.4f}")


if __name__ == "__main__":
    main()
