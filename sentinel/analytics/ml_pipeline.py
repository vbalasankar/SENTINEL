"""CIC-IDS2017 preprocessing, Random Forest training, evaluation, and inference (Phase 5).

IMPORTANT ARCHITECTURAL NOTE:
CIC-IDS2017 CSV files contain 78+ bidirectional CICFlowMeter statistical features.
Suricata EVE JSON records do not directly expose all CICFlowMeter features.
Therefore, dataset-based ML evaluation is kept separate from Suricata PCAP
ingestion in v1; never pass raw EVE JSON fields directly into a CIC-trained model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler

# Non-feature / identifier / leakage columns commonly found in CIC-IDS2017 exports
NON_FEATURE_COLUMNS = {
    "flow_id",
    "source_ip",
    "src_ip",
    "destination_ip",
    "dst_ip",
    "source_port",
    "src_port",
    "timestamp",
    "capture_day",
}


class MLInferenceError(ValueError):
    """Raised when input features for ML inference fail schema or type validation."""


def normalize_column_name(col: str) -> str:
    """Normalize CIC-IDS2017 column names (strip spaces, lowercase, snake_case)."""
    cleaned = col.strip().lower()
    cleaned = cleaned.replace("/", "_per_")
    cleaned = re.sub(r"[^a-z0-9]+", "_", cleaned)
    return cleaned.strip("_")


def clean_label_text(value: Any) -> str:
    """Normalize CIC-IDS2017 class labels and repair common Windows-1252/UTF-8 mojibake."""
    text = str(value).strip()
    text = text.replace("\ufffd", "-").replace("\x96", "-").replace("–", "-")
    text = re.sub(r"\s+", " ", text)
    return text


def load_cic_csv_files(
    csv_paths: Sequence[Union[str, Path]],
    max_rows_per_file: Optional[int] = None,
) -> pd.DataFrame:
    """Load one or more CIC-IDS2017 CSV files with normalized columns and `capture_day` tag."""
    if not csv_paths:
        raise ValueError("csv_paths must contain at least one CSV file path.")

    frames: List[pd.DataFrame] = []
    for raw_path in csv_paths:
        path = Path(raw_path)
        if not path.is_file():
            raise FileNotFoundError(f"Dataset CSV not found: {path}")

        df = pd.read_csv(
            path,
            nrows=max_rows_per_file,
            low_memory=False,
            encoding="utf-8",
            encoding_errors="replace",
        )
        df.columns = [normalize_column_name(c) for c in df.columns]
        # Deduplicate identically named columns if a CSV had collisions after normalization
        df = df.loc[:, ~df.columns.duplicated()]
        if "capture_day" not in df.columns:
            df["capture_day"] = path.stem
        frames.append(df)

    return pd.concat(frames, ignore_index=True)


def inspect_dataframe(df: pd.DataFrame, label_col: str = "label") -> Dict[str, Any]:
    """Return structural, missing-value, infinite-value, and class-distribution telemetry."""
    numeric_df = df.select_dtypes(include=[np.number])
    inf_count = int(np.isinf(numeric_df.to_numpy(dtype=np.float64, copy=False)).sum()) if not numeric_df.empty else 0
    nan_count = int(df.isna().sum().sum())
    dup_count = int(df.duplicated().sum())
    class_counts = (
        df[label_col].astype(str).map(clean_label_text).value_counts().to_dict()
        if label_col in df.columns
        else {}
    )
    return {
        "rows": int(df.shape[0]),
        "columns": int(df.shape[1]),
        "duplicate_rows": dup_count,
        "nan_cells": nan_count,
        "inf_cells": inf_count,
        "memory_mb": round(float(df.memory_usage(deep=True).sum()) / (1024 * 1024), 2),
        "class_distribution": class_counts,
    }


def preprocess_cic_dataframe(
    df: pd.DataFrame,
    label_col: str = "label",
    drop_zero_variance: bool = True,
) -> Tuple[pd.DataFrame, pd.Series, Optional[pd.Series], Dict[str, Any]]:
    """Clean CIC-IDS2017 DataFrame: normalize labels, deduplicate, replace Inf->NaN, select numeric features.

    Note: Missing-value imputation is intentionally deferred to the scikit-learn Pipeline
    fitted strictly on the training split to prevent train/test data leakage.
    """
    if label_col not in df.columns:
        raise ValueError(f"Expected label column '{label_col}' not found in DataFrame.")

    work = df.copy()
    work[label_col] = work[label_col].map(clean_label_text)
    work = work[work[label_col].notna() & (work[label_col] != "") & (work[label_col].str.lower() != "nan")]

    rows_before_dedup = len(work)
    feature_and_label_cols = [c for c in work.columns if c not in {"capture_day"}]
    work = work.drop_duplicates(subset=feature_and_label_cols).reset_index(drop=True)
    duplicates_removed = rows_before_dedup - len(work)

    capture_days = work["capture_day"].copy() if "capture_day" in work.columns else None

    # Sort chronologically if timestamp is present (used for leakage-safe time splits)
    if "timestamp" in work.columns:
        parsed_ts = pd.to_datetime(work["timestamp"], errors="coerce")
        if parsed_ts.notna().any():
            work["_parsed_ts"] = parsed_ts
            work = work.sort_values("_parsed_ts", kind="mergesort").reset_index(drop=True)
            if capture_days is not None:
                capture_days = work["capture_day"].copy()
            work = work.drop(columns=["_parsed_ts"])

    y = work[label_col].astype(str)

    candidate_cols = [
        c for c in work.columns
        if c != label_col and c not in NON_FEATURE_COLUMNS
    ]

    X = work[candidate_cols].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    # Drop columns that are completely NaN
    all_nan_cols = [c for c in X.columns if X[c].isna().all()]
    if all_nan_cols:
        X = X.drop(columns=all_nan_cols)

    zero_var_cols: List[str] = []
    if drop_zero_variance:
        stds = X.std(numeric_only=True, skipna=True)
        zero_var_cols = [c for c in X.columns if pd.isna(stds.get(c)) or stds.get(c, 0.0) == 0.0]
        if zero_var_cols:
            X = X.drop(columns=zero_var_cols)

    summary = {
        "rows_after_cleaning": int(len(X)),
        "duplicates_removed": int(duplicates_removed),
        "selected_features_count": int(X.shape[1]),
        "dropped_all_nan_cols": all_nan_cols,
        "dropped_zero_var_cols": zero_var_cols,
        "remaining_nan_cells": int(X.isna().sum().sum()),
    }
    return X, y, capture_days, summary


def split_train_test_leakage_safe(
    X: pd.DataFrame,
    y: pd.Series,
    capture_days: Optional[pd.Series] = None,
    test_size: float = 0.25,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, str]:
    """Split data avoiding leakage: prefer capture-day holdout, then chronological per-class, then stratified."""
    if not (0.05 <= test_size <= 0.5):
        raise ValueError("test_size must be between 0.05 and 0.5")

    # 1. Prefer capture-day holdout if >= 2 capture days exist and test day covers training classes
    if capture_days is not None and capture_days.nunique() >= 2:
        unique_days = list(dict.fromkeys(capture_days.tolist()))
        holdout_day = unique_days[-1]
        test_mask = capture_days == holdout_day
        train_mask = ~test_mask
        train_classes = set(y[train_mask].unique())
        test_classes = set(y[test_mask].unique())
        if train_classes and test_classes.issubset(train_classes) and train_mask.sum() > 0 and test_mask.sum() > 0:
            return (
                X.loc[train_mask].reset_index(drop=True),
                X.loc[test_mask].reset_index(drop=True),
                y.loc[train_mask].reset_index(drop=True),
                y.loc[test_mask].reset_index(drop=True),
                f"capture_day_holdout ({holdout_day})",
            )

    # 2. Within-class chronological split (preserves temporal ordering per class without unseen test classes)
    counts = y.value_counts()
    if (counts >= 4).all():
        train_idx: List[int] = []
        test_idx: List[int] = []
        for cls_name in counts.index:
            cls_indices = y[y == cls_name].index.tolist()
            split_pt = max(1, int(round(len(cls_indices) * (1.0 - test_size))))
            split_pt = min(split_pt, len(cls_indices) - 1)
            train_idx.extend(cls_indices[:split_pt])
            test_idx.extend(cls_indices[split_pt:])
        return (
            X.loc[train_idx].reset_index(drop=True),
            X.loc[test_idx].reset_index(drop=True),
            y.loc[train_idx].reset_index(drop=True),
            y.loc[test_idx].reset_index(drop=True),
            "within_class_chronological_split",
        )

    # 3. Fallback: stratified random split (explicitly noted when rare classes have <4 samples)
    stratify_target = y if (counts >= 2).all() else None
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=stratify_target
    )
    return (
        X_train.reset_index(drop=True),
        X_test.reset_index(drop=True),
        y_train.reset_index(drop=True),
        y_test.reset_index(drop=True),
        "stratified_random_split",
    )


def compute_false_positive_rates(
    cm: np.ndarray,
    class_names: Sequence[str],
    benign_label: str = "BENIGN",
) -> Dict[str, Any]:
    """Compute per-class One-vs-Rest FPR and overall benign-as-attack FPR."""
    total = int(cm.sum())
    per_class_fpr: Dict[str, float] = {}
    for idx, name in enumerate(class_names):
        fp = int(cm[:, idx].sum() - cm[idx, idx])
        tn = int(total - cm[idx, :].sum() - cm[:, idx].sum() + cm[idx, idx])
        per_class_fpr[name] = round(fp / (fp + tn), 6) if (fp + tn) > 0 else 0.0

    benign_as_attack_fpr: Optional[float] = None
    benign_matches = [i for i, c in enumerate(class_names) if c.upper() == benign_label.upper()]
    if benign_matches:
        b_idx = benign_matches[0]
        benign_total = int(cm[b_idx, :].sum())
        benign_correct = int(cm[b_idx, b_idx])
        benign_fp = benign_total - benign_correct
        benign_as_attack_fpr = round(benign_fp / benign_total, 6) if benign_total > 0 else 0.0

    return {
        "benign_as_attack_fpr": benign_as_attack_fpr,
        "per_class_ovr_fpr": per_class_fpr,
    }


def train_random_forest_model(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    n_estimators: int = 100,
    max_depth: Optional[int] = 20,
    random_state: int = 42,
) -> Tuple[Pipeline, LabelEncoder]:
    """Fit a leakage-safe median-imputer + balanced Random Forest classifier."""
    label_encoder = LabelEncoder()
    y_enc = label_encoder.fit_transform(y_train.astype(str))

    pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            (
                "rf",
                RandomForestClassifier(
                    n_estimators=n_estimators,
                    max_depth=max_depth,
                    class_weight="balanced_subsample",
                    n_jobs=-1,
                    random_state=random_state,
                ),
            ),
        ]
    )
    pipeline.fit(X_train, y_enc)
    return pipeline, label_encoder


def evaluate_classifier(
    pipeline: Pipeline,
    label_encoder: LabelEncoder,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    feature_names: Sequence[str],
    benign_label: str = "BENIGN",
) -> Dict[str, Any]:
    """Evaluate trained classifier across accuracy, macro/weighted F1, per-class metrics, CM, and FPR."""
    y_true_enc = label_encoder.transform(y_test.astype(str))
    y_pred_enc = pipeline.predict(X_test)
    class_names = list(label_encoder.classes_)
    labels_idx = list(range(len(class_names)))

    cm = confusion_matrix(y_true_enc, y_pred_enc, labels=labels_idx)
    report_dict = classification_report(
        y_true_enc,
        y_pred_enc,
        labels=labels_idx,
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    fpr_info = compute_false_positive_rates(cm, class_names, benign_label=benign_label)

    rf_est = pipeline.named_steps["rf"]
    importances = sorted(
        [
            {"feature": fname, "importance": round(float(imp), 6)}
            for fname, imp in zip(feature_names, rf_est.feature_importances_)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    return {
        "accuracy": round(float(accuracy_score(y_true_enc, y_pred_enc)), 6),
        "macro_precision": round(float(precision_score(y_true_enc, y_pred_enc, average="macro", zero_division=0)), 6),
        "macro_recall": round(float(recall_score(y_true_enc, y_pred_enc, average="macro", zero_division=0)), 6),
        "macro_f1": round(float(f1_score(y_true_enc, y_pred_enc, average="macro", zero_division=0)), 6),
        "weighted_f1": round(float(f1_score(y_true_enc, y_pred_enc, average="weighted", zero_division=0)), 6),
        "benign_as_attack_fpr": fpr_info["benign_as_attack_fpr"],
        "per_class_ovr_fpr": fpr_info["per_class_ovr_fpr"],
        "class_names": class_names,
        "confusion_matrix": cm.tolist(),
        "classification_report": report_dict,
        "feature_importances": importances,
    }


def train_and_evaluate_isolation_forest(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    benign_label: str = "BENIGN",
    contamination: float = 0.05,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Optional experiment: unsupervised Isolation Forest fitted strictly on BENIGN training flows."""
    benign_mask = y_train.astype(str).str.upper() == benign_label.upper()
    if int(benign_mask.sum()) < 10:
        raise ValueError("Need at least 10 BENIGN training rows to fit Isolation Forest.")

    X_benign_train = X_train.loc[benign_mask]
    iso_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("iso", IsolationForest(contamination=contamination, random_state=random_state, n_jobs=-1)),
        ]
    )
    iso_pipe.fit(X_benign_train)

    raw_preds = iso_pipe.predict(X_test)  # +1 inlier (benign), -1 outlier (attack)
    y_pred_attack = (raw_preds == -1).astype(int)
    y_true_attack = (y_test.astype(str).str.upper() != benign_label.upper()).astype(int)

    cm = confusion_matrix(y_true_attack, y_pred_attack, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "train_benign_rows": int(benign_mask.sum()),
        "accuracy": round(float(accuracy_score(y_true_attack, y_pred_attack)), 6),
        "precision_attack": round(float(precision_score(y_true_attack, y_pred_attack, zero_division=0)), 6),
        "recall_attack": round(float(recall_score(y_true_attack, y_pred_attack, zero_division=0)), 6),
        "f1_attack": round(float(f1_score(y_true_attack, y_pred_attack, zero_division=0)), 6),
        "false_positive_rate": round(float(fpr), 6),
        "confusion_matrix_binary": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def export_model_bundle(
    output_path: Path,
    pipeline: Pipeline,
    label_encoder: LabelEncoder,
    feature_names: Sequence[str],
    evaluation_metrics: Dict[str, Any],
    split_strategy: str,
    dataset_info: Dict[str, Any],
    benign_label: str = "BENIGN",
) -> Path:
    """Serialize trained model pipeline, encoder, feature schema, and metrics via Joblib."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": pipeline,
        "label_encoder": label_encoder,
        "feature_names": list(feature_names),
        "benign_label": benign_label,
        "split_strategy": split_strategy,
        "dataset_info": dataset_info,
        "evaluation_metrics": evaluation_metrics,
        "schema_note": (
            "Trained on CICFlowMeter flow features. Do not pass raw Suricata EVE JSON "
            "records without a compatible feature-extraction pipeline."
        ),
    }
    joblib.dump(bundle, out, compress=3)
    return out


def load_model_bundle(model_path: Path) -> Dict[str, Any]:
    """Load and validate a serialized SENTINEL Joblib model bundle."""
    path = Path(model_path)
    if not path.is_file():
        raise FileNotFoundError(f"Model bundle not found: {path}")
    bundle = joblib.load(path)
    for key in ("model", "label_encoder", "feature_names"):
        if key not in bundle:
            raise MLInferenceError(f"Corrupt model bundle missing required key: {key}")
    return bundle


def predict_flow_records(
    bundle: Dict[str, Any],
    records: Union[pd.DataFrame, Sequence[Dict[str, Any]]],
    strict: bool = True,
) -> List[Dict[str, Any]]:
    """Run validated inference on CICFlowMeter-compatible records.

    Handles invalid feature cases explicitly:
    - Empty inputs raise MLInferenceError.
    - Missing required feature columns raise MLInferenceError when strict=True.
    - Non-numeric / Inf / NaN values are detected; strict=True raises MLInferenceError if
      all values in a row are invalid or non-finite values exist when coercion fails.
    """
    feature_names: List[str] = list(bundle["feature_names"])
    model: Pipeline = bundle["model"]
    label_encoder: LabelEncoder = bundle["label_encoder"]
    benign_label: str = str(bundle.get("benign_label", "BENIGN"))

    if isinstance(records, pd.DataFrame):
        df = records.copy()
    else:
        if not records:
            raise MLInferenceError("Cannot run inference on an empty record list.")
        df = pd.DataFrame(list(records))

    if df.empty:
        raise MLInferenceError("Input DataFrame for ML inference is empty.")

    df.columns = [normalize_column_name(str(c)) for c in df.columns]
    missing_cols = [c for c in feature_names if c not in df.columns]
    if missing_cols:
        if strict:
            raise MLInferenceError(
                f"Missing {len(missing_cols)} required feature column(s), e.g. {missing_cols[:5]}"
            )
        for col in missing_cols:
            df[col] = np.nan

    X_raw = df[feature_names].copy()
    X_num = X_raw.apply(pd.to_numeric, errors="coerce")

    # Detect non-numeric entries that became NaN during coercion
    originally_present = X_raw.notna()
    coerced_nan = X_num.isna() & originally_present
    non_numeric_count = int(coerced_nan.sum().sum())

    inf_mask = np.isinf(X_num.to_numpy(dtype=np.float64, copy=True))
    inf_count = int(inf_mask.sum())

    if strict and (non_numeric_count > 0 or inf_count > 0):
        raise MLInferenceError(
            f"Invalid feature values detected: non_numeric={non_numeric_count}, inf={inf_count}"
        )

    X_clean = X_num.replace([np.inf, -np.inf], np.nan)
    all_nan_rows = X_clean.isna().all(axis=1)
    if all_nan_rows.any():
        bad_indices = [int(i) for i in X_clean.index[all_nan_rows].tolist()]
        raise MLInferenceError(f"Rows have zero valid numeric features: indices={bad_indices}")

    preds_enc = model.predict(X_clean)
    probs = model.predict_proba(X_clean)
    classes = list(label_encoder.classes_)
    benign_indices = [i for i, c in enumerate(classes) if c.upper() == benign_label.upper()]

    results: List[Dict[str, Any]] = []
    for row_idx in range(len(X_clean)):
        pred_label = str(label_encoder.inverse_transform([preds_enc[row_idx]])[0])
        row_probs = probs[row_idx]
        confidence = float(np.max(row_probs))
        if benign_indices:
            attack_prob = float(1.0 - row_probs[benign_indices[0]])
        else:
            attack_prob = 0.0 if pred_label.upper() == benign_label.upper() else confidence

        results.append(
            {
                "row_index": row_idx,
                "predicted_label": pred_label,
                "is_attack": pred_label.upper() != benign_label.upper(),
                "confidence": round(confidence, 4),
                "attack_probability": round(attack_prob, 4),
                "ml_evidence_score": round(attack_prob * 100.0, 2),
                "imputed_missing_features": int(X_clean.iloc[row_idx].isna().sum()),
            }
        )
    return results
