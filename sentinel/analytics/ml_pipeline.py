from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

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
    pass


def normalize_column_name(col: str) -> str:
    s = col.strip().lower().replace("/", "_per_")
    return re.sub(r"[^a-z0-9]+", "_", s).strip("_")


def clean_label_text(value: Any) -> str:
    s = str(value).strip().replace("\ufffd", "-").replace("\x96", "-").replace("–", "-")
    return re.sub(r"\s+", " ", s)


def load_cic_csv_files(
    csv_paths: Sequence[Union[str, Path]],
    max_rows_per_file: Optional[int] = None,
) -> pd.DataFrame:
    if not csv_paths:
        raise ValueError("csv_paths must contain at least one CSV file path.")

    dfs: List[pd.DataFrame] = []
    for raw in csv_paths:
        p = Path(raw)
        if not p.is_file():
            raise FileNotFoundError(f"Dataset CSV not found: {p}")

        df = pd.read_csv(
            p,
            nrows=max_rows_per_file,
            low_memory=False,
            encoding="utf-8",
            encoding_errors="replace",
        )
        df.columns = [normalize_column_name(c) for c in df.columns]
        df = df.loc[:, ~df.columns.duplicated()]
        if "capture_day" not in df.columns:
            df["capture_day"] = p.stem
        dfs.append(df)

    return pd.concat(dfs, ignore_index=True)


def inspect_dataframe(df: pd.DataFrame, label_col: str = "label") -> Dict[str, Any]:
    num = df.select_dtypes(include=[np.number])
    inf_n = int(np.isinf(num.to_numpy(dtype=np.float64, copy=False)).sum()) if not num.empty else 0
    nan_n = int(df.isna().sum().sum())
    dup_n = int(df.duplicated().sum())
    cls = df[label_col].astype(str).map(clean_label_text).value_counts().to_dict() if label_col in df.columns else {}
    return {
        "rows": int(df.shape[0]),
        "columns": int(df.shape[1]),
        "duplicate_rows": dup_n,
        "nan_cells": nan_n,
        "inf_cells": inf_n,
        "memory_mb": round(float(df.memory_usage(deep=True).sum()) / (1024 * 1024), 2),
        "class_distribution": cls,
    }


def preprocess_cic_dataframe(
    df: pd.DataFrame,
    label_col: str = "label",
    drop_zero_variance: bool = True,
) -> Tuple[pd.DataFrame, pd.Series, Optional[pd.Series], Dict[str, Any]]:
    if label_col not in df.columns:
        raise ValueError(f"Expected label column '{label_col}' not found in DataFrame.")

    wk = df.copy()
    wk[label_col] = wk[label_col].map(clean_label_text)
    wk = wk[wk[label_col].notna() & (wk[label_col] != "") & (wk[label_col].str.lower() != "nan")]

    n0 = len(wk)
    sub = [c for c in wk.columns if c not in {"capture_day"}]
    wk = wk.drop_duplicates(subset=sub).reset_index(drop=True)
    dups = n0 - len(wk)

    days = wk["capture_day"].copy() if "capture_day" in wk.columns else None

    if "timestamp" in wk.columns:
        ts = pd.to_datetime(wk["timestamp"], errors="coerce")
        if ts.notna().any():
            wk["_ts"] = ts
            wk = wk.sort_values("_ts", kind="mergesort").reset_index(drop=True)
            if days is not None:
                days = wk["capture_day"].copy()
            wk = wk.drop(columns=["_ts"])

    y = wk[label_col].astype(str)
    cols = [c for c in wk.columns if c != label_col and c not in NON_FEATURE_COLUMNS]

    X = wk[cols].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)

    nan_cols = [c for c in X.columns if X[c].isna().all()]
    if nan_cols:
        X = X.drop(columns=nan_cols)

    zv_cols: List[str] = []
    if drop_zero_variance:
        sds = X.std(numeric_only=True, skipna=True)
        zv_cols = [c for c in X.columns if pd.isna(sds.get(c)) or sds.get(c, 0.0) == 0.0]
        if zv_cols:
            X = X.drop(columns=zv_cols)

    meta = {
        "rows_after_cleaning": int(len(X)),
        "duplicates_removed": int(dups),
        "selected_features_count": int(X.shape[1]),
        "dropped_all_nan_cols": nan_cols,
        "dropped_zero_var_cols": zv_cols,
        "remaining_nan_cells": int(X.isna().sum().sum()),
    }
    return X, y, days, meta


def split_train_test_leakage_safe(
    X: pd.DataFrame,
    y: pd.Series,
    capture_days: Optional[pd.Series] = None,
    test_size: float = 0.25,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, str]:
    if not (0.05 <= test_size <= 0.5):
        raise ValueError("test_size must be between 0.05 and 0.5")

    if capture_days is not None and capture_days.nunique() >= 2:
        days = list(dict.fromkeys(capture_days.tolist()))
        hold = days[-1]
        te_m = capture_days == hold
        tr_m = ~te_m
        tr_c = set(y[tr_m].unique())
        te_c = set(y[te_m].unique())
        if tr_c and te_c.issubset(tr_c) and tr_m.sum() > 0 and te_m.sum() > 0:
            return (
                X.loc[tr_m].reset_index(drop=True),
                X.loc[te_m].reset_index(drop=True),
                y.loc[tr_m].reset_index(drop=True),
                y.loc[te_m].reset_index(drop=True),
                f"capture_day_holdout ({hold})",
            )

    cnts = y.value_counts()
    if (cnts >= 4).all():
        tr_i: List[int] = []
        te_i: List[int] = []
        for cls in cnts.index:
            idxs = y[y == cls].index.tolist()
            cut = max(1, int(round(len(idxs) * (1.0 - test_size))))
            cut = min(cut, len(idxs) - 1)
            tr_i.extend(idxs[:cut])
            te_i.extend(idxs[cut:])
        return (
            X.loc[tr_i].reset_index(drop=True),
            X.loc[te_i].reset_index(drop=True),
            y.loc[tr_i].reset_index(drop=True),
            y.loc[te_i].reset_index(drop=True),
            "within_class_chronological_split",
        )

    st = y if (cnts >= 2).all() else None
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=test_size, random_state=random_state, stratify=st)
    return X_tr.reset_index(drop=True), X_te.reset_index(drop=True), y_tr.reset_index(drop=True), y_te.reset_index(drop=True), "stratified_random_split"


def compute_false_positive_rates(
    cm: np.ndarray,
    class_names: Sequence[str],
    benign_label: str = "BENIGN",
) -> Dict[str, Any]:
    tot = int(cm.sum())
    per: Dict[str, float] = {}
    for i, nm in enumerate(class_names):
        fp = int(cm[:, i].sum() - cm[i, i])
        tn = int(tot - cm[i, :].sum() - cm[:, i].sum() + cm[i, i])
        per[nm] = round(fp / (fp + tn), 6) if (fp + tn) > 0 else 0.0

    b_fpr: Optional[float] = None
    hit = [i for i, c in enumerate(class_names) if c.upper() == benign_label.upper()]
    if hit:
        bi = hit[0]
        bt = int(cm[bi, :].sum())
        bfp = bt - int(cm[bi, bi])
        b_fpr = round(bfp / bt, 6) if bt > 0 else 0.0

    return {"benign_as_attack_fpr": b_fpr, "per_class_ovr_fpr": per}


def train_random_forest_model(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    n_estimators: int = 100,
    max_depth: Optional[int] = 20,
    random_state: int = 42,
) -> Tuple[Pipeline, LabelEncoder]:
    le = LabelEncoder()
    ye = le.fit_transform(y_train.astype(str))
    pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("rf", RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        )),
    ])
    pipe.fit(X_train, ye)
    return pipe, le


def evaluate_classifier(
    pipeline: Pipeline,
    label_encoder: LabelEncoder,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    feature_names: Sequence[str],
    benign_label: str = "BENIGN",
) -> Dict[str, Any]:
    yt = label_encoder.transform(y_test.astype(str))
    yp = pipeline.predict(X_test)
    cls = list(label_encoder.classes_)
    lbl = list(range(len(cls)))

    cm = confusion_matrix(yt, yp, labels=lbl)
    rep = classification_report(yt, yp, labels=lbl, target_names=cls, output_dict=True, zero_division=0)
    fpr = compute_false_positive_rates(cm, cls, benign_label=benign_label)

    rf = pipeline.named_steps["rf"]
    imps = sorted(
        [{"feature": fn, "importance": round(float(im), 6)} for fn, im in zip(feature_names, rf.feature_importances_)],
        key=lambda x: x["importance"],
        reverse=True,
    )

    return {
        "accuracy": round(float(accuracy_score(yt, yp)), 6),
        "macro_precision": round(float(precision_score(yt, yp, average="macro", zero_division=0)), 6),
        "macro_recall": round(float(recall_score(yt, yp, average="macro", zero_division=0)), 6),
        "macro_f1": round(float(f1_score(yt, yp, average="macro", zero_division=0)), 6),
        "weighted_f1": round(float(f1_score(yt, yp, average="weighted", zero_division=0)), 6),
        "benign_as_attack_fpr": fpr["benign_as_attack_fpr"],
        "per_class_ovr_fpr": fpr["per_class_ovr_fpr"],
        "class_names": cls,
        "confusion_matrix": cm.tolist(),
        "classification_report": rep,
        "feature_importances": imps,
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
    bm = y_train.astype(str).str.upper() == benign_label.upper()
    if int(bm.sum()) < 10:
        raise ValueError("Need at least 10 BENIGN training rows to fit Isolation Forest.")

    Xb = X_train.loc[bm]
    pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("iso", IsolationForest(contamination=contamination, random_state=random_state, n_jobs=-1)),
    ])
    pipe.fit(Xb)

    raw = pipe.predict(X_test)
    yp = (raw == -1).astype(int)
    yt = (y_test.astype(str).str.upper() != benign_label.upper()).astype(int)

    cm = confusion_matrix(yt, yp, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "train_benign_rows": int(bm.sum()),
        "accuracy": round(float(accuracy_score(yt, yp)), 6),
        "precision_attack": round(float(precision_score(yt, yp, zero_division=0)), 6),
        "recall_attack": round(float(recall_score(yt, yp, zero_division=0)), 6),
        "f1_attack": round(float(f1_score(yt, yp, zero_division=0)), 6),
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
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    bnd = {
        "model": pipeline,
        "label_encoder": label_encoder,
        "feature_names": list(feature_names),
        "benign_label": benign_label,
        "split_strategy": split_strategy,
        "dataset_info": dataset_info,
        "evaluation_metrics": evaluation_metrics,
        "schema_note": "Trained on CICFlowMeter flow features; do not pass raw EVE JSON fields directly.",
    }
    joblib.dump(bnd, out, compress=3)
    return out


def load_model_bundle(model_path: Path) -> Dict[str, Any]:
    p = Path(model_path)
    if not p.is_file():
        raise FileNotFoundError(f"Model bundle not found: {p}")
    bnd = joblib.load(p)
    for k in ("model", "label_encoder", "feature_names"):
        if k not in bnd:
            raise MLInferenceError(f"Corrupt model bundle missing required key: {k}")
    return bnd


def predict_flow_records(
    bundle: Dict[str, Any],
    records: Union[pd.DataFrame, Sequence[Dict[str, Any]]],
    strict: bool = True,
) -> List[Dict[str, Any]]:
    fnames: List[str] = list(bundle["feature_names"])
    mdl: Pipeline = bundle["model"]
    le: LabelEncoder = bundle["label_encoder"]
    blbl: str = str(bundle.get("benign_label", "BENIGN"))

    if isinstance(records, pd.DataFrame):
        df = records.copy()
    else:
        if not records:
            raise MLInferenceError("Cannot run inference on an empty record list.")
        df = pd.DataFrame(list(records))

    if df.empty:
        raise MLInferenceError("Input DataFrame for ML inference is empty.")

    df.columns = [normalize_column_name(str(c)) for c in df.columns]
    miss = [c for c in fnames if c not in df.columns]
    if miss:
        if strict:
            raise MLInferenceError(f"Missing {len(miss)} required feature column(s), e.g. {miss[:5]}")
        for c in miss:
            df[c] = np.nan

    Xr = df[fnames].copy()
    Xn = Xr.apply(pd.to_numeric, errors="coerce")

    bad_str = int((Xn.isna() & Xr.notna()).sum().sum())
    inf_n = int(np.isinf(Xn.to_numpy(dtype=np.float64, copy=True)).sum())
    if strict and (bad_str > 0 or inf_n > 0):
        raise MLInferenceError(f"Invalid feature values detected: non_numeric={bad_str}, inf={inf_n}")

    Xc = Xn.replace([np.inf, -np.inf], np.nan)
    bad_rows = Xc.isna().all(axis=1)
    if bad_rows.any():
        idxs = [int(i) for i in Xc.index[bad_rows].tolist()]
        raise MLInferenceError(f"Rows have zero valid numeric features: indices={idxs}")

    preds = mdl.predict(Xc)
    probs = mdl.predict_proba(Xc)
    cls = list(le.classes_)
    b_idx = [i for i, c in enumerate(cls) if c.upper() == blbl.upper()]

    out: List[Dict[str, Any]] = []
    for i in range(len(Xc)):
        lbl = str(le.inverse_transform([preds[i]])[0])
        pr = probs[i]
        cf = float(np.max(pr))
        ap = float(1.0 - pr[b_idx[0]]) if b_idx else (0.0 if lbl.upper() == blbl.upper() else cf)

        out.append({
            "row_index": i,
            "predicted_label": lbl,
            "is_attack": lbl.upper() != blbl.upper(),
            "confidence": round(cf, 4),
            "attack_probability": round(ap, 4),
            "ml_evidence_score": round(ap * 100.0, 2),
            "imputed_missing_features": int(Xc.iloc[i].isna().sum()),
        })
    return out
