"""ML training, evaluation, inference, alert correlation, and risk scoring (Phases 5 & 6)."""

from sentinel.analytics.correlator import IncidentCorrelator, normalize_correlation_category
from sentinel.analytics.ml_pipeline import (
    MLInferenceError,
    clean_label_text,
    compute_false_positive_rates,
    evaluate_classifier,
    export_model_bundle,
    inspect_dataframe,
    load_cic_csv_files,
    load_model_bundle,
    normalize_column_name,
    predict_flow_records,
    preprocess_cic_dataframe,
    split_train_test_leakage_safe,
    train_and_evaluate_isolation_forest,
    train_random_forest_model,
)
from sentinel.analytics.risk_scoring import (
    calculate_risk_score,
    compute_contextual_score,
    explain_scoring_concepts,
    map_score_to_severity,
)

__all__ = [
    "IncidentCorrelator",
    "MLInferenceError",
    "calculate_risk_score",
    "clean_label_text",
    "compute_contextual_score",
    "compute_false_positive_rates",
    "evaluate_classifier",
    "explain_scoring_concepts",
    "export_model_bundle",
    "inspect_dataframe",
    "load_cic_csv_files",
    "load_model_bundle",
    "map_score_to_severity",
    "normalize_column_name",
    "normalize_correlation_category",
    "predict_flow_records",
    "preprocess_cic_dataframe",
    "split_train_test_leakage_safe",
    "train_and_evaluate_isolation_forest",
    "train_random_forest_model",
]
