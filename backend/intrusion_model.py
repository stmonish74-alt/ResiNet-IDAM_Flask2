"""Train and run the ResiNet-IDAM IT intrusion classifier.

The prediction endpoint deliberately validates the trained feature schema.
It will not silently fill an unrelated six-field form with defaults when the
model was trained on a different 78-feature dataset.
"""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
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
from sklearn.preprocessing import OneHotEncoder

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_PATH = BASE_DIR / "datasets" / "processed_dataset.csv"
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "intrusion_model.joblib"


def _clean_feature_types(frame: pd.DataFrame) -> pd.DataFrame:
    """Convert numeric-looking text columns to numbers without coercing IDs."""
    frame = frame.copy()
    frame.columns = frame.columns.astype(str).str.strip()
    frame = frame.replace([np.inf, -np.inf], np.nan)

    for column in frame.columns:
        if frame[column].dtype == "object":
            original = frame[column]
            converted = pd.to_numeric(original, errors="coerce")
            non_empty = original.notna() & original.astype(str).str.strip().ne("")
            denominator = int(non_empty.sum())
            if denominator and (int(converted.notna().sum()) / denominator) >= 0.90:
                frame[column] = converted
    return frame


def train_intrusion_model():
    if not DATASET_PATH.exists():
        raise FileNotFoundError("Processed dataset not found. Upload a labelled CSV dataset first.")

    df = pd.read_csv(DATASET_PATH, low_memory=False)
    if df.empty:
        raise ValueError("The dataset is empty.")
    source_records = int(len(df))

    label_column = next((c for c in df.columns if str(c).strip().lower() == "label"), None)
    if label_column is None:
        raise ValueError("The dataset must contain a target column named 'label'.")

    df = df.dropna(subset=[label_column]).copy()
    df.columns = df.columns.astype(str).str.strip()
    label_column = next(c for c in df.columns if c.lower() == "label")
    y = df[label_column].astype(str).str.strip()

    # Keep every rare class, while capping very large classes for responsive
    # local demonstrations. The source CSV remains unchanged.
    per_class_cap = 20000
    if len(df) > 100000:
        selected = []
        for _, class_rows in df.groupby(label_column, sort=False):
            selected.append(class_rows.sample(n=min(len(class_rows), per_class_cap), random_state=42))
        df = pd.concat(selected, ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
        y = df[label_column].astype(str).str.strip()

    X = _clean_feature_types(df.drop(columns=[label_column]))

    if X.shape[1] == 0:
        raise ValueError("No usable input features were found.")
    if y.nunique() < 2:
        raise ValueError("Training requires at least two different label classes.")

    counts = y.value_counts()
    if counts.min() < 2:
        raise ValueError("Each label class needs at least two records for training and evaluation.")

    numeric_columns = X.select_dtypes(include=["number", "bool"]).columns.tolist()
    categorical_columns = [c for c in X.columns if c not in numeric_columns]
    transformers = []

    if numeric_columns:
        transformers.append(("numeric", Pipeline([
            ("imputer", SimpleImputer(strategy="median"))
        ]), numeric_columns))
    if categorical_columns:
        transformers.append(("categorical", Pipeline([
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encoder", OneHotEncoder(handle_unknown="ignore"))
        ]), categorical_columns))

    preprocessing = ColumnTransformer(transformers=transformers)
    model = Pipeline([
        ("preprocessing", preprocessing),
        ("classifier", RandomForestClassifier(
            n_estimators=100,
            max_depth=24,
            min_samples_leaf=2,
            random_state=42,
            class_weight="balanced",
            n_jobs=-1,
        )),
    ])

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)

    labels = sorted(y.unique().tolist())
    return {
        "status": "success",
        "message": "Intrusion detection model trained successfully.",
        "algorithm": "Random Forest Classifier",
        "training_records": int(len(X_train)),
        "testing_records": int(len(X_test)),
        "total_records": int(len(df)),
        "source_records": source_records,
        "sampled_records": int(len(df)),
        "sampling_note": (
            f"Class-capped demonstration sample: {len(df):,} of {source_records:,} source records."
            if len(df) < source_records else "All source records used."
        ),
        "feature_count": int(X.shape[1]),
        "feature_columns": X.columns.tolist(),
        "numeric_feature_count": len(numeric_columns),
        "categorical_feature_count": len(categorical_columns),
        "classes": labels,
        "accuracy": round(float(accuracy_score(y_test, predictions)) * 100, 2),
        "precision": round(float(precision_score(y_test, predictions, average="weighted", zero_division=0)) * 100, 2),
        "recall": round(float(recall_score(y_test, predictions, average="weighted", zero_division=0)) * 100, 2),
        "f1_score": round(float(f1_score(y_test, predictions, average="weighted", zero_division=0)) * 100, 2),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=labels).tolist(),
        "classification_report": classification_report(y_test, predictions, zero_division=0, output_dict=True),
        "model_path": str(MODEL_PATH),
    }


def predict_intrusion(record):
    if not MODEL_PATH.exists():
        raise FileNotFoundError("AI model not found. Train the model first.")
    if not isinstance(record, dict) or not record:
        raise ValueError("Provide a valid network activity record.")

    model = joblib.load(MODEL_PATH)
    expected = list(model.feature_names_in_)
    supplied = {str(key).strip(): value for key, value in record.items()}
    missing = [name for name in expected if name not in supplied]
    if missing:
        sample = ", ".join(missing[:12])
        extra_note = " …" if len(missing) > 12 else ""
        raise ValueError(
            f"This model was trained with {len(expected)} features, but the form supplied "
            f"only {len(expected) - len(missing)} matching features. Missing: {sample}{extra_note}. "
            "Train using a dataset matching the six-field demo form, or use a prediction record "
            "containing every feature used during training."
        )

    input_data = pd.DataFrame([{name: supplied[name] for name in expected}], columns=expected)
    input_data = _clean_feature_types(input_data)
    prediction = model.predict(input_data)[0]
    probabilities = model.predict_proba(input_data)[0]
    classes = model.named_steps["classifier"].classes_
    return {
        "prediction": str(prediction),
        "confidence": round(float(max(probabilities)) * 100, 2),
        "class_probabilities": {
            str(label): round(float(probability) * 100, 2)
            for label, probability in zip(classes, probabilities)
        },
    }
