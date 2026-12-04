export interface RepoFile {
  path: string;
  group: 'Backend (FastAPI)' | 'Frontend (Streamlit)' | 'Deployment & Config';
  language: 'python' | 'dockerfile' | 'yaml' | 'toml' | 'text' | 'markdown';
  summary: string;
  content: string;
}

export const REPO_BACKEND_FILES: RepoFile[] = [
  {
    path: 'src/api/main.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'FastAPI application entrypoint with CORS middleware, startup lifespan model loader, and /health endpoint.',
    content: `"""ThreatTrace FastAPI Inference Service.

Loads pre-trained XGBoost binary and 15-class threat classification models
into memory once at startup and exposes low-latency REST endpoints with
TreeSHAP explainability.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes.predict import router as predict_router
from src.api.schemas.prediction import HealthResponse, ModelInfoResponse
from src.api.utils.model_loader import model_registry

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("threattrace.api")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    """Load XGBoost Booster models and TreeSHAP explainers on startup."""
    logger.info("Initializing ThreatTrace model registry...")
    model_registry.load_all()
    logger.info(
        "Models loaded successfully | features=%d | classes=%d",
        len(model_registry.feature_columns),
        len(model_registry.class_names),
    )
    yield
    logger.info("Shutting down ThreatTrace inference service.")


app = FastAPI(
    title="ThreatTrace Inference API",
    description=(
        "Autonomous Network Intrusion Forensics & Real-Time Threat Classification "
        "powered by two-stage XGBoost inference and TreeSHAP explainability."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# Configure CORS for Streamlit Cloud and local development
allowed_origins_env = os.getenv("CORS_ALLOW_ORIGINS", "*")
allowed_origins = [
    origin.strip() for origin in allowed_origins_env.split(",") if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=allowed_origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(predict_router, tags=["Inference"])


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    """Health check endpoint used by Render and Streamlit status probes."""
    return HealthResponse(status="healthy")


@app.get("/model-info", response_model=ModelInfoResponse, tags=["Metadata"])
async def get_model_info() -> ModelInfoResponse:
    """Return loaded model metadata, feature schema, and 15-class taxonomy."""
    model_registry.ensure_loaded()
    return ModelInfoResponse(
        binary_model=model_registry.binary_metadata,
        multiclass_model=model_registry.multiclass_metadata,
        feature_columns=model_registry.feature_columns,
        class_names=model_registry.class_names,
    )
`,
  },
  {
    path: 'src/api/utils/model_loader.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'Singleton startup loader for xgboost.Booster .json models, feature columns, label encoder, and shap.TreeExplainer.',
    content: `"""Model loader utility for pre-trained ThreatTrace XGBoost artifacts.

Matches the exact artifact layout of https://github.com/Yash-pandey1208/ThreatTrace:
  models/XGBoost_Binary/xgboost_binary.json
  models/XGBoost_Binary/feature_columns.json
  models/XGBoost_Binary/metadata.json
  models/xgboost/xgboost_multiclass.json
  models/xgboost/feature_columns.json
  models/xgboost/label_encoder.joblib
  models/xgboost/metadata.json
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import shap
import xgboost as xgb

logger = logging.getLogger("threattrace.model_loader")

# Exact 15-class CICIDS2017 ordering matching models/xgboost/label_encoder.joblib
DEFAULT_MULTICLASS_LABELS: List[str] = [
    "BENIGN",
    "Bot",
    "DDoS",
    "DoS GoldenEye",
    "DoS Hulk",
    "DoS Slowhttptest",
    "DoS slowloris",
    "FTP-Patator",
    "Heartbleed",
    "Infiltration",
    "PortScan",
    "SSH-Patator",
    "Web Attack - Brute Force",
    "Web Attack - Sql Injection",
    "Web Attack - XSS",
]

# Exact 65 CICIDS2017 feature columns matching feature_columns.json
DEFAULT_FEATURE_COLUMNS: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Subflow Fwd Bytes",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]


class ModelRegistry:
    """In-memory holder for XGBoost boosters, metadata, and TreeExplainers."""

    def __init__(self) -> None:
        self.models_root = Path(os.getenv("THREATTRACE_MODELS_DIR", "models"))
        self.binary_model: Optional[xgb.Booster] = None
        self.multiclass_model: Optional[xgb.Booster] = None
        self.binary_explainer: Optional[shap.TreeExplainer] = None
        self.multiclass_explainer: Optional[shap.TreeExplainer] = None
        self.feature_columns: List[str] = list(DEFAULT_FEATURE_COLUMNS)
        self.class_names: List[str] = list(DEFAULT_MULTICLASS_LABELS)
        self.binary_threshold: float = 0.5
        self.binary_metadata: Dict[str, Any] = {}
        self.multiclass_metadata: Dict[str, Any] = {}
        self._loaded: bool = False

    def load_all(self) -> None:
        """Load both XGBoost .json boosters and initialize SHAP TreeExplainers."""
        if self._loaded:
            return

        binary_dir = self.models_root / "XGBoost_Binary"
        multiclass_dir = self.models_root / "xgboost"

        binary_path = binary_dir / "xgboost_binary.json"
        multiclass_path = multiclass_dir / "xgboost_multiclass.json"

        if not binary_path.exists():
            raise FileNotFoundError(
                f"Binary model not found at {binary_path.resolve()}. "
                "Copy models/ from https://github.com/Yash-pandey1208/ThreatTrace."
            )
        if not multiclass_path.exists():
            raise FileNotFoundError(
                f"Multiclass model not found at {multiclass_path.resolve()}. "
                "Copy models/ from https://github.com/Yash-pandey1208/ThreatTrace."
            )

        # Load XGBoost Boosters directly from JSON artifacts
        self.binary_model = xgb.Booster()
        self.binary_model.load_model(str(binary_path))

        self.multiclass_model = xgb.Booster()
        self.multiclass_model.load_model(str(multiclass_path))

        # Load exact feature ordering
        feature_file = binary_dir / "feature_columns.json"
        if feature_file.exists():
            with feature_file.open("r", encoding="utf-8") as f:
                self.feature_columns = json.load(f)
        elif self.binary_model.feature_names:
            self.feature_columns = list(self.binary_model.feature_names)

        # Load model metadata JSONs when present
        binary_meta_file = binary_dir / "metadata.json"
        if binary_meta_file.exists():
            with binary_meta_file.open("r", encoding="utf-8") as f:
                self.binary_metadata = json.load(f)
                self.binary_threshold = float(self.binary_metadata.get("threshold", 0.5))

        multi_meta_file = multiclass_dir / "metadata.json"
        if multi_meta_file.exists():
            with multi_meta_file.open("r", encoding="utf-8") as f:
                self.multiclass_metadata = json.load(f)

        # Load scikit-learn LabelEncoder classes if available, else fallback
        encoder_file = multiclass_dir / "label_encoder.joblib"
        if encoder_file.exists():
            try:
                encoder = joblib.load(encoder_file)
                self.class_names = [str(c) for c in encoder.classes_]
            except Exception as exc:  # pragma: no cover - defensive sklearn version fallback
                logger.warning(
                    "Could not deserialize label_encoder.joblib (%s); using canonical CICIDS2017 labels.",
                    exc,
                )
                self.class_names = list(DEFAULT_MULTICLASS_LABELS)

        # Pre-initialize SHAP TreeExplainers once in memory
        self.binary_explainer = shap.TreeExplainer(self.binary_model)
        self.multiclass_explainer = shap.TreeExplainer(self.multiclass_model)

        self._loaded = True

    def ensure_loaded(self) -> None:
        """Guarantee models are loaded before serving a request."""
        if not self._loaded:
            self.load_all()


model_registry = ModelRegistry()
`,
  },
  {
    path: 'src/api/schemas/prediction.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'Pydantic v2 request and response contracts supporting 65+ CICIDS2017 network flow features and TreeSHAP payloads.',
    content: `"""Pydantic request and response schemas for ThreatTrace REST API."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class NetworkFlowRequest(BaseModel):
    """Single network flow feature payload matching the 65 CICIDS2017 features.

    Features are accepted as a dictionary keyed by CICIDS2017 column names
    (e.g., 'Destination Port', 'Flow Duration', 'Flow Bytes/s') so column
    names containing spaces or slashes pass cleanly without alias collisions.
    """

    features: Dict[str, float] = Field(
        ...,
        description="Mapping of CICIDS2017 network flow feature names to numeric values.",
    )
    top_k_shap: int = Field(
        default=10,
        ge=1,
        le=65,
        description="Number of top SHAP contributing features to return.",
    )

    @field_validator("features")
    @classmethod
    def validate_non_empty_features(cls, value: Dict[str, float]) -> Dict[str, float]:
        if not value:
            raise ValueError("features dictionary must contain at least one CICIDS2017 feature.")
        return value


class ShapFeatureContribution(BaseModel):
    """Individual feature attribution calculated via shap.TreeExplainer."""

    feature: str
    value: float
    shap_value: float
    direction: Literal["attack", "benign"]


class ClassProbability(BaseModel):
    """Probability score for a single multiclass threat category."""

    label: str
    probability: float


class PredictionResponse(BaseModel):
    """Structured two-stage inference and SHAP explainability response."""

    binary_prediction: Literal["BENIGN", "ATTACK"]
    attack_probability: float
    benign_probability: float
    multiclass_executed: bool
    threat_category: Optional[str] = None
    threat_confidence: Optional[float] = None
    top_class_probabilities: List[ClassProbability] = Field(default_factory=list)
    shap_base_value: float
    shap_impacts: Dict[str, float] = Field(
        default_factory=dict,
        description="Ordered mapping of top contributing features to signed SHAP log-odds values.",
    )
    shap_contributions: List[ShapFeatureContribution]
    latency_ms: float


class GlobalShapFeature(BaseModel):
    """Dataset-level mean absolute SHAP importance for a feature."""

    feature: str
    mean_abs_shap: float


class BatchRowSummary(BaseModel):
    """Per-row classification verdict within a batch dataset analysis."""

    row_index: int
    binary_prediction: Literal["BENIGN", "ATTACK"]
    attack_probability: float
    threat_category: Optional[str] = None
    threat_confidence: Optional[float] = None


class BatchFlowRequest(BaseModel):
    """Batch dataset payload containing multiple 65-feature CICIDS2017 rows."""

    rows: List[Dict[str, float]] = Field(
        ...,
        min_length=1,
        description="List of CICIDS2017 network flow feature dictionaries.",
    )
    top_k_shap: int = Field(
        default=12,
        ge=1,
        le=65,
        description="Number of top global SHAP features to return.",
    )


class BatchPredictionResponse(BaseModel):
    """Aggregated dataset analysis response for Donut, Pie, and Global SHAP views."""

    total_rows: int
    benign_count: int
    attack_count: int
    multiclass_distribution: Dict[str, int]
    global_shap_all: List[GlobalShapFeature]
    global_shap_attack_only: List[GlobalShapFeature]
    row_results: List[BatchRowSummary]
    latency_ms: float


class HealthResponse(BaseModel):
    """Health probe payload."""

    status: Literal["healthy"] = "healthy"


class ModelInfoResponse(BaseModel):
    """Model registry metadata payload."""

    binary_model: Dict[str, Any]
    multiclass_model: Dict[str, Any]
    feature_columns: List[str]
    class_names: List[str]
`,
  },
  {
    path: 'src/api/routes/predict.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'Two-stage /predict (single row + local SHAP) and /predict_batch (dataset analytics + global SHAP) endpoints.',
    content: `"""Inference routes implementing ThreatTrace single-row and batch two-stage cascades."""

from __future__ import annotations

import math
import time
from collections import Counter
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
import xgboost as xgb
from fastapi import APIRouter, HTTPException

from src.api.schemas.prediction import (
    BatchFlowRequest,
    BatchPredictionResponse,
    BatchRowSummary,
    ClassProbability,
    GlobalShapFeature,
    NetworkFlowRequest,
    PredictionResponse,
    ShapFeatureContribution,
)
from src.api.utils.model_loader import model_registry

router = APIRouter()


def _sanitize_feature_value(raw_value: float) -> float:
    """Replace NaN or infinite values with 0.0 for safe XGBoost inference."""
    try:
        numeric = float(raw_value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(numeric) or math.isinf(numeric):
        return 0.0
    return numeric


def _build_aligned_dataframe(
    incoming_features: Dict[str, float],
    expected_columns: List[str],
) -> pd.DataFrame:
    """Align incoming feature dict strictly to the trained model column order."""
    normalized_lookup = {
        key.strip().lower(): _sanitize_feature_value(val)
        for key, val in incoming_features.items()
    }
    ordered_row = {}
    for col in expected_columns:
        if col in incoming_features:
            ordered_row[col] = _sanitize_feature_value(incoming_features[col])
        else:
            ordered_row[col] = normalized_lookup.get(col.strip().lower(), 0.0)
    return pd.DataFrame([ordered_row], columns=expected_columns, dtype=np.float32)


def _extract_shap_contributions(
    explainer,
    feature_df: pd.DataFrame,
    top_k: int,
    target_class_idx: int | None = None,
) -> Tuple[float, List[ShapFeatureContribution]]:
    """Compute SHAP attributions via TreeExplainer and return top-k drivers."""
    shap_values = explainer.shap_values(feature_df)
    expected_value = explainer.expected_value

    if isinstance(shap_values, list):
        # Older SHAP multiclass list-of-arrays return shape
        idx = target_class_idx if target_class_idx is not None else 0
        row_shap = np.asarray(shap_values[idx])[0]
        base_val = float(np.asarray(expected_value)[idx])
    else:
        shap_array = np.asarray(shap_values)
        if shap_array.ndim == 3 and target_class_idx is not None:
            # Shape: (n_samples, n_features, n_classes)
            row_shap = shap_array[0, :, target_class_idx]
            exp_arr = np.asarray(expected_value).reshape(-1)
            base_val = float(exp_arr[target_class_idx] if len(exp_arr) > target_class_idx else exp_arr[0])
        elif shap_array.ndim == 2:
            row_shap = shap_array[0]
            base_val = float(np.asarray(expected_value).reshape(-1)[0])
        else:
            row_shap = shap_array.reshape(-1)
            base_val = float(np.asarray(expected_value).reshape(-1)[0])

    feature_names = list(feature_df.columns)
    feature_vals = feature_df.iloc[0].to_numpy(dtype=float)

    ranked_indices = np.argsort(np.abs(row_shap))[::-1][:top_k]
    contributions: List[ShapFeatureContribution] = []
    for idx in ranked_indices:
        sv = float(row_shap[idx])
        contributions.append(
            ShapFeatureContribution(
                feature=feature_names[idx],
                value=round(float(feature_vals[idx]), 6),
                shap_value=round(sv, 6),
                direction="attack" if sv >= 0 else "benign",
            )
        )

    return round(base_val, 6), contributions


@router.post("/predict", response_model=PredictionResponse)
async def predict_network_flow(payload: NetworkFlowRequest) -> PredictionResponse:
    """Execute two-stage XGBoost intrusion classification and SHAP attribution.

    Stage 1: Binary classifier (BENIGN vs ATTACK).
    Stage 2: If ATTACK, invoke 15-class classifier for exact threat category.
             If BENIGN, skip Stage 2 to minimize latency.
    Stage 3: Calculate TreeSHAP values for the active decision.
    """
    start_time = time.perf_counter()

    try:
        model_registry.ensure_loaded()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    feature_df = _build_aligned_dataframe(
        incoming_features=payload.features,
        expected_columns=model_registry.feature_columns,
    )
    dmatrix = xgb.DMatrix(feature_df, feature_names=model_registry.feature_columns)

    # --- Stage 1: Binary Classification ---
    binary_raw = model_registry.binary_model.predict(dmatrix)
    attack_prob = float(np.asarray(binary_raw).reshape(-1)[0])
    attack_prob = max(0.0, min(1.0, attack_prob))
    benign_prob = 1.0 - attack_prob
    is_attack = attack_prob > model_registry.binary_threshold

    threat_category = None
    threat_confidence = None
    top_class_probs: List[ClassProbability] = []

    if is_attack:
        # --- Stage 2: Conditional 15-Class Classification ---
        multi_raw = np.asarray(model_registry.multiclass_model.predict(dmatrix))
        probs = multi_raw[0] if multi_raw.ndim == 2 else multi_raw.reshape(-1)

        # Handle models saved with multi:softmax (class index) vs multi:softprob (vector)
        if probs.size == 1:
            pred_idx = int(probs[0])
            threat_category = (
                model_registry.class_names[pred_idx]
                if pred_idx < len(model_registry.class_names)
                else f"Class-{pred_idx}"
            )
            threat_confidence = 1.0
            top_class_probs = [ClassProbability(label=threat_category, probability=1.0)]
        else:
            pred_idx = int(np.argmax(probs))
            threat_category = (
                model_registry.class_names[pred_idx]
                if pred_idx < len(model_registry.class_names)
                else f"Class-{pred_idx}"
            )
            threat_confidence = float(probs[pred_idx])
            top_indices = np.argsort(probs)[::-1][:5]
            top_class_probs = [
                ClassProbability(
                    label=(
                        model_registry.class_names[int(i)]
                        if int(i) < len(model_registry.class_names)
                        else f"Class-{int(i)}"
                    ),
                    probability=round(float(probs[int(i)]), 6),
                )
                for i in top_indices
            ]

        # Stage 3: SHAP attribution for the predicted attack class
        shap_base, shap_contributions = _extract_shap_contributions(
            explainer=model_registry.multiclass_explainer,
            feature_df=feature_df,
            top_k=payload.top_k_shap,
            target_class_idx=pred_idx,
        )
    else:
        # BENIGN short-circuit: skip multiclass model, explain binary decision
        shap_base, shap_contributions = _extract_shap_contributions(
            explainer=model_registry.binary_explainer,
            feature_df=feature_df,
            top_k=payload.top_k_shap,
            target_class_idx=None,
        )

    shap_impacts = {
        item.feature: item.shap_value for item in shap_contributions[:10]
    }
    elapsed_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

    return PredictionResponse(
        binary_prediction="ATTACK" if is_attack else "BENIGN",
        attack_probability=round(attack_prob, 6),
        benign_probability=round(benign_prob, 6),
        multiclass_executed=is_attack,
        threat_category=threat_category,
        threat_confidence=round(threat_confidence, 6) if threat_confidence is not None else None,
        top_class_probabilities=top_class_probs,
        shap_base_value=shap_base,
        shap_impacts=shap_impacts,
        shap_contributions=shap_contributions,
        latency_ms=elapsed_ms,
    )


def _compute_global_mean_abs_shap(
    shap_matrix: np.ndarray,
    feature_names: List[str],
    top_k: int,
) -> List[GlobalShapFeature]:
    """Aggregate mean(|SHAP|) across rows and return top_k features."""
    if shap_matrix.size == 0:
        return []
    mean_abs = np.mean(np.abs(shap_matrix), axis=0)
    ranked = np.argsort(mean_abs)[::-1][:top_k]
    return [
        GlobalShapFeature(
            feature=feature_names[int(idx)],
            mean_abs_shap=round(float(mean_abs[int(idx)]), 6),
        )
        for idx in ranked
    ]


@router.post("/predict_batch", response_model=BatchPredictionResponse)
async def predict_network_batch(payload: BatchFlowRequest) -> BatchPredictionResponse:
    """Analyze an entire uploaded CSV dataset in one vectorized batch request.

    Returns BENIGN/ATTACK counts, multiclass attack category distributions,
    per-row verdicts, and global mean(|SHAP|) feature importance for both
    the entire dataset and the Attack-only subset.
    """
    start_time = time.perf_counter()

    try:
        model_registry.ensure_loaded()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    expected_cols = model_registry.feature_columns
    aligned_rows: List[Dict[str, float]] = []
    for raw_row in payload.rows:
        norm = {k.strip().lower(): _sanitize_feature_value(v) for k, v in raw_row.items()}
        aligned_rows.append(
            {
                col: (
                    _sanitize_feature_value(raw_row[col])
                    if col in raw_row
                    else norm.get(col.strip().lower(), 0.0)
                )
                for col in expected_cols
            }
        )

    batch_df = pd.DataFrame(aligned_rows, columns=expected_cols, dtype=np.float32)
    dmatrix_all = xgb.DMatrix(batch_df, feature_names=expected_cols)

    # Stage 1: Vectorized Binary Inference across entire batch
    binary_probs = np.clip(
        np.asarray(model_registry.binary_model.predict(dmatrix_all)).reshape(-1),
        0.0,
        1.0,
    )
    attack_mask = binary_probs > model_registry.binary_threshold
    attack_indices = np.where(attack_mask)[0]

    # Stage 2: Conditional Vectorized Multiclass Inference on ATTACK rows only
    multiclass_counter: Counter[str] = Counter()
    attack_category_map: Dict[int, Tuple[str, float]] = {}

    if len(attack_indices) > 0:
        attack_df = batch_df.iloc[attack_indices]
        dmatrix_attack = xgb.DMatrix(attack_df, feature_names=expected_cols)
        multi_raw = np.asarray(model_registry.multiclass_model.predict(dmatrix_attack))

        for local_pos, row_idx in enumerate(attack_indices):
            if multi_raw.ndim == 2:
                probs = multi_raw[local_pos]
                pred_idx = int(np.argmax(probs))
                conf = float(probs[pred_idx])
            else:
                pred_idx = int(multi_raw[local_pos])
                conf = 1.0

            label = (
                model_registry.class_names[pred_idx]
                if pred_idx < len(model_registry.class_names)
                else f"Class-{pred_idx}"
            )
            multiclass_counter[label] += 1
            attack_category_map[int(row_idx)] = (label, conf)

    # Stage 3: Global TreeSHAP matrix across batch (binary explainer for consistent global attribution)
    raw_shap = model_registry.binary_explainer.shap_values(batch_df)
    shap_matrix = np.asarray(raw_shap[0] if isinstance(raw_shap, list) else raw_shap)
    if shap_matrix.ndim == 1:
        shap_matrix = shap_matrix.reshape(1, -1)

    global_shap_all = _compute_global_mean_abs_shap(shap_matrix, expected_cols, payload.top_k_shap)
    global_shap_attack_only = (
        _compute_global_mean_abs_shap(shap_matrix[attack_indices], expected_cols, payload.top_k_shap)
        if len(attack_indices) > 0
        else []
    )

    row_results: List[BatchRowSummary] = []
    for idx, prob in enumerate(binary_probs):
        is_atk = bool(attack_mask[idx])
        cat, conf = attack_category_map.get(idx, (None, None))
        row_results.append(
            BatchRowSummary(
                row_index=idx,
                binary_prediction="ATTACK" if is_atk else "BENIGN",
                attack_probability=round(float(prob), 6),
                threat_category=cat,
                threat_confidence=round(float(conf), 6) if conf is not None else None,
            )
        )

    elapsed_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
    return BatchPredictionResponse(
        total_rows=len(batch_df),
        benign_count=int(len(batch_df) - len(attack_indices)),
        attack_count=int(len(attack_indices)),
        multiclass_distribution=dict(multiclass_counter.most_common()),
        global_shap_all=global_shap_all,
        global_shap_attack_only=global_shap_attack_only,
        row_results=row_results,
        latency_ms=elapsed_ms,
    )
`,
  },
  {
    path: 'src/__init__.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'Root Python package initializer.',
    content: `"""ThreatTrace source package."""\n`,
  },
  {
    path: 'src/api/__init__.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'FastAPI package initializer.',
    content: `"""ThreatTrace FastAPI backend package."""\n`,
  },
  {
    path: 'src/api/routes/__init__.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'FastAPI routes package initializer.',
    content: `"""FastAPI route definitions."""\n`,
  },
  {
    path: 'src/api/schemas/__init__.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'FastAPI Pydantic schemas package initializer.',
    content: `"""Pydantic schema contracts."""\n`,
  },
  {
    path: 'src/api/utils/__init__.py',
    group: 'Backend (FastAPI)',
    language: 'python',
    summary: 'FastAPI utilities package initializer.',
    content: `"""Model loading and inference helpers."""\n`,
  },
];
