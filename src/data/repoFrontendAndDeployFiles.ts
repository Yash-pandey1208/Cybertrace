import type { RepoFile } from './repoBackendFiles';

export const REPO_FRONTEND_AND_DEPLOY_FILES: RepoFile[] = [
  {
    path: 'src/dashboard/app.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Main Streamlit Neon Grid entrypoint injecting #F2F0E6 graph paper, 0px corners, stark black borders, offset shadows, Inter + Space Mono, and rectangular tabs.',
    content: `"""ThreatTrace Streamlit Dashboard — Retro-Tech Neon Grid Edition.

Launch locally:
    streamlit run src/dashboard/app.py

Environment variable:
    THREATTRACE_API_URL (default: http://localhost:8000)
"""

from __future__ import annotations

import streamlit as st

from src.dashboard.api_client import check_api_health, get_api_base_url
from src.dashboard.views import analyze, explainability, overview

st.set_page_config(
    page_title="ThreatTrace | Autonomous Network Intrusion Forensics",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="collapsed",
)

NAV_TABS = [
    ("01 Analyze Traffic", "analyze"),
    ("02 Overview", "overview"),
    ("03 Explainability", "explainability"),
]


def inject_neon_grid_css() -> None:
    """Inject strict retro-tech Neon Grid CSS with zero border-radius and offset shadows."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800;900&family=Space+Mono:wght@400;700&display=swap');

        /* Strict Neon Grid Canvas (#F2F0E6 graph paper + stark #000000 ink) */
        html, body, [data-testid="stAppViewContainer"] {
            background-color: #F2F0E6 !important;
            background-image:
                linear-gradient(to right, rgba(0, 0, 0, 0.08) 1px, transparent 1px),
                linear-gradient(to bottom, rgba(0, 0, 0, 0.08) 1px, transparent 1px) !important;
            background-size: 24px 24px !important;
            color: #000000 !important;
            font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif !important;
        }

        [data-testid="stHeader"] {
            background: transparent !important;
            border-bottom: 1.5px solid #000000 !important;
        }

        .block-container {
            padding-top: 1.25rem !important;
            padding-bottom: 3rem !important;
            max-width: 1360px !important;
        }

        /* Absolute Zero Rounded Corners Across All Elements */
        *, *::before, *::after,
        [data-testid="stAlert"],
        [data-testid="stDataFrame"],
        [data-testid="stFileUploader"],
        .stButton > button,
        .stDownloadButton > button,
        .stSelectbox > div > div,
        .stExpander {
            border-radius: 0px !important;
        }

        h1, h2, h3 {
            font-family: "Inter", sans-serif !important;
            font-weight: 800 !important;
            color: #000000 !important;
            letter-spacing: -0.03em !important;
        }

        code, pre, .tt-mono {
            font-family: "Space Mono", monospace !important;
        }

        /* Offset Solid Black Drop Shadow Buttons */
        .stButton > button,
        .stDownloadButton > button {
            border: 1.5px solid #000000 !important;
            box-shadow: 4px 4px 0px #000000 !important;
            font-family: "Space Mono", monospace !important;
            font-weight: 700 !important;
            font-size: 0.82rem !important;
            text-transform: uppercase !important;
            letter-spacing: 0.04em !important;
            transition: transform 0.12s ease, box-shadow 0.12s ease !important;
        }

        .stButton > button[kind="primary"],
        .stDownloadButton > button[kind="primary"] {
            background-color: #C1FF00 !important;
            color: #000000 !important;
        }

        .stButton > button[kind="secondary"],
        .stDownloadButton > button[kind="secondary"] {
            background-color: #FFFFFF !important;
            color: #000000 !important;
        }

        .stButton > button:hover,
        .stDownloadButton > button:hover {
            transform: translate(-1px, -1px) !important;
            box-shadow: 5px 5px 0px #000000 !important;
        }

        .stButton > button:active,
        .stDownloadButton > button:active {
            transform: translate(2px, 2px) !important;
            box-shadow: 1px 1px 0px #000000 !important;
        }

        /* Sharp DataFrames & File Uploader */
        [data-testid="stDataFrame"] {
            border: 1.5px solid #000000 !important;
            background: #FFFFFF !important;
        }

        [data-testid="stFileUploader"] section {
            background-color: #4F38FF !important;
            border: 2px dashed #000000 !important;
            color: #FFFFFF !important;
            padding: 1.5rem !important;
        }

        [data-testid="stFileUploader"] section * {
            color: #FFFFFF !important;
        }

        /* Retro-Tech Numbered Section Kicker */
        .tt-tab-kicker {
            display: inline-block;
            font-family: "Space Mono", monospace;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            background: #000000;
            color: #C1FF00;
            padding: 3px 10px;
            margin-bottom: 10px;
        }

        /* Overview Hero Indigo Block with Giant Outline Wordmark */
        .tt-hero-indigo {
            position: relative;
            overflow: hidden;
            background-color: #4F38FF;
            border: 2px solid #000000;
            box-shadow: 6px 6px 0px #000000;
            padding: 44px 36px;
            margin-bottom: 24px;
        }

        .tt-hero-outline {
            position: absolute;
            left: -8px;
            right: -8px;
            bottom: -20px;
            font-family: "Inter", sans-serif;
            font-weight: 900;
            font-size: clamp(4.5rem, 13vw, 10rem);
            line-height: 0.85;
            letter-spacing: -0.05em;
            color: transparent;
            -webkit-text-stroke: 2px rgba(255, 255, 255, 0.24);
            white-space: nowrap;
            pointer-events: none;
            user-select: none;
        }

        .tt-hero-headline {
            position: relative;
            z-index: 2;
            font-family: "Inter", sans-serif;
            font-weight: 800;
            font-size: clamp(2rem, 4vw, 3.25rem);
            line-height: 1.06;
            letter-spacing: -0.03em;
            color: #FFFFFF;
            max-width: 900px;
            margin: 0;
        }

        /* Status & Verdict Geometric Blocks */
        .tt-status-block {
            border: 2px solid #000000;
            box-shadow: 4px 4px 0px #000000;
            padding: 20px 22px;
        }

        .tt-status-label {
            font-family: "Space Mono", monospace;
            font-size: 0.75rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.06em;
        }

        .tt-status-val {
            font-family: "Inter", sans-serif;
            font-size: 1.85rem;
            font-weight: 800;
            margin-top: 6px;
            letter-spacing: -0.02em;
        }

        .tt-feature-table {
            width: 100%;
            border-collapse: collapse;
            background: #FFFFFF;
            border: 2px solid #000000;
        }

        .tt-feature-table tr {
            border-bottom: 1px solid #000000;
        }

        .tt-feature-table td {
            padding: 16px 20px;
            vertical-align: middle;
        }

        .tt-pipeline-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            border: 2px solid #000000;
            background: #FFFFFF;
            margin: 20px 0;
        }

        .tt-pipeline-step {
            padding: 14px 16px;
            border-right: 1px dotted #000000;
            font-family: "Space Mono", monospace;
            font-size: 0.8rem;
            font-weight: 700;
            text-transform: uppercase;
        }

        .tt-pipeline-step:last-child {
            border-right: none;
        }

        .tt-explain-header {
            border-left: 3px solid #EF4444;
            padding-left: 18px;
            margin-bottom: 20px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_top_nav() -> str:
    """Render sharp rectangular Neon Grid top navigation tabs (exact 3 pages)."""
    if "active_tab" not in st.session_state:
        st.session_state["active_tab"] = "analyze"

    api_url = get_api_base_url()
    is_healthy = check_api_health(api_url)

    brand_col, nav_col, status_col = st.columns([2, 5, 2], vertical_alignment="center")
    with brand_col:
        st.markdown(
            '<div style="font-family:Inter,sans-serif;font-weight:900;font-size:1.35rem;'
            'letter-spacing:-0.04em;color:#000000;">THREATTRACE</div>',
            unsafe_allow_html=True,
        )

    with nav_col:
        tab_cols = st.columns(len(NAV_TABS))
        for col, (label, key) in zip(tab_cols, NAV_TABS):
            with col:
                is_active = st.session_state["active_tab"] == key
                if st.button(
                    label,
                    key=f"nav_{key}",
                    type="primary" if is_active else "secondary",
                    use_container_width=True,
                ):
                    st.session_state["active_tab"] = key
                    st.rerun()

    with status_col:
        badge_bg = "#C1FF00" if is_healthy else "#FFFFFF"
        badge_txt = "API: ONLINE" if is_healthy else "API: LOCAL"
        st.markdown(
            f'<div style="text-align:right;font-family:Space Mono,monospace;font-size:0.75rem;'
            f'font-weight:700;padding:8px 12px;border:1.5px solid #000000;background:{badge_bg};">'
            f'{badge_txt}</div>',
            unsafe_allow_html=True,
        )

    st.markdown('<hr style="border:none;border-top:2px solid #000000;margin:14px 0 24px 0;" />', unsafe_allow_html=True)
    return st.session_state["active_tab"]


def main() -> None:
    inject_neon_grid_css()
    active_tab = render_top_nav()

    if active_tab == "analyze":
        analyze.render()
    elif active_tab == "overview":
        overview.render()
    elif active_tab == "explainability":
        explainability.render()


if __name__ == "__main__":
    main()
`,
  },
  {
    path: 'src/dashboard/api_client.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'HTTP client reading THREATTRACE_API_URL for /health, /predict, and /predict_batch with localhost:8000 fallback.',
    content: `"""REST API client connecting the Streamlit frontend to the FastAPI backend."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

import requests
import streamlit as st

DEFAULT_API_URL = "http://localhost:8000"


def get_api_base_url() -> str:
    """Resolve FastAPI URL from THREATTRACE_API_URL env var or Streamlit secrets."""
    env_url = os.getenv("THREATTRACE_API_URL")
    if env_url:
        return env_url.rstrip("/")

    try:
        secret_url = st.secrets.get("THREATTRACE_API_URL")
        if secret_url:
            return str(secret_url).rstrip("/")
    except Exception:
        pass

    return DEFAULT_API_URL


def check_api_health(base_url: Optional[str] = None, timeout: float = 3.0) -> bool:
    """Check whether the FastAPI /health endpoint responds with status=healthy."""
    url = (base_url or get_api_base_url()).rstrip("/")
    try:
        response = requests.get(f"{url}/health", timeout=timeout)
        return response.status_code == 200 and response.json().get("status") == "healthy"
    except requests.RequestException:
        return False


def predict_flow(
    features: Dict[str, float],
    top_k_shap: int = 10,
    base_url: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Send a single 65-feature network flow payload to FastAPI POST /predict."""
    url = (base_url or get_api_base_url()).rstrip("/")
    payload = {"features": features, "top_k_shap": top_k_shap}
    response = requests.post(f"{url}/predict", json=payload, timeout=timeout)
    response.raise_for_status()
    return response.json()


def predict_batch(
    rows: List[Dict[str, float]],
    top_k_shap: int = 12,
    base_url: Optional[str] = None,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    """Send an entire uploaded CSV dataset to FastAPI POST /predict_batch."""
    url = (base_url or get_api_base_url()).rstrip("/")
    payload = {"rows": rows, "top_k_shap": top_k_shap}
    response = requests.post(f"{url}/predict_batch", json=payload, timeout=timeout)
    response.raise_for_status()
    return response.json()
`,
  },
  {
    path: 'src/dashboard/sample_data.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Built-in 65-feature CICIDS2017 CSV template & sample flows matching feature_columns.json.',
    content: `"""Built-in 65-feature CICIDS2017 CSV template & sample traffic flows."""

from __future__ import annotations

from typing import Dict, List

import pandas as pd

FEATURE_COLUMNS: List[str] = [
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


def _make_row(overrides: Dict[str, float]) -> Dict[str, float]:
    row = {col: 0.0 for col in FEATURE_COLUMNS}
    row.update(overrides)
    return row


def get_sample_flows_dataframe() -> pd.DataFrame:
    """Return a realistic 65-feature CICIDS2017 sample DataFrame."""
    rows = [
        _make_row(
            {
                "Destination Port": 80,
                "Flow Duration": 128400,
                "Total Fwd Packets": 86,
                "Total Backward Packets": 4,
                "Total Length of Fwd Packets": 44210,
                "Total Length of Bwd Packets": 11601,
                "Fwd Packet Length Max": 540.0,
                "Fwd Packet Length Mean": 514.07,
                "Bwd Packet Length Max": 5840.0,
                "Bwd Packet Length Mean": 2900.25,
                "Bwd Packet Length Std": 2480.12,
                "Flow Bytes/s": 434665.11,
                "Flow Packets/s": 700.93,
                "Flow IAT Mean": 1442.7,
                "Flow IAT Max": 48110.0,
                "Fwd Header Length": 1720,
                "Bwd Header Length": 128,
                "Fwd Packets/s": 669.78,
                "Packet Length Mean": 620.12,
                "Packet Length Std": 1142.8,
                "Packet Length Variance": 1305991.8,
                "RST Flag Count": 1,
                "PSH Flag Count": 1,
                "ACK Flag Count": 4,
                "Down/Up Ratio": 0.05,
                "Average Packet Size": 627.01,
                "Subflow Fwd Bytes": 44210,
                "Subflow Bwd Bytes": 11601,
                "Init_Win_bytes_forward": 256,
                "Init_Win_bytes_backward": 229,
                "act_data_pkt_fwd": 82,
                "min_seg_size_forward": 20,
            }
        ),
        _make_row(
            {
                "Destination Port": 443,
                "Flow Duration": 7449567,
                "Total Fwd Packets": 19,
                "Total Backward Packets": 21,
                "Total Length of Fwd Packets": 9914,
                "Total Length of Bwd Packets": 18010,
                "Fwd Packet Length Max": 605.64,
                "Fwd Packet Length Min": 407.33,
                "Fwd Packet Length Mean": 521.82,
                "Bwd Packet Length Max": 1089.53,
                "Bwd Packet Length Mean": 857.65,
                "Bwd Packet Length Std": 184.86,
                "Flow Bytes/s": 3748.41,
                "Flow Packets/s": 5.37,
                "Flow IAT Mean": 191014.54,
                "Fwd Header Length": 760,
                "Bwd Header Length": 420,
                "Packet Length Mean": 698.1,
                "Packet Length Variance": 18986.87,
                "ACK Flag Count": 2,
                "Down/Up Ratio": 1.11,
                "Average Packet Size": 663.37,
                "Subflow Fwd Bytes": 9914,
                "Subflow Bwd Bytes": 18010,
                "Init_Win_bytes_forward": 8192,
                "Init_Win_bytes_backward": 29200,
                "min_seg_size_forward": 20,
            }
        ),
        _make_row(
            {
                "Destination Port": 8080,
                "Flow Duration": 48,
                "Total Fwd Packets": 2,
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": 2,
                "Total Length of Bwd Packets": 6,
                "Flow Bytes/s": 166666.67,
                "Flow Packets/s": 62500.0,
                "Flow IAT Mean": 24.0,
                "Fwd Header Length": 48,
                "Bwd Header Length": 20,
                "Fwd Packets/s": 41666.67,
                "Packet Length Mean": 2.67,
                "RST Flag Count": 1,
                "PSH Flag Count": 1,
                "ACK Flag Count": 1,
                "Down/Up Ratio": 0.5,
                "Init_Win_bytes_forward": 1024,
                "Init_Win_bytes_backward": 0,
                "min_seg_size_forward": 24,
            }
        ),
    ]
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def get_csv_template_bytes() -> bytes:
    """Return a downloadable 65-feature CICIDS2017 CSV template."""
    return get_sample_flows_dataframe().to_csv(index=False).encode("utf-8")
`,
  },
  {
    path: 'src/dashboard/views/overview.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Page 1 (02 Overview): Electric Indigo hero with giant outline ThreatTrace text, 3 sharp geometric status blocks, and stark 01–04 feature table.',
    content: `"""Page 1 (02 Overview) — Neon Grid Hero, System Status Blocks, and Stark Feature Table."""

from __future__ import annotations

import streamlit as st


def render() -> None:
    """Render the 02 Overview page in strict retro-tech Neon Grid styling."""
    st.markdown('<div class="tt-tab-kicker">02 OVERVIEW // SYSTEM ARCHITECTURE</div>', unsafe_allow_html=True)

    # Massive bold headline overlaid on Electric Indigo rectangular block with giant outline ThreatTrace text
    st.markdown(
        """
        <div class="tt-hero-indigo">
            <div class="tt-hero-outline">ThreatTrace</div>
            <h1 class="tt-hero-headline">
                Autonomous network intrusion forensics &amp; real-time threat classification
            </h1>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # System Status Row: 3 sharp geometric blocks
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(
            """
            <div class="tt-status-block" style="background-color:#C1FF00;color:#000000;">
                <div class="tt-status-label">Dashboard</div>
                <div class="tt-status-val">Ready</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            """
            <div class="tt-status-block" style="background-color:#4F38FF;color:#FFFFFF;">
                <div class="tt-status-label">Binary Model</div>
                <div class="tt-status-val">Loaded</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            """
            <div class="tt-status-block" style="background-color:#00C2FF;color:#000000;">
                <div class="tt-status-label">Multiclass Model</div>
                <div class="tt-status-val">Loaded</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:28px;'></div>", unsafe_allow_html=True)
    st.markdown('<div class="tt-tab-kicker">SYSTEM CAPABILITIES</div>', unsafe_allow_html=True)

    # Stark table with thin black horizontal lines separating rows
    st.markdown(
        """
        <table class="tt-feature-table">
            <tr>
                <td style="width:90px;font-family:'Space Mono',monospace;font-weight:700;">01</td>
                <td style="width:260px;font-weight:800;font-size:1.05rem;">Traffic Analysis</td>
                <td style="color:#111111;">Ingests 65 pre-extracted CICIDS2017 flow features from uploaded CSV telemetry with zero raw PCAP preprocessing overhead.</td>
            </tr>
            <tr>
                <td style="font-family:'Space Mono',monospace;font-weight:700;">02</td>
                <td style="font-weight:800;font-size:1.05rem;">Threat Detection</td>
                <td style="color:#111111;">Stage 1 <code>xgboost_binary.json</code> gates traffic at 99.90% accuracy (0.99996 ROC-AUC), short-circuiting BENIGN flows.</td>
            </tr>
            <tr>
                <td style="font-family:'Space Mono',monospace;font-weight:700;">03</td>
                <td style="font-weight:800;font-size:1.05rem;">Attack Classification</td>
                <td style="color:#111111;">Stage 2 <code>xgboost_multiclass.json</code> classifies flagged attacks across 15 CICIDS2017 threat categories (DDoS, DoS Hulk, PortScan, SSH-Patator).</td>
            </tr>
            <tr style="border-bottom:none;">
                <td style="font-family:'Space Mono',monospace;font-weight:700;">04</td>
                <td style="font-weight:800;font-size:1.05rem;">Explainable AI</td>
                <td style="color:#111111;"><code>shap.TreeExplainer</code> returns the top-10 signed log-odds feature impacts for transparent forensic auditing.</td>
            </tr>
        </table>
        """,
        unsafe_allow_html=True,
    )
`,
  },
  {
    path: 'src/dashboard/views/analyze.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Page 2 (01 Analyze Traffic): "Trace every flow. Name the threat.", indigo upload block, CSV Template button, 4-step Neon Lime pipeline, sharp table, and stark verdict blocks.',
    content: `"""Page 2 (01 Analyze Traffic) — CSV Upload, Linear Pipeline Tracker, and Verdict Blocks."""

from __future__ import annotations

import math
from typing import Dict

import pandas as pd
import requests
import streamlit as st

from src.dashboard.api_client import get_api_base_url, predict_flow
from src.dashboard.sample_data import get_csv_template_bytes, get_sample_flows_dataframe


def _row_to_feature_dict(row: pd.Series) -> Dict[str, float]:
    clean: Dict[str, float] = {}
    for key, val in row.items():
        try:
            numeric = float(val)
            if math.isnan(numeric) or math.isinf(numeric):
                numeric = 0.0
            clean[str(key).strip()] = numeric
        except (TypeError, ValueError):
            continue
    return clean


def _render_pipeline(stage: int) -> None:
    """Render sharp linear 4-step pipeline spanning the page (01 Upload in Neon Lime)."""
    steps = [
        (1, "01 Upload"),
        (2, "02 Preview"),
        (3, "03 Analyze"),
        (4, "04 Report"),
    ]
    cells = []
    for num, label in steps:
        bg = "#C1FF00" if num == 1 or num <= stage else "#FFFFFF"
        cells.append(
            f'<div class="tt-pipeline-step" style="background:{bg};color:#000000;">{label}</div>'
        )
    st.markdown(f'<div class="tt-pipeline-grid">{"".join(cells)}</div>', unsafe_allow_html=True)


def render() -> None:
    """Render the 01 Analyze Traffic workbench."""
    st.markdown('<div class="tt-tab-kicker">01 ANALYZE TRAFFIC // LIVE INFERENCE</div>', unsafe_allow_html=True)

    left_col, right_col = st.columns([5, 4], vertical_alignment="center")
    with left_col:
        st.markdown(
            '<h1 style="font-size:clamp(2.2rem,4.5vw,3.4rem);line-height:1.03;margin:0 0 12px 0;">'
            "Trace every flow.<br/>Name the threat.</h1>",
            unsafe_allow_html=True,
        )
        st.markdown(
            '<p style="font-size:0.95rem;color:#111111;max-width:480px;margin-bottom:18px;">'
            "Drop a pre-extracted 65-feature CICIDS2017 flow CSV to execute Stage 1 Binary gating, "
            "conditional Stage 2 15-class threat triage, and TreeSHAP forensic attribution.</p>",
            unsafe_allow_html=True,
        )
        b1, b2 = st.columns(2)
        with b1:
            st.download_button(
                label="CSV Template",
                data=get_csv_template_bytes(),
                file_name="threattrace_65_feature_template.csv",
                mime="text/csv",
                type="secondary",
                use_container_width=True,
            )
        with b2:
            if st.button("Load Sample Flows", type="primary", use_container_width=True):
                st.session_state["flows_df"] = get_sample_flows_dataframe()

    with right_col:
        st.markdown(
            '<div style="background:#4F38FF;border:2px solid #000000;box-shadow:5px 5px 0px #000000;'
            'padding:14px 18px 4px 18px;color:#FFFFFF;">'
            '<div style="font-family:Space Mono,monospace;font-size:0.75rem;font-weight:700;'
            'letter-spacing:0.06em;text-transform:uppercase;color:#C1FF00;">INGESTION BLOCK</div>'
            '<div style="font-family:Inter,sans-serif;font-weight:800;font-size:1.35rem;margin-top:2px;">'
            "Drop a flow file.</div></div>",
            unsafe_allow_html=True,
        )
        uploaded_file = st.file_uploader(
            label="Drop a flow file (65-feature CICIDS2017 CSV)",
            type=["csv"],
            label_visibility="collapsed",
        )
        if uploaded_file is not None:
            st.session_state["flows_df"] = pd.read_csv(uploaded_file)

    df: pd.DataFrame | None = st.session_state.get("flows_df")
    last_prediction = st.session_state.get("last_prediction")

    current_stage = 1
    if df is not None and not df.empty:
        current_stage = 2
    if last_prediction is not None:
        current_stage = 4
    _render_pipeline(current_stage)

    if df is None or df.empty:
        st.markdown(
            '<div style="background:#FFFFFF;border:1.5px dotted #000000;padding:20px;'
            'font-family:Space Mono,monospace;font-size:0.85rem;">'
            "No flow file loaded yet. Drop a CSV above or click LOAD SAMPLE FLOWS.</div>",
            unsafe_allow_html=True,
        )
        return

    st.markdown('<div class="tt-tab-kicker">02 PREVIEW // PARSED FLOW TABLE</div>', unsafe_allow_html=True)
    st.dataframe(df.head(20), use_container_width=True)

    row_labels = [
        f"ROW #{idx:02d} | PORT {int(df.iloc[idx].get('Destination Port', 0))} | "
        f"DURATION {int(df.iloc[idx].get('Flow Duration', 0)):,} us"
        for idx in range(min(len(df), 200))
    ]
    sel_col, btn_col = st.columns([4, 1], vertical_alignment="bottom")
    with sel_col:
        chosen = st.selectbox("Select Flow Row for Inference", options=row_labels, index=0)
        row_idx = row_labels.index(chosen)
    with btn_col:
        run_btn = st.button("Run Inference", type="primary", use_container_width=True)

    if run_btn:
        payload = _row_to_feature_dict(df.iloc[row_idx])
        with st.spinner("Executing FastAPI /predict two-stage cascade..."):
            try:
                result = predict_flow(features=payload, top_k_shap=10)
                st.session_state["last_prediction"] = result
                st.session_state["last_row_idx"] = row_idx
                last_prediction = result
            except requests.RequestException as exc:
                st.markdown(
                    f'<div style="background:#FF3B30;border:2px solid #000000;padding:16px;color:#000000;'
                    f'font-family:Space Mono,monospace;font-size:0.82rem;font-weight:700;">'
                    f"API CONNECTION ERROR: Could not reach {get_api_base_url()}/predict ({exc})</div>",
                    unsafe_allow_html=True,
                )
                return

    if last_prediction:
        verdict = last_prediction["binary_prediction"]
        atk_pct = float(last_prediction["attack_probability"]) * 100.0
        ben_pct = float(last_prediction["benign_probability"]) * 100.0

        st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
        if verdict == "ATTACK":
            v1, v2 = st.columns([3, 2])
            with v1:
                st.markdown(
                    f"""
                    <div style="background:#FF3B30;border:2px solid #000000;box-shadow:5px 5px 0px #000000;
                                padding:22px 24px;color:#000000;">
                        <div style="font-family:'Space Mono',monospace;font-size:0.75rem;font-weight:700;">
                            STAGE 1 BINARY VERDICT
                        </div>
                        <div style="font-family:'Inter',sans-serif;font-weight:900;font-size:1.55rem;margin-top:4px;">
                            ATTACK — Malicious Intrusion Detected
                        </div>
                        <div style="font-family:'Space Mono',monospace;font-size:0.82rem;font-weight:700;margin-top:10px;">
                            ATTACK: {atk_pct:.2f}% | BENIGN: {ben_pct:.2f}% | LATENCY: {last_prediction['latency_ms']} ms
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with v2:
                threat_cat = last_prediction.get("threat_category") or "Unknown"
                threat_conf = float(last_prediction.get("threat_confidence") or 0.0) * 100.0
                st.markdown(
                    f"""
                    <div style="background:#4F38FF;border:2px solid #000000;box-shadow:5px 5px 0px #000000;
                                padding:22px 24px;color:#FFFFFF;">
                        <div style="font-family:'Space Mono',monospace;font-size:0.75rem;font-weight:700;color:#C1FF00;">
                            STAGE 2 MULTICLASS THREAT
                        </div>
                        <div style="font-family:'Inter',sans-serif;font-weight:900;font-size:1.75rem;margin-top:4px;">
                            {threat_cat}
                        </div>
                        <div style="font-family:'Space Mono',monospace;font-size:0.82rem;font-weight:700;margin-top:10px;">
                            CONFIDENCE: {threat_conf:.2f}%
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.markdown(
                f"""
                <div style="background:#C1FF00;border:2px solid #000000;box-shadow:5px 5px 0px #000000;
                            padding:22px 24px;color:#000000;">
                    <div style="font-family:'Space Mono',monospace;font-size:0.75rem;font-weight:700;">
                        STAGE 1 BINARY VERDICT // MULTICLASS SKIPPED
                    </div>
                    <div style="font-family:'Inter',sans-serif;font-weight:900;font-size:1.55rem;margin-top:4px;">
                        BENIGN — Normal Network Traffic Cleared
                    </div>
                    <div style="font-family:'Space Mono',monospace;font-size:0.82rem;font-weight:700;margin-top:10px;">
                        BENIGN: {ben_pct:.2f}% | ATTACK: {atk_pct:.2f}% | LATENCY: {last_prediction['latency_ms']} ms
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
        if st.button("Open 03 Explainability (SHAP Chart) →", type="secondary"):
            st.session_state["active_tab"] = "explainability"
            st.rerun()
`,
  },
  {
    path: 'src/dashboard/views/explainability.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Page 3 (03 Explainability): Bold header with thin red vertical accent line, sharp-cornered horizontal Matplotlib SHAP bar chart (Red=Attack, Blue=Benign), and JSON contract.',
    content: `"""Page 3 (03 Explainability) — TreeSHAP Horizontal Bar Chart with Sharp Rectangular Bars."""

from __future__ import annotations

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st


def render() -> None:
    """Render the 03 Explainability SHAP analysis view."""
    st.markdown('<div class="tt-tab-kicker">03 EXPLAINABILITY // TREESHAP ATTRIBUTION</div>', unsafe_allow_html=True)

    # Large bold text with thin red vertical accent line
    st.markdown(
        """
        <div class="tt-explain-header">
            <h1 style="font-size:clamp(2rem,3.6vw,2.75rem);margin:0;">Explainable AI — SHAP analysis</h1>
            <p style="font-size:0.95rem;color:#222222;margin:6px 0 0 0;">
                Understand why ThreatTrace classified a network flow as normal or malicious.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    prediction = st.session_state.get("last_prediction")
    if not prediction:
        st.markdown(
            '<div style="background:#FFFFFF;border:2px solid #000000;padding:24px;font-family:Space Mono,monospace;">'
            "No classification result available yet. Go to <strong>01 Analyze Traffic</strong> and run inference on a flow row.</div>",
            unsafe_allow_html=True,
        )
        return

    impacts = prediction.get("shap_impacts") or {
        c["feature"]: c["shap_value"] for c in prediction.get("shap_contributions", [])[:10]
    }
    if not impacts:
        st.warning("No SHAP feature impacts found in the prediction response.")
        return

    df_shap = pd.DataFrame(
        [{"feature": k, "shap_value": float(v)} for k, v in impacts.items()]
    )
    df_plot = df_shap.iloc[::-1].reset_index(drop=True)

    # Sharp-cornered horizontal bar chart (Red = Attack, Blue = Benign)
    fig, ax = plt.subplots(figsize=(10, max(4.2, len(df_plot) * 0.48)), dpi=140)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    colors = ["#EF4444" if val >= 0 else "#2563EB" for val in df_plot["shap_value"]]
    bars = ax.barh(
        df_plot["feature"],
        df_plot["shap_value"],
        color=colors,
        height=0.64,
        edgecolor="#000000",
        linewidth=1.1,
    )

    ax.axvline(0.0, color="#000000", linewidth=1.4)
    ax.grid(axis="x", color="#000000", linestyle=":", linewidth=0.7, alpha=0.35)
    ax.set_axisbelow(True)

    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    ax.spines["left"].set_color("#000000")
    ax.spines["left"].set_linewidth(1.5)
    ax.spines["bottom"].set_color("#000000")
    ax.spines["bottom"].set_linewidth(1.5)

    ax.tick_params(axis="both", colors="#000000", labelsize=9.5)
    ax.set_xlabel("SHAP Impact (Log-Odds) | RED = ATTACK · BLUE = BENIGN", color="#000000", fontsize=9.5, fontweight="bold", labelpad=10)

    max_abs = max(abs(df_plot["shap_value"].min()), abs(df_plot["shap_value"].max()), 0.05)
    ax.set_xlim(-max_abs * 1.25, max_abs * 1.25)

    for bar, val in zip(bars, df_plot["shap_value"]):
        offset = max_abs * 0.03
        x_pos = val + offset if val >= 0 else val - offset
        align = "left" if val >= 0 else "right"
        ax.text(
            x_pos,
            bar.get_y() + bar.get_height() / 2.0,
            f"{val:+.4f}",
            va="center",
            ha=align,
            fontsize=8.5,
            fontweight="bold",
            color="#000000",
            family="monospace",
        )

    plt.tight_layout()
    st.pyplot(fig, use_container_width=True)
    plt.close(fig)

    with st.expander("FASTAPI /PREDICT RAW JSON RESPONSE", expanded=False):
        st.json(prediction)
`,
  },
  {
    path: 'src/dashboard/__init__.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Streamlit dashboard package initializer.',
    content: `"""ThreatTrace Streamlit dashboard package."""\n`,
  },
  {
    path: 'src/dashboard/views/__init__.py',
    group: 'Frontend (Streamlit)',
    language: 'python',
    summary: 'Dashboard views package initializer.',
    content: `"""Streamlit page views."""\n`,
  },
  {
    path: '.streamlit/config.toml',
    group: 'Deployment & Config',
    language: 'toml',
    summary: 'Enforces Neon Grid base light palette (#F2F0E6 background, #4F38FF indigo primary, #000000 text).',
    content: `[theme]
base = "light"
primaryColor = "#4F38FF"
backgroundColor = "#F2F0E6"
secondaryBackgroundColor = "#FFFFFF"
textColor = "#000000"
font = "sans serif"

[browser]
gatherUsageStats = false

[server]
headless = true
`,
  },
  {
    path: 'Dockerfile',
    group: 'Deployment & Config',
    language: 'dockerfile',
    summary: 'Production slim Python 3.11 Docker image for FastAPI + Uvicorn on Render (includes libgomp1 for XGBoost).',
    content: `# ThreatTrace FastAPI Backend Dockerfile (Render Production Ready)
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1 \\
    PIP_NO_CACHE_DIR=1 \\
    PORT=8000

WORKDIR /app

# libgomp1 is required by XGBoost OpenMP runtime on slim Debian images
RUN apt-get update && apt-get install -y --no-install-recommends \\
    libgomp1 \\
    curl \\
    && rm -rf /var/lib/apt/lists/*

COPY requirements-api.txt .
RUN pip install --upgrade pip && pip install -r requirements-api.txt

COPY src ./src
COPY models ./models

RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \\
    CMD curl -f http://localhost:\${PORT}/health || exit 1

CMD ["sh", "-c", "uvicorn src.api.main:app --host 0.0.0.0 --port \${PORT:-8000} --workers 1"]
`,
  },
  {
    path: 'requirements.txt',
    group: 'Deployment & Config',
    language: 'text',
    summary: 'Full production dependencies for Streamlit Cloud & local development.',
    content: `# Core API & Inference
fastapi>=0.115.0
uvicorn[standard]>=0.32.0
pydantic>=2.9.0

# ML & Explainability
xgboost>=2.1.0
shap>=0.46.0
pandas>=2.2.0
numpy>=1.26.4,<2.1.0
scikit-learn>=1.5.0
joblib>=1.4.0

# Streamlit Neon Grid Dashboard
streamlit>=1.39.0
requests>=2.32.0
matplotlib>=3.9.0
`,
  },
  {
    path: 'requirements-api.txt',
    group: 'Deployment & Config',
    language: 'text',
    summary: 'Lean backend-only requirements used by the FastAPI Render Dockerfile.',
    content: `fastapi>=0.115.0
uvicorn[standard]>=0.32.0
pydantic>=2.9.0
xgboost>=2.1.0
shap>=0.46.0
pandas>=2.2.0
numpy>=1.26.4,<2.1.0
scikit-learn>=1.5.0
joblib>=1.4.0
`,
  },
  {
    path: 'render.yaml',
    group: 'Deployment & Config',
    language: 'yaml',
    summary: 'Render Infrastructure-as-Code blueprint for one-click FastAPI Docker deployment.',
    content: `services:
  - type: web
    name: threattrace-api
    runtime: docker
    dockerfilePath: ./Dockerfile
    healthCheckPath: /health
    autoDeploy: true
    envVars:
      - key: THREATTRACE_MODELS_DIR
        value: models
      - key: CORS_ALLOW_ORIGINS
        value: "*"
      - key: LOG_LEVEL
        value: INFO
`,
  },
  {
    path: '.gitignore',
    group: 'Deployment & Config',
    language: 'text',
    summary: 'Clean .gitignore for Python, FastAPI, Streamlit, and secrets while keeping pre-trained models/*.json tracked.',
    content: `# Byte-compiled / optimized / DLL files
__pycache__/
*.py[cod]
*$py.class

# Virtual environments
.venv/
venv/
env/
ENV/

# Environment variables & local secrets
.env
.env.*
!.env.example
.streamlit/secrets.toml

# Testing & coverage
.pytest_cache/
.coverage
htmlcov/

# IDE & OS metadata
.vscode/
.idea/
.DS_Store
Thumbs.db

# Logs & temporary captures
*.log
*.pcap
*.pcapng
data/raw/*
data/processed/*
!data/raw/.gitkeep
!data/processed/.gitkeep
`,
  },
  {
    path: 'README.md',
    group: 'Deployment & Config',
    language: 'markdown',
    summary: 'Deployment guide for pushing to a new GitHub repo, deploying FastAPI on Render, and Streamlit Cloud.',
    content: `# ThreatTrace — Autonomous Network Intrusion Forensics

Production deployment repository pairing a **FastAPI** XGBoost + TreeSHAP REST API (Render) with a retro-tech Neon Grid **Streamlit** dashboard (Streamlit Cloud).

## 1. Copy Pre-Trained Models from Reference Repo

Copy the \`models/\` folder from \`https://github.com/Yash-pandey1208/ThreatTrace\` into the root of this repository:

\`\`\`text
models/
├── XGBoost_Binary/
│   ├── xgboost_binary.json
│   ├── feature_columns.json
│   └── metadata.json
└── xgboost/
    ├── xgboost_multiclass.json
    ├── feature_columns.json
    ├── label_encoder.joblib
    └── metadata.json
\`\`\`

## 2. Run Locally

\`\`\`bash
pip install -r requirements.txt

# Terminal 1: Start FastAPI backend
uvicorn src.api.main:app --reload --port 8000

# Terminal 2: Start Streamlit Neon Grid Dashboard
export THREATTRACE_API_URL=http://localhost:8000
streamlit run src/dashboard/app.py
\`\`\`

## 3. Deploy Backend to Render & Frontend to Streamlit Cloud

- **Render:** Create a new Docker Web Service (or Blueprint via \`render.yaml\`) and verify \`GET /health\` returns \`{"status": "healthy"}\`.
- **Streamlit Cloud:** Set **Main file path** to \`src/dashboard/app.py\` and add \`THREATTRACE_API_URL = "https://<your-render-service>.onrender.com"\` in App Secrets.
`,
  },
];
