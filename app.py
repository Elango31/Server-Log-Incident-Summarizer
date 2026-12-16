
import os
import re
import json
import pandas as pd
import streamlit as st
import plotly.graph_objects as go

from groq import Groq
from dotenv import load_dotenv


# ==========================================
# 1. APP CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Server Log Incident Summarizer",
    page_icon="🛡️",
    layout="wide"
)

load_dotenv()

REQUIRED_COLUMNS = [
    "timestamp",
    "service",
    "level",
    "status_code",
    "response_ms",
    "message"
]

MODEL_NAME = "openai/gpt-oss-20b"


# ==========================================
# 2. GET API KEY SAFELY
# ==========================================

def get_api_key():

    try:
        key = st.secrets.get("GROQ_API_KEY")
    except Exception:
        key = None

    return key or os.getenv("GROQ_API_KEY")


# ==========================================
# 3. LOAD AND VALIDATE CSV
# ==========================================

def load_logs(uploaded_file):

    try:
        df = pd.read_csv(uploaded_file)

        if df.empty:
            raise ValueError("The uploaded CSV is empty.")

        missing = [
            col for col in REQUIRED_COLUMNS
            if col not in df.columns
        ]

        if missing:
            raise ValueError(
                f"Missing required columns: {missing}"
            )

        df = df[REQUIRED_COLUMNS].copy()

        df["timestamp"] = pd.to_datetime(
            df["timestamp"],
            errors="coerce",
            utc=True
        )

        df["response_ms"] = pd.to_numeric(
            df["response_ms"],
            errors="coerce"
        )

        df["status_code"] = pd.to_numeric(
            df["status_code"],
            errors="coerce"
        )

        df["level"] = (
            df["level"]
            .astype("string")
            .str.upper()
            .str.strip()
        )

        df["service"] = (
            df["service"]
            .astype("string")
            .str.strip()
        )

        df["message"] = df["message"].fillna("").astype(str)

        df = df.dropna(
            subset=["timestamp", "service", "level"]
        )

        if df.empty:
            raise ValueError(
                "No valid log records found."
            )

        return df

    except Exception as error:
        st.error(f"CSV loading error: {error}")
        return None


# ==========================================
# 4. ANALYZE LOGS WITH PANDAS
# ==========================================

def analyze_logs(df):

    error_df = df[
        df["level"] == "ERROR"
    ].copy()

    error_counts = (
        error_df.groupby("service")
        .size()
        .reset_index(name="error_count")
        .sort_values("error_count", ascending=False)
    )

    total_logs = len(df)

    total_errors = len(error_df)

    average_response = df["response_ms"].mean()

    return (
        error_df,
        error_counts,
        total_logs,
        total_errors,
        average_response
    )


# ==========================================
# 5. DETECT 15-MINUTE ERROR SPIKES
# ==========================================

def detect_spikes(error_df):

    if error_df.empty:
        return pd.DataFrame(
            columns=["service", "timestamp", "error_count",
                     "threshold", "is_spike"]
        )

    counts = (
        error_df.set_index("timestamp")
        .groupby("service")
        .resample("15min")
        .size()
        .rename("error_count")
        .reset_index()
    )

    # Calculate a separate threshold for each service
    stats = (
        counts.groupby("service")["error_count"]
        .agg(["mean", "std"])
        .reset_index()
    )

    stats["std"] = stats["std"].fillna(0)

    stats["threshold"] = (
        stats["mean"] + 2 * stats["std"]
    ).clip(lower=5)

    counts = counts.merge(
        stats[["service", "threshold"]],
        on="service",
        how="left"
    )

    counts["is_spike"] = (
        counts["error_count"] > counts["threshold"]
    )

    return counts


# ==========================================
# 6. GROUP SIMILAR ERROR MESSAGES
# ==========================================

def normalize_message(message):

    message = str(message).lower()

    # Replace numbers and changing IDs
    message = re.sub(r"\b\d+\b", "<NUMBER>", message)

    return message


def group_errors(error_df):

    if error_df.empty:
        return pd.DataFrame(
            columns=["service", "message", "count"]
        )

    grouped = error_df.copy()

    grouped["normalized_message"] = (
        grouped["message"].apply(normalize_message)
    )

    result = (
        grouped.groupby(
            ["service", "normalized_message"]
        )
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
    )

    result = result.rename(
        columns={
            "normalized_message": "message"
        }
    )

    return result


# ==========================================
# 7. MASK PRIVATE INFORMATION
# ==========================================

def mask_sensitive_data(text):

    original = str(text)

    masked = original

    patterns = [
        # IPv4 addresses
        (
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            "[MASKED_IP]"
        ),

        # Email addresses
        (
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "[MASKED_EMAIL]"
        ),

        # Tokens, passwords, API keys
        (
            r"(?i)\b(token|password|api[_-]?key|secret)\s*[:=]\s*\S+",
            r"\1=[MASKED_SECRET]"
        ),

        # Common token-like values
        (
            r"\b(?:sk-[A-Za-z0-9_-]{8,}|gsk_[A-Za-z0-9_-]{8,})\b",
            "[MASKED_TOKEN]"
        )
    ]

    for pattern, replacement in patterns:

        masked = re.sub(
            pattern,
            replacement,
            masked
        )

    return masked


# ==========================================
# 8. PREPARE MAXIMUM 20 AI SAMPLES
# ==========================================

def prepare_ai_samples(grouped, error_df):

    if grouped.empty:
        return []

    samples = []

    for _, row in grouped.head(20).iterrows():

        service = row["service"]
        message = row["message"]
        count = int(row["count"])

        # Mask before sending to AI
        safe_message = mask_sensitive_data(message)

        samples.append({
            "service": str(service),
            "error_message": safe_message,
            "occurrences": count
        })

    # Explicitly limit to 20
    return samples[:20]


# ==========================================
# 9. GENERATE INCIDENT REPORT USING GROQ
# ==========================================

def generate_incident_report(
    api_key,
    samples,
    error_counts,
    total_errors,
    average_response,
    spikes
):

    client = Groq(api_key=api_key)

    spike_records = (
        spikes[spikes["is_spike"]]
        .head(20)
        .drop(columns=["is_spike"])
        .to_dict(orient="records")
    )

    prompt = f"""
You are a DevOps incident analysis assistant.

Analyze the following sanitized and grouped server error data.

STRICT RULES:
1. Use only the supplied evidence.
2. Do not invent missing facts.
3. Label possible causes as HYPOTHESES.
4. Do not claim a root cause is confirmed.
5. Mention uncertainty where evidence is insufficient.
6. Give practical investigation steps.
7. Do not request passwords, tokens or private data.

SERVER STATISTICS:
Total error records: {total_errors}
Average response time in milliseconds: {average_response}

ERROR COUNTS BY SERVICE:
{error_counts.to_json(orient="records")}

DETECTED SPIKES:
{json.dumps(spike_records, default=str)}

GROUPED AND MASKED ERROR SAMPLES:
{json.dumps(samples, ensure_ascii=False)}

Create a post-incident report using this exact Markdown structure:

# Incident Report

## 1. Incident Summary
## 2. When Did It Happen?
## 3. Affected Services
## 4. Customer / System Impact
## 5. Evidence From Logs
## 6. Likely Causes (Hypotheses Only)
## 7. Recommended Investigation Steps
## 8. Recommended Immediate Actions
## 9. Limitations and Uncertainty
## 10. Conclusion

Be concise, factual and actionable.
"""

    response = client.chat.completions.create(
        model=MODEL_NAME,
        messages=[
            {
                "role": "system",
                "content": "You are a careful DevOps incident analyst."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        temperature=0.2,
        max_completion_tokens=2000
    )

    return response.choices[0].message.content


# ==========================================
# 10. WEBSITE HEADER
# ==========================================

st.title("🛡️ Server Log Incident Summarizer")

st.write(
    "Upload server logs, detect error spikes "
    "and generate AI-powered incident reports."
)

st.divider()


# ==========================================
# 11. FILE UPLOAD
# ==========================================

st.subheader("1. Upload Server Logs")

uploaded_file = st.file_uploader(
    "Choose server_logs.csv",
    type=["csv"]
)

if uploaded_file is None:

    if os.path.exists("data/server_logs.csv"):

        if st.checkbox("Use sample dataset", value=True):

            with open("data/server_logs.csv", "rb") as file:
                df = load_logs(file)
        else:
            df = None

    else:
        df = None

else:
    df = load_logs(uploaded_file)


# ==========================================
# 12. MAIN DASHBOARD
# ==========================================

if df is not None:

    st.success(
        f"Successfully loaded {len(df)} log records."
    )

    st.subheader("2. Dataset Preview")

    st.dataframe(
        df.head(20),
        use_container_width=True
    )

    (
        error_df,
        error_counts,
        total_logs,
        total_errors,
        average_response
    ) = analyze_logs(df)

    st.subheader("3. Server Statistics")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Logs", total_logs)

    col2.metric("Total Errors", total_errors)

    col3.metric(
        "Average Response",
        f"{average_response:.2f} ms"
        if pd.notna(average_response)
        else "N/A"
    )

    st.subheader("4. Errors Per Service")

    st.dataframe(
        error_counts,
        use_container_width=True
    )

    # ======================================
    # SPIKE DETECTION
    # ======================================

    st.subheader("5. Error Timeline and Spike Detection")

    spikes = detect_spikes(error_df)

    if not spikes.empty:

        fig = go.Figure()

        for service in spikes["service"].unique():

            service_data = spikes[
                spikes["service"] == service
            ]

            fig.add_trace(
                go.Scatter(
                    x=service_data["timestamp"],
                    y=service_data["error_count"],
                    mode="lines+markers",
                    name=service
                )
            )

            spike_data = service_data[
                service_data["is_spike"]
            ]

            if not spike_data.empty:

                fig.add_trace(
                    go.Scatter(
                        x=spike_data["timestamp"],
                        y=spike_data["error_count"],
                        mode="markers",
                        name=f"{service} spike",
                        marker=dict(
                            size=12,
                            symbol="x"
                        )
                    )
                )

        fig.update_layout(
            xaxis_title="Time",
            yaxis_title="Error Count",
            hovermode="x unified"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        detected = spikes[spikes["is_spike"]]

        if detected.empty:
            st.info("No error spikes detected.")
        else:
            st.warning(
                f"{len(detected)} possible error spike(s) detected."
            )

            st.dataframe(
                detected,
                use_container_width=True
            )

    else:
        st.info("No ERROR records available for spike analysis.")

    # ======================================
    # GROUP ERROR MESSAGES
    # ======================================

    st.subheader("6. Grouped Error Messages")

    grouped = group_errors(error_df)

    if grouped.empty:

        st.info(
            "No ERROR messages found. AI report is not required."
        )

    else:

        st.dataframe(
            grouped.head(20),
            use_container_width=True
        )

    # ======================================
    # AI INCIDENT REPORT
    # ======================================

    st.subheader("7. AI Incident Report")

    if not error_df.empty:

        if st.button(
            "Generate AI Incident Report",
            type="primary"
        ):

            api_key = get_api_key()

            if not api_key:

                st.error(
                    "Groq API key missing. "
                    "Configure .streamlit/secrets.toml."
                )

            else:

                samples = prepare_ai_samples(
                    grouped,
                    error_df
                )

                st.info(
                    f"Sending {len(samples)} grouped, "
                    "sanitized samples to Groq AI."
                )

                # Show how many values were masked
                raw_sample_text = json.dumps(
                    samples,
                    ensure_ascii=False
                )

                masked_count = sum(
                    raw_sample_text.count(marker)
                    for marker in [
                        "[MASKED_IP]",
                        "[MASKED_EMAIL]",
                        "[MASKED_SECRET]",
                        "[MASKED_TOKEN]"
                    ]
                )

                st.write(
                    f"Sensitive values masked: {masked_count}"
                )

                try:

                    with st.spinner(
                        "AI is analyzing the incidents..."
                    ):

                        report = generate_incident_report(
                            api_key,
                            samples,
                            error_counts,
                            total_errors,
                            average_response,
                            spikes
                        )

                    if not report or not report.strip():

                        st.error(
                            "AI returned an empty report."
                        )

                    else:

                        st.session_state["incident_report"] = report

                        st.success(
                            "Incident report generated successfully!"
                        )

                except Exception as error:

                    st.error(
                        f"Groq API error: {error}"
                    )

    # ======================================
    # REPORT PREVIEW AND DOWNLOAD
    # ======================================

    report = st.session_state.get(
        "incident_report"
    )

    if report:

        st.subheader("8. Incident Report Preview")

        st.markdown(report)

        st.download_button(
            label="Download Incident Report",
            data=report,
            file_name="incident_report.md",
            mime="text/markdown"
        )

else:

    st.info(
        "Upload a valid server_logs.csv file "
        "or select the sample dataset."
    )


# ==========================================
# 13. RESPONSIBLE AI NOTE
# ==========================================

st.divider()

st.caption(
    "Responsible AI: Incident causes are hypotheses, "
    "not confirmed facts. Sensitive values are masked "
    "before API calls. No real confidential logs should "
    "be uploaded. Statistical calculations are performed "
    "using Pandas."
)
