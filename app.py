import os
import tempfile
import joblib
import numpy as np
import pandas as pd
import streamlit as st
import plotly.express as px

from report_generator import generate_security_report


from pcap_analyzer import analyze_pcap
from threat_engine import (
    assess_threat,
    confidence_level,
    pcap_recommendations
)

# ==========================================
# 1. CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="AI Network Security Platform",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI Network Intrusion Detection")
st.caption(
    "Machine Learning Based Network Threat Analysis Platform"
)

# ==========================================
# 2. LOAD MODELS
# ==========================================

@st.cache_resource
def load_models():

    # Load multiclass model artifact
    multi_saved = joblib.load(
        "models/multiclass_model.pkl"
    )

    # Extract actual trained model
    multi = multi_saved["model"]

    # Extract expected feature columns
    multi_features = multi_saved["features"]

    # Load binary model if available
    binary = None

    if os.path.exists("models/intrusion_model.pkl"):

        binary_saved = joblib.load(
            "models/intrusion_model.pkl"
        )

        binary = binary_saved["model"]

    return multi, binary, multi_features



try:

    multi_model, binary_model, model_features = load_models()

    st.sidebar.success("Multiclass model loaded")

    if binary_model is not None:
        st.sidebar.success("Binary model loaded")

except Exception as error:

    st.error(f"Model loading error: {error}")

    st.stop()


# ==========================================
# 3. SIDEBAR
# ==========================================

st.sidebar.title("System Configuration")

st.sidebar.write("Dataset: UNSW-NB15")
st.sidebar.write("Algorithm: Random Forest")
st.sidebar.write("Classification: Multiclass")

max_packets = st.sidebar.number_input(
    "Maximum PCAP packets",
    min_value=1000,
    max_value=2000000,
    value=500000,
    step=1000
)

# ==========================================
# 4. NAVIGATION
# ==========================================

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Overview",
    "CSV ML Analysis",
    "PCAP Analysis",
    "Threat Intelligence",
    "Visual Analytics"
])

# ==========================================
# 5. SESSION STATE
# ==========================================

if "csv_results" not in st.session_state:
    st.session_state.csv_results = None

if "pcap_results" not in st.session_state:
    st.session_state.pcap_results = None

# ==========================================
# 6. CSV ANALYSIS
# ==========================================

with tab2:

    st.header("Machine Learning Traffic Analysis")

    uploaded_csv = st.file_uploader(
        "Upload UNSW-compatible CSV",
        type=["csv"],
        key="csv_upload"
    )

    if uploaded_csv is not None:

        try:

            data = pd.read_csv(uploaded_csv)

            data.columns = data.columns.str.strip()

            features = model_features

            X = data.drop(
                columns=["id", "label", "attack_cat"],
                errors="ignore"
            )

            X = X.reindex(columns=features)

            X = X.replace(
                [np.inf, -np.inf],
                np.nan
            )

            predictions = multi_model.predict(X)

            probabilities = multi_model.predict_proba(X)

            confidence = probabilities.max(axis=1)

            results = data.copy()

            results["Predicted Attack"] = predictions

            results["Confidence"] = confidence

            results["Severity"] = [
                assess_threat(category)["severity"]
                for category in predictions
            ]

            results["Confidence Level"] = [
                confidence_level(value)
                for value in confidence
            ]

            if binary_model is not None:

                binary_predictions = binary_model.predict(X)

                results["Binary Prediction"] = [
                    "Attack" if value == 1 else "Normal"
                    for value in binary_predictions
                ]

            st.session_state.csv_results = results

            st.success("CSV analysis completed!")

        except Exception as error:

            st.error(f"CSV analysis error: {error}")


    results = st.session_state.csv_results

    if results is not None:

        total = len(results)

        attack_count = (
            results["Predicted Attack"] != "Normal"
        ).sum()

        normal_count = total - attack_count

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Records", f"{total:,}")

        c2.metric("Normal", f"{normal_count:,}")

        c3.metric("Attacks", f"{attack_count:,}")

        c4.metric(
            "Attack Rate",
            f"{attack_count / total * 100:.2f}%"
        )

        st.subheader("Prediction Results")

        st.dataframe(
            results,
            use_container_width=True
        )

        st.subheader("Threat Recommendations")

        selected_category = st.selectbox(
            "Select attack category",
            sorted(results["Predicted Attack"].unique())
        )

        threat = assess_threat(selected_category)

        st.write("Severity:", threat["severity"])

        for recommendation in threat["recommendations"]:
            st.write("- ", recommendation)

        st.download_button(
            "Download ML Analysis CSV",
            data=results.to_csv(index=False).encode("utf-8"),
            file_name="ml_analysis.csv",
            mime="text/csv"
        )
        
        
        # ==========================================
        # PDF SECURITY REPORT GENERATION
        # ==========================================

        st.divider()

        st.subheader("PDF Security Report")

        st.write(
            "Generate a professional PDF report "
            "containing ML analysis results and security recommendations."
        )

        if st.button("Generate PDF Security Report"):

            # Collect security findings
            findings = []

            for category in results["Predicted Attack"].unique():

                if category == "Normal":
                    continue

                threat = assess_threat(category)

                findings.append(
                    f"Attack Category: {category}"
                )

                findings.append(
                    f"Severity Level: {threat['severity']}"
                )

                for recommendation in threat["recommendations"]:

                    findings.append(
                        f"Recommendation: {recommendation}"
                    )

            # Prepare report summary
            summary = {
                "Total Records": len(results),

                "Normal Records": int(
                    (results["Predicted Attack"] == "Normal").sum()
                ),

                "Attack Records": int(
                    (results["Predicted Attack"] != "Normal").sum()
                ),

                "Unique Attack Categories": int(
                    results.loc[
                        results["Predicted Attack"] != "Normal",
                        "Predicted Attack"
                    ].nunique()
                ),

                "Average Prediction Confidence": (
                    f"{results['Confidence'].mean() * 100:.2f}%"
                )
            }

            # Create temporary PDF
            report_path = None

            try:

                with tempfile.NamedTemporaryFile(
                    suffix=".pdf",
                    delete=False
                ) as temp:

                    report_path = temp.name

                # Generate report
                generate_security_report(
                    filename=report_path,
                    title="AI Network Intrusion Detection Report",
                    summary=summary,
                    findings=findings
                )

                # Read PDF
                with open(report_path, "rb") as pdf:

                    pdf_data = pdf.read()

                # Download button
                st.download_button(
                    label="Download PDF Report",
                    data=pdf_data,
                    file_name="security_analysis_report.pdf",
                    mime="application/pdf"
                )

                st.success(
                    "PDF report generated successfully!"
                )

            except Exception as error:

                st.error(
                    f"PDF generation error: {error}"
                )

            finally:

                if (
                    report_path is not None
                    and os.path.exists(report_path)
                ):

                    os.remove(report_path)


        # Actual evaluation if ground truth exists

        if "attack_cat" in results.columns:

            actual = results["attack_cat"].fillna("").astype(str).str.strip()

            if "label" in results.columns:

                normal_mask = (
                    pd.to_numeric(
                        results["label"],
                        errors="coerce"
                    ) == 0
                )

                actual.loc[normal_mask] = "Normal"

            actual = actual.replace(
                ["", "-", "nan"],
                "Normal"
            )

            st.subheader("Model Evaluation")

            from sklearn.metrics import (
                accuracy_score,
                precision_score,
                recall_score,
                f1_score
            )

            c1, c2, c3, c4 = st.columns(4)

            c1.metric(
                "Accuracy",
                f"{accuracy_score(actual, results['Predicted Attack']):.4f}"
            )

            c2.metric(
                "Macro Precision",
                f"{precision_score(actual, results['Predicted Attack'], average='macro', zero_division=0):.4f}"
            )

            c3.metric(
                "Macro Recall",
                f"{recall_score(actual, results['Predicted Attack'], average='macro', zero_division=0):.4f}"
            )

            c4.metric(
                "Macro F1",
                f"{f1_score(actual, results['Predicted Attack'], average='macro', zero_division=0):.4f}"
            )


# ==========================================
# 7. PCAP ANALYSIS
# ==========================================

with tab3:

    st.header("PCAP / PCAPNG Analysis")

    uploaded_pcap = st.file_uploader(
        "Upload a packet capture",
        type=["pcap", "pcapng"],
        key="pcap_upload"
    )

    if uploaded_pcap is not None:

        if st.button("Analyze PCAP"):

            temp_path = None

            try:

                suffix = os.path.splitext(
                    uploaded_pcap.name
                )[1]

                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=suffix
                ) as temp:

                    temp.write(
                        uploaded_pcap.getvalue()
                    )

                    temp_path = temp.name

                with st.spinner("Analyzing packets..."):

                    pcap_data = analyze_pcap(
                        temp_path,
                        max_packets=int(max_packets)
                    )

                st.session_state.pcap_results = pcap_data

                st.success("PCAP analysis completed!")

            except Exception as error:

                st.error(f"PCAP analysis error: {error}")

            finally:

                if temp_path and os.path.exists(temp_path):
                    os.remove(temp_path)


    pcap_data = st.session_state.pcap_results

    if pcap_data is not None:

        summary = pcap_data["summary"]

        if summary["Truncated"]:

            st.warning(
                "Packet processing limit reached. "
                "This is a partial analysis."
            )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Total Packets",
            f"{summary['Total Packets']:,}"
        )

        c2.metric(
            "Total Bytes",
            f"{summary['Total Bytes']:,}"
        )

        c3.metric(
            "Unique Flows",
            f"{summary['Unique Flows']:,}"
        )

        c4.metric(
            "Source IPs",
            summary["Unique Source IPs"]
        )

        st.subheader("Protocol Statistics")

        protocol_df = pcap_data["protocols"]

        if not protocol_df.empty:

            fig = px.pie(
                protocol_df,
                names="Protocol",
                values="Packets",
                hole=0.4
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.subheader("Top Source IPs")

        st.dataframe(
            pcap_data["top_sources"],
            use_container_width=True
        )

        st.subheader("Top Destination IPs")

        st.dataframe(
            pcap_data["top_destinations"],
            use_container_width=True
        )

        st.subheader("Network Flows")

        st.dataframe(
            pcap_data["flows"],
            use_container_width=True
        )

        st.subheader("Packet Timeline")

        packets = pcap_data["packets"]

        if not packets.empty:

            timeline = (
                packets.set_index("Timestamp")
                .resample("1min")
                .size()
                .reset_index(name="Packets")
            )

            fig = px.line(
                timeline,
                x="Timestamp",
                y="Packets",
                title="Packets per Minute"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.subheader("Suspicious Activity Indicators")

        alerts = pcap_data["alerts"]

        if alerts.empty:

            st.info(
                "No configured heuristic indicators were triggered."
            )

        else:

            st.dataframe(
                alerts,
                use_container_width=True
            )

            for _, alert in alerts.iterrows():

                st.warning(
                    f"{alert['Indicator']}: "
                    f"{alert['Details']}"
                )

                for recommendation in pcap_recommendations(
                    alert["Indicator"]
                ):

                    st.write("- ", recommendation)

        st.download_button(
            "Download PCAP Flow Results",
            data=pcap_data["flows"].to_csv(
                index=False
            ).encode("utf-8"),
            file_name="pcap_flows.csv",
            mime="text/csv"
        )

        st.download_button(
            "Download PCAP Packet Results",
            data=packets.to_csv(
                index=False
            ).encode("utf-8"),
            file_name="pcap_packets.csv",
            mime="text/csv"
        )


# ==========================================
# 8. THREAT INTELLIGENCE
# ==========================================

with tab4:

    st.header("Threat Intelligence")

    results = st.session_state.csv_results

    if results is not None:

        threat_summary = (
            results["Severity"]
            .value_counts()
            .reset_index()
        )

        threat_summary.columns = [
            "Severity",
            "Count"
        ]

        fig = px.bar(
            threat_summary,
            x="Severity",
            y="Count",
            color="Severity",
            title="Threat Severity Distribution"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.subheader("Attack Recommendations")

        categories = sorted(
            results["Predicted Attack"].unique()
        )

        for category in categories:

            if category == "Normal":
                continue

            threat = assess_threat(category)

            with st.expander(
                f"{category} — {threat['severity']}"
            ):

                for item in threat["recommendations"]:
                    st.write("- ", item)

    else:

        st.info(
            "Upload a CSV file in the ML Analysis tab first."
        )

    if st.session_state.pcap_results is not None:

        st.subheader("PCAP Indicators")

        st.dataframe(
            st.session_state.pcap_results["alerts"],
            use_container_width=True
        )


# ==========================================
# 9. VISUAL ANALYTICS
# ==========================================

with tab5:

    st.header("Visual Analytics")

    results = st.session_state.csv_results

    if results is not None:

        st.subheader("Attack Category Distribution")

        attack_counts = (
            results["Predicted Attack"]
            .value_counts()
            .reset_index()
        )

        attack_counts.columns = [
            "Attack Category",
            "Count"
        ]

        fig = px.bar(
            attack_counts,
            x="Attack Category",
            y="Count",
            color="Attack Category"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.subheader("Confidence Distribution")

        fig = px.histogram(
            results,
            x="Confidence",
            nbins=20,
            title="Prediction Confidence"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.subheader("Top Feature Importance")

        importance_path = (
            "results/multiclass_feature_importance.csv"
        )

        if os.path.exists(importance_path):

            importance = pd.read_csv(
                importance_path
            ).head(20)

            fig = px.bar(
                importance,
                x="Importance",
                y="Feature",
                orientation="h"
            )

            fig.update_layout(
                yaxis={"categoryorder": "total ascending"}
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

    else:

        st.info(
            "Upload a CSV file to view ML visualizations."
        )

    pcap_data = st.session_state.pcap_results

    if pcap_data is not None:

        st.subheader("PCAP Protocol Analytics")

        protocol_df = pcap_data["protocols"]

        if not protocol_df.empty:

            fig = px.bar(
                protocol_df,
                x="Protocol",
                y="Packets",
                color="Protocol"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )


# ==========================================
# 10. OVERVIEW
# ==========================================

with tab1:

    st.header("Security Operations Overview")

    csv_results = st.session_state.csv_results

    pcap_results = st.session_state.pcap_results

    c1, c2, c3, c4 = st.columns(4)

    if csv_results is not None:

        c1.metric(
            "CSV Records",
            f"{len(csv_results):,}"
        )

        c2.metric(
            "ML Attack Predictions",
            int(
                (csv_results["Predicted Attack"] != "Normal").sum()
            )
        )

    else:

        c1.metric("CSV Records", "No data")
        c2.metric("ML Attack Predictions", "No data")

    if pcap_results is not None:

        c3.metric(
            "PCAP Packets",
            f"{pcap_results['summary']['Total Packets']:,}"
        )

        c4.metric(
            "PCAP Indicators",
            len(pcap_results["alerts"])
        )

    else:

        c3.metric("PCAP Packets", "No data")
        c4.metric("PCAP Indicators", "No data")

    st.divider()

    st.write(
        "This platform performs offline dataset classification "
        "and packet capture analysis."
    )

    st.caption(
        "Predictions and heuristic indicators are investigative "
        "signals, not proof of a confirmed security incident."
    )
