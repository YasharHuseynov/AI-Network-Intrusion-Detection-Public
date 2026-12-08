# AI-Based Network Intrusion Detection and Threat Analysis System

An intelligent network security analysis platform that combines Machine Learning, network packet analysis, threat severity assessment, and interactive visualization to identify and investigate suspicious network activity.

## Overview

The **AI-Based Network Intrusion Detection and Threat Analysis System** is a Python-based cybersecurity project designed to analyze network traffic and provide useful security insights.

The application uses a Machine Learning model trained on the UNSW-NB15 dataset to classify network traffic into normal traffic and different attack categories.

It also provides PCAP/PCAPNG file analysis using Scapy, allowing users to inspect network packets, identify communication patterns, analyze protocols, and detect suspicious traffic indicators.

The results are presented through an interactive Streamlit dashboard with visual analytics, security recommendations, and downloadable reports.

## Key Features

### 1. Machine Learning-Based Intrusion Detection

- Multi-class network traffic classification.
- Random Forest classification model.
- Detection of normal traffic and multiple attack categories.
- Prediction confidence scores.
- Binary and multi-class model comparison (when both models are available).
- Model evaluation using Accuracy, Precision, Recall, and F1-score.
- Confusion matrix and feature importance analysis.

### 2. PCAP and PCAPNG Analysis

- Upload and analyze PCAP/PCAPNG files.
- Extract source and destination IP addresses.
- Identify TCP, UDP, and ICMP traffic.
- Extract source and destination ports.
- Aggregate network flows.
- Calculate packet counts, byte counts, and flow durations.
- Identify suspicious traffic indicators using custom heuristic rules.
- Generate protocol statistics and traffic timelines.

### 3. Threat Severity Assessment

The application assigns severity levels to predicted attack categories and suspicious activity indicators.

Severity assessment is performed using a rule-based threat assessment component.

### 4. Security Recommendations

The system provides basic defensive recommendations based on detected attack categories and suspicious network activity.

These recommendations help users understand potential security risks and possible investigation steps.

### 5. Interactive Security Dashboard

The dashboard is developed using Streamlit and Plotly.

It includes:

- Security overview.
- CSV machine learning analysis.
- PCAP analysis.
- Threat intelligence and recommendations.
- Attack category distribution.
- Severity distribution.
- Prediction confidence visualization.
- Network protocol distribution.
- Top source and destination IP addresses.
- Network traffic timeline.
- Feature importance visualization.

### 6. Reporting and Data Export

- Export machine learning analysis results as CSV.
- Export PCAP packet and flow information as CSV.
- Generate downloadable PDF security reports.
- Include analysis summaries, findings, severity information, and recommendations in reports.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Pandas | Dataset processing and manipulation |
| NumPy | Numerical operations |
| Scikit-learn | Machine Learning and model evaluation |
| Random Forest | Network traffic classification |
| Joblib | Model serialization and loading |
| Scapy | PCAP/PCAPNG packet analysis |
| Streamlit | Interactive web dashboard |
| Plotly | Data visualization |
| ReportLab | PDF report generation |

## Dataset

The primary Machine Learning dataset used in this project is **UNSW-NB15**.

UNSW-NB15 contains normal network traffic and multiple categories of network attacks.

Official dataset source:

https://research.unsw.edu.au/projects/unsw-nb15-dataset

The model is trained using the dataset's compatible network traffic features.

Additional datasets, such as CICIDS2017 and CTU-13, can be used for future development and independent evaluation. Their feature formats must be processed appropriately before being used for Machine Learning.

## Project Structure

```text
Network-Intrusion-Detection/
│
├── dataset/
│   └── UNSW-NB15 dataset files
│
├── models/
│   ├── intrusion_model.pkl
│   └── multiclass_model.pkl
│
├── results/
│   ├── multiclass_confusion_matrix.png
│   └── multiclass_feature_importance.csv
│
├── test_datasets/
│   ├── test_normal.csv
│   ├── test_attacks.csv
│   ├── test_mixed.csv
│   └── test_rare_attacks.csv
│
├── test_pcaps/
│   ├── normal_traffic.pcap
│   ├── port_scan_simulation.pcap
│   └── mixed_traffic.pcap
│
├── training.py
├── app.py
├── pcap_analyzer.py
├── threat_engine.py
├── report_generator.py
├── generate_test_csv.py
├── generate_test_pcap.py
├── test_pcap.py
│
├── requirements.txt
├── .gitignore
└── README.md
```

The directory structure above describes the development environment. Large datasets, trained model binaries, and sensitive packet captures should not be committed to the public repository.

## Installation

### Prerequisites

- Python 3.10 or later (use a version compatible with the installed dependencies).
- pip.
- Git.
- A compatible UNSW-NB15 dataset.
- Windows, Linux, or macOS.

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
```

Navigate into the project directory:

```bash
cd YOUR_REPOSITORY
```

### 2. Create a Virtual Environment

Windows:

```powershell
python -m venv venv
venv\Scripts\activate
```

Linux/macOS:

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Prepare the Dataset

Download the UNSW-NB15 dataset from its official source.

Place the required training and testing files in the appropriate dataset directory.

Check the dataset paths inside `training.py` and make sure they match the actual filenames.

### 5. Train the Machine Learning Model

```bash
python training.py
```

The training script should generate and save the model artifacts in the `models/` directory and evaluation outputs in the `results/` directory.

The dashboard expects the model artifact filenames and dictionary structure configured in the application.

### 6. Launch the Application

```bash
streamlit run app.py
```

Open the local dashboard:

http://localhost:8501

## Usage

### CSV Analysis

1. Open the CSV ML Analysis tab.
2. Upload a compatible UNSW-NB15 CSV file.
3. Run the analysis.
4. Review predicted attack categories and confidence scores.
5. Examine severity levels and security recommendations.
6. Export the results or generate a PDF report.

### PCAP Analysis

1. Open the PCAP Analysis tab.
2. Upload a valid PCAP or PCAPNG file.
3. Start the analysis.
4. Review packet and flow statistics.
5. Examine protocol distribution and IP statistics.
6. Review suspicious activity indicators.
7. Export packet or flow information.

### Security Dashboard

Use the Overview, Threat Intelligence, and Visual Analytics tabs to examine the results and understand the identified network activity.

## Detection Methodology and Limitations

This project combines two separate analysis approaches:

**Machine Learning Analysis**

The Random Forest model performs multi-class classification on compatible UNSW-NB15 feature data.

**PCAP Analysis**

Scapy extracts packet and flow information. Custom heuristic rules identify selected suspicious traffic patterns, such as connections involving multiple destination ports and unusually high packet counts.

The current PCAP analyzer is not a complete Machine Learning-based intrusion detection engine. PCAP-derived ML classification requires a compatible flow extraction and preprocessing pipeline, such as CICFlowMeter, together with a separately trained model.

Other limitations:

- Encrypted network payloads are not decrypted.
- Packet analysis is subject to configured processing limits.
- Heuristic indicators do not prove that an attack occurred.
- Prediction confidence is not equivalent to a calibrated probability of correctness.
- Severity levels and recommendations are rule-based and require validation.
- Model performance depends on dataset quality and feature compatibility.
- Results should be validated by a human analyst before security decisions are made.

## Security and Privacy

- Analyze only network traffic that you own or have authorization to inspect.
- Avoid uploading packet captures containing credentials, session tokens, or personal information to public repositories.
- Do not commit private datasets, sensitive captures, API keys, passwords, or other confidential information.
- Keep trained model artifacts and large data files outside the public repository unless there is a specific reason and permission to share them.

## Future Improvements

Potential future enhancements include:

- PCAP-based multi-class Machine Learning classification.
- CICFlowMeter integration.
- Real-time network traffic monitoring.
- Advanced anomaly detection.
- Improved false-positive reduction.
- More detailed threat intelligence.
- Advanced PDF reporting with embedded charts.
- Historical analysis and incident tracking.
- Integration with SIEM platforms.

## Author

Developed as an academic Machine Learning and Cybersecurity project.

## License

This project is intended for educational and research purposes.

A license should be added to the repository if the project is intended for public reuse or distribution. Third-party datasets and tools remain subject to their respective licenses and terms of use.