# SentryML // Machine Learning Network Intrusion Detection System

SentryML is a full-stack, machine learning-based Network Intrusion Detection System (NIDS). The system simulates real-time network flow traffic, uses classic machine learning algorithms (Random Forest, SVM, and Decision Trees) implemented in Scikit-Learn to inspect network connection payloads, and provides a sleek, glassmorphic UI console to visualize security logs, analyze threats, and switch classification engines dynamically.

## Features

1.  **Attack Classification**:
    *   Inspects incoming network connection attributes in real-time.
    *   Classifies flows as **Normal**, **DDoS**, **Port Scan**, or **Brute Force**.
    *   Provides prediction confidence values.
2.  **Threat Monitoring Console**:
    *   Displays a real-time running stream of connections evaluated by the active ML model.
    *   Triggers urgent pop-up warnings and audible logs when high-severity threats are detected.
3.  **Traffic Analytics**:
    *   Renders multi-dimensional charts (threat vector breakdown, protocol distributions) via Chart.js.
    *   Visualizes recent alert history logs.
4.  **Model Configuration Panel**:
    *   Compares Scikit-Learn classifiers (**Random Forest**, **Decision Tree**, and **SVM**).
    *   Displays real-time accuracy, precision, recall, and F1-score validation metrics.
    *   Presents a dynamic confusion matrix corresponding to the active model.
    *   Allows switching active inference engines on-the-fly.
5.  **Interactive Threat Simulator**:
    *   Simulates realistic background traffic.
    *   Injects DDoS, Port Scan, or Brute Force payloads at the click of a button to test system responses.

---

## Project Structure

```text
Network Intrusion Detection System/
│
├── backend/
│   ├── app.py                 # Flask server, background traffic loop, SQLite DB
│   ├── model_manager.py       # ML pipeline loader and real-time predictor
│   ├── dataset_generator.py   # Script to synthesize high-fidelity network traffic CSV
│   ├── train.py               # Model training, evaluation, and serialization script
│   └── models/                # Output folder for serialized models and metrics
│       ├── random_forest.joblib
│       ├── decision_tree.joblib
│       ├── svm.joblib
│       └── metrics.json
│
├── frontend/
│   ├── index.html             # User interface structure
│   ├── style.css              # Glassmorphic Dark UI stylesheet
│   └── app.js                 # Frontend application logic, telemetry, and charts
│
├── requirements.txt           # Python dependency packages
└── README.md                  # Setup & execution guide
```

---

## Setup Instructions

### 1. Prerequisites
Ensure you have **Python 3.8+** installed on your system.

### 2. Environment Setup
Clone or navigate to the project directory:

```bash
cd "c:\Users\hp\Desktop\Fun Projects\Network Introsion Detection System"
```

Create a virtual environment (optional but recommended):
```bash
python -m venv venv
# On Windows
venv\Scripts\activate
# On macOS/Linux
source venv/bin/activate
```

Install requirements:
```bash
pip install -r requirements.txt
```

### 3. Generate Dataset & Train Models
Before running the server, you need to generate the synthetic training data and train the three Scikit-Learn models.

Run the dataset generator:
```bash
python backend/dataset_generator.py
```
*This generates a dataset with 10,000 samples simulating normal web traffic and malicious signature patterns.*

Run the training pipeline:
```bash
python backend/train.py
```
*This splits the dataset, trains Random Forest, SVM, and Decision Tree pipelines (including scaling and one-hot encoding), evaluates accuracy, and exports the serialized pipelines and metrics.*

### 4. Run the NIDS Dashboard
Start the Flask web server:
```bash
python backend/app.py
```

Open your browser and navigate to:
```text
http://localhost:5050
```

---

## Technologies Used

*   **Frontend**: HTML5, Vanilla CSS3 (custom layouts & CSS variables), Javascript (ES6), Chart.js (CDN), FontAwesome (CDN)
*   **Backend**: Flask (Python framework), SQLite (Alert logging persistence)
*   **Machine Learning**: Scikit-Learn (Random Forest, SVC, Decision Tree), Pandas, NumPy, Joblib
