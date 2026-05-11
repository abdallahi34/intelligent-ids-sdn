# Intelligent IDS in an SDN Network

A real-time **Intrusion Detection System (IDS)** built on top of a **Software-Defined Network (SDN)** architecture, combining Ryu OpenFlow controller with scikit-learn Machine Learning models for per-flow traffic classification.

Developed as a final-year engineering project at **ENSIAS, Rabat** (2025–2026).

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────┐
│                   SDN Network (Mininet)              │
│   Host A ──── Switch (OVS) ──── Host B              │
│                    │                                 │
│                    │ OpenFlow v1.3                   │
│                    ▼                                 │
│         ┌─────────────────────┐                      │
│         │   Ryu Controller    │                      │
│         │  ┌───────────────┐  │                      │
│         │  │ Flow Collector│  │  ← Packet-In events  │
│         │  │  (Sensor)     │  │                      │
│         │  └──────┬────────┘  │                      │
│         │         │           │                      │
│         │  ┌──────▼────────┐  │                      │
│         │  │  ML Inference │  │  ← sklearn model     │
│         │  │  (Classifier) │  │                      │
│         │  └──────┬────────┘  │                      │
│         │         │           │                      │
│         │  ┌──────▼────────┐  │                      │
│         │  │ Alert / Log   │  │  → traffic_log.csv   │
│         │  └───────────────┘  │                      │
│         └─────────────────────┘                      │
└─────────────────────────────────────────────────────┘
```

Every **5 seconds**, the controller computes per-flow statistics (packet counts, byte counts, flow duration, packets/s, bytes/s) and runs them through a pre-trained ML model to classify each active flow as **Normal** or an **Attack type**.

---

## Features

- **Real-time per-flow classification** using OpenFlow Packet-In events
- **Bidirectional flow tracking** with canonical key normalization
- **Two controller modes:**
  - `flow_collector.py` — binary / multiclass single-label classification
  - `ids_controller.py` — multi-label classification (detects multiple simultaneous attack types)
- **ML pipeline** trained on the [InSDN dataset](https://www.kaggle.com/datasets/your-link) — see `notebook/`
- **Supports:** Random Forest, Extra Trees, Histogram Gradient Boosting, Logistic Regression
- **Alert logging** to CSV with timestamps, flow tuples, and predicted labels
- **Artifact-based deployment:** trained model artifacts (`.pkl`) are loaded at runtime — no retraining needed to deploy

---

## Repository Structure

```
intelligent-ids-sdn/
├── src/
│   ├── flow_collector.py       # Ryu app: binary/multiclass IDS controller
│   └── ids_controller.py       # Ryu app: multi-label IDS controller
├── notebook/
│   └── ids_ml_benchmark.ipynb  # ML training pipeline (data → model → artifacts)
├── output/                     # Place binary/multiclass model artifacts here
│   ├── ids_model.pkl
│   ├── feature_names.pkl
│   ├── encoder.pkl
│   ├── scaler.pkl
│   └── imputer.pkl             # optional
├── output_multi/               # Place multi-label model artifacts here
│   ├── ids_model_multi.pkl
│   ├── feature_names_multi.pkl
│   ├── encoder_multi.pkl
│   ├── scaler_multi.pkl
│   └── imputer_multi.pkl       # optional
├── docs/
│   └── architecture.md         # Extended design notes
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Prerequisites

| Tool | Version | Purpose |
|---|---|---|
| Python | ≥ 3.8 | Runtime |
| Ryu SDN Framework | 4.34 | OpenFlow controller |
| Mininet | 2.3 | Network emulation |
| Open vSwitch (OVS) | ≥ 2.13 | SDN switch |
| scikit-learn | ≥ 1.0 | ML models |
| numpy / pandas | latest | Feature engineering |

> **Tested on:** Ubuntu 20.04 / 22.04

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/abdallahi34/intelligent-ids-sdn.git
cd intelligent-ids-sdn

# 2. Create a virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install Python dependencies
pip install -r requirements.txt

# 4. Install Ryu
pip install ryu

# 5. Install Mininet (if not already installed)
sudo apt-get install mininet
```

---

## Usage

### Step 1 — Train the ML model

Open and run `notebook/ids_ml_benchmark.ipynb`. It will:
1. Load the InSDN dataset CSVs
2. Clean, consolidate, and split the data
3. Train and evaluate multiple ML models (Random Forest, Extra Trees, etc.)
4. Save the best model and preprocessing artifacts to `output/` and `output_multi/`

Update `DATA_DIR` in the notebook to point to your local dataset path.

### Step 2 — Start the Mininet topology

```bash
sudo mn --topo single,3 --controller remote --switch ovsk,protocols=OpenFlow13
```

### Step 3 — Launch the Ryu IDS controller

**Binary / multiclass mode:**
```bash
ryu-manager src/flow_collector.py
```

**Multi-label mode:**
```bash
ryu-manager src/ids_controller.py
```

### Step 4 — Generate traffic (in Mininet CLI)

```bash
# Normal traffic
mininet> h1 ping h2

# Simulate attack traffic (e.g. port scan)
mininet> h1 nmap -sS h2
```

The controller will log alerts to `traffic_log.csv` and print them in the terminal:
```
🚨🚨 IDS ALERT | 2026-01-31 14:32:05 | 10.0.0.1:54321 ⇄ 10.0.0.2:80 | TCP | PRED=DoS
✅ Flow OK | 10.0.0.1:12345 ⇄ 10.0.0.2:443 | TCP | PRED=BENIGN
```

---

## ML Features Used

The model uses 8 flow-level features extracted in real time:

| Feature | Description |
|---|---|
| `Protocol` | IP protocol number (TCP=6, UDP=17, ICMP=1) |
| `Flow Duration` | Total duration of the flow (seconds) |
| `Tot Fwd Pkts` | Total packets in the forward direction |
| `Tot Bwd Pkts` | Total packets in the backward direction |
| `TotLen Fwd Pkts` | Total bytes in the forward direction |
| `TotLen Bwd Pkts` | Total bytes in the backward direction |
| `Flow Pkts/s` | Packets per second (both directions) |
| `Flow Byts/s` | Bytes per second (both directions) |

---

## Dataset

This project uses the **InSDN dataset**, a labelled SDN-specific network traffic dataset containing normal traffic and multiple attack types (DoS, Probe, R2L, U2R, etc.).

- Paper: [InSDN: A Novel SDN Intrusion Detection Dataset](https://ieeexplore.ieee.org/document/9187143)
- Available on Kaggle: search `InSDN dataset`

---

## Results (summary)

| Model | Task | Macro F1 | Notes |
|---|---|---|---|
| Random Forest | Binary | ~0.97 | Best overall |
| Extra Trees | Binary | ~0.96 | Slightly faster |
| Random Forest | Multi-class | ~0.93 | Top-3 attack classes |
| Hist. Gradient Boosting | Multi-class | ~0.94 | Best multi-class |

> Full metrics, confusion matrices, and ROC/PR curves are in the notebook.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

**Abdellahi Ahmed Zerough**  
Engineering student in Information Systems Security — ENSIAS, Rabat  
[GitHub](https://github.com/abdallahi34) · [LinkedIn](https://www.linkedin.com/in/abdellahi-ahmed-zerough/)
