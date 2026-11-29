# AegisNet  
### Neural Network–Driven Real-Time Network Flow Anomaly Detection

AegisNet is an AI-powered anomaly detection system for network traffic, built using **PyTorch**, **FastAPI**, and an interactive **SOC-style dashboard**.  
It uses an autoencoder to score network flow behaviour in real time, helping detect suspicious or abnormal activity.

---

## Features
- **Autoencoder-Based Anomaly Detection**  
  Learns normal network behaviour and scores deviations.

- **FastAPI Inference Server**  
  REST API for single and batch flow scoring.

- **Interactive Web Dashboard**  
  Live anomaly scores, recent flows, model device status.

- **Flow Monitoring Agent (Optional)**  
  Reads system network activity and streams it to the inference service.

- **Extensible Modular Design**  
  Swap out models, add sensors, expand UI.

---

## 📁 Project Structure
AegisNet/
│
├── aegisnet/
│ └── models/
│ └── autoencoder.py
│
├── static/
│ └── style.css
│
├── templates/
│ └── dashboard.html
│
├── inference_service.py
├── anomaly_scorer.py
├── train_autoencoder.py
├── flow_agent.py
├── requirements.txt
└── README.md


---

## 🔧 Installation

### 1. Clone the repository
```bash
git clone https://github.com/CutbackTG/AegisNet.git
cd AegisNet
```

2. Create a virtual environment
```bash
python -m venv .venv
```

3. Activate it

Windows (PowerShell):
```bash
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:
```bash
source .venv/bin/activate
```

4. Install dependencies
```bash
pip install -r requirements.txt
```

## Training the Autoencoder

To train a fresh AegisNet model:

python train_autoencoder.py

This will generate:
autoencoder.pt

Which contains:
Model weights
Feature list
Normalization mean & std
Input dimensions

## Running the Inference Server

Start the backend + dashboard:

uvicorn inference_service:app --reload --port 8000


## Open the dashboard:
```bash
http://127.0.0.1:8000
```

## REST API Usage

Score a single flow
```bash
curl -X POST http://127.0.0.1:8000/score \
  -H "Content-Type: application/json" \
  -d "{\"features\": {
    \"bytes_in\": 1200,
    \"bytes_out\": 900,
    \"packets\": 22,
    \"duration\": 0.52,
    \"src_port\": 443,
    \"dst_port\": 52213,
    \"protocol\": 6
  }}"
  ```
## Score multiple flows
```bash
curl -X POST http://127.0.0.1:8000/score_bulk \
  -H "Content-Type: application/json" \
  -d "{\"flows\": [...]}"
  ```

## Dashboard Screenshot

(Insert screenshot here)

## Achitecture Overview

1. Autoencoder (PyTorch)

Learns normal flow behaviour.
Anomaly = high reconstruction error.

2. Anomaly Scorer

Loads model
Applies normalization
Computes anomaly scores

3. FastAPI Inference Server

Routes:

/score
/score_bulk
/ UI dashboard
/ui/score GUI form submit

4. Flow Agent

Optional background agent for real-time local monitoring.

## Configuration

You can adjust:
Suspicious threshold (default 0.05)
Feature set
Dashboard layout
Flow agent behaviour

## Input validation

`/ingest`, `/score`, `/score_bulk` and the dashboard form use the same
seven required model inputs. Values must be finite and between 0 and
10¹². Ports must be integers from 0 to 65535 and protocol numbers must
be integers from 0 to 255. Batch requests accept 1–256 flow records.
Invalid input returns HTTP 422 before scoring.

## Evaluation scope

AegisNet is a local prototype for passive monitoring. Keep the service on
loopback and use synthetic or authorised telemetry. The dashboard and
ingest API currently have no authentication. Use only model checkpoints
you trained or obtained from a trusted source.

The connection-table collector estimates per-connection traffic by
distributing host-wide counters across sampled connections. Treat its
traffic volumes as estimates when evaluating scoring and alert quality.
### Packet capture

The packet collector captures passively in-process with Scapy. It reads
TCP/UDP headers and sends flow metadata to the local API. It requires no
Wireshark, TShark, PyShark or external capture executable.

```bash
python pcap_agent.py --list-interfaces
python pcap_agent.py --interface INTERFACE_NAME
```

With no arguments the collector lists interfaces and prompts for one.
Linux uses native packet sockets and requires packet capture permissions.
Windows packet capture requires the Npcap driver. For driver-free Windows
monitoring use `python flow_agent.py`, which samples OS connection tables
and estimates traffic volumes from host-wide counters.

Before a sensitive-network pilot, establish sensor and operator identity,
encrypted transport, durable audit records, and an offline installation
procedure. Set detection targets on representative benign traffic and
labelled anomaly cases. Record false alerts per hour, detection recall,
and ingestion-to-alert latency on a repeatable evaluation dataset.

## Contributing

Fork the repo

Create a new branch

Commit clean changes

Open a pull request

## License

MIT License recommended.
