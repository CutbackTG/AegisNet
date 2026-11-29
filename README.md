# AegisNet

AegisNet 0.1.3 is a Windows prototype for passive network monitoring. It flags unusual connections in a live dashboard and can ask Microsoft Defender to scan the local executable associated with an eligible alert.

## Capabilities in 0.1.3

| Capability | What AegisNet does |
| --- | --- |
| Live monitoring | Samples established TCP connections and reports process names when available. Per-connection traffic volumes are estimates derived from system-wide counters. The default collector runs without Wireshark, TShark or Npcap. |
| Optional packet capture | Collects TCP and UDP flow metadata from a selected interface. On Windows this mode requires Npcap. The collector sends flow metadata to the local service without packet payloads. |
| Anomaly detection | Scores each flow with a bundled PyTorch model trained on sample data. Separate rules can label some patterns and explain why they triggered. |
| Live dashboard and local API | Groups repeated observations and shows the program, destination IP and port, anomaly score, and reason for a flag. Pause the feed to review a row. Accepts manual scoring through the dashboard and single or batch requests through the API. |
| Microsoft Defender handoff | **Review scan** matches an eligible TCP alert to a live local connection and shows the executable path for confirmation. AegisNet logs the request and command outcome and shows them in the status wheel and recent scan history. Defender reports findings in Windows Security. |
| Windows installation | The 64-bit installer bundles Python, CPU inference, the demo model and the dashboard. It adds a Start menu shortcut and can upgrade 0.1.2 in place. |

## Verification and limits

The Windows build verified an in-place upgrade from 0.1.2, checked that the dashboard displayed the new connection details and Defender wheel, and scored a sample flow with the bundled model. Synthetic checks covered connection grouping, the dashboard traffic filter, and revised alert rules. Defender error handling was tested with simulated failures. Alert rates on everyday traffic and successful Defender scans on the target PC still need verification.

An unusual score is a lead for investigation. Real-world detection accuracy and false-alert rates are still unknown. The current build is suited to local evaluation. Managed deployment would need authenticated access and testing on representative traffic.

## Windows installer

The [Windows installer workflow](https://github.com/CutbackTG/AegisNet/actions/workflows/windows-installer.yml)
builds `AegisNet-Update-0.1.3-x64.exe`. Download the
[Windows x64 update ZIP](https://github.com/CutbackTG/AegisNet/actions/runs/46263405198/artifacts/15310809695)
and extract it. If AegisNet is running, press Ctrl+C in its console before running
the update. Setup reuses the existing installation directory and Start menu
shortcut. The same installer can also perform a fresh installation.
Installation is per user. The bundle includes Python, CPU inference, the
dashboard and a demo model trained on the sample data.

Open **AegisNet** from the Start menu to start the local server and
connection-table collector. The dashboard opens in your default browser.
Press Ctrl+C in the AegisNet console to stop both processes. Uninstall
AegisNet through **Settings → Apps → Installed apps**.

For optional packet capture, install Npcap and run the following in
PowerShell while the local server is running:

```powershell
& "$env:LOCALAPPDATA\Programs\AegisNet\AegisNet.exe" --packet-capture --list-interfaces
& "$env:LOCALAPPDATA\Programs\AegisNet\AegisNet.exe" --packet-capture --interface "INTERFACE_NAME"
```

## Quick start

Run these commands from the repository root.

```bash
git clone https://github.com/CutbackTG/AegisNet.git
cd AegisNet
python -m venv .venv
```

Activate the environment on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux:

```bash
source .venv/bin/activate
```

Install the dependencies and train a demo model on the included sample flows:

```bash
python -m pip install -r requirements.txt
python train_autoencoder.py
python -m uvicorn inference_service:app --host 127.0.0.1 --port 8000
```

Training writes `autoencoder.pt`, which the service loads at startup. Use
checkpoints you trained or obtained from a trusted source.

Open the [dashboard](http://127.0.0.1:8000/dashboard) to score a flow manually.
Alternatively, activate the same environment in a second terminal and run
`python test_client.py` to send sample single and batch requests.

## Reading the live feed

Version 0.1.3 groups repeated observations of the same connection within the
latest 64 events. The row shows the latest observation, the reported program,
destination and port, and the reason for a flag when available. The default
collector excludes loopback traffic to and from AegisNet's dashboard port.

The default collector marks its traffic counters as estimates. Destination
fan-out and volume heuristics run on packet-derived observations. A port-scan
heuristic counts distinct ports on the same destination. The demo model can
still flag normal traffic.

## Collect live flows

| Mode | What it collects | Requirements |
| --- | --- | --- |
| `flow_agent.py` | Established TCP connections and estimated traffic volumes. It distributes host-wide network counters across sampled connections. | Python dependencies and permission to read connection tables. On Windows, this mode runs without Npcap. |
| `pcap_agent.py` | TCP and UDP flow metadata derived from packets on the selected interface. | Scapy and capture permissions. Linux uses native packet sockets. Windows requires the Npcap driver. |

The packet collector runs in the AegisNet process without Wireshark, TShark,
PyShark, or an external capture executable. It sends flow metadata to the
local API and does not send packet payloads.

With the API running, start one collector in a second terminal:

```bash
python flow_agent.py
```

For packet-based monitoring, list interfaces and pass the desired name:

```bash
python pcap_agent.py --list-interfaces
python pcap_agent.py --interface "INTERFACE_NAME"
```

Running `python pcap_agent.py` without arguments lists interfaces and prompts for
one. Replace `INTERFACE_NAME` with the name shown for your adapter.

## Microsoft Defender handoff

Version 0.1.2 adds a status wheel and recent scan activity above the live feed.
The wheel reflects AegisNet's local audit log. A finished scan command directs
you to Windows Security for Defender's findings. Scans require confirmation. Version 0.1.3 distinguishes a scan timeout,
a Defender command error, and a PowerShell launch failure. Error details are
recorded in the local audit log.

On Windows, eligible TCP alerts show **Review scan** in the loopback dashboard.
AegisNet matches the alert against a live local connection and asks Windows for
the owning executable. Review the path and confirm to request a Microsoft
Defender Antivirus custom scan. The action requires an active Defender
installation and sufficient Windows permissions. If the connection has closed,
the executable may no longer be attributable.

Scan requests and command outcomes are recorded locally at
`%LOCALAPPDATA%\AegisNet\defender-audit.jsonl`. Review findings in Windows
Security. A completed command is separate from Defender's malware verdict.

## REST API

Interactive API documentation is available at
[localhost:8000/docs](http://127.0.0.1:8000/docs).

| Endpoint | Request |
| --- | --- |
| `POST /score` | One flow in a `features` object. |
| `POST /score_bulk` | Between 1 and 256 flow objects in a `flows` array. |
| `POST /ingest` | A `features` object and a `meta` object for collector metadata, such as agent ID, IP addresses and timestamp. |
| `GET /defender/status` | Recent scan audit events for the local status wheel. |
| `GET /live` | Server-sent events for the dashboard's live feed. |

Example `POST /score` body:

```json
{
  "features": {
    "bytes_in": 1200,
    "bytes_out": 900,
    "packets": 22,
    "duration": 0.52,
    "src_port": 443,
    "dst_port": 52213,
    "protocol": 6
  }
}
```

These seven features are required. Numeric values must be finite and between
zero and 10¹². Ports must be integers from 0 to 65535 and IP protocol numbers
must be integers from 0 to 255. Invalid input returns HTTP 422 before scoring.
The current prototype marks scores above `0.05` as suspicious.

## API resource limits

The local service accepts up to eight simultaneous write requests and eight
live dashboard streams per server process. Write requests have a 256 KiB body
limit and five seconds to upload the body. Requests beyond available capacity
receive HTTP 429 with a retry hint. Oversized or slow uploads receive HTTP 413
or 408 respectively.

## Evaluation scope

Run the prototype on loopback with synthetic or authorised telemetry. Access to
the dashboard and ingest API is currently unauthenticated. The included sample
data supports a demo run. A buyer evaluation needs representative traffic and
labelled anomaly cases.

Before a sensitive-network pilot, establish sensor and operator identity,
encrypted transport, durable audit records, and an offline installation
procedure. Use a repeatable dataset to measure false alerts per hour, detection
recall, and ingestion-to-alert latency.

## Source layout

| File | Role |
| --- | --- |
| `train_autoencoder.py` and `aegisnet/models/autoencoder.py` | Model training and architecture. |
| `anomaly_scorer.py` and `threat_classifier.py` | Reconstruction scoring and heuristic alerting. |
| `inference_service.py` and `schemas.py` | API, dashboard routes and input validation. |
| `flow_agent.py` and `pcap_agent.py` | Connection-table and packet-based collectors. |

## Contributing

Fork the repository, create a branch, and open a pull request with a description
of the change and how you verified it.
