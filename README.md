# Hunting for Lean Teams (H4L)

This workspace now contains a small, tested prototype for turning honeypot and network-security logs into research-ready signals:

- Parse Cowrie, Dionaea, Suricata EVE JSON, Zeek `conn.log`/`http.log`/`dns.log` JSON, generic NDJSON, and T-Pot-normalized JSON for managed honeypot/NSM/tool services.
- Extract IOCs from structured fields and attacker commands.
- Aggregate activity into attacker sessions.
- Correlate actors by IP across sensors, while preserving source/destination roles and IP scope.
- Map observable behaviors to selected MITRE ATT&CK techniques.
- Score risky sessions with transparent heuristics plus dependency-free robust anomaly scoring.
- Generate Markdown or JSON reports for experiment notes, SIEM enrichment, or later model training.

## Results

Data: one month of attack traffic from a public [T-Pot](https://github.com/telekom-security/tpotce) multi-honeypot sensor on Google Cloud, converted into **68,373 per-endpoint behavior windows**.

**Temporal evaluation.** Unsupervised detectors are fit on benign windows from earlier traffic and tested on later traffic (47,859 train / 20,512 test windows; test set 6,939 benign, 13,573 malicious by weak label).

| Scorer | ROC-AUC | PR-AUC |
| --- | ---: | ---: |
| River Half-Space Trees | 0.883 | 0.932 |
| Isolation Forest | 0.897 | 0.933 |
| Isolation Forest (log-scaled features) | **0.901** | **0.938** |

**Leakage check.** The weak labels come from rules, so the label-defining features were removed from the model input and the evaluation was rerun. Log-scaled Isolation Forest ROC-AUC moved from 0.9014 to 0.9010 (PR-AUC 0.938 to 0.936), so the signal comes from behavioral features such as byte volumes, peer fan-out and port spread, not from the labels.

**Operational findings.** Ranking quality did not carry over to fixed thresholds:

- A threshold set for a 10% false-positive rate on a calibration slice produced 14.3% on later held-out traffic (precision 0.92, recall 0.79).
- Thresholds tuned for a budget of 50 alerts per day kept recall at or below 14% on every T-Pot export tested.

**Host sensor.** The Rust/Aya eBPF sensor was run as a live capture on a Linux workstation (process, file and network-connect events). On the research server, readiness and replay tests passed; live attach there is pending privileged access.

**Limitations.** Labels are weak, rule-derived proxies; benign honeypot traffic is not the same as normal endpoint behavior; the leakage check predates the 11 eBPF-derived features and should be rerun with them; LLM alert summaries have not yet been validated against human triage.

Full commands and numbers: [docs/ml-edr-phase.md](docs/ml-edr-phase.md) and [docs/ebpf-mvp.md](docs/ebpf-mvp.md).

## Team and Acknowledgments

H4L was built at California State University, Los Angeles by **Nicholas Lee**, **Agustin Liscano** and **David Nunes-Childs**.

- **Nicholas Lee** led the team and proposed the original project idea.
- **Agustin Liscano** deployed the T-Pot honeypot on Google Cloud and collected the attack data.
- **David Nunes-Childs** built the log normalization and SIEM pipeline, the machine-learning detection framework, the Rust eBPF host sensor, the pipeline that feeds alerts to the local LLM, and the dashboard.

This work began in an NSF-funded summer research program in data science at Cal State LA. Faculty advisor: Dr. Ming Wang.

## Quick Start

```bash
PYTHONPATH=src python3 -m h4l analyze sample_logs/honeypot.ndjson
```

JSON output:

```bash
PYTHONPATH=src python3 -m h4l analyze --format json sample_logs/honeypot.ndjson
```

MISP-style IOC attributes:

```bash
PYTHONPATH=src python3 -m h4l analyze --format misp sample_logs/honeypot.ndjson
```

The MISP-style export keeps private, documentation, and reserved test indicators as `to_ids: false`; real globally routable indicators remain detection-eligible.

Splunk HEC-compatible events:

```bash
PYTHONPATH=src python3 -m h4l analyze --format splunk sample_logs/honeypot.ndjson
```

To send directly to Splunk HTTP Event Collector:

```bash
SPLUNK_HEC_URL=https://splunk.example:8088 \
SPLUNK_HEC_TOKEN=TOKEN \
SPLUNK_INDEX=honeypot \
PYTHONPATH=src python3 -m h4l analyze --format splunk sample_logs/honeypot.ndjson
```

For continuous near-real-time ingestion (the Splunk counterpart to `wazuh-stream`),
tail appended log files into a Splunk HEC-format NDJSON stream. The output file can
be picked up by a Splunk file monitor, and events are also pushed to HEC when
credentials are supplied:

```bash
PYTHONPATH=src python3 -m h4l splunk-stream \
  /srv/h4l/demo/source.ndjson \
  --output build/splunk-live/events.ndjson \
  --poll-seconds 1

SPLUNK_HEC_URL=https://splunk.example:8088 \
SPLUNK_HEC_TOKEN=TOKEN \
PYTHONPATH=src python3 -m h4l splunk-stream \
  /srv/h4l/demo/source.ndjson --once
```

Wazuh-friendly newline-delimited JSON:

```bash
PYTHONPATH=src python3 -m h4l analyze --format wazuh sample_logs/honeypot.ndjson
```

MISP API handoff and Wazuh CDB list generation are available through
`misp-push` and `misp-pull`. A Wazuh/OpenSearch saved-object dashboard bundle is
available under `deploy/wazuh/dashboard` for a single view over signature/MISP
findings, ML alerts, and eBPF EDR telemetry. Test it locally first with
`bash scripts/local-wazuh-dashboard-smoke.sh`, or run the near-real-time local
tailer with `bash scripts/local-wazuh-dashboard-live.sh`, then serve the
generated preview directory with Python's static file server. See
[docs/wazuh-misp-integration.md](docs/wazuh-misp-integration.md) and
[deploy/wazuh](deploy/wazuh).

The planned Splunk-vs-Wazuh research baseline and presentation demo runbook are
tracked in
[docs/splunk-wazuh-comparison-demo.md](docs/splunk-wazuh-comparison-demo.md).

Run tests:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Endpoint ML Workflow

Use Pixi for the Python ML environment:

```bash
pixi run test
pixi run dataset-sample
pixi run train-sample
pixi run score-sample
pixi run evaluate-sample
pixi run tune-sample
pixi run ml-loop
```

The sample workflow writes ignored local artifacts under `data/ml/` and
`data/models/`. It converts parsed honeypot/NSM events into protected-endpoint
time windows, trains an anomaly model, and scores windows into machine-learning
alerts.

Training now evaluates River Half-Space Trees and Isolation Forest variants.
By default, `--scorer auto` saves the stronger scorer when weak-label ROC-AUC
clears the River baseline; use `--scorer river` or
`--scorer isolation-forest-log1p` to force a scorer for comparison.

Use `evaluate` for temporal train/test splits before changing model behavior:

```bash
pixi run python -m h4l evaluate data/ml/tpot-windows.json --format markdown
```

Evaluation excludes placeholder timestamps before year 2000 by default and
reports ROC-AUC, PR-AUC, threshold precision/recall/F1, false-positive rate,
alert volume, severity split, and best scorer by metric.

Use `tune` or the loop script to select thresholds on a calibration slice before
checking held-out test metrics:

```bash
pixi run python -m h4l tune data/ml/tpot-windows.json --format markdown
pixi run python -m h4l tune data/ml/tpot-windows.json --threshold-objective target-fpr --target-fpr 0.10 --format markdown
ML_LOOP_OUT_DIR=/tmp/ml-edr-loop scripts/ml-edr-loop.sh
```

The default tuning objective is `best-f1`, which is useful for comparing model
families but can produce high alert volume. Use `--threshold-objective
target-fpr` or `--threshold-objective target-alerts-per-day` when the threshold
needs to respect an operational false-positive or alert-budget constraint. The
loop script runs all three objectives for each tractable local T-Pot export.

For real T-Pot exports, start by building an endpoint-window dataset:

```bash
pixi run python -m h4l dataset --source tpot \
  --protected-cidr 10.0.5.0/24 \
  --output data/ml/tpot-windows.json \
  --db data/h4l-web.duckdb \
  /path/to/tpotce/data
```

Replace `10.0.5.0/24` with the defended host or sensor network for the
deployment being evaluated.

Train and score against that dataset:

```bash
pixi run python -m h4l train data/ml/tpot-windows.json \
  --model-dir data/models/tpot-baseline \
  --db data/h4l-web.duckdb

pixi run python -m h4l score data/ml/tpot-windows.json \
  --model data/models/tpot-baseline/model.joblib \
  --output data/ml/tpot-alerts.json \
  --db data/h4l-web.duckdb
```

For live or replayed network scoring, use the same model with either a pcap file
or a Linux packet interface:

```bash
pixi run python -m h4l live-sensor \
  --model data/models/tpot-baseline/model.joblib \
  --protected-cidr 10.0.5.0/24 \
  --pcap captures/sample.pcap

sudo pixi run python -m h4l live-sensor \
  --model data/models/tpot-baseline/model.joblib \
  --protected-cidr 10.0.5.0/24 \
  --interface eth0
```

The local web UI now includes an `ML Alerts` page and stores model metadata,
endpoint windows, and scored alerts in DuckDB when `--db` is provided. Use
[config/endpoint-detection.example.toml](config/endpoint-detection.example.toml)
as a starting point for local sensor settings; keep host-specific copies out of
git as `config/endpoint-detection.toml`.

## Rust eBPF Sensor MVP

The repository now includes the first Rust host-sensor MVP path:

```bash
cargo build -p ebpf-sensor
target/debug/h4l-ebpf check --config config/ebpf-sensor.toml
target/debug/h4l-ebpf capture --config config/ebpf-sensor.toml --dry-run
target/debug/h4l-ebpf import sample_logs/ebpf-events.ndjson --db /tmp/h4l-ebpf.duckdb
PYTHONPATH=src python3 -m h4l dataset --source ebpf \
  --protected-cidr 10.0.5.0/24 sample_logs/ebpf-events.ndjson
```

The implemented path covers the shared eBPF event schema, argument redaction,
NDJSON replay/import, DuckDB raw-event storage, Python eBPF parsing, eBPF-backed
endpoint-window features, web UI visibility through `/ebpf-events`, a fixed
ring-buffer wire decoder, and an optional Aya userspace live loader:

```bash
cargo build -p ebpf-sensor --features live-ebpf
bash scripts/build-ebpf-sensor.sh
sudo target/release/h4l-ebpf capture \
  --config config/ebpf-sensor.toml \
  --probe-object crates/ebpf-sensor-ebpf/target/bpfel-unknown-none/release/ebpf-sensor-ebpf \
  --duration-seconds 60 \
  --stream-output logs/raw/ebpf-live-stream.ndjson
```

The kernel probe crate is intentionally outside the default workspace. It needs
nightly Rust with `-Z build-std=core` for the `bpfel-unknown-none` target and a
Linux host with BTF/ring-buffer support plus root or equivalent BPF capabilities.
The current probes emit a stable kernel/userspace wire record and extract
process `comm`, exec filename, openat filename/access type, IPv4 connect peer
IP/port, uid/gid, and pid. The live loader also opportunistically enriches
binary/argv for pid-bearing events from `/proc/<pid>/exe` and
`/proc/<pid>/cmdline` when the process is still present. Use
`--stream-output PATH` for strict live SIEM demos; it appends and flushes each
event as it arrives while `--output PATH` remains available for final batch
files.
IPv6 peer extraction and deeper argv capture remain the next telemetry
hardening steps.

See [docs/ebpf-mvp.md](docs/ebpf-mvp.md) for the MVP boundaries and live probe
workflow.

The eBPF MVP has also been deployed to the research server under
`~/nsf_research_ebpf` for remote validation. Non-root readiness, dry-run,
sample import, and replay-to-DuckDB tests passed there on 2026-06-16. Live
kernel attach still requires an authenticated sudo session or a narrowly scoped
sudoers rule because the server disables unprivileged BPF loading. The remote
runbook and observed results are tracked in
[docs/ebpf-mvp.md](docs/ebpf-mvp.md#research-server-deployment).

Current implementation and validation notes are tracked in
[docs/ml-edr-phase.md](docs/ml-edr-phase.md). The recommended path for moving
from pull-based remote collection to safer near-real-time streaming is tracked
in [docs/realtime-honeypot-ingest.md](docs/realtime-honeypot-ingest.md).

## Remote Honeypot Deployment

The first deployment target is a remote Cowrie SSH honeypot with pull-based log
collection back into this repository:

- Deployment bundle: [deploy/remote-honeypot](deploy/remote-honeypot)
- Collector: [scripts/collect-remote-cowrie.sh](scripts/collect-remote-cowrie.sh)
- Raw logs: `logs/raw/cowrie/<host>/` (ignored by git)
- Generated reports: `logs/reports/` (ignored by git)

After the remote container is running:

```bash
HONEYPOT_HOST=REMOTE HONEYPOT_USER=user scripts/collect-remote-cowrie.sh
```

This pulls `cowrie.json` audit events from the remote host and writes a current
analysis report locally.

## T-Pot CE Integration

T-Pot CE can be used as a multi-honeypot sensor feeding this analyzer:

- Upstream platform: <https://github.com/telekom-security/tpotce>
- Integration notes: [deploy/tpotce](deploy/tpotce)
- Collector: [scripts/collect-remote-tpot.sh](scripts/collect-remote-tpot.sh)
- Raw logs: `logs/raw/tpot/<host>/` (ignored by git)

After T-Pot is running on the remote host:

```bash
TPOT_HOST=REMOTE TPOT_USER=user scripts/collect-remote-tpot.sh
```

To analyze an exported T-Pot data directory directly:

```bash
PYTHONPATH=src python3 -m h4l analyze --source tpot /path/to/tpotce/data
```

## Research Direction

The current implementation is intentionally explainable. It gives a baseline that can be measured before adding heavier ML:

1. Build a labeled corpus from honeypot sessions.
2. Compare rule-only scoring, robust anomaly scoring, Isolation Forest, and command-sequence models.
3. Measure alert precision, analyst review cost, and discovery of novel command sequences.
4. Feed high-confidence IOCs into MISP, Wazuh, Security Onion, or another open SIEM workflow.

See [docs/research-notes.md](docs/research-notes.md) for source-backed notes and next experiments.
