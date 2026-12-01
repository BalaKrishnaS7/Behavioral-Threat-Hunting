# Log Sentinel architecture

## From request to alert

```mermaid
flowchart LR
    N[Nginx access.log] --> R[Read-only file tailer]
    R --> D[Python detector]
    D --> J[JSON alert log]
    D --> T[Legacy text alert log]
    J --> I[Python incident summaries]
    T --> H[Legacy dashboard and portal]
    D --> M[Internal metrics endpoint]
    M --> P[Prometheus]
    P --> G[Grafana]
    J --> A[Alloy]
    N --> A
    A --> L[Loki]
    L --> G
```

In the root Compose stack, Nginx writes its actual combined access log to the `nginx_logs` volume. Sentinel mounts it read-only. In the full profile the HTTP generator sends requests to Nginx. The offline simulator writes a separate fixture file. This separation makes a live demo exercise the same ingestion path as real traffic.

## Detection and correlation

`log-sentinel/sentinel.py` is the entry point for the CLI and the existing evaluation harness. Its `process_line` method connects the following modules in `sentinel_core/`.

| Module | Responsibility and reason |
| --- | --- |
| `config.py` | Loads YAML and preserves existing defaults and threshold validation. |
| `ingestion.py` | Waits for the input, reads complete lines, and follows a replacement or observed truncation. The detector never creates or truncates Nginx's log. |
| `parsing.py`, `signatures.py` | Parse combined/common records, normalize paths, and match the five existing rule files in their original order. |
| `detection.py`, `scoring.py` | Maintain the per-IP history, moving baseline, rate and 404 windows, new-endpoint and user-agent checks. Assign risk scores and reason codes before applying severity and duplicate filters. |
| `alerts.py` | Writes one UTF-8 JSON object per emitted alert to `data/alerts.jsonl`. The record includes an emission ID, UTC emission timestamp, legacy local time, type, score, severity, reasons, source IP, and available detector evidence. Also writes the existing text format so historical logs and the dashboard remain usable. |
| `incidents.py` | Shares one correlation function between the legacy dashboard and an offline JSON reader. It sorts alerts by time per IP and joins successive alerts up to ten minutes apart. Summaries preserve the incident ID, start/end, count, types, maximum score, severity, and first four distinct reasons. |
| `metrics.py` | Serves process-local Prometheus counters using the Python standard library. The HTTP handler reads counters without opening logs or running detection. |

Run `python -m sentinel_core.incidents data/alerts.jsonl` from `log-sentinel/` for incident summaries. Run the existing evaluation scripts there to score the same labeled dataset before and after changes. Evaluation instantiates the detector without starting the HTTP server or tailer.

## Input, restart and metrics

Compose sets `LOG_FILE=/var/log/nginx/access.log` and persists `SENTINEL_CHECKPOINT` in the writable data directory. The first run reads the existing file from its beginning. A restart resumes at the saved byte offset for the same file. The engine saves the offset after processing a complete line. A crash between output and checkpoint can replay that line, and logs rotated away during downtime require an archive replay. Behavioral history and metrics restart with the process. The two alert outputs are separate file appends.

For local fixture use, the default config tails `data/test_access.log` from its end when present. On Linux bind mounts, set `SENTINEL_UID` and `SENTINEL_GID` to the owner of `log-sentinel/data/` if the default 1000:1000 lacks write access.

Prometheus scrapes `sentinel:9108/metrics` inside Compose. The local Python CLI binds `127.0.0.1:9108`. The counters cover nonblank, noncomment input lines, parse failures, suppressed duplicates, and emitted alerts by category and severity. IPs, paths, and user agents stay in evidence records to keep metric labels bounded.

## SOC dashboard

The default Compose stack opens Grafana as the analyst workspace. Alloy reads the Nginx access file and Sentinel JSON alerts from read-only mounts, persists its file positions, and ships both streams to Loki. Alert timestamps use UTC emission time. The only application index labels are job and severity. Dashboard queries extract IP, incident ID, type, score and reasons from JSON at query time. Incident IDs follow the ten-minute gap rule and the engine reconstructs the current per-IP sequence from its alert file on startup.

The request count includes Nginx records collected in the selected interval. Alert counts, distribution, incident rankings and log views use the severity filter. Monitoring panels describe the whole engine. Detection latency measures parsing and detection on parsed requests, CPU uses process CPU time, and Linux resident memory comes from procfs. Service health measures Prometheus scrape success. Grafana refreshes every five seconds.

The detector retains the 4,096 most recently seen source IPs, 128 paths and 128 user agents per source, and 10,000 duplicate fingerprints. Evicted sources relearn their baseline. Incident numbering still retains one entry per source with emitted alerts. Startup rebuilds it by streaming existing JSON alerts at the first emission. Invalid historical records are counted and reported.
