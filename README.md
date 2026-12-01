# Log Sentinel — Behavioral Threat Hunting

Log Sentinel follows a request from an Nginx access log to a scored alert in Grafana. An analyst can inspect the matching rule or behavioral reason, see other alerts from the same source, and return to the original request. The default deployment is a six-service local security operations center (SOC) demo.

## Architecture and technology stack

```mermaid
flowchart LR
    N[Nginx access log] --> S[Python Sentinel]
    N --> A[Grafana Alloy]
    S --> J[JSON alert file]
    J --> A
    A --> L[Loki]
    P[Prometheus] -->|scrapes metrics| S
    G[Grafana] -->|queries logs| L
    G -->|queries metrics| P
```

| Component | Responsibility |
| --- | --- |
| Nginx | Serves the demo site and records actual HTTP requests on a shared volume. |
| Python and PyYAML | Read the log, load configuration and rules, track per-IP behavior, score findings and assign incident IDs. |
| Grafana Alloy and Loki | Alloy tails the access and alert files, preserves their timestamps and ships them to Loki for search. IPs, paths and incident IDs remain fields. |
| Prometheus | Scrapes the engine at `sentinel:9108/metrics` and records service scrape health. |
| Grafana | Provisions both data sources and a dark SOC dashboard. The time picker selects the investigation window. Severity filters apply to alert evidence. |
| Docker Compose and GitHub Actions | Compose runs the services locally. CI defines unit, regression, integration and browser checks. |

## Features and detection methodology

```mermaid
flowchart LR
    R[Complete log line] --> P[Parse and normalize]
    P --> S[Signature rules]
    P --> B[Per-IP behavior]
    S --> E[Score and explain]
    B --> E
    E --> F[Severity and duplicate filters]
    F --> I[Assign incident and write alert]
```

- **Signatures** match case-insensitive patterns for SQL injection, cross-site scripting, path traversal, command injection and scanner user agents. A request can trigger several categories. A match identifies suspicious evidence and does not establish that a request succeeded.
- **Behavioral checks** track new paths, new user agents, bursts and repeated 404s. With the shipped settings, the 61st request in 60 seconds crosses the rate threshold. A new endpoint becomes noteworthy after 15 prior requests from the same IP. [Configuration](log-sentinel/config.yaml)
- **Scoring and correlation** preserve the reason behind each alert. Scores at or above 80 are critical. Emitted alerts from one IP share an incident while successive gaps stay within ten minutes. The engine writes searchable JSON lines and a compatibility text log.
- **The 13 dashboard panels** cover monitored requests, threats, critical alerts, attack distribution, timeline, suspicious IPs, correlated incidents, live logs, scores and reasons, detection latency, CPU, resident memory and service health. Request counts come from Nginx logs. Latency measures parsing and detection in Python.

## Installation and demo

Use this refactored checkout, Docker with the Compose plugin, and Python 3 for the host-side demo script. Python 3.11 is the CI version. Run from the repository root. On Linux, if the data directory is owned by your account and its UID or GID differs from 1000, first run `export SENTINEL_UID=$(id -u) SENTINEL_GID=$(id -g)`.

```sh
docker compose up --build -d
python log-sentinel/tests/soc_smoke.py
```

1. Open [Security Operations](http://127.0.0.1:3000/d/primary-security-overview) and select **Last 5 minutes**. The script sends identifiable, controlled HTTP requests to the local demo site.
2. Select **WARNING** and inspect the scanner alert. Switch to **CRITICAL** and read the SQL signature reason. Return to **All** to see how the source IP ties the evidence together.
3. In Grafana Explore, select Loki and search the same demo marker in `{job="nginx"}` and `{job="sentinel"}`. If the dashboard looks empty, check the time window, then run `docker compose ps` and `docker compose logs --tail 30 sentinel alloy loki`.
4. Stop with `docker compose down`. Named volumes retain service data. Engine output and its input checkpoint reside in `log-sentinel/data/`.

Only Nginx (8088) and Grafana (3000) publish host ports in the default stack, both on loopback. Local viewing requires no login. Set `GRAFANA_ADMIN_PASSWORD` before the first startup if you need a known administrator password. The optional `demo` profile adds continuous traffic. Portal and Homarr profiles preserve legacy layouts and bookmarks for migration. They require installation-specific credentials.

## Verification and results

For engine development, activate a Python virtual environment, then run:

```sh
python -m pip install -r log-sentinel/requirements.txt
python -m unittest discover -s log-sentinel/tests -v
python log-sentinel/tests/compose_smoke.py
python log-sentinel/tests/compare_baseline.py
```

The final technical review recorded 12 passing Linux unit tests. Windows passed 11 and skipped the open-file rename test. The Docker integration test recovered a request made while Sentinel was stopped. Live tests verified both severity filters and all 13 panel queries. A separate Edge test confirmed the panel titles, category names, incident IDs and visible risk evidence.

The baseline comparison requires Git history containing `9389ae3`. All 280 seeded records matched the original detector in parsed fields, alert contents and emission decisions. With 86 true positives, 120 true negatives, zero false positives and 74 false negatives, precision was 100%, recall 53.75% and F1 0.6992. These are synthetic evaluation results. [Evaluation harness](log-sentinel/evaluation/README.md)

## Limitations

- Some synthetic attack fixtures contain spaces inside the request target and fail parsing before any rule runs. A representative, separately versioned dataset would improve evaluation.
- Detection uses processing-time windows and per-IP identity. Fast replay, shared proxies, client changes and restarts can affect behavioral alerts. Evicted sources must relearn their history.
- A crash between writing an alert and saving the input offset can cause replay. Local logs need rotation. Incident numbering retains state for each source that has emitted alerts.
- The stack supports investigation. Blocking, production identity management and a full incident-response workflow are outside the current implementation.

## Attribution and further reading

This refactor builds on the **BalaKrishnaS7/Behavioral-Threat-Hunting** repository recorded as this checkout’s Git origin. The preserved MIT license credits **Copyright (c) 2026 Bala Krishna S**. Retain the copyright and permission notice when redistributing the software. [Source repository](https://github.com/BalaKrishnaS7/Behavioral-Threat-Hunting) · [MIT license](LICENSE)

For implementation details, see the [architecture notes](docs/ARCHITECTURE.md) and [demo walkthrough](docs/DEMO_SCRIPT.md).
