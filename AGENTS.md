# Repository Guidelines

**Log Sentinel — Behavioral Threat Hunting** analyzes Nginx access logs. Keep the architecture lightweight, modular, and beginner-friendly. A B.Tech graduate should be able to trace a request from log entry to scored alert and explain each component’s purpose in a personal interview.

## Architecture and Migration

Retain Python for detection, Nginx for access logs, Docker Compose for local services, Prometheus for metrics, Loki for logs, and GitHub Actions for CI. Use Grafana as the unified dashboard for alerts, incidents, logs, and metrics. Keep service configuration in `infra/` and service definitions in `docker-compose.yml`.

- Replace Promtail with Grafana Alloy. Verify that a sample Nginx log entry collected by Alloy reaches Loki and is visible in Grafana before retiring Promtail.
- Identify required functionality in the Next.js portal, FastAPI service, PostgreSQL, Redis, Homarr, and custom dashboard components. Migrate and verify each required workflow before removing the redundant components and their dependencies.
- Preserve signature detection, behavioral detection, incident correlation, risk scoring, and the existing evaluation workflow throughout the migration.

## Development

The Python engine and configuration live in `log-sentinel/`. Use four-space indentation, descriptive `snake_case` names, and small functions with clear responsibilities. Keep signatures in `rules/*_patterns.txt`. Avoid unnecessary frameworks and abstractions.

From the root, run `python -m pip install -r log-sentinel/requirements.txt` in a virtual environment. From `log-sentinel/`, run `python sentinel.py` to start the detector.

## Phased Testing

Make one reviewable change at a time. Test each implementation phase before starting the next. Use the smoke checks in `.github/workflows/ci.yml` and include a representative log line for rule changes. To compare detection behavior before and after a change, run these commands from `log-sentinel/` using the same dataset for both evaluations.

```sh
python evaluation/generate_dataset.py
python evaluation/evaluate.py
```

Report only observed test results and measured performance metrics. Identify skipped or failed checks explicitly. Never fabricate results.

## Documentation and Repository Stewardship

Explain every major architectural decision in `docs/ARCHITECTURE.md`. For each code modification, explain what changed, why, and how it was tested in the commit or pull request. Follow `.github/pull_request_template.md` for review.

Preserve upstream attribution, copyright notices, and the MIT `LICENSE`. Never modify the upstream repository. Obtain the project owner’s explicit approval before any push or merge.
