# Contributing Guide

Thanks for your interest in improving Behavioral Threat Hunting.

## Development Setup
Create a virtual environment and run `python -m pip install -r log-sentinel/requirements.txt` from the root. Run the checks in the README. For local Python development, start `python sentinel.py` from `log-sentinel/`. Run `docker compose up --build -d` from the root for the SOC demo.

Install portal Python or Node dependencies only when maintaining those compatibility components.

## Contribution Scope
- Detection rules in `log-sentinel/rules/`
- Detection engine in `log-sentinel/sentinel.py`
- Legacy alert API in `log-sentinel/Dashboard-server.py` and SOC panels in `infra/grafana/dashboards/`
- Portal API in `apps/portal-api/`
- Portal UI in `apps/portal-ui/`
- Documentation in `README.md` and `docs/ARCHITECTURE.md`

## Rule Contribution Requirements
- Keep regex focused and explain intended attack pattern.
- Avoid broad patterns that generate excessive false positives.
- Add at least one representative test line in PR description.

## Pull Request Checklist
- [ ] Code builds and runs locally
- [ ] No obvious regressions in detection flow
- [ ] Documentation updated for behavior/config changes
- [ ] PR includes concise rationale and expected impact

## Commit Style
Prefer small, focused commits with clear messages.

Examples:
- `feat: add behavioral spike anomaly scoring`
- `fix: prevent duplicate alert emission`
- `docs: update config options for incident correlation`
