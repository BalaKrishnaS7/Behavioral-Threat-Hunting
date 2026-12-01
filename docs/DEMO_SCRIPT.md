# Log Sentinel SOC demo

1. Run `docker compose up --build -d` from the repository root.
2. Open [Security Operations](http://127.0.0.1:3000/d/primary-security-overview) and choose the last five minutes.
3. Run `python log-sentinel/tests/soc_smoke.py`. It sends local HTTP requests with a unique marker and verifies the dashboard through Grafana.
4. Select WARNING, inspect the scanner alert and read its reason. Switch to CRITICAL and inspect the signature alert. Return to All to see the correlated incident for the client IP.
5. Compare the request count with the emitted alert count. Detection latency and CPU cover engine work across severities. Health shows successful scrapes of Sentinel, Prometheus, Loki, Alloy and Grafana.
6. Use Grafana Explore with the Loki source to search `{job="nginx"}` and `{job="sentinel"}` for the same demo marker.

Stop local services with `docker compose down`. Named volumes retain the collected history.
