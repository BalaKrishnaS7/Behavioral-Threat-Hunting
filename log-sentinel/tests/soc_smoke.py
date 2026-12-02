"""Exercise the running local stack using actual HTTP traffic and Grafana data sources."""
import json
import math
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4

GRAFANA = "http://127.0.0.1:3000"
NGINX = "http://127.0.0.1:8088"


def get(url, agent="sentinel-smoke"):
    with urlopen(Request(url, headers={"User-Agent": agent}), timeout=10) as response:
        return response.read()


def query(panel, severity=".*"):
    target = panel["targets"][0]
    expr = target["expr"].replace("${severity:regex}", severity)
    expr = expr.replace("$__range", "5m").replace("$__rate_interval", "1m")
    source = panel["datasource"]["uid"]
    instant = target.get("instant") or target.get("queryType") == "instant"
    route = "/api/v1/" if source == "prometheus" else "/loki/api/v1/"
    params = {"query": expr}
    if instant:
        route += "query"
    else:
        route += "query_range"
        params.update(start=int(time.time()) - 300, end=int(time.time()), step=5)
    url = f"{GRAFANA}/api/datasources/proxy/uid/{source}{route}?{urlencode(params)}"
    data = json.loads(get(url))["data"]["result"]
    return data


def main():
    deadline = time.monotonic() + 120
    marker = uuid4().hex
    while True:
        try:
            dashboard = json.loads(get(GRAFANA + "/api/dashboards/uid/primary-security-overview"))["dashboard"]
            get(NGINX)
            break
        except (URLError, ConnectionError, TimeoutError) as exc:
            if time.monotonic() >= deadline:
                raise
            print(f"Waiting for Grafana and Nginx: {exc}", flush=True)
            time.sleep(2)
    while True:
        get(NGINX + "/?probe=" + marker, "Nikto-" + marker)
        get(NGINX + "/?probe=" + marker + "&term=UNION%20SELECT")
        failures = []
        for panel in dashboard["panels"]:
            try:
                rows = query(panel)
                if panel["type"] == "logs":
                    valid = (marker if panel["title"] == "Live alert logs" else "matched-pattern") in json.dumps(rows)
                else:
                    values = [float(v) for row in rows for _, v in
                              (row["values"] if "values" in row else [row["value"]])]
                    valid = any(math.isfinite(v) for v in values)
                    if panel["title"] == "Service scrape health":
                        valid = len(values) == 5 and all(v == 1 for v in values)
                if not valid:
                    failures.append(panel["title"] + " missing live data")
            except HTTPError as exc:
                failures.append(panel["title"] + " " + exc.read().decode()[:250])
        if not failures:
            logs = next(panel for panel in dashboard["panels"] if panel["title"] == "Live alert logs")
            for severity in ("WARNING", "CRITICAL"):
                rows = query(logs, severity)
                assert marker in json.dumps(rows)
                assert all(row["stream"]["severity"] == severity for row in rows)
            access = dict(logs, targets=[dict(logs["targets"][0], expr='{job="nginx"} |= "' + marker + '"')])
            assert marker in json.dumps(query(access)), "Nginx request missing from Loki"
            print(f'Passed {len(dashboard["panels"])} panel queries and both severity filters.')
            return
        if time.monotonic() >= deadline:
            raise AssertionError(failures)
        print("Waiting for", ", ".join(failures), flush=True)
        time.sleep(5)


if __name__ == "__main__":
    main()
