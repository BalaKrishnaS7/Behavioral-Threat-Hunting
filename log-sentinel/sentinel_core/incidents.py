"""Group alerts by source IP and the gap since its previous alert."""

import json
import logging
from collections import defaultdict
from datetime import datetime

INCIDENT_WINDOW_MINUTES = 10


def parse_alert_time(alert):
    """Convert alert time field to datetime"""
    try:
        return datetime.strptime(alert.get('time', ''), '%Y-%m-%d %H:%M:%S')
    except (TypeError, ValueError):
        return None


def build_incidents(alerts, window_minutes=INCIDENT_WINDOW_MINUTES):
    """Correlate alerts into incidents by IP and time window"""
    if not alerts:
        return []

    alerts_with_time = []
    for alert in alerts:
        alert_time = parse_alert_time(alert)
        if alert_time:
            alerts_with_time.append((alert_time, alert))

    if not alerts_with_time:
        return []

    grouped_by_ip = defaultdict(list)
    for alert_time, alert in alerts_with_time:
        ip = alert.get('ip', 'unknown')
        grouped_by_ip[ip].append((alert_time, alert))

    incidents = []
    window_seconds = window_minutes * 60

    for ip, entries in grouped_by_ip.items():
        entries.sort(key=lambda item: item[0])

        current = None
        incident_index = 0

        for alert_time, alert in entries:
            if current is None:
                incident_index += 1
                current = {
                    'id': f"INC-{ip}-{incident_index}",
                    'ip': ip,
                    'start': alert_time,
                    'end': alert_time,
                    'alerts': [alert]
                }
                continue

            gap = (alert_time - current['end']).total_seconds()
            if gap <= window_seconds:
                current['alerts'].append(alert)
                current['end'] = alert_time
            else:
                incidents.append(current)
                incident_index += 1
                current = {
                    'id': f"INC-{ip}-{incident_index}",
                    'ip': ip,
                    'start': alert_time,
                    'end': alert_time,
                    'alerts': [alert]
                }

        if current is not None:
            incidents.append(current)

    formatted = []
    for incident in incidents:
        incident_alerts = incident['alerts']
        types = sorted({a.get('type', 'Unknown') for a in incident_alerts})
        severities = [a.get('severity', 'WARNING') for a in incident_alerts]
        max_score = max((a.get('score', 0) for a in incident_alerts), default=0)
        reasons = []
        for alert in incident_alerts:
            reasons.extend(alert.get('reasons', []))

        severity = 'CRITICAL' if 'CRITICAL' in severities else 'WARNING'
        unique_reasons = list(dict.fromkeys(reasons))[:4]

        formatted.append({
            'id': incident['id'],
            'ip': incident['ip'],
            'start': incident['start'].strftime('%Y-%m-%d %H:%M:%S'),
            'end': incident['end'].strftime('%Y-%m-%d %H:%M:%S'),
            'alert_count': len(incident_alerts),
            'types': types,
            'severity': severity,
            'max_score': max_score,
            'reasons': unique_reasons
        })

    formatted.sort(key=lambda item: item['end'], reverse=True)
    return formatted


class IncidentTracker:
    """Assign the same per-IP ordinal used by build_incidents to emitted events."""

    def __init__(self, path):
        self.latest = {}
        if path.exists():
            invalid = 0
            with path.open(encoding='utf-8', errors='replace') as source:
                for line in source:
                    try:
                        event = json.loads(line)
                        when = parse_alert_time(event)
                        if when is None or not isinstance(event['ip'], str):
                            raise ValueError('invalid incident fields')
                        self.assign(event['ip'], when)
                    except (AttributeError, KeyError, TypeError, ValueError):
                        invalid += 1
            if invalid:
                logging.warning("Skipped %d malformed historical alert records in %s", invalid, path)
            # Separate an interrupted last write from the next complete JSON event.
            with path.open('rb+') as source:
                if source.seek(0, 2) > 0:
                    source.seek(-1, 2)
                    if source.read(1) != b'\n':
                        source.write(b'\n')

    def assign(self, ip, when):
        previous, number = self.latest.get(ip, (None, 0))
        if previous is None or (when - previous).total_seconds() > INCIDENT_WINDOW_MINUTES * 60:
            number += 1
        self.latest[ip] = when, number
        return f'INC-{ip}-{number}'


if __name__ == '__main__':
    import argparse
    import json

    parser = argparse.ArgumentParser(description='Summarize incidents from a Sentinel JSON alert log.')
    parser.add_argument('alert_log')
    args = parser.parse_args()
    with open(args.alert_log, encoding='utf-8') as source:
        alerts = (json.loads(line) for line in source if line.strip())
        print(json.dumps(build_incidents(alerts), indent=2))
