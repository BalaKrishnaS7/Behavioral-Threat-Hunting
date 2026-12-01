"""Alert formatting and persistence."""

import json
from datetime import datetime, timezone
from uuid import uuid4


class Colors:
    """ANSI color codes for terminal output"""
    RED = '\033[91m'
    YELLOW = '\033[93m'
    RESET = '\033[0m'
    BOLD = '\033[1m'


def format_alert(alert, max_path_length):
    """Format alert for console output"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    if alert['severity'] == 'CRITICAL':
        color = Colors.RED
        symbol = '!!'
    else:
        color = Colors.YELLOW
        symbol = '! '

    output = f"\n{color}{Colors.BOLD}{symbol} ALERT: {alert['type']} [{alert['severity']}]{Colors.RESET}\n"
    output += f"{color}Time: {timestamp}{Colors.RESET}\n"
    output += f"{color}IP: {alert['ip']}{Colors.RESET}\n"

    if 'pattern' in alert:
        output += f"{color}Pattern: {alert['pattern']}{Colors.RESET}\n"
    if 'path' in alert:
        output += f"{color}Path: {alert['path'][:max_path_length]}{Colors.RESET}\n"
    if 'useragent' in alert:
        output += f"{color}User-Agent: {alert['useragent'][:100]}{Colors.RESET}\n"
    if 'score' in alert:
        output += f"{color}Risk Score: {alert['score']}/100{Colors.RESET}\n"
    if 'reasons' in alert:
        output += f"{color}Reasons: {' | '.join(alert['reasons'][:4])}{Colors.RESET}\n"
    if 'requests' in alert:
        output += f"{color}Requests: {alert['requests']} in {alert['window']}s{Colors.RESET}\n"
    if 'count' in alert:
        output += f"{color}404 Count: {alert['count']} in last 60s{Colors.RESET}\n"

    output += f"{color}{'='*80}{Colors.RESET}\n"
    return output


def write_alert(alert, text_path, json_path, incidents):
    """Write one JSON event and the legacy dashboard's text representation."""
    now = datetime.now(timezone.utc)
    timestamp = now.astimezone().strftime('%Y-%m-%d %H:%M:%S')
    event = {
        **alert,
        'alert_id': str(uuid4()),
        'incident_id': incidents.assign(alert['ip'], now.astimezone().replace(tzinfo=None, microsecond=0)),
        'timestamp': now.isoformat(),
        'time': timestamp,
    }
    json_path.parent.mkdir(parents=True, exist_ok=True)
    with json_path.open('a', encoding='utf-8') as output:
        output.write(json.dumps(event, ensure_ascii=True) + '\n')

    # Keep untrusted field values on one line in the legacy format.
    alert = {key: value.replace('\r', r'\r').replace('\n', r'\n') if isinstance(value, str) else value
             for key, value in alert.items()}
    text_path.parent.mkdir(parents=True, exist_ok=True)
    with text_path.open('a', encoding='utf-8') as f:
        f.write(f"\n{'='*80}\n")
        f.write(f"[{timestamp}] {alert['type']} - {alert['severity']}\n")
        f.write(f"IP: {alert['ip']}\n")

        if 'pattern' in alert:
            f.write(f"Pattern: {alert['pattern']}\n")
        if 'path' in alert:
            f.write(f"Path: {alert['path']}\n")
        if 'useragent' in alert:
            f.write(f"User-Agent: {alert['useragent']}\n")
        if 'score' in alert:
            f.write(f"Risk Score: {alert['score']}/100\n")
        if 'reasons' in alert:
            f.write(f"Reasons: {' | '.join(alert['reasons'])}\n")
        if 'requests' in alert:
            f.write(f"Requests: {alert['requests']} in {alert['window']}s\n")
        if 'count' in alert:
            f.write(f"404 Count: {alert['count']} in last 60s\n")
