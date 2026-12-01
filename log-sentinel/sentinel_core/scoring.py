"""Risk scoring and analyst-facing reason codes."""

from urllib.parse import unquote


def score_to_severity(score):
    """Map score to severity labels used by dashboard"""
    return 'CRITICAL' if score >= 80 else 'WARNING'


def score_alert(config, alert_type, path='', useragent='', recent_requests=0, recent_404s=0, anomaly_ratio=1.0):
    """Build a risk score from detection context"""
    type_base = {
        'SQL Injection': 90,
        'Cross-Site Scripting': 90,
        'Path Traversal': 88,
        'Command Injection': 92,
        'Security Scanner': 70,
        'Rate Limit Exceeded': 60,
        '404 Spam (Reconnaissance)': 65,
        'Behavioral Anomaly': 72
    }
    score = type_base.get(alert_type, 60)

    decoded_path = unquote(unquote(path or ''))
    if decoded_path != (path or ''):
        score += 5
    if len(decoded_path) > 120:
        score += 5
    if any(token in decoded_path.lower() for token in ['union', '<script', '../', ';', '|', '$(']):
        score += 5

    if recent_requests >= config.get('rate_limit_threshold', 60) * 2:
        score += 10
    if recent_404s >= config.get('max_404_per_minute', 10) * 2:
        score += 8

    if anomaly_ratio >= 3:
        score += 12
    elif anomaly_ratio >= 2:
        score += 8

    if useragent and useragent != '-' and len(useragent) < 12:
        score += 3

    return min(score, 100)


def build_reasons(config, matched_pattern=None, decoded=False, recent_requests=0, recent_404s=0, notes=None):
    """Build explainable reason codes for an alert"""
    reasons = []

    if matched_pattern:
        reasons.append(f"matched-pattern:{matched_pattern}")
    if decoded:
        reasons.append("decoded-encoded-payload")
    if recent_requests:
        window = config.get('rate_limit_window', 60)
        reasons.append(f"request-rate:{recent_requests}/{window}s")
    if recent_404s:
        reasons.append(f"recent-404-count:{recent_404s}/60s")
    if notes:
        reasons.extend(notes)

    return reasons
