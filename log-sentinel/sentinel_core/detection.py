"""Stateful signature, rate, and behavioral detection for one input stream."""

import time
from collections import OrderedDict, defaultdict, deque

from .parsing import normalize_path
from .scoring import build_reasons, score_alert, score_to_severity
from .signatures import check_patterns, load_patterns


SIGNATURE_CATEGORIES = (
    ('sqli', 'SQL Injection'),
    ('xss', 'Cross-Site Scripting'),
    ('traversal', 'Path Traversal'),
    ('cmdi', 'Command Injection'),
    ('scanner', 'Security Scanner'),
)


# Bound resident behavioral state for long-running collectors.
MAX_SOURCES = 4096
MAX_VALUES_PER_SOURCE = 128
MAX_FINGERPRINTS = 10000


class Detector:
    def __init__(self, config, rules_directory):
        self.config = config
        self.patterns = load_patterns(rules_directory)
        self.ip_requests = defaultdict(lambda: deque(maxlen=100))
        self.ip_404s = defaultdict(lambda: deque(maxlen=50))
        self.ip_baseline_rate = defaultdict(float)
        self.ip_total_requests = defaultdict(int)
        self.ip_known_paths = defaultdict(OrderedDict)
        self.ip_known_useragents = defaultdict(OrderedDict)
        self.source_order = OrderedDict()
        self.recent_alerts = OrderedDict()
        self.suppressed_duplicates = 0
        self.whitelist_ips = {
            ip.strip() for ip in str(self.config.get('whitelist_ips', '')).split(',') if ip.strip()
        }

    def score_alert(self, alert_type, *args, **context):
        return score_alert(self.config, alert_type, *args, **context)

    def build_reasons(self, *args, **context):
        return build_reasons(self.config, *args, **context)

    def should_emit_alert(self, alert):
        """Suppress duplicate alerts and enforce min_alert_level"""
        # Enforce minimum alert level
        severity_rank = {'INFO': 0, 'WARNING': 1, 'CRITICAL': 2}
        min_level = self.config.get('min_alert_level', 1)
        alert_rank = severity_rank.get(alert.get('severity', 'WARNING'), 1)
        if alert_rank < min_level:
            return False

        if not self.config.get('dedup_enabled', True):
            return True

        key_parts = [
            alert.get('type', ''),
            alert.get('ip', ''),
            alert.get('pattern', ''),
            alert.get('path', ''),
            alert.get('useragent', '')
        ]
        fingerprint = '|'.join(key_parts)
        current_time = time.time()
        window = self.config.get('dedup_window_seconds', 30)

        last_seen = self.recent_alerts.get(fingerprint)
        self.recent_alerts[fingerprint] = current_time

        self.recent_alerts.move_to_end(fingerprint)
        if len(self.recent_alerts) > MAX_FINGERPRINTS:
            self.recent_alerts.popitem(last=False)

        if last_seen and current_time - last_seen < window:
            self.suppressed_duplicates += 1
            return False
        return True

    def detect_attacks(self, log_entry):
        """Analyze log entry for various attack types"""
        alerts = []
        ip = log_entry['ip']
        path = log_entry.get('path', '')
        normalized_path = normalize_path(path)
        useragent = log_entry.get('useragent', '-')
        status = int(log_entry['status'])
        is_decoded = normalized_path != (path or '')

        current_time = time.time()
        self.source_order[ip] = None
        self.source_order.move_to_end(ip)
        if len(self.source_order) > MAX_SOURCES:
            oldest, _ = self.source_order.popitem(last=False)
            for history in (self.ip_requests, self.ip_404s, self.ip_baseline_rate,
                            self.ip_total_requests, self.ip_known_paths, self.ip_known_useragents):
                history.pop(oldest, None)
        self.ip_requests[ip].append(current_time)
        threshold_time = current_time - self.config.get('rate_limit_window', 60)
        recent_requests = sum(1 for t in self.ip_requests[ip] if t > threshold_time)

        previous_baseline = self.ip_baseline_rate[ip]
        if previous_baseline == 0:
            self.ip_baseline_rate[ip] = float(recent_requests)
        else:
            self.ip_baseline_rate[ip] = (0.9 * previous_baseline) + (0.1 * float(recent_requests))

        history_count = self.ip_total_requests[ip]
        self.ip_total_requests[ip] += 1

        # Skip whitelisted IPs
        if ip in self.whitelist_ips:
            return alerts

        alerts.extend(self.signature_alerts(ip, normalized_path, useragent, is_decoded))

        # Rate Limiting
        if self.config.get('rate_limit_enabled', True):
            if recent_requests > self.config.get('rate_limit_threshold', 60):
                score = self.score_alert('Rate Limit Exceeded', path=normalized_path, useragent=useragent, recent_requests=recent_requests)
                alerts.append({
                    'type': 'Rate Limit Exceeded',
                    'severity': score_to_severity(score),
                    'score': score,
                    'reasons': self.build_reasons(recent_requests=recent_requests),
                    'ip': ip,
                    'requests': recent_requests,
                    'window': self.config.get('rate_limit_window', 60)
                })

        # 404 Spam Detection (Reconnaissance)
        if self.config.get('enable_404_detection', True) and status == 404:
            self.ip_404s[ip].append(current_time)

            # Count 404s in the last minute
            threshold_time = current_time - 60
            recent_404s = sum(1 for t in self.ip_404s[ip] if t > threshold_time)

            if recent_404s > self.config.get('max_404_per_minute', 10):
                score = self.score_alert('404 Spam (Reconnaissance)', path=normalized_path, useragent=useragent, recent_404s=recent_404s)
                alerts.append({
                    'type': '404 Spam (Reconnaissance)',
                    'severity': score_to_severity(score),
                    'score': score,
                    'reasons': self.build_reasons(recent_404s=recent_404s),
                    'ip': ip,
                    'count': recent_404s
                })

        if self.config['enable_behavioral_detection']:
            alerts.extend(self.behavioral_alerts(ip, normalized_path, useragent, recent_requests,
                                                 previous_baseline, history_count))

        self.remember(self.ip_known_paths[ip], normalized_path)
        if useragent != '-':
            self.remember(self.ip_known_useragents[ip], useragent)

        return alerts

    @staticmethod
    def remember(history, value):
        history[value] = None
        history.move_to_end(value)
        if len(history) > MAX_VALUES_PER_SOURCE:
            history.popitem(last=False)

    def signature_alerts(self, ip, normalized_path, useragent, is_decoded):
        alerts = []
        for rule, category in SIGNATURE_CATEGORIES:
            if not self.config[f'enable_{rule}_detection']:
                continue
            scanner = rule == 'scanner'
            value = useragent if scanner else normalized_path
            matched = check_patterns(value, self.patterns[rule])
            if matched:
                score = self.score_alert(category, path=normalized_path, useragent=useragent)
                alerts.append({
                    'type': category,
                    'severity': score_to_severity(score),
                    'score': score,
                    'pattern': matched,
                    'reasons': self.build_reasons(matched_pattern=matched, decoded=is_decoded and not scanner),
                    'ip': ip,
                    'useragent' if scanner else 'path': value,
                })
        return alerts

    def behavioral_alerts(self, ip, normalized_path, useragent, recent_requests,
                          previous_baseline, history_count):
        """Compare this request with the history preceding it."""
        alerts = []
        path_history_threshold = self.config.get('behavior_new_endpoint_min_history', 15)
        ua_history_threshold = self.config.get('behavior_new_ua_min_history', 15)
        baseline_min = self.config.get('behavior_baseline_min_requests', 20)
        spike_multiplier = self.config.get('behavior_rate_spike_multiplier', 2.5)

        known_paths = self.ip_known_paths[ip]
        known_uas = self.ip_known_useragents[ip]

        if history_count >= path_history_threshold and normalized_path not in known_paths:
            score = self.score_alert(
                'Behavioral Anomaly',
                path=normalized_path,
                useragent=useragent,
                recent_requests=recent_requests
            )
            alerts.append({
                'type': 'Behavioral Anomaly',
                'severity': score_to_severity(score),
                'score': score,
                'reasons': self.build_reasons(notes=['new-endpoint-for-ip', f'ip-history:{history_count}']),
                'ip': ip,
                'path': normalized_path
            })

        if useragent != '-' and history_count >= ua_history_threshold and useragent not in known_uas:
            score = self.score_alert(
                'Behavioral Anomaly',
                path=normalized_path,
                useragent=useragent,
                recent_requests=recent_requests
            )
            alerts.append({
                'type': 'Behavioral Anomaly',
                'severity': score_to_severity(score),
                'score': score,
                'reasons': self.build_reasons(notes=['new-useragent-for-ip', f'ip-history:{history_count}']),
                'ip': ip,
                'useragent': useragent,
                'path': normalized_path
            })

        if history_count >= baseline_min and previous_baseline > 0:
            anomaly_ratio = recent_requests / max(previous_baseline, 1.0)
            if anomaly_ratio >= spike_multiplier:
                score = self.score_alert(
                    'Behavioral Anomaly',
                    path=normalized_path,
                    useragent=useragent,
                    recent_requests=recent_requests,
                    anomaly_ratio=anomaly_ratio
                )
                alerts.append({
                    'type': 'Behavioral Anomaly',
                    'severity': score_to_severity(score),
                    'score': score,
                    'reasons': self.build_reasons(
                        recent_requests=recent_requests,
                        notes=[f'baseline-rate:{previous_baseline:.1f}', f'spike-ratio:{anomaly_ratio:.2f}x']
                    ),
                    'ip': ip,
                    'path': normalized_path,
                    'requests': recent_requests,
                    'window': self.config.get('rate_limit_window', 60)
                })
        return alerts
