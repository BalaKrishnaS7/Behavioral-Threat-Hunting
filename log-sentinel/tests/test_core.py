"""Core contracts shared by the live monitor, evaluation and dashboard."""

import importlib.util
import json
import shutil
import sys
import unittest
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinel import LogSentinel
from sentinel_core.incidents import build_incidents
from sentinel_core.metrics import serve_metrics


def access(path='/home', agent='Browser/123456', status=200, ip='192.0.2.5'):
    return f'{ip} - - [21/Feb/2026:10:00:00 +0000] "GET {path} HTTP/1.1" {status} 24 "-" "{agent}"'


class EngineTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        shutil.copytree(ROOT / 'rules', self.directory / 'rules')
        config = self.directory / 'config.yaml'
        config.write_text(yaml.safe_dump({'console_output': False, 'alert_log': 'alerts.log'}))
        self.engine = LogSentinel(config)

    def test_history_eviction(self):
        with patch('sentinel_core.detection.MAX_SOURCES', 2), patch('sentinel_core.detection.MAX_VALUES_PER_SOURCE', 2):
            for ip in ('192.0.2.1', '192.0.2.2', '192.0.2.3'):
                for path in ('/a', '/b', '/c'):
                    self.engine.detect_attacks(self.engine.parse_log_line(access(path, ip=ip)))
            self.assertEqual(list(self.engine.source_order), ['192.0.2.2', '192.0.2.3'])
            self.assertEqual(list(self.engine.ip_known_paths['192.0.2.3']), ['/b', '/c'])
            self.assertNotIn('192.0.2.1', self.engine.ip_total_requests)

    def test_partial_historical_alert_does_not_hide_next_event(self):
        self.engine.json_path.write_bytes(b'{"partial"')
        with self.assertLogs(level='WARNING'):
            self.engine.process_line(access(agent='Nikto'))
        event = json.loads(self.engine.json_path.read_bytes().splitlines()[-1])
        self.assertEqual(event['incident_id'], 'INC-192.0.2.5-1')

    def test_parse_formats_whitelist_and_invalid_input(self):
        entry = self.engine.parse_log_line(access().split(' "-"')[0])
        self.assertEqual(entry['useragent'], '-')
        self.assertIsNone(self.engine.parse_log_line('malformed'))
        entry = self.engine.parse_log_line(access(agent='Nikto', ip='127.0.0.1'))
        self.assertEqual(self.engine.detect_attacks(entry), [])

    def test_signature_order_score_and_reason_codes(self):
        entry = self.engine.parse_log_line(access('/item?q=UNION%20SELECT', 'Nikto'))
        alerts = self.engine.detect_attacks(entry)
        self.assertEqual([a['type'] for a in alerts], ['SQL Injection', 'Security Scanner'])
        self.assertEqual([a['score'] for a in alerts], [98, 78])
        self.assertEqual(alerts[0]['severity'], 'CRITICAL')
        self.assertIn('decoded-encoded-payload', alerts[0]['reasons'])
        self.assertEqual(alerts[1]['reasons'], ['matched-pattern:nikto'])
        self.engine.config['min_alert_level'] = 2
        self.assertFalse(self.engine.should_emit_alert(alerts[1]))
        self.assertEqual(self.engine.suppressed_duplicates, 0)

    def test_behavior_history_and_rate_windows(self):
        base = self.engine.parse_log_line(access())
        with patch('sentinel_core.detection.time.time', return_value=1000):
            for _ in range(15):
                self.engine.detect_attacks(base)
            new = self.engine.parse_log_line(access('/account', 'DifferentBrowser'))
            reasons = [a['reasons'][0] for a in self.engine.detect_attacks(new)]
            self.assertEqual(reasons, ['new-endpoint-for-ip', 'new-useragent-for-ip'])
            self.assertEqual(self.engine.detect_attacks(new), [])
            self.engine.config.update(max_404_per_minute=1, rate_limit_threshold=1)
            missing = self.engine.parse_log_line(access(status=404))
            self.engine.detect_attacks(missing)
            types = [a['type'] for a in self.engine.detect_attacks(missing)]
            self.assertEqual(types, ['Rate Limit Exceeded', '404 Spam (Reconnaissance)'])
        with patch('sentinel_core.detection.time.time', return_value=1061):
            self.assertEqual(self.engine.detect_attacks(missing), [])

    def test_request_spike_with_a_learned_baseline(self):
        base = self.engine.parse_log_line(access())
        for minute in range(21):
            with patch('sentinel_core.detection.time.time', return_value=1000 + minute * 61):
                self.engine.detect_attacks(base)
        with patch('sentinel_core.detection.time.time', return_value=2220):
            alerts = []
            for _ in range(5):
                alerts.extend(self.engine.detect_attacks(base))
        self.assertTrue(any(reason.startswith('spike-ratio:') for a in alerts for reason in a['reasons']))

    def test_persistence_dashboard_parity_and_real_metrics_scrape(self):
        self.engine.process_line(access())
        self.engine.process_line('invalid')
        for _ in range(2):
            self.engine.process_line(access(agent='Nikto'))
        records = [json.loads(line) for line in self.engine.json_path.read_text().splitlines()]
        self.assertEqual(len(records), 1)
        alert = records[0]
        self.assertEqual(alert['type'], 'Security Scanner')
        self.assertTrue(alert['alert_id'])
        self.assertIsNotNone(datetime.fromisoformat(alert['timestamp']).tzinfo)
        spec = importlib.util.spec_from_file_location('dashboard', ROOT / 'Dashboard-server.py')
        dashboard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dashboard)
        dashboard.ALERTS_LOG = self.engine.text_path
        legacy = dashboard.parse_alerts()
        self.assertEqual(build_incidents(records), dashboard.build_incidents(legacy))
        self.assertEqual(dashboard.build_stats(legacy)['total'], 1)
        with serve_metrics(self.engine.metrics, '127.0.0.1', 0) as (host, port):
            with urlopen(f'http://{host}:{port}/metrics', timeout=3) as response:
                body = response.read().decode()
                self.assertEqual(response.headers.get_content_type(), 'text/plain')
            with self.assertRaises(HTTPError) as error:
                urlopen(f'http://{host}:{port}/other', timeout=3)
            self.assertEqual(error.exception.code, 404)
            error.exception.close()
        self.assertIn('sentinel_lines_processed_total 4\n', body)
        self.assertIn('sentinel_parse_failures_total 1\n', body)
        self.assertIn('sentinel_duplicates_suppressed_total 1\n', body)
        self.assertIn('sentinel_alerts_total{category="Security Scanner",severity="WARNING"} 1\n', body)
        self.assertNotIn(alert['ip'], body)

    def test_incidents_use_previous_alert_gap_and_separate_ips(self):
        def event(minute, ip='192.0.2.7', severity='WARNING', score=70):
            return dict(time=f'2026-02-21 10:{minute:02}:00', ip=ip, type='sample',
                        severity=severity, score=score, reasons=[str(minute)])
        events = [event(31), event(10), event(0), event(20, severity='CRITICAL', score=95),
                  event(1, ip='192.0.2.8')]
        incidents = build_incidents(events)
        self.assertEqual([item['alert_count'] for item in incidents], [1, 3, 1])
        self.assertEqual(incidents[1], dict(id='INC-192.0.2.7-1', ip='192.0.2.7',
                         start='2026-02-21 10:00:00', end='2026-02-21 10:20:00',
                         alert_count=3, types=['sample'], severity='CRITICAL',
                         max_score=95, reasons=['0', '10', '20']))
