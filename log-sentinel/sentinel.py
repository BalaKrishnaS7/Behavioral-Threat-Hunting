#!/usr/bin/env python3
"""Run Log Sentinel or import LogSentinel for offline evaluation."""

import os
from time import perf_counter
from pathlib import Path

from sentinel_core.alerts import format_alert, write_alert
from sentinel_core.config import DEFAULT_CONFIG, load_config, validate_config
from sentinel_core.detection import Detector
from sentinel_core.ingestion import tail_file
from sentinel_core.incidents import IncidentTracker
from sentinel_core.metrics import Metrics, serve_metrics
from sentinel_core.parsing import normalize_path, parse_log_line
from sentinel_core.scoring import score_to_severity
from sentinel_core.signatures import check_patterns


class LogSentinel(Detector):
    DEFAULT_CONFIG = DEFAULT_CONFIG
    parse_log_line = staticmethod(parse_log_line)
    normalize_path = staticmethod(normalize_path)
    check_patterns = staticmethod(check_patterns)
    score_to_severity = staticmethod(score_to_severity)
    tail_file = staticmethod(tail_file)

    def __init__(self, config_path='config.yaml'):
        config_path = Path(config_path).resolve()
        config = validate_config(load_config(config_path))
        super().__init__(config, config_path.parent / 'rules')
        self.input_path = config_path.parent / os.getenv('LOG_FILE', config['log_file'])
        self.text_path = config_path.parent / config['alert_log']
        self.json_path = config_path.parent / config.get('json_alert_log', self.text_path.with_suffix('.jsonl'))
        checkpoint = os.getenv('SENTINEL_CHECKPOINT', config.get('checkpoint_file'))
        self.checkpoint = config_path.parent / checkpoint if checkpoint else None
        paths = [self.input_path, self.text_path, self.json_path]
        if self.checkpoint:
            paths.append(self.checkpoint)
        if len({path.resolve() for path in paths}) != len(paths):
            raise ValueError('Input, alert outputs and checkpoint must use separate files')
        self.metrics = Metrics()
        self.incidents = None
        self.alert_count = 0

    def format_alert(self, alert):
        return format_alert(alert, self.config['max_path_length'])

    def log_alert(self, alert):
        if self.incidents is None:
            self.incidents = IncidentTracker(self.json_path)
        write_alert(alert, self.text_path, self.json_path, self.incidents)

    def process_line(self, line):
        if not line or line.startswith('#'):
            return
        started = perf_counter()
        entry = self.parse_log_line(line)
        self.metrics.record_line(parsed=entry is not None)
        if entry is None:
            return
        alerts = self.detect_attacks(entry)
        self.metrics.observe_detection(perf_counter() - started)
        for alert in alerts:
            previous_duplicates = self.suppressed_duplicates
            if not self.should_emit_alert(alert):
                if self.suppressed_duplicates > previous_duplicates:
                    self.metrics.record_duplicate()
                continue
            self.log_alert(alert)
            self.alert_count += 1
            self.metrics.record_alert(alert)
            if self.config['console_output']:
                print(self.format_alert(alert))

    def run(self):
        host = os.getenv('SENTINEL_METRICS_HOST', self.config['metrics_host'])
        port = int(self.config['metrics_port'])
        with serve_metrics(self.metrics, host, port) as address:
            print(f'Monitoring {self.input_path}. Metrics at http://{address[0]}:{address[1]}/metrics')
            for line in tail_file(self.input_path, self.checkpoint):
                self.process_line(line)


if __name__ == '__main__':
    try:
        LogSentinel().run()
    except KeyboardInterrupt:
        pass
