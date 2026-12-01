"""Process-local counters in the Prometheus text exposition format."""

import os
from pathlib import Path
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread


class Metrics:
    def __init__(self):
        self.lock = Lock()
        self.detection_seconds = 0.0
        self.detections = 0
        self.lines = 0
        self.parse_failures = 0
        self.duplicates = 0
        self.alerts = Counter()

    def observe_detection(self, seconds):
        with self.lock:
            self.detection_seconds += seconds
            self.detections += 1

    def record_line(self, parsed):
        with self.lock:
            self.lines += 1
            if not parsed:
                self.parse_failures += 1

    def record_alert(self, alert):
        with self.lock:
            self.alerts[alert['type'], alert['severity']] += 1

    def record_duplicate(self):
        with self.lock:
            self.duplicates += 1

    def render(self):
        with self.lock:
            lines = [
                f'sentinel_detection_seconds_sum {self.detection_seconds}',
                f'sentinel_detection_seconds_count {self.detections}',
                f'sentinel_cpu_seconds_total {sum(os.times()[:2])}',
                '# TYPE sentinel_lines_processed_total counter',
                f'sentinel_lines_processed_total {self.lines}',
                '# TYPE sentinel_parse_failures_total counter',
                f'sentinel_parse_failures_total {self.parse_failures}',
                '# TYPE sentinel_duplicates_suppressed_total counter',
                f'sentinel_duplicates_suppressed_total {self.duplicates}',
                '# TYPE sentinel_alerts_total counter',
            ]
            for (category, severity), count in sorted(self.alerts.items()):
                # Both labels come from the fixed detector vocabulary.
                lines.append(f'sentinel_alerts_total{{category="{category}",severity="{severity}"}} {count}')
        statm = Path('/proc/self/statm')
        if statm.exists():
            pages = int(statm.read_text().split()[1])
            lines.append(f'sentinel_resident_memory_bytes {pages * os.sysconf("SC_PAGE_SIZE")}')
        return ('\n'.join(lines) + '\n').encode('utf-8')


@contextmanager
def serve_metrics(metrics, host, port):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/metrics':
                self.send_error(404)
                return
            body = metrics.render()
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass  # Regular scrapes should not fill the detector log.

    with ThreadingHTTPServer((host, port), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()
