"""Parse combined and common Nginx log lines and normalize paths."""

import re
from urllib.parse import unquote


COMBINED = re.compile(
    r'(?P<ip>[\d\.]+|[0-9a-fA-F:]+) - - \[(?P<datetime>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>[^\s]+) HTTP/[^"]*" '
    r'(?P<status>\d+) (?P<size>\d+) "(?P<referer>[^"]*)" "(?P<useragent>[^"]*)"'
)

# Fallback: common format without referer/user-agent
COMMON = re.compile(
    r'(?P<ip>[\d\.]+|[0-9a-fA-F:]+) - - \[(?P<datetime>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>[^\s]+) HTTP/[^"]*" '
    r'(?P<status>\d+) (?P<size>\d+|-)'
)


def parse_log_line(line):
    """Parse a single Nginx log line"""
    match = COMBINED.match(line)
    if match:
        return match.groupdict()

    fallback = COMMON.match(line)
    if fallback:
        entry = fallback.groupdict()
        entry['referer'] = '-'
        entry['useragent'] = '-'
        return entry
    return None


def normalize_path(path):
    """Normalize request path for robust detection"""
    decoded = unquote(unquote(path or ''))
    normalized = decoded.replace('\\\\', '/')
    normalized = re.sub(r'/+', '/', normalized)
    return normalized
