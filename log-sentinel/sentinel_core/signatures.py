"""Read case-insensitive rules and return the first matching pattern."""

import re
from urllib.parse import unquote


def load_patterns(directory):
    """Load attack patterns from rule files"""
    patterns = {}
    rule_files = {
        'sqli': 'sqli_patterns.txt',
        'xss': 'xss_patterns.txt',
        'traversal': 'traversal_patterns.txt',
        'cmdi': 'cmdi_patterns.txt',
        'scanner': 'scanner_patterns.txt'
    }

    for attack_type, filepath in rule_files.items():
        patterns[attack_type] = []
        try:
            with open(directory / filepath, encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        try:
                            patterns[attack_type].append(re.compile(line, re.IGNORECASE))
                        except re.error:
                            print(f"Warning: Invalid regex in {filepath}: {line}")
        except FileNotFoundError:
            print(f"Warning: Pattern file not found: {filepath}")

    total_patterns = sum(len(p) for p in patterns.values())
    print(f"Loaded {total_patterns} attack patterns")
    return patterns


def check_patterns(text, pattern_list):
    """Check if text matches any pattern in the list"""
    raw_text = text or ''
    decoded_text = unquote(unquote(raw_text))  # Double decode for encoded attacks

    for pattern in pattern_list:
        if pattern.search(raw_text) or pattern.search(decoded_text):
            return pattern.pattern
    return None
