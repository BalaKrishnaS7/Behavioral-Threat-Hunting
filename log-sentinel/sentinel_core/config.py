"""Load and validate detector settings."""

import yaml


DEFAULT_CONFIG = {
    'log_file': 'data/test_access.log',
    'alert_log': 'data/alerts.log',
    'console_output': True,
    'metrics_host': '127.0.0.1',
    'metrics_port': 9108,
    'enable_sqli_detection': True,
    'enable_xss_detection': True,
    'enable_traversal_detection': True,
    'enable_cmdi_detection': True,
    'enable_scanner_detection': True,
    'rate_limit_enabled': True,
    'rate_limit_threshold': 60,
    'rate_limit_window': 60,
    'enable_404_detection': True,
    'max_404_per_minute': 10,
    'min_alert_level': 1,
    'whitelist_ips': '127.0.0.1,::1',
    'dedup_enabled': True,
    'dedup_window_seconds': 30,
    'max_path_length': 200,
    'enable_behavioral_detection': True,
    'behavior_baseline_min_requests': 20,
    'behavior_rate_spike_multiplier': 2.5,
    'behavior_new_endpoint_min_history': 15,
    'behavior_new_ua_min_history': 15
}


def load_config(config_path):
    """Load configuration from YAML file"""
    try:
        with open(config_path, encoding='utf-8') as f:
            loaded = yaml.safe_load(f) or {}
            if not isinstance(loaded, dict):
                raise yaml.YAMLError("Top-level config must be a YAML mapping")
            return loaded
    except FileNotFoundError:
        raise SystemExit(f"Config file not found at {config_path}")
    except yaml.YAMLError as e:
        raise SystemExit(f"Error parsing config: {e}") from e


def validate_config(loaded_config):
    """Merge defaults and validate key configuration values"""
    config = dict(DEFAULT_CONFIG)
    config.update(loaded_config)

    integer_fields = [
        'rate_limit_threshold',
        'rate_limit_window',
        'max_404_per_minute',
        'min_alert_level',
        'dedup_window_seconds',
        'max_path_length',
        'behavior_baseline_min_requests',
        'behavior_new_endpoint_min_history',
        'behavior_new_ua_min_history'
    ]

    float_fields = ['behavior_rate_spike_multiplier']

    for field in integer_fields:
        try:
            config[field] = int(config.get(field, DEFAULT_CONFIG[field]))
        except (TypeError, ValueError):
            print(f"Warning: Invalid value for {field}, using default {DEFAULT_CONFIG[field]}")
            config[field] = DEFAULT_CONFIG[field]

    for field in float_fields:
        try:
            config[field] = float(config.get(field, DEFAULT_CONFIG[field]))
        except (TypeError, ValueError):
            print(f"Warning: Invalid value for {field}, using default {DEFAULT_CONFIG[field]}")
            config[field] = DEFAULT_CONFIG[field]

    bool_fields = [
        'console_output',
        'enable_sqli_detection',
        'enable_xss_detection',
        'enable_traversal_detection',
        'enable_cmdi_detection',
        'enable_scanner_detection',
        'rate_limit_enabled',
        'enable_404_detection',
        'dedup_enabled',
        'enable_behavioral_detection'
    ]

    for field in bool_fields:
        value = config.get(field, DEFAULT_CONFIG[field])
        if isinstance(value, bool):
            continue
        if isinstance(value, str):
            config[field] = value.strip().lower() in ('true', '1', 'yes', 'on')
        else:
            config[field] = bool(value)

    if config['rate_limit_threshold'] <= 0:
        config['rate_limit_threshold'] = DEFAULT_CONFIG['rate_limit_threshold']
    if config['rate_limit_window'] <= 0:
        config['rate_limit_window'] = DEFAULT_CONFIG['rate_limit_window']
    if config['max_404_per_minute'] <= 0:
        config['max_404_per_minute'] = DEFAULT_CONFIG['max_404_per_minute']
    if config['dedup_window_seconds'] < 0:
        config['dedup_window_seconds'] = DEFAULT_CONFIG['dedup_window_seconds']
    if config['max_path_length'] < 50:
        config['max_path_length'] = DEFAULT_CONFIG['max_path_length']
    if config['behavior_baseline_min_requests'] < 5:
        config['behavior_baseline_min_requests'] = DEFAULT_CONFIG['behavior_baseline_min_requests']
    if config['behavior_new_endpoint_min_history'] < 5:
        config['behavior_new_endpoint_min_history'] = DEFAULT_CONFIG['behavior_new_endpoint_min_history']
    if config['behavior_new_ua_min_history'] < 5:
        config['behavior_new_ua_min_history'] = DEFAULT_CONFIG['behavior_new_ua_min_history']
    if config['behavior_rate_spike_multiplier'] < 1.2:
        config['behavior_rate_spike_multiplier'] = DEFAULT_CONFIG['behavior_rate_spike_multiplier']

    for field in ('log_file', 'alert_log'):
        if not config.get(field):
            raise SystemExit(f"Error: '{field}' must be configured")

    return config
