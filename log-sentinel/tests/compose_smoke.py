"""Run the core services on a private Compose network with disposable logs."""

import json
import os
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4



ROOT = Path(__file__).resolve().parents[2]


def wait_for(check, description, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.25)
    raise AssertionError(f'Timed out waiting for {description}')


def run():
    project = 'sentineltest' + uuid4().hex[:12]
    with TemporaryDirectory() as work:
        data = Path(work).resolve()
        override = data / 'compose.test.yml'
        # Keep service DNS names on a private network and avoid all host ports.
        override.write_text(f"""services:
  demo-webapp:
    container_name: {project}-nginx
    ports: !reset []
  sentinel:
    container_name: {project}-engine
    volumes:
      - type: bind
        source: {json.dumps(str(data))}
        target: /app/data
""", encoding='utf-8')
        compose = ['docker', 'compose', '-p', project, '-f', str(ROOT / 'docker-compose.yml'),
                   '-f', str(override), '--profile', 'core']
        env = os.environ.copy()
        env['SENTINEL_INPUT'] = '/var/log/nginx/access.log'
        if os.name == 'posix':
            env.update(SENTINEL_UID=str(os.getuid()), SENTINEL_GID=str(os.getgid()))

        def command(*args, **kwargs):
            return subprocess.run([*compose, *args], env=env, check=True, **kwargs)

        def request(agent):
            # A plain GET with a recognized scanner name yields a safe test alert.
            def send():
                result = subprocess.run([*compose, 'exec', '-T', 'demo-webapp', 'wget', '-qO',
                                         '/dev/null', '-U', agent, 'http://demo-webapp/'], env=env)
                return result.returncode == 0
            wait_for(send, 'Nginx to accept the request')

        def caught_up():
            position = data / 'input-position.json'
            if not position.exists():
                return False
            size = command('exec', '-T', 'demo-webapp', 'stat', '-c', '%s',
                           '/var/log/nginx/access.log', capture_output=True).stdout
            return json.loads(position.read_bytes())['offset'] == int(size)

        try:
            command('up', '-d', '--build', 'demo-webapp', 'sentinel')
            request('Sentinel-Test-Browser')
            request('Nikto-first-core-test')
            wait_for(caught_up, 'the first two requests')
            metrics = command('exec', '-T', 'sentinel', 'python', '-c',
                              "from urllib.request import urlopen; print(urlopen('http://sentinel:9108/metrics').read().decode())",
                              capture_output=True, text=True).stdout
            assert 'sentinel_lines_processed_total 2\n' in metrics, metrics
            assert 'sentinel_alerts_total{category="Security Scanner",severity="WARNING"} 1\n' in metrics, metrics
            command('stop', 'sentinel')
            request('Nikto-during-downtime')
            command('start', 'sentinel')
            wait_for(caught_up, 'the request written during downtime')
            events = [json.loads(line) for line in (data / 'alerts.jsonl').read_bytes().splitlines()]
            assert [a['useragent'] for a in events] == ['Nikto-first-core-test', 'Nikto-during-downtime'], events
            command('exec', '-T', 'sentinel', 'python', '-m', 'unittest', 'discover', '-s', 'tests', '-v')
            print('Nginx ingestion, metrics and checkpoint restart passed.')
        except Exception:
            subprocess.run([*compose, 'logs', '--tail', '30', 'sentinel', 'demo-webapp'], env=env)
            raise
        finally:
            command('down', '--volumes', '--rmi', 'local')


if __name__ == '__main__':
    run()
