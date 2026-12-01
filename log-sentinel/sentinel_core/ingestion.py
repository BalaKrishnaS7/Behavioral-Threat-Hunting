"""Read complete Nginx records without ever writing to the input volume."""

import json
import os
import time
from pathlib import Path


def tail_file(filename, checkpoint=None, poll_interval=0.1):
    """Follow replacements and truncation. A checkpoint resumes acknowledged lines."""
    path = Path(filename)
    saved = {}
    if checkpoint is not None:
        checkpoint = Path(checkpoint)
        checkpoint.parent.mkdir(parents=True, exist_ok=True)
        if checkpoint.exists():
            saved = json.loads(checkpoint.read_text(encoding='utf-8'))

    first_open = True
    while True:
        try:
            stream = path.open('rb')
        except FileNotFoundError:
            first_open = False
            time.sleep(poll_interval)
            continue

        with stream:
            stat = os.fstat(stream.fileno())
            identity = [str(path.resolve()), stat.st_dev, stat.st_ino]
            if first_open and checkpoint is None:
                stream.seek(0, os.SEEK_END)  # Classic local tail mode.
            elif saved.get('file') == identity and 0 <= saved['offset'] <= stat.st_size:
                stream.seek(saved['offset'])
            first_open = False
            saved = {}
            while True:
                start = stream.tell()
                line = stream.readline()
                if line.endswith(b'\n'):
                    yield line.decode('utf-8', errors='replace').rstrip('\r\n')
                    # The consumer resumes this generator only after processing the line.
                    if checkpoint is not None:
                        pending = checkpoint.with_name(checkpoint.name + '.tmp')
                        pending.write_text(json.dumps({'file': identity, 'offset': stream.tell()}), encoding='utf-8')
                        os.replace(pending, checkpoint)
                    continue
                stream.seek(start)
                try:
                    current = path.stat()
                except FileNotFoundError:
                    time.sleep(poll_interval)
                    continue
                if not os.path.samestat(stat, current) or current.st_size < start:
                    break
                time.sleep(poll_interval)
