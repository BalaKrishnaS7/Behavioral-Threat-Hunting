"""Compare the original detector and current checkout on identical seeded records."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

BASELINE = "9389ae39749cbaf84ae000554d3042d44e16ee00"
ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def compare():
    cwd = Path.cwd()
    sys.path.insert(0, str(ROOT))
    from sentinel import LogSentinel

    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        def historical(path):
            return subprocess.check_output(["git", "-C", str(ROOT), "show",
                                            f"{BASELINE}:log-sentinel/{path}"])
        (work / "original.py").write_bytes(historical("sentinel.py"))
        (work / "config.yaml").write_bytes(historical("config.yaml"))
        (work / "rules").mkdir()
        for rule in (ROOT / "rules").glob("*.txt"):
            (work / "rules" / rule.name).write_bytes(historical("rules/" + rule.name))
        try:
            os.chdir(work)
            original = module("original", work / "original.py").LogSentinel()
            current = LogSentinel(ROOT / "config.yaml")
            generator = module("dataset", ROOT / "evaluation/generate_dataset.py")
            generator.OUTPUT_FILE = work / "dataset.jsonl"
            generator.main()
            records = generator.OUTPUT_FILE.read_bytes()
            print("Dataset SHA256:", hashlib.sha256(records).hexdigest())
            with patch("time.time", return_value=1000):
                for row in map(json.loads, records.splitlines()):
                    first = original.parse_log_line(row["line"])
                    second = current.parse_log_line(row["line"])
                    assert first == second, row["id"]
                    if first:
                        before = original.detect_attacks(first)
                        after = current.detect_attacks(second)
                        assert before == after, row["id"]
                        assert [original.should_emit_alert(a) for a in before] == [
                            current.should_emit_alert(a) for a in after], row["id"]
            evaluator = module("evaluation", ROOT / "evaluation/evaluate.py")
            evaluator.OUTPUT_REPORT = work / "report.json"
            report = evaluator.evaluate(generator.OUTPUT_FILE)
            print(report["confusion_matrix"], report["per_type_recall"])
            assert report["confusion_matrix"] == dict(tp=86, tn=120, fp=0, fn=74)
            print("Exact baseline parity:", len(records.splitlines()), "records")
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    compare()
