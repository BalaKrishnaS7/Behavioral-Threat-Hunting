# Evaluation Harness

This folder provides a reproducible benchmark for final-year reporting.

## Files
- `generate_dataset.py` — creates `dataset.jsonl` with labeled benign + attack records
- `evaluate.py` — runs detection and outputs metrics + `report.json`
- `report_template.md` — ready-to-fill section for your project report/viva

## Metrics Reported
- Accuracy, Precision, Recall, F1
- Average and P95 detection latency (ms)
- Throughput (records/sec)
- Peak memory usage (KB)
- Recall by attack type
- False negatives by cause and expected attack type. In `report.json`, `false_negatives.parser_rejected` counts labeled attacks that the parser could not read. `false_negatives.parsed_without_alert` counts labeled attacks the detector evaluated and did not flag. Each group includes its first example in dataset order, with a one-based record number and the original log line. An empty group has a count of zero and a null example.

## Run
From `log-sentinel`:

```bash
python evaluation/generate_dataset.py
python evaluation/evaluate.py
```

Outputs:
- `evaluation/dataset.jsonl`
- `evaluation/report.json`
