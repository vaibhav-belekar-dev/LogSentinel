# LogSentinel

Fast, zero-dependency Python CLI for log analysis, security anomaly detection, and reporting across auth.log, Nginx, JSON, and Docker logs.

## Quickstart

```bash
pip install -e ".[dev]"
logsentinel scan samples/demo.log
logsentinel scan samples/demo.log --rules samples/rules.json --output markdown
logsentinel docker my-container --tail 500
pytest -v
```
