# LogSentinel SIEM

Open-source log analysis, anomaly detection, and SIEM platform built with **FastAPI**, **OpenSearch**, **Python**, and **Docker Compose**.

## Quickstart (Full SIEM Stack)

```bash
git clone https://github.com/vaibhav-belekar-dev/LogSentinel.git
cd LogSentinel
docker compose up -d --build
```

Open **http://localhost:8080** to access the **LogSentinel SIEM Console** (upload logs, search OpenSearch, inspect normalized events in the slide-over drawer, and view MITRE ATT&CK correlated incidents).

## Collectors
- **Windows:** `python collectors/windows/agent.py --server http://127.0.0.1:8080 --log System --count 10`
- **Linux:** `python collectors/linux/agent.py /var/log/auth.log --server [http://127.0.0.1:8080](http://127.0.0.1:8080)`

## CLI & Tests
```bash
pip install -e ".[dev]" -r backend/requirements.txt
logsentinel scan samples/demo.log
pytest -v tests backend/tests
```
