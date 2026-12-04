# LogSentinel SIEM

Open-source log analysis, anomaly detection, and SIEM platform built with **FastAPI**, **OpenSearch**, **Python**, and **Docker Compose**.

## Quickstart

    git clone [https://github.com/vaibhav-belekar-dev/LogSentinel.git](https://github.com/vaibhav-belekar-dev/LogSentinel.git)
    cd LogSentinel
    docker compose up -d --build

Open **http://localhost:8080** to access the **LogSentinel Obsidian Slate Console**:
- **4-Zone Layout:** Collapsible Facet Sidebar (colored severity bars, services, status codes, drag resizers), 50-bucket stacked timeline histogram with drag-zoom & annotations, monospace Log Stream, and slide-over syntax-highlighted JSON Inspector.
- **Attack Correlation Engine:** Links multi-stage events (`Failed Logins -> Successful Login -> Privilege Escalation`) with **MITRE ATT&CK** tags (`T1110`, `T1078`, `T1548`, `T1595`).
- **Custom Rules & Alert Webhooks:** Manage regex rules and Discord/Slack webhooks directly from the UI.
- **Cross-Platform Collectors:**
  - Windows: `python collectors/windows/agent.py --server [http://127.0.0.1:8080](http://127.0.0.1:8080) --log System --count 10`
  - Linux: `python collectors/linux/agent.py /var/log/auth.log --server [http://127.0.0.1:8080](http://127.0.0.1:8080)`
- **Standalone CLI:** `logsentinel scan samples/demo.log --output markdown`