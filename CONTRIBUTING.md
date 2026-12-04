# Contributing to LogSentinel

1. Create a venv: `python -m venv .venv`
2. Install deps: `pip install -e ".[dev]" -r backend/requirements.txt`
3. Start stack: `docker compose up -d --build`
4. Run tests: `pytest -v tests backend/tests`
