# ShieldBack — Ransomware Early Warning and Recovery System

ShieldBack is a behavior-based ransomware detection, active mitigation, and recovery system built on an Agent–Server architecture.

## Repository Structure
- [`git/agent/`](git/agent/) — Endpoint monitoring agent (file watching, Shannon entropy analysis, behavioral detection, canary honeypot deployment, recovery vault, and active mitigation)
- [`git/server/`](git/server/) — Central Flask + SQLAlchemy server providing telemetry ingestion, alerting, SOC dashboard, and PDF forensic reporting
- [`git/docs/`](git/docs/) — Architecture design, implementation plan, and technical documentation ([`IN_DEPTH_DOCUMENTATION.md`](git/docs/IN_DEPTH_DOCUMENTATION.md))
- [`git/simulate_attack.py`](git/simulate_attack.py) & [`git/test_agent.py`](git/test_agent.py) — Scripts for simulating ransomware behavior and testing detection

## Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/sam99-ux/ShieldBack.git
cd ShieldBack/git
```

### 2. Start the Central Server
```bash
cd server
pip install -r requirements.txt
python app.py
```
Optional environment variables (defaults are used if omitted):
- `DATABASE_URL` (defaults to `sqlite:///ransomware.db`)
- `SECRET_KEY` (defaults to `default-dev-key`)
- `API_KEY` (defaults to `test-api-key`, sent via `X-API-Key` header)

### 3. Start the Endpoint Agent
Open a second terminal in `ShieldBack/git`:
```bash
cd agent
pip install -r requirements.txt
python main.py
```
Optional environment variable:
- `WATCH_DIRECTORY` (defaults to `.`)

### 4. Test / Simulate an Attack
Open a third terminal in `ShieldBack/git`:
```bash
python test_agent.py
```

## Production / Cloud Deployment
[`git/Procfile`](git/Procfile) runs the Flask app with Gunicorn:
```text
web: gunicorn --chdir server "app:create_app()"
```
Configure `DATABASE_URL` (PostgreSQL via `psycopg2-binary`), `SECRET_KEY`, and `API_KEY` in your hosting environment.