# OT SENTINEL Vercel Deployment

This repository contains a Next.js/TypeScript dashboard and a FastAPI Python Vercel Function for a non-persistent educational OT cybersecurity demonstration.

## Architecture

- Next.js dashboard: repository root `app/`
- FastAPI demo function: `api/demo.py`
- Detection logic reused: `detection_engine/advanced_engine.py` and `detection_engine/correlation_engine.py`
- Streamlit: `dashboard/app.py`; run locally and do not expose PLC/network components
- Data: fixed in-memory demo rows only
- Persistence: none

The demo is intentionally labelled non-persistent and ephemeral. It is not SIEM storage and must not be described as monitoring real industrial systems.

## Local checks

Install frontend packages, which were not installed in this environment:

```powershell
& "C:\Program Files\nodejs\npm.cmd" install
& "C:\Program Files\nodejs\npm.cmd" run build
```

There is no `npm test` script unless one is added later. Available automated project tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Run Streamlit locally:

```powershell
pip install -r dashboard\requirements.txt
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py --server.headless true --server.port 8511
```

## Vercel setup

1. Connect the GitHub repository to Vercel.
2. Create a Hobby/personal project and confirm it remains on free/non-commercial usage.
3. Import from the repository root.
4. Framework preset: Next.js.
5. Build command: `npm run build`.
6. Output remains managed by Next.js; do not configure a custom export unless intentional.
7. Do not add paid add-ons or persistent disks.
8. Review preview/production environment variables.

No environment variable is required for demo mode.

## API routing

`vercel.json` rewrites `/api/v1/*` to `api/demo.py`. This function uses fixed demonstration rows and the existing detection/correlation engines.

Vercel Python Function dependencies are declared in `api/requirements.txt`. The existing repository root dependencies should not be assumed to be isolated for Vercel.

## Security boundaries

- Do not deploy or expose `plc_simulator.py`, Modbus listeners, `network_monitor`, `honeypot`, collector credentials or real industrial addresses.
- This demo uses fictional sensor values only.
- No dashboard action can control a PLC.
- No database or durable SIEM storage is claimed.
- Do not commit secrets or `.env` files.

## Hobby limitations

Confirm current Vercel Hobby limits and account terms before production use. Hobby is personal/non-commercial. Preview deployments, function duration/package limits and bandwidth should be monitored for unexpected usage. No paid resource is configured by this repository.
