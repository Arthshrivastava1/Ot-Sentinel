# OT SENTINEL

OT SENTINEL is an educational OT cybersecurity simulation. The Vercel application is a Next.js/TypeScript dashboard backed by a FastAPI Python Function using fixed, ephemeral demonstration data.

## Vercel demo

- Frontend: Next.js in `app/`
- Backend: FastAPI/Python in `api/demo.py`
- Detection engines: `detection_engine/advanced_engine.py`, `detection_engine/correlation_engine.py`
- Database: none; demo mode is non-persistent
- Existing Streamlit application: `dashboard/app.py` (run locally)

The demo is intentionally not represented as durable SIEM storage. Reloaded/serverless instances may regenerate or reset the fixed demonstration dataset. Do not use the demo for real OT monitoring or real PLC control.

## Local build

Node.js/npm and the project virtual environment must already be available.

```powershell
$env:PATH="C:\Program Files\nodejs;$env:PATH"
npm install
npm run build

.\.venv\Scripts\python.exe -m pytest -q
```

Run the existing Streamlit dashboard locally:

```powershell
pip install -r dashboard\requirements.txt
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py --server.headless true --server.port 8511
```

## Vercel Hobby preparation

1. Review and commit changes on the migration branch only after review.
2. Import the repository into Vercel as a personal/non-commercial Hobby project.
3. Use Next.js with repository root.
4. Confirm the framework/build settings; no paid add-on or persistent disk is configured.
5. Do not configure a database, collector key or secret unless implementing a reviewed persistent architecture.
6. Review preview deployment output before production.
7. Monitor Hobby usage and account billing settings.

No environment variable is required for demo mode. Optional variables belong in `.env.example`, not in committed `.env` files.

## API routing

`vercel.json` rewrites `/api/v1/*` to `api/demo.py`, where FastAPI serves fixed educational sensor, event and incident responses.

Python dependencies for the function are in `api/requirements.txt`.

## Security boundaries

- Do not expose or deploy real PLC, Modbus, network monitor or honeypot components.
- Do not commit real industrial addresses, credentials or collector secrets.
- The demo performs no PLC control.
- Persistent SIEM and collector authentication integrations require a separate reviewed implementation and database.

See [README-VERCEL.md](README-VERCEL.md) for additional deployment and limit notes.
