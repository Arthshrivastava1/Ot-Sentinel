from __future__ import annotations

import math
import os
from typing import Annotated

import pandas as pd
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from detection_engine.advanced_engine import anomaly_findings, executive_summary, sensor_health
from detection_engine.correlation_engine import analyze_sensor_data
from migration_backend.collector_auth import AuthenticationError, load_collector_keys, verify_collector_request
from migration_backend.database import PostgresRepository, PostgresReplayStore


app = FastAPI(title="OT SENTINEL Migration Backend", version="phase-1")


@app.get("/api/v1/health")
def health() -> dict:
    return {"status": "ok", "mode": "migration-backend"}


@app.get("/api/v1/sensors")
def sensors(limit: int = 500) -> dict:
    repository = PostgresRepository()
    records = repository.list_sensor_readings(limit)
    frame = pd.DataFrame(records)
    if not frame.empty:
        frame["Timestamp"] = pd.to_datetime(frame["Timestamp"], errors="coerce")
        frame["Temperature"] = pd.to_numeric(frame["Temperature"], errors="coerce")
        frame["Pressure"] = pd.to_numeric(frame["Pressure"], errors="coerce")
        frame = frame.dropna(subset=["Timestamp", "Temperature", "Pressure"])
    return {
        "records": records,
        "health": sensor_health(frame) if not frame.empty else sensor_health(pd.DataFrame()),
        "anomalies": anomaly_findings(frame) if not frame.empty else [],
    }


@app.get("/api/v1/incidents")
def incidents(limit: int = 500) -> dict:
    return {"incidents": PostgresRepository().list_incidents(limit)}


@app.post("/api/v1/collector/readings")
async def ingest_readings(
    request: Request,
    x_ot_collector_id: Annotated[str | None, Header()] = None,
    x_ot_timestamp: Annotated[str | None, Header()] = None,
    x_ot_nonce: Annotated[str | None, Header()] = None,
    x_ot_signature: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    body = await request.body()
    try:
        verify_collector_request(
            collector_id=x_ot_collector_id or "",
            timestamp=x_ot_timestamp or "",
            nonce=x_ot_nonce or "",
            signature=x_ot_signature or "",
            method=request.method,
            path=request.url.path,
            body=body,
            keys=load_collector_keys(),
            replay_store=PostgresReplayStore(),
        )
        payload = __import__("json").loads(body)
        readings = payload.get("readings")
        if not isinstance(readings, list) or not readings or len(readings) > 500:
            raise ValueError("readings must be a non-empty list of at most 500 items")
        source_ids = [reading.get("source_id") for reading in readings if isinstance(reading, dict)]
        if len(source_ids) != len(set(source_ids)):
            raise ValueError("duplicate source_id values are not allowed")
        for reading in readings:
            if not isinstance(reading, dict):
                raise ValueError("each reading must be an object")
            required = ("timestamp", "temperature", "pressure", "motor_status")
            if any(key not in reading for key in required):
                raise ValueError("reading is missing required fields")
            if not isinstance(reading["timestamp"], str) or not reading["timestamp"]:
                raise ValueError("timestamp must be an ISO-8601 string")
            for key in ("temperature", "pressure"):
                try:
                    value = float(reading[key])
                except (TypeError, ValueError) as error:
                    raise ValueError(f"{key} must be numeric") from error
                if not math.isfinite(value):
                    raise ValueError(f"{key} must be finite")
            if str(reading["motor_status"]).upper() not in ("RUNNING", "STOPPED", "UNKNOWN"):
                raise ValueError("invalid motor_status")
        if os.getenv("OT_SENTINEL_ALLOW_COLLECTOR_WRITE", "").lower() != "true":
            raise HTTPException(status_code=503, detail="collector writes are disabled")
        inserted = PostgresRepository().insert_collector_readings(x_ot_collector_id or "", readings)
        return JSONResponse({"accepted": inserted})
    except AuthenticationError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error
    except (ValueError, __import__("json").JSONDecodeError) as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
