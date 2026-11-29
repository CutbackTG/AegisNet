import asyncio
import json
import sys
from time import monotonic
from uuid import uuid4
from collections import deque
from typing import Any, Deque, Dict

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ValidationError

from anomaly_scorer import AnomalyScorer
from defender_handoff import HandoffError, recent_scan_events, resolve_executable, scan_executable
from request_limits import RequestLimits
from schemas import FlowBatch, FlowFeatures, IngestEvent
from threat_classifier import ThreatClassifier

app = FastAPI(title="AegisNet Anomaly Scoring API")
app.add_middleware(RequestLimits)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

scorer: AnomalyScorer | None = None

threats = ThreatClassifier(window_s=30)

MAX_RECENT = 64
DEFENDER_REVIEW_SECONDS = 120
defender_candidates: Deque[tuple[float, Dict[str, Any]]] = deque(maxlen=4096)
recent_results: Deque[Dict[str, Any]] = deque(maxlen=MAX_RECENT)

# ---- Live feed streaming (SSE) ----
_subscribers: set[asyncio.Queue] = set()


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = [
        {"loc": error["loc"], "msg": error["msg"], "type": error["type"]}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.on_event("startup")
def load_model() -> None:
    global scorer
    scorer = AnomalyScorer("autoencoder.pt")
    print("[OK] Model loaded")


def _publish(event: Dict[str, Any]) -> None:
    for q in list(_subscribers):
        try:
            q.put_nowait(event)
        except Exception:
            try:
                _subscribers.remove(q)
            except KeyError:
                pass


def _log_result(
    flow: Dict[str, Any],
    score: float,
    is_suspicious: bool,
    scan_candidate: bool = False,
) -> None:
    item: Dict[str, Any] = {
        "flow": flow,
        "defender_alert": uuid4().hex if scan_candidate else None,
        "score": score,
        "is_suspicious": is_suspicious,
    }

    if scan_candidate:
        defender_candidates.appendleft((monotonic(), item))
    recent_results.appendleft(item)
    _publish(item)


@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    device = "unknown"
    if scorer is not None:
        device = scorer.device

    last = recent_results[0] if recent_results else None

    context = {
        "request": request,
        "model_device": device,
        "results": list(recent_results),
        "last_score": last["score"] if last else None,
        "last_is_suspicious": last["is_suspicious"] if last else None,
        "last_flow": last["flow"] if last else None,
    }
    return templates.TemplateResponse(request=request, name="dashboard.html", context=context)


@app.get("/live")
async def live() -> StreamingResponse:
    q: asyncio.Queue = asyncio.Queue(maxsize=256)
    _subscribers.add(q)

    async def gen():
        try:
            yield "event: hello\ndata: {}\n\n"
            snapshot = list(recent_results)
            yield f"event: snapshot\ndata: {json.dumps(snapshot)}\n\n"

            while True:
                item = await q.get()
                yield f"event: update\ndata: {json.dumps(item)}\n\n"
        finally:
            _subscribers.discard(q)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/ui/score", response_class=HTMLResponse)
async def ui_score(
    request: Request,
    bytes_in: float = Form(...),
    bytes_out: float = Form(...),
    packets: float = Form(...),
    duration: float = Form(...),
    src_port: float = Form(...),
    dst_port: float = Form(...),
    protocol: float = Form(...),
) -> HTMLResponse:
    assert scorer is not None

    try:
        flow = FlowFeatures(features={
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "packets": packets,
            "duration": duration,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
        }).features
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc

    score = scorer.score(flow)
    is_suspicious = score > 0.05

    _log_result(flow, score, is_suspicious)

    device = scorer.device
    context = {
        "request": request,
        "model_device": device,
        "results": list(recent_results),
        "last_score": score,
        "last_is_suspicious": is_suspicious,
        "last_flow": flow,
    }
    return templates.TemplateResponse(request=request, name="dashboard.html", context=context)


@app.post("/score")
def score_flow(flow: FlowFeatures):
    assert scorer is not None

    score = scorer.score(flow.features)
    is_suspicious = score > 0.05
    _log_result(flow.features, score, is_suspicious)

    return {
        "anomaly_score": score,
        "is_suspicious": is_suspicious,
    }


@app.post("/score_bulk")
def score_flows(batch: FlowBatch):
    assert scorer is not None

    scores = scorer.score_batch(batch.flows)
    results = []

    for idx, (flow, score) in enumerate(zip(batch.flows, scores)):
        is_suspicious = score > 0.05
        _log_result(flow, score, is_suspicious)
        results.append(
            {
                "index": idx,
                "anomaly_score": score,
                "is_suspicious": is_suspicious,
            }
        )

    return {"results": results}


@app.post("/ingest")
def ingest(event: IngestEvent):
    assert scorer is not None

    score = scorer.score(event.features)
    is_suspicious = score > 0.05

    verdict = threats.update(
        meta=event.meta.model_dump(),
        features=event.features,
        anomaly_score=score,
    )

    payload: Dict[str, Any] = {
        "anomaly_score": score,
        "is_suspicious": is_suspicious,
        "threat": None,
    }

    if verdict:
        payload["threat"] = {
            "label": verdict.label,
            "confidence": verdict.confidence,
            "reason": verdict.reason,
        }

    log_item: Dict[str, Any] = dict(event.features)
    log_item["agent_id"] = event.meta.agent_id
    log_item["estimated_counters"] = event.meta.estimated_counters

    if event.meta.src_ip:
        log_item["src_ip"] = event.meta.src_ip
    if event.meta.dst_ip:
        log_item["dst_ip"] = event.meta.dst_ip
    if event.meta.process:
        log_item["process"] = event.meta.process

    if verdict:
        log_item["threat_label"] = verdict.label
        log_item["threat_confidence"] = verdict.confidence
        log_item["threat_reason"] = verdict.reason

    scan_candidate = (
        sys.platform == "win32"
        and (is_suspicious or verdict is not None)
        and event.features["protocol"] == 6
        and bool(event.meta.src_ip and event.meta.dst_ip)
    )
    _log_result(log_item, score, is_suspicious, scan_candidate)
    return payload


class ScanTarget(BaseModel):
    path: str
    pid: int
    started: float


@app.post("/defender/{alert_id}")
def defender(request: Request, alert_id: str, confirmation: ScanTarget | None = None):
    allowed = {"127.0.0.1:8000", "localhost:8000"}
    host = request.headers.get("host")
    if (
        host not in allowed
        or request.headers.get("origin") != f"http://{host}"
        or not request.client
        or request.client.host not in {"127.0.0.1", "::1"}
    ):
        raise HTTPException(403, "Defender actions require the local dashboard.")

    cutoff = monotonic() - DEFENDER_REVIEW_SECONDS
    alert = next(
        (
            result for created, result in defender_candidates.copy()
            if created >= cutoff and result["defender_alert"] == alert_id
        ),
        None,
    )
    if alert is None:
        raise HTTPException(404, "This alert is no longer available.")

    try:
        target = resolve_executable(alert["flow"])
        if confirmation is None:
            return target
        if confirmation.model_dump() != target:
            raise HTTPException(409, "The local process changed. Review the alert again.")
        scan_executable(alert_id, target)
    except HandoffError as exc:
        raise HTTPException(409, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(500, "Could not write the Defender audit record.") from exc
    return {"message": "Defender scan command completed. Check Windows Security for findings."}


@app.get("/defender/status")
def defender_status(request: Request):
    if (
        request.headers.get("host") not in {"127.0.0.1:8000", "localhost:8000"}
        or not request.client
        or request.client.host not in {"127.0.0.1", "::1"}
    ):
        raise HTTPException(403, "Defender status requires the local dashboard.")
    try:
        events = recent_scan_events()
    except (OSError, KeyError) as exc:
        raise HTTPException(503, "Defender scan history is unavailable.") from exc
    return JSONResponse(
        {"windows": sys.platform == "win32", "events": events},
        headers={"Cache-Control": "no-store"},
    )
