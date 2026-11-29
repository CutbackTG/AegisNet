import asyncio
import json
from collections import deque
from typing import Any, Deque, Dict

from fastapi import FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from anomaly_scorer import AnomalyScorer
from schemas import FlowBatch, FlowFeatures, IngestEvent
from threat_classifier import ThreatClassifier

app = FastAPI(title="AegisNet Anomaly Scoring API")

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

scorer: AnomalyScorer | None = None

threats = ThreatClassifier(window_s=30)

MAX_RECENT = 64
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
) -> None:
    item: Dict[str, Any] = {
        "flow": flow,
        "score": score,
        "is_suspicious": is_suspicious,
    }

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

    _log_result(log_item, score, is_suspicious)
    return payload
