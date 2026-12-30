"""FastAPI application factory, page routers, and WebSocket streaming."""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path
import re
from typing import Any, AsyncGenerator, Dict, List, Optional
from urllib.parse import urlsplit
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from sentinelfuzz.web.api import router as api_router
from sentinelfuzz.web.events import event_bus
from sentinelfuzz.web.service import service

WEB_DIR = Path(__file__).parent.resolve()
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"

TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

HEX_PREVIEW_BYTES = 512
HEX_ROW_BYTES = 16
TEXT_PREVIEW_BYTES = 4096
DIFF_MAX_BYTES = 1500
WS_HEARTBEAT_SEC = 15.0
CSP = (
    "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize event loop for thread-safe event publishing."""
    loop = asyncio.get_running_loop()
    event_bus.set_loop(loop)
    try:
        yield
    finally:
        event_bus.set_loop(None)


app = FastAPI(
    title="SentinelFuzz Security Platform",
    description="Pluggable Dynamic Software Fuzzing, Crash Forensics and Reproduction Platform",
    version="0.1.0",
    lifespan=lifespan,
)

@app.middleware("http")
async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
    """Refuse cross-site writes and add hardening headers to every HTTP response.

    The service has no login, so without the Origin check any website open in the same
    browser could POST to 127.0.0.1 and start or stop campaigns.
    """
    if request.method not in ("GET", "HEAD", "OPTIONS") and not _same_origin(request.headers):
        return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
    response = await call_next(request)
    if request.url.path not in ("/docs", "/redoc"):  # FastAPI's own pages load assets from a CDN
        response.headers.setdefault("Content-Security-Policy", CSP)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


app.include_router(api_router)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Display vocabulary, shared with static/app.js through a JSON block in base.html.
UI_LABELS: Dict[str, Dict[str, Any]] = {
    "status": {
        "PENDING": {"text": "等待中", "tone": "info"},
        "RUNNING": {"text": "运行中", "tone": "live"},
        "STOPPING": {"text": "正在停止", "tone": "live"},
        "STOPPED": {"text": "已停止", "tone": "warn"},
        "COMPLETED": {"text": "已完成", "tone": "ok"},
        "FAILED": {"text": "异常终止", "tone": "crash"},
    },
    "kind": {
        "PYTHON_EXCEPTION": "Python 未捕获异常",
        "HTTP_5XX": "HTTP 服务端异常",
        "HANG": "超时挂起",
        "SANITIZER_FINDING": "Sanitizer 内存错误",
        "CRASH_SIGNAL": "崩溃信号",
        "NATIVE_EXCEPTION": "原生异常",
        "NONZERO_EXIT": "非零退出",
    },
    "severity": {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"},
    "adapter": {
        "python-cli": "Python 脚本",
        "native-cli": "C/C++ 原生程序",
        "http-api": "HTTP 接口",
        "generic-cli": "通用命令行",
    },
}
MINIMIZATION_LABELS = {
    "MINIMIZED": "已缩减",
    "MINIMIZATION_INCOMPLETE": "没有找到更短的输入，沿用原始输入",
    "MINIMIZATION_FLAKY": "缩减后不稳定",
    "MINIMIZATION_FAILED": "缩减后未复现，保留原始输入",
    "MINIMIZATION_SKIPPED_UNREPRODUCIBLE": "未复现，跳过缩减",
    "PENDING": "尚未缩减",
}


def _mask_home(text: Any) -> str:
    """Hide the OS user name in on-screen paths. Stored evidence and downloads stay untouched."""
    home = str(Path.home())
    variants = {home, home.replace("\\", "/"), home.replace("\\", "\\\\")}
    out = str(text)
    for v in sorted(variants, key=len, reverse=True):
        out = re.sub(re.escape(v), "~", out, flags=re.IGNORECASE)
    return out


def _finding_no(finding_id: str) -> str:
    """Evidence marker number: 'camp_x-F0003' -> '3'."""
    m = re.search(r"F0*(\d+)$", finding_id)
    return m.group(1) if m else "?"


def _format_time(ts: Optional[float]) -> str:
    return datetime.fromtimestamp(ts).strftime("%m-%d %H:%M") if ts else "—"


templates.env.globals.update(labels=UI_LABELS, minimization_labels=MINIMIZATION_LABELS)
templates.env.filters.update(mask_home=_mask_home, finding_no=_finding_no, format_time=_format_time)


def _default_scan_path() -> str:
    """Prefer the short relative path; fall back to the copy next to the package."""
    if Path("vulnerable_targets").is_dir():
        return "vulnerable_targets"
    return str(WEB_DIR.parent.parent / "vulnerable_targets")


@app.get("/", response_class=HTMLResponse)
async def home_page(request: Request) -> HTMLResponse:
    """Home dashboard with directory scan and campaign launcher."""
    campaigns = service.list_campaigns()
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "campaigns": campaigns,
            "default_scan": _default_scan_path(),
            "overview": service.overview(campaigns),
        },
    )


@app.get("/campaigns/{campaign_id}", response_class=HTMLResponse)
async def campaign_page(request: Request, campaign_id: str) -> HTMLResponse:
    """Real-time campaign execution dashboard."""
    camp = service.get_campaign(campaign_id)
    if not camp:
        return _not_found(request, "Campaign", campaign_id)
    findings = service.get_findings(campaign_id)
    return templates.TemplateResponse(
        request=request,
        name="campaign.html",
        context={
            "campaign": camp,
            "initial_findings": [
                service.finding_summary(f) for f in sorted(findings, key=lambda f: f.first_seen)
            ],
            "campaign_id": campaign_id,
            "snapshot": service.snapshot(campaign_id),
        },
    )


@app.get("/findings/{finding_id}", response_class=HTMLResponse)
async def finding_page(request: Request, finding_id: str) -> HTMLResponse:
    """Detailed crash forensics and PoC reproduction view."""
    finding = service.get_finding(finding_id)
    if not finding:
        return _not_found(request, "Finding", finding_id)

    original = _read_payload(finding.original_payload_path)
    minimized = _read_payload(finding.minimized_payload_path)
    poc = minimized if minimized is not None else original
    return templates.TemplateResponse(
        request=request,
        name="finding.html",
        context={
            "finding": finding,
            "original": _payload_view(original),
            "minimized": _payload_view(minimized),
            "input_diff": _input_diff(original, minimized),
            "hex_rows": _hex_rows((poc or b"")[:HEX_PREVIEW_BYTES]),
            "poc_size": len(poc or b""),
            "hex_preview_bytes": HEX_PREVIEW_BYTES,
        },
    )


def _read_payload(path_str: Optional[str]) -> Optional[bytes]:
    if not path_str or not Path(path_str).is_file():
        return None
    return Path(path_str).read_bytes()


def _payload_view(data: Optional[bytes]) -> Optional[Dict[str, Any]]:
    if data is None:
        return None
    return {"size": len(data), "text": data[:TEXT_PREVIEW_BYTES].decode("utf-8", errors="replace"), "cut": len(data) > TEXT_PREVIEW_BYTES}


def _input_diff(original: Optional[bytes], minimized: Optional[bytes]) -> Optional[List[Dict[str, Any]]]:
    """Original input split into kept and removed runs, or None when that cannot be shown exactly.

    ddmin only deletes bytes, so joining the kept runs must give back the minimized input.
    That is checked here; anything else falls back to showing both inputs side by side.
    """
    if not original or not minimized or len(original) > DIFF_MAX_BYTES or len(minimized) >= len(original):
        return None
    try:
        before, after = original.decode("utf-8"), minimized.decode("utf-8")
    except UnicodeDecodeError:
        return None
    parts: List[Dict[str, Any]] = []
    opcodes = SequenceMatcher(None, before, after, autojunk=False).get_opcodes()
    if all(op in ("equal", "delete") for op, *_ in opcodes):
        return [{"kept": op == "equal", "text": before[a0:a1]} for op, a0, a1, _, _ in opcodes]
    # SequenceMatcher may prefer a replacement; a plain left-to-right match never does.
    used = 0
    for char in before:
        kept = used < len(after) and char == after[used]
        used += kept
        if parts and parts[-1]["kept"] == kept:
            parts[-1]["text"] += char
        else:
            parts.append({"kept": kept, "text": char})
    if used != len(after):
        return None
    return parts


def _hex_rows(data: bytes) -> List[Dict[str, str]]:
    """Classic offset / hex / ASCII rows; non-printable bytes shown as '.'."""
    rows = []
    for off in range(0, len(data), HEX_ROW_BYTES):
        chunk = data[off:off + HEX_ROW_BYTES]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        rows.append({"offset": f"{off:08x}", "hex": hex_part, "ascii": ascii_part})
    return rows


def _not_found(request: Request, kind: str, ident: str) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="not_found.html",
        context={"kind": kind, "ident": ident},
        status_code=404,
    )


def _same_origin(headers: Any) -> bool:
    """True when the Origin header is absent (non-browser client) or matches Host.

    Guards both state-changing requests and WebSocket handshakes, which browsers
    allow cross-site and always label with an Origin.
    """
    origin = headers.get("origin")
    if not origin:
        return True
    return urlsplit(origin).netloc.lower() == headers.get("host", "").lower()


@app.websocket("/ws/campaigns/{campaign_id}")
async def websocket_campaign_events(websocket: WebSocket, campaign_id: str) -> None:
    """Stream live campaign execution ticks and findings to UI.

    On connect the client first receives a SNAPSHOT of current metrics, so a page
    that (re)connects mid-run or after completion is immediately consistent.
    A reader task watches for client disconnect so idle sockets are released at
    once instead of waiting for the next published event; HEARTBEAT frames keep
    idle connections from being dropped by intermediaries.
    """
    if not _same_origin(websocket.headers):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    queue = event_bus.subscribe(campaign_id)

    async def _drain_client() -> None:
        try:
            while True:
                await websocket.receive_text()
        except (WebSocketDisconnect, RuntimeError):
            return

    reader = asyncio.create_task(_drain_client())
    try:
        snap = service.snapshot(campaign_id)
        if snap is not None:
            await websocket.send_json(event_bus.make_event("SNAPSHOT", snap, campaign_id))

        while not reader.done():
            getter = asyncio.ensure_future(queue.get())
            done, _ = await asyncio.wait({getter, reader}, timeout=WS_HEARTBEAT_SEC, return_when=asyncio.FIRST_COMPLETED)
            if getter in done:
                await websocket.send_json(getter.result())
            else:
                getter.cancel()
                if not reader.done():
                    await websocket.send_json(event_bus.make_event("HEARTBEAT", {}, campaign_id))
    except (WebSocketDisconnect, asyncio.CancelledError, RuntimeError):
        pass
    finally:
        reader.cancel()
        event_bus.unsubscribe(queue, campaign_id)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("sentinelfuzz.web.app:app", host="127.0.0.1", port=8000, reload=False)
