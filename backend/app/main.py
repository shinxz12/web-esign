"""Web Signer — nền tảng ký số PDF bằng USB token qua trình duyệt.

Ba cửa vào, ba cách xác thực:

* ``/v1/…``        hệ thống tích hợp (``Authorization: Bearer wsk_live_…``) và
                   giao diện quản trị (cookie phiên + ``X-CSRF-Token``);
* ``/api/sign/…``  người nhận, qua liên kết ``/s/<token>`` riêng từng người;
* ``/ws/agent``    agent trên máy người ký, nối ra bằng WebSocket.

Tài liệu không bao giờ rời server: agent chỉ nhận vài trăm byte signed
attributes để đưa cho token ký.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import pathlib
import re

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import (
    api_account,
    api_agents,
    api_documents,
    api_partner,
    api_recipient,
    config,
    db,
    devices,
    documents,
    relay,
    secrets_crypto,
    signing,
    storage,
    trust,
    worker,
)
from .errors import ApiError
from .web import BodyLimit, RedactSecrets, SecurityHeaders, csp

# uvicorn chỉ cấu hình logger của nó; root logger không có handler nên log của
# ứng dụng sẽ rơi vào hư vô nếu không tự gắn.
logging.basicConfig(
    level=os.environ.get("WEBSIGNER_LOG_LEVEL", "INFO").upper(),
    format="%(levelname)-8s %(name)s: %(message)s",
)
logging.getLogger("uvicorn.access").addFilter(RedactSecrets())
logger = logging.getLogger("websigner")

WEB_DIR = pathlib.Path(__file__).resolve().parents[2] / "web"


def _asset_version() -> str:
    """Băm nội dung HTML/JS/CSS của ứng dụng: đổi mã nguồn là đổi URL tài nguyên.

    Cloudflare áp Browser Cache TTL (4 giờ) đè lên ``Cache-Control`` của origin cho
    .js/.css, nên chỉ URL mới mới chắc chắn tới được trình duyệt sau deploy.
    """
    digest = hashlib.sha256()
    for path in sorted(WEB_DIR.rglob("*")):
        if path.suffix in (".html", ".js", ".css") and "vendor" not in path.relative_to(WEB_DIR).parts:
            digest.update(str(path.relative_to(WEB_DIR)).encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


ASSET_VERSION = _asset_version()
_ASSET_REF = re.compile(r'(src|href)="/([\w./-]+\.(?:js|css))"')


def _versioned_html(name: str) -> str:
    """HTML trỏ JS/CSS vào ``/_v/<phiên bản>/…``; import tương đối của module ES
    (``./dashboard/api.js``) tự nằm dưới cùng tiền tố nên cũng đổi theo."""
    html = (WEB_DIR / name).read_text(encoding="utf-8")
    return _ASSET_REF.sub(rf'\1="/_v/{ASSET_VERSION}/\2"', html)


_INDEX_HTML = _versioned_html("index.html")
_SIGN_HTML = _versioned_html("sign.html")
_assets = StaticFiles(directory=WEB_DIR)


@contextlib.asynccontextmanager
async def lifespan(_: FastAPI):
    config.secret_key()  # thiếu/sai khoá thì chết ngay lúc khởi động, không phải lúc ký
    secrets_crypto.validate_kek()
    config.DOCUMENTS_DIR.mkdir(parents=True, exist_ok=True)
    await db.open_pool()
    await devices.import_legacy_registry()
    await relay.hub.start_listener()

    trust.seed_trust_store()
    material = trust.load_trust_material()
    logger.info(
        "Trust store %s: %d root, %d CA trung gian",
        trust.TRUST_DIR,
        len(material.roots),
        len(material.intermediates),
    )
    for root in material.roots:
        logger.info("  root: %s", root.subject.native.get("common_name"))
    logger.info("Font hình chữ ký: %s", signing.find_font() or "mặc định")
    logger.info("Hồ sơ chữ ký mặc định: %s", signing.default_profile().value)
    logger.info("TSA: %s", trust.tsa_url() or "không dùng")
    logger.info("SMTP: %s", "bật" if config.SMTP_URL else "tắt (hệ thống tích hợp tự gửi signing_url)")
    logger.info("Lưu PDF: %s", storage.backend_name())

    background = asyncio.create_task(worker.run_forever(), name="websigner-worker")
    try:
        yield
    finally:
        background.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await background
        await relay.hub.stop_listener()
        await db.close_pool()


app = FastAPI(
    title="Web Signer",
    version="1.0.0",
    summary="Nền tảng ký số PDF (PAdES) bằng USB token cho hệ thống tích hợp",
    lifespan=lifespan,
)
app.add_middleware(BodyLimit, max_bytes=config.MAX_UPLOAD_MB_HARD * 1024 * 1024)
app.add_middleware(SecurityHeaders)


STATUS_TITLES: dict[int, str] = {
    400: "Bad Request",
    401: "Unauthorized",
    402: "Payment Required",
    403: "Forbidden",
    404: "Not Found",
    409: "Conflict",
    422: "Unprocessable Entity",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
}


@app.exception_handler(ApiError)
async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
    content = {
        "type": "about:blank",
        "title": STATUS_TITLES.get(exc.status, "Error"),
        "status": exc.status,
        "detail": exc.message,
        "code": exc.code,
    }
    return JSONResponse(
        content,
        status_code=exc.status,
        headers=exc.headers,
        media_type="application/problem+json",
    )


@app.exception_handler(StarletteHTTPException)
async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    content = {
        "type": "about:blank",
        "title": STATUS_TITLES.get(exc.status_code, "Error"),
        "status": exc.status_code,
        "detail": str(exc.detail),
        "code": f"http_{exc.status_code}",
    }
    return JSONResponse(
        content,
        status_code=exc.status_code,
        headers=getattr(exc, "headers", None),
        media_type="application/problem+json",
    )


@app.exception_handler(RequestValidationError)
async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    content = {
        "type": "about:blank",
        "title": "Unprocessable Entity",
        "status": 422,
        "detail": jsonable_encoder(exc.errors()),
        "code": "validation_error",
    }
    return JSONResponse(
        content,
        status_code=422,
        media_type="application/problem+json",
    )


app.include_router(api_partner.router)
app.include_router(api_documents.router)
app.include_router(api_account.router)
app.include_router(api_recipient.router)
app.include_router(api_agents.router)

@app.get("/healthz", include_in_schema=False)
async def healthz() -> dict:
    await db.system_fetchone("SELECT 1")
    return {"ok": True}


@app.get("/s/{token}", include_in_schema=False)
async def signer_page(token: str) -> HTMLResponse:
    """Trang ký dành cho người nhận — token đọc từ đường dẫn ở phía trình duyệt.

    Chỉ origin mà tổ chức gửi tài liệu đã khai mới nhúng được trang này vào
    iframe (CSP ``frame-ancestors``); còn lại bị chặn như mọi trang khác.
    """
    origins = await documents.embed_origins_for_token(token)
    headers = {"Cache-Control": "no-store", "Content-Security-Policy": csp(origins)}
    if not origins:
        headers["X-Frame-Options"] = "DENY"
    return HTMLResponse(_SIGN_HTML, headers=headers)


@app.get("/", include_in_schema=False)
@app.get("/index.html", include_in_schema=False)
async def dashboard_page() -> HTMLResponse:
    return HTMLResponse(_INDEX_HTML, headers={"Cache-Control": "no-cache"})


@app.get("/_v/{version}/{path:path}", include_in_schema=False)
async def versioned_asset(request: Request, version: str, path: str) -> Response:
    """JS/CSS theo phiên bản nội dung: URL đổi mỗi lần mã đổi nên cache vĩnh viễn được.
    Trang cũ còn mở sau deploy vẫn tải được (nhận bản hiện tại, không cache lâu)."""
    response = await _assets.get_response(path, request.scope)
    if response.status_code == 200:
        response.headers["Cache-Control"] = (
            "public, max-age=31536000, immutable" if version == ASSET_VERSION else "no-cache"
        )
    return response


app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
