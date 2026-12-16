"""PhishLens FastAPI application entry point with security headers, CORS, and rate limiting."""

import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Deque, Dict

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings
from app.database import init_db
from app.routers import analytics, history, scan, system


# In-memory sliding-window rate limiter per client IP
_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PhishLens API",
    description="Phishing URL Detection & Risk Analysis Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "Accept"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    """Apply sliding-window rate limiting and OWASP-recommended security headers."""
    client_ip = request.client.host if request.client else "unknown"
    is_scan = request.url.path == "/api/scan" and request.method == "POST"
    bucket_key = f"{client_ip}:{'scan' if is_scan else 'read'}"
    limit = settings.rate_limit_scan_per_min if is_scan else settings.rate_limit_read_per_min

    now = time.monotonic()
    window = _RATE_BUCKETS[bucket_key]
    while window and (now - window[0]) > 60.0:
        window.popleft()

    if len(window) >= limit:
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please wait before submitting more requests."},
        )
    window.append(now)

    try:
        response = await call_next(request)
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal error occurred while processing the request."},
        )

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none';"
    return response


app.include_router(scan.router)
app.include_router(history.router)
app.include_router(analytics.router)
app.include_router(system.router)
