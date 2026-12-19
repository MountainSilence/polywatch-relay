"""Polywatch relay: holds the Polymarket US key server-side and serves a minimal,
token-protected view of the account's positions to the Polywatch page.

Today it polls REST. The structure (one long-lived asyncio process owning the
credentials and the cache) is what a WebSocket book relay would later extend.

Privacy rules: never log position contents (slugs, sizes); log only counts,
status codes and field names. Secrets come only from environment variables.
"""

import asyncio
import hmac
import logging
import os
import sys
import time
from decimal import Decimal, InvalidOperation

from aiohttp import ClientSession, ClientTimeout, web

from signer import load_private_key, sign_headers

log = logging.getLogger("relay")

POSITIONS_PATH = "/v1/portfolio/positions"
MAX_PAGES = 20


class UpstreamError(Exception):
    def __init__(self, status, retry_after=None):
        super().__init__(f"upstream status {status}")
        self.status = status
        self.retry_after = retry_after


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.key_id = env.get("PM_KEY_ID", "").strip()
        self.secret = env.get("PM_SECRET", "").strip()
        self.token = env.get("RELAY_TOKEN", "").strip()
        self.api_base = env.get("PM_API_BASE", "https://api.polymarket.us").rstrip("/")
        self.allowed_origin = env.get("ALLOWED_ORIGIN", "https://mountainsilence.github.io").strip()
        self.poll_seconds = float(env.get("POLL_SECONDS", "20"))
        self.stale_seconds = float(env.get("STALE_SECONDS", "300"))
        self.port = int(env.get("PORT", "8080"))


class State:
    def __init__(self):
        self.positions = {}          # slug -> "YES" | "NO"
        self.ok_at = None            # monotonic time of last successful poll
        self.ok_epoch = None         # wall-clock time of last successful poll
        self.last_error = None       # short class/status string, no payloads
        self.shape = None            # field names seen, to log only on change
        self.summary = None          # count summary, to log only on change


def parse_positions(payload):
    """Return ({slug: side}, {"unparsed": n, "expired": n}, top_keys, position_keys).

    Expired positions (settled markets) are left out: HELD means a live position.
    """
    if not isinstance(payload, dict):
        raise ValueError("response is not an object")
    raw = payload.get("positions")
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, list):
        items = [(p.get("marketSlug") or p.get("slug"), p) for p in raw if isinstance(p, dict)]
    else:
        raise ValueError("no positions field")
    out, unparsed, expired = {}, 0, 0
    pos_keys = set()
    for slug, p in items:
        if not isinstance(p, dict):
            unparsed += 1
            continue
        pos_keys.update(p.keys())
        if p.get("expired") is True:
            expired += 1
            continue
        qty = p.get("netPositionDecimal", p.get("netPosition"))
        try:
            q = Decimal(str(qty))
        except (InvalidOperation, ValueError):
            unparsed += 1
            continue
        if not slug or q == 0:
            continue
        out[slug] = "YES" if q > 0 else "NO"
    return out, {"unparsed": unparsed, "expired": expired}, sorted(payload.keys()), sorted(pos_keys)


async def fetch_positions(cfg, key, session):
    """Return (positions, stats, top_keys, pos_keys); stats are counts/flags only."""
    merged = {}
    stats = {"unparsed": 0, "expired": 0, "pages": 0, "eof": None, "truncated": False}
    top_keys, pos_keys = [], []
    cursor, seen = None, set()
    for _ in range(MAX_PAGES):
        headers = sign_headers(cfg.key_id, key, "GET", POSITIONS_PATH)
        params = {"cursor": cursor} if cursor else None
        async with session.get(cfg.api_base + POSITIONS_PATH, headers=headers, params=params) as r:
            if r.status != 200:
                ra = r.headers.get("Retry-After")
                raise UpstreamError(r.status, float(ra) if ra and ra.replace(".", "", 1).isdigit() else None)
            payload = await r.json(content_type=None)
        page, page_stats, top_keys, pos_keys = parse_positions(payload)
        merged.update(page)
        stats["unparsed"] += page_stats["unparsed"]
        stats["expired"] += page_stats["expired"]
        stats["pages"] += 1
        stats["eof"] = payload.get("eof")
        cursor = payload.get("nextCursor")
        if not cursor or cursor in seen:
            break
        seen.add(cursor)
    else:
        stats["truncated"] = True  # hit MAX_PAGES with a cursor still pending
    return merged, stats, top_keys, pos_keys


async def poll_loop(app):
    cfg, state, key = app["cfg"], app["state"], app["key"]
    session = app["session"]
    failures = 0
    while True:
        delay = cfg.poll_seconds
        try:
            positions, stats, top_keys, pos_keys = await fetch_positions(cfg, key, session)
            state.positions = positions
            state.ok_at = time.monotonic()
            state.ok_epoch = time.time()
            state.last_error = None
            failures = 0
            shape = (tuple(top_keys), tuple(pos_keys))
            if shape != state.shape:
                state.shape = shape
                log.info("positions shape: top-level fields=%s position fields=%s", top_keys, pos_keys)
            summary = (len(positions), stats["expired"], stats["unparsed"], stats["pages"],
                       stats["eof"], stats["truncated"])
            if summary != state.summary:
                state.summary = summary
                log.info("poll summary: held=%d expired_skipped=%d unparsed=%d pages=%d eof=%s truncated=%s",
                         *summary)
        except asyncio.CancelledError:
            raise
        except UpstreamError as e:
            failures += 1
            state.last_error = f"upstream {e.status}"
            log.warning("poll failed: %s", state.last_error)
            delay = max(e.retry_after or 0, min(cfg.poll_seconds * 2 ** failures, 300))
        except Exception as e:  # network error, bad JSON, unexpected shape
            failures += 1
            state.last_error = type(e).__name__
            log.warning("poll failed: %s", state.last_error)
            delay = min(cfg.poll_seconds * 2 ** failures, 300)
        await asyncio.sleep(delay)


# ---- HTTP ----

def _bearer_ok(request, token):
    if not token:
        return False
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:].encode(), token.encode())


@web.middleware
async def cors_middleware(request, handler):
    cfg = request.app["cfg"]
    origin = request.headers.get("Origin")
    allowed = bool(origin) and origin == cfg.allowed_origin
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        try:
            resp = await handler(request)
        except web.HTTPException as e:
            resp = e
    if allowed:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Authorization"
        resp.headers["Access-Control-Max-Age"] = "600"
    resp.headers["Vary"] = "Origin"
    return resp


async def health(request):
    state = request.app["state"]
    age = None if state.ok_at is None else round(time.monotonic() - state.ok_at, 1)
    return web.json_response({"ok": True, "lastSuccessAgeSec": age, "lastError": state.last_error},
                             headers={"Cache-Control": "no-store"})


async def positions(request):
    cfg, state = request.app["cfg"], request.app["state"]
    if not _bearer_ok(request, cfg.token):
        return web.json_response({"error": "unauthorized"}, status=401,
                                 headers={"Cache-Control": "no-store"})
    fresh = state.ok_at is not None and (time.monotonic() - state.ok_at) <= cfg.stale_seconds
    if not fresh:
        # Never serve stale markers as if they were current.
        return web.json_response({"error": "stale"}, status=503, headers={"Cache-Control": "no-store"})
    return web.json_response({"asOf": int(state.ok_epoch), "positions": state.positions},
                             headers={"Cache-Control": "no-store"})


async def preflight(request):
    return web.Response(status=204)


async def on_startup(app):
    cfg = app["cfg"]
    if len(cfg.token) < 24:
        log.error("RELAY_TOKEN missing or shorter than 24 characters; /positions will refuse requests")
    app["session"] = ClientSession(timeout=ClientTimeout(total=15))
    app["key"] = None
    if not (cfg.key_id and cfg.secret):
        log.error("PM_KEY_ID / PM_SECRET not set; not polling")
        return
    try:
        app["key"] = load_private_key(cfg.secret)
    except Exception as e:
        log.error("PM_SECRET could not be loaded: %s", e)
        return
    app["poller"] = asyncio.create_task(poll_loop(app))


async def on_cleanup(app):
    poller = app.get("poller")
    if poller:
        poller.cancel()
        try:
            await poller
        except asyncio.CancelledError:
            pass
    await app["session"].close()


def make_app(cfg=None):
    app = web.Application(middlewares=[cors_middleware])
    app["cfg"] = cfg or Config()
    app["state"] = State()
    app.router.add_get("/health", health)
    app.router.add_get("/positions", positions)
    app.router.add_route("OPTIONS", "/{tail:.*}", preflight)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = Config()
    web.run_app(make_app(cfg), host="0.0.0.0", port=cfg.port, access_log=None)
