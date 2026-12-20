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
from urllib.parse import quote
from decimal import Decimal, InvalidOperation

from aiohttp import ClientSession, ClientTimeout, web

from signer import load_private_key, sign_headers

log = logging.getLogger("relay")

POSITIONS_PATH = "/v1/portfolio/positions"
BALANCES_PATH = "/v1/account/balances"
MAX_PAGES = 20

MONEY_FIELDS = ("cost", "avgPx", "costPerShare", "baseCost", "cashValue", "realized", "fees")


def _describe(v, depth=0):
    """Type description only, never a value: str(numeric, decimals=N), dict{key:type}, ..."""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "int" if isinstance(v, int) else "float"
    if isinstance(v, str):
        try:
            d = Decimal(v)
        except (InvalidOperation, ValueError):
            return "str(text)"
        return "str(numeric,decimals=%d)" % max(0, -d.as_tuple().exponent)
    if isinstance(v, list):
        return "list[%d]" % len(v)
    if isinstance(v, dict):
        if depth >= 2:
            return "dict{...}"
        return "dict{" + ",".join(f"{k}:{_describe(x, depth + 1)}" for k, x in sorted(v.items())) + "}"
    return type(v).__name__


def _num(v):
    """Pull a Decimal out of a number, numeric string or {value: ...} object, else None."""
    if isinstance(v, dict):
        v = v.get("value", v.get("amount"))
    try:
        return Decimal(str(v))
    except (InvalidOperation, ValueError):
        return None


def probe_payload(payload):
    """Diagnostic for learning units: field TYPES and unit-scale flags, never values."""
    raw = payload.get("positions") if isinstance(payload, dict) else None
    items = list(raw.values()) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    items = [p for p in items if isinstance(p, dict) and p.get("expired") is not True]
    types = {}
    for f in MONEY_FIELDS + ("marketMetadata", "netPositionDecimal", "qtyBoughtDecimal"):
        seen = sorted({_describe(p.get(f)) for p in items if f in p})
        if seen:
            types[f] = seen
    ratios = set()
    for p in items:
        q, c, a = _num(p.get("netPositionDecimal")), _num(p.get("cost")), _num(p.get("avgPx"))
        if q and c is not None and a:
            ratios.add(str(round(abs(c / (q * a)), 2)))
    meta = {"outcome_empty": 0, "outcome_yes_no": 0, "outcome_in_title": 0, "outcome_other": 0,
            "subject_name": 0, "subject_name_in_title": 0, "subject_name_in_outcome": 0, "slug_is_event_slug": 0}
    for p in items:
        m = p.get("marketMetadata") if isinstance(p.get("marketMetadata"), dict) else {}
        title, outcome = str(m.get("title") or "").lower(), str(m.get("outcome") or "").strip().lower()
        sj = m.get("subject") if isinstance(m.get("subject"), dict) else {}
        sname = str(sj.get("name") or "").strip().lower()
        meta["outcome_empty" if not outcome else "outcome_yes_no" if outcome in ("yes", "no")
             else "outcome_in_title" if outcome in title else "outcome_other"] += 1
        if sname:
            meta["subject_name"] += 1
            meta["subject_name_in_title"] += sname in title
            meta["subject_name_in_outcome"] += bool(outcome) and sname in outcome
        meta["slug_is_event_slug"] += bool(m.get("slug")) and m.get("slug") == m.get("eventSlug")
    in_unit = [_num(p.get("avgPx")) for p in items if _num(p.get("avgPx")) is not None]
    flags = {
        "n": len(items),
        "avgPx_all_in_0_1": all(Decimal(0) <= x <= 1 for x in in_unit) if in_unit else None,
        "avgPx_all_in_0_100": all(Decimal(0) <= x <= 100 for x in in_unit) if in_unit else None,
        "cost_over_qty_avgPx": sorted(ratios)[:5],
        "meta_counts": meta,
    }
    return types, flags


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
        self.gateway_base = env.get("GATEWAY_BASE", "https://gateway.polymarket.us/v1").rstrip("/")
        self.port = int(env.get("PORT", "8080"))


class State:
    def __init__(self):
        self.positions = {}          # slug -> {side, qty, cost, value, title, outcome}
        self.ok_at = None            # monotonic time of last successful poll
        self.ok_epoch = None         # wall-clock time of last successful poll
        self.last_error = None       # short class/status string, no payloads
        self.shape = None            # field names seen, to log only on change
        self.summary = None          # count summary, to log only on change
        self.probe = None            # type diagnostic, to log only on change
        self.names = {}              # slug -> (title, outcome), from the public market record; never changes, cached
        self.name_miss = {}          # slug -> monotonic time of a failed lookup (retried after NAME_RETRY_SECONDS)
        self.names_log = None        # name-lookup counts, to log only on change
        self.balance = None          # {field: dollars} for the USD entry of /v1/account/balances
        self.balance_at = None       # monotonic time of the last successful balance fetch
        self.balance_log = None      # balance types / errors, to log only on change


def _title_outcome(meta):
    """(title, outcome): the outcome is left empty for plain Yes/No markets or when the title already says it."""
    if not isinstance(meta, dict):
        return "", ""
    title = str(meta.get("title") or "").strip()
    outcome = str(meta.get("outcome") or "").strip()
    if outcome.lower() in ("yes", "no") or outcome.lower() in title.lower():
        outcome = ""
    return title, outcome


def parse_positions(payload):
    """Return ({slug: {side, qty, cost, title, outcome}}, {"unparsed": n, "expired": n}, top_keys, position_keys).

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
        cost = _num(p.get("cost"))
        value = _num(p.get("cashValue"))   # current value of the position, dollars
        out[slug] = {
            "side": "YES" if q > 0 else "NO",
            "qty": float(abs(q)),                      # contracts; each pays $1 if it wins
            "cost": None if cost is None else float(cost),  # dollars paid (cost basis)
            "value": None if value is None else float(value),  # dollars it is worth now (API cashValue)
        }
        out[slug]["title"], out[slug]["outcome"] = _title_outcome(p.get("marketMetadata"))
    return out, {"unparsed": unparsed, "expired": expired}, sorted(payload.keys()), sorted(pos_keys)


async def fetch_positions(cfg, key, session):
    """Return (positions, stats, top_keys, pos_keys); stats are counts/flags only."""
    merged = {}
    stats = {"unparsed": 0, "expired": 0, "pages": 0, "eof": None, "truncated": False, "probe": None}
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
        if stats["probe"] is None:
            stats["probe"] = probe_payload(payload)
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


NAME_RETRY_SECONDS = 300
NAME_LOOKUPS_PER_POLL = 10


def pick_outcome(market, question):
    """Same rule as the scan's get_outcome: the market's own subtitle/title/long-side text, unless it is Yes/No or repeats the question."""
    skip = {"", "yes", "no", (question or "").strip().lower()}
    sides = market.get("marketSides") or []
    long_side = next((x.get("description") for x in sides if isinstance(x, dict) and x.get("long")), None)
    for v in (market.get("subtitle"), market.get("title"), long_side):
        if isinstance(v, str) and v.strip().lower() not in skip:
            return v.strip()
    return ""


async def lookup_name(cfg, session, slug):
    """(title, outcome) from the public market record, or None. The position metadata's own title is the shared
    question and its outcome is just Yes/No, so the real outcome (e.g. a candidate's name) has to come from here."""
    url = f"{cfg.gateway_base}/market/slug/{quote(slug, safe='')}"
    async with session.get(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"}) as r:
        if r.status != 200:
            return None
        d = await r.json(content_type=None)
    m = d.get("market") if isinstance(d, dict) and isinstance(d.get("market"), dict) else d
    if not isinstance(m, dict):
        return None
    title = str(m.get("question") or m.get("title") or "").strip()
    if not title:
        return None
    return title, pick_outcome(m, title)


async def resolve_names(app, slugs):
    cfg, state, session = app["cfg"], app["state"], app["session"]
    now, done = time.monotonic(), 0
    for slug in slugs:
        if slug in state.names or now - state.name_miss.get(slug, -1e9) < NAME_RETRY_SECONDS:
            continue
        if done >= NAME_LOOKUPS_PER_POLL:
            break
        done += 1
        try:
            got = await lookup_name(cfg, session, slug)
        except asyncio.CancelledError:
            raise
        except Exception:
            got = None
        if got:
            state.names[slug] = got
            state.name_miss.pop(slug, None)
        else:
            state.name_miss[slug] = now
    counts = (sum(1 for s in slugs if s in state.names), sum(1 for s in slugs if s not in state.names))
    if counts != state.names_log:
        state.names_log = counts
        log.info("name lookup: resolved=%d unresolved=%d", *counts)


async def fetch_balances(cfg, key, session):
    headers = sign_headers(cfg.key_id, key, "GET", BALANCES_PATH)
    async with session.get(cfg.api_base + BALANCES_PATH, headers=headers) as r:
        if r.status != 200:
            raise UpstreamError(r.status)
        return await r.json(content_type=None)


def parse_balances(payload):
    """Numeric fields (dollars) of the account's USD balance entry, or None. Shape is only known from an unofficial SDK
    (`balances: [{currency, buyingPower, currentBalance, ...}]`), so this accepts a list, a single object or a flat object."""
    if not isinstance(payload, dict):
        return None
    raw = payload.get("balances")
    entries = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else [payload]
    entries = [e for e in entries if isinstance(e, dict)]
    pick = next((e for e in entries if str(e.get("currency", "USD")).upper() == "USD"), None) or (entries[0] if entries else None)
    if not pick:
        return None
    out = {}
    for k, v in pick.items():
        n = _num(v)
        if n is not None and k != "currency":
            out[k] = float(n)
    return out or None


async def poll_loop(app):
    cfg, state, key = app["cfg"], app["state"], app["key"]
    session = app["session"]
    failures = 0
    while True:
        delay = cfg.poll_seconds
        try:
            positions, stats, top_keys, pos_keys = await fetch_positions(cfg, key, session)
            await resolve_names(app, list(positions))
            for slug, p in positions.items():
                if slug in state.names:
                    p["title"], p["outcome"] = state.names[slug]
            state.positions = positions
            try:  # cash is separate: a failure here must not take the positions down
                bal = await fetch_balances(cfg, key, session)
                state.balance, state.balance_at = parse_balances(bal), time.monotonic()
                note = "balances types (no values): %s | numeric fields=%s" % (_describe(bal), sorted(state.balance or {}))
            except asyncio.CancelledError:
                raise
            except Exception as e:
                state.balance = None
                note = "balances unavailable: %s" % (f"status {e.status}" if isinstance(e, UpstreamError) else type(e).__name__)
            if note != state.balance_log:
                state.balance_log = note
                log.info(note)
            state.ok_at = time.monotonic()
            state.ok_epoch = time.time()
            state.last_error = None
            failures = 0
            shape = (tuple(top_keys), tuple(pos_keys))
            if shape != state.shape:
                state.shape = shape
                log.info("positions shape: top-level fields=%s position fields=%s", top_keys, pos_keys)
            probe = repr(stats.get("probe"))
            if probe != state.probe:
                state.probe = probe
                log.info("positions types (diagnostic, no values): %s", probe)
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
    cash_fresh = state.balance_at is not None and (time.monotonic() - state.balance_at) <= cfg.stale_seconds
    return web.json_response({"asOf": int(state.ok_epoch), "positions": state.positions,
                              "balance": state.balance if cash_fresh else None},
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
