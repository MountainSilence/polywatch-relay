"""Polywatch relay: holds the Polymarket US key server-side and serves a minimal,
token-protected view of the account's positions to the Polywatch page.

Today it polls REST. The structure (one long-lived asyncio process owning the
credentials and the cache) is what a WebSocket book relay would later extend.

Privacy rules: never log position contents (slugs, sizes); log only counts,
status codes and field names. Secrets come only from environment variables.
"""

import asyncio
import hmac
import json
import logging
import os
import re
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from decimal import Decimal, InvalidOperation

from aiohttp import ClientSession, ClientTimeout, WSMsgType, WSServerHandshakeError, web

from signer import load_private_key, sign_headers
import rowmath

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


def _parse_tiers(text):
    out = set()
    for x in (text or "").split(","):
        try:
            v = int(x.strip())
        except ValueError:
            continue
        if v > 0:
            out.add(v)
    return sorted(out) or [5, 10, 20, 50, 100, 200, 500, 1000]


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.key_id = env.get("PM_KEY_ID", "").strip()
        self.secret = env.get("PM_SECRET", "").strip()
        self.token = env.get("RELAY_TOKEN", "").strip()
        self.public_token = env.get("PUBLIC_TOKEN", "").strip()            # optional second token: may read /rows (public market data) but never /positions or /books
        self.tiers = _parse_tiers(env.get("TIERS", "5,10,20,50,100,200,500,1000"))      # win sizes every row summary carries ($)
        self.api_base = env.get("PM_API_BASE", "https://api.polymarket.us").rstrip("/")
        self.allowed_origin = env.get("ALLOWED_ORIGIN", "https://mountainsilence.github.io").strip()
        self.poll_seconds = float(env.get("POLL_SECONDS", "20"))
        self.stale_seconds = float(env.get("STALE_SECONDS", "300"))
        self.gateway_base = env.get("GATEWAY_BASE", "https://gateway.polymarket.us/v1").rstrip("/")
        self.candidates_url = env.get("CANDIDATES_URL", "https://mountainsilence.github.io/polywatch/candidates.json").strip()
        self.book_seconds = float(env.get("BOOK_SECONDS", "30"))          # book refresh interval while the page is asking
        self.demand_seconds = float(env.get("DEMAND_SECONDS", "120"))     # keep refreshing this long after the last request
        self.cand_seconds = float(env.get("CANDIDATE_SECONDS", "60"))     # re-read the candidate list at most this often
        self.book_stale_seconds = float(env.get("BOOK_STALE_SECONDS", "90"))  # a book older than this is not trusted by the page
        self.book_workers = int(env.get("BOOK_WORKERS", "6"))
        self.books_max = int(env.get("BOOKS_MAX", "600"))
        self.ws_probe = env.get("WS_PROBE", "0").strip() == "1"            # one read-only look at the markets stream per start (it has done its job; off by default)
        self.ws_books = env.get("WS_BOOKS", "1").strip() != "0"            # keep books from the markets stream (REST polling is the fallback)
        self.ws_backoff = float(env.get("WS_BACKOFF_SECONDS", "2"))        # first reconnect delay; doubles to 60 s
        self.reconcile_seconds = float(env.get("RECONCILE_SECONDS", "300"))  # how often the stream's books are checked against REST
        self.reconcile_sample = int(env.get("RECONCILE_SAMPLE", "20"))        # books compared per reconcile (rotating, so all get covered over time)
        self.rest_gap = float(env.get("REST_GAP_SECONDS", "0.25"))           # minimum spacing between our REST book requests (the gateway throttles bursts)
        self.stats_seconds = float(env.get("STREAM_STATS_SECONDS", "60"))    # how often the stream's counts are logged
        self.ws_probe_delay = float(env.get("WS_PROBE_DELAY", "30"))
        self.ws_probe_seconds = float(env.get("WS_PROBE_SECONDS", "90"))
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
        self.event_of = {}           # held market slug -> its event slug (from the position's metadata)
        self.event_end = {}          # event slug -> (end epoch, fetched at monotonic): the event's own endDate is the real one; markets' are padded
        self.event_miss = {}         # event slug -> monotonic time of the last failed lookup
        self.event_log = None
        self.names = {}              # slug -> (title, outcome, end epoch|None), from the public market record; never changes, cached
        self.name_miss = {}          # slug -> monotonic time of a failed lookup (retried after NAME_RETRY_SECONDS)
        self.names_log = None        # name-lookup counts, to log only on change
        self.balance = None          # {field: dollars} for the USD entry of /v1/account/balances
        self.balance_at = None       # monotonic time of the last successful balance fetch
        self.balance_log = None      # balance types / errors, to log only on change
        self.cand = []               # candidate slugs from the scan's public candidates.json
        self.cand_ends = {}          # slug -> epoch end time the scan published for each candidate (accurate; preferred over the market-record lookup)
        self.cand_ends = {}          # slug -> epoch end time the scan published for each candidate (accurate; beats a market-record lookup)
        self.cand_at = None          # monotonic time of the last successful candidate read
        self.cand_meta = {}          # slug -> (side, fee) the scan chose for each candidate: what the row summaries need to read a book
        self.rows_cache = {}         # slug -> (book text it was computed from, meta, summary): a summary is recomputed only when its book changes
        self.rows_log = None         # row-summary counts, to log only on change
        self.books = {}              # slug -> (epoch fetched, JSON text of the public book); public data
        self.demand_at = None        # monotonic time of the last /positions or /books request
        self.wake = None             # asyncio.Event set by a request so the book loop starts at once
        self.book_log = None         # last candidate-read problem, to log only on change
        self.stream_state = "off"    # off | starting | ok | backoff  (the markets WebSocket that feeds the books)
        self.stream_task = None
        self.stream_failures = 0
        self.stream_backoff_until = 0.0
        self.wanted = set()          # candidates + held markets right now; stream messages for others are dropped
        self.subscribed = set()      # slugs subscribed on the current connection (a book here is current while the stream is ok)
        self.sub_counter = 0
        self.reconcile_at = None
        self.reconcile_cursor = 0
        self.rest_next = 0.0         # pacer: earliest time (monotonic) the next REST book request may start
        self.rest_cool_until = 0.0   # after a 429: no REST book requests until then
        self.stream_msgs = 0
        self.stream_msgs_prev = 0
        self.stream_seen = set()     # slugs the stream has delivered a book for since connecting
        self.stats_next = 0.0
        self.stream_kinds = set()    # non-book message kinds seen (field names only), to log each once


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
        ev = (p.get("marketMetadata") or {}).get("eventSlug") if isinstance(p.get("marketMetadata"), dict) else None
        if isinstance(ev, str) and ev:
            out[slug]["eventSlug"] = ev                 # internal: used to look up the event's end date, then dropped before serving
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


MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def _parse_dt(v):
    if not v:
        return None
    try:
        s = str(v).strip()
        if len(s) == 10:
            s += "T23:59:59+00:00"
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def own_deadline(m):
    """The deadline written in the market's own title or slug (e.g. 'June 30, 2027', '...-2026-12-31'): 11:59 PM Eastern
    that day, or None. Same idea as the scan's own_deadline (the market's endDate is often padded weeks past it).
    Eastern is approximated as UTC-4 from April to October and UTC-5 otherwise; it only has to be right to the day."""
    for t in (m.get("titleShort"), m.get("title")):
        r = re.search(r"\b([A-Za-z]{3,9})\.? (\d{1,2}),? (20\d\d)\b", t or "")
        if r and r.group(1).lower()[:3] in MONTHS:
            y, mo, d = int(r.group(3)), MONTHS[r.group(1).lower()[:3]], int(r.group(2))
            break
    else:
        sl = m.get("slug") or ""
        r = re.search(r"-(\d{2})-(\d{2})-(20\d\d)$", sl)
        if r:
            mo, d, y = int(r.group(1)), int(r.group(2)), int(r.group(3))
        else:
            r = re.search(r"-(20\d\d)-(\d{2})-(\d{2})(?:-[a-z0-9]+)?$", sl)
            if not r:
                return None
            y, mo, d = int(r.group(1)), int(r.group(2)), int(r.group(3))
    try:
        end = datetime(y, mo, d, 23, 59, tzinfo=timezone(timedelta(hours=-4 if 4 <= mo <= 10 else -5)))
    except ValueError:
        return None
    return end


def market_end(m):
    """Epoch seconds when the market ends: the earlier of its endDate and the deadline in its own title/slug; None if unknown."""
    ends = [d for d in (_parse_dt(m.get("endDate")), own_deadline(m)) if d]
    return int(min(ends).timestamp()) if ends else None


async def lookup_name(cfg, session, slug):
    """(title, outcome, end epoch or None) from the public market record, or None. The position metadata's own title is the shared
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
    return title, pick_outcome(m, title), market_end(m)


EVENT_TTL_SECONDS = 3600


async def lookup_event_end(cfg, session, event_slug):
    """Epoch seconds of the event's own endDate (GET {gateway}/events?slug=...), or None. A market's own endDate is padded
    about two weeks past the real end (Oscars: ceremony Mar 14, market record Mar 28); the event's is the real one."""
    async with session.get(f"{cfg.gateway_base}/events", params={"slug": event_slug},
                           headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"}) as r:
        if r.status != 200:
            return None
        d = await r.json(content_type=None)
    events = d if isinstance(d, list) else d.get("events") if isinstance(d, dict) else None
    for e in events or []:
        if isinstance(e, dict) and e.get("slug") == event_slug:
            dt = _parse_dt(e.get("endDate"))
            return int(dt.timestamp()) if dt else None
    return None


async def resolve_event_ends(app, slugs):
    cfg, state, session = app["cfg"], app["state"], app["session"]
    now, done = time.monotonic(), 0
    for ev in dict.fromkeys(state.event_of[s] for s in slugs if s in state.event_of):
        cached = state.event_end.get(ev)
        if (cached and now - cached[1] < EVENT_TTL_SECONDS) or now - state.event_miss.get(ev, -1e9) < NAME_RETRY_SECONDS:
            continue
        if done >= NAME_LOOKUPS_PER_POLL:
            break
        done += 1
        try:
            end = await lookup_event_end(cfg, session, ev)
        except asyncio.CancelledError:
            raise
        except Exception:
            end = None
        if end:
            state.event_end[ev] = (end, now)
            state.event_miss.pop(ev, None)
        else:
            state.event_miss[ev] = now
    evs = [state.event_of[s] for s in slugs if s in state.event_of]
    counts = (sum(1 for e in evs if e in state.event_end), sum(1 for e in evs if e not in state.event_end))
    if counts != state.event_log:
        state.event_log = counts
        log.info("event end lookup: resolved=%d unresolved=%d", *counts)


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
            for slug, p in positions.items():
                ev = p.pop("eventSlug", None)
                if ev:
                    state.event_of[slug] = ev
            await resolve_names(app, list(positions))
            await resolve_event_ends(app, list(positions))
            for slug, p in positions.items():
                market_end_at = None
                if slug in state.names:
                    p["title"], p["outcome"], market_end_at = state.names[slug]
                ev_end = state.event_end.get(state.event_of.get(slug), (None, 0))[0]
                ends = [e for e in (market_end_at, ev_end) if e]
                if ends:
                    p["end"] = min(ends)          # the event's own end date beats a market's padded one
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


# ---- books: public order books for the scan's candidates plus held markets, kept fresh only while the page is asking ----

async def read_candidates(app):
    """Refresh state.cand from the scan's candidates.json (public). On failure keep the last list."""
    cfg, state, session = app["cfg"], app["state"], app["session"]
    if state.cand_at is not None and time.monotonic() - state.cand_at < cfg.cand_seconds:
        return
    try:
        async with session.get(cfg.candidates_url, headers={"Cache-Control": "no-cache"}) as r:
            if r.status != 200:
                raise UpstreamError(r.status)
            data = json.loads(await r.text())
        slugs = data.get("slugs") if isinstance(data, dict) else None
        if not isinstance(slugs, list):
            raise ValueError("no slugs list")
        state.cand = [x for x in slugs if isinstance(x, str) and x][: cfg.books_max]
        ends = data.get("ends")
        state.cand_ends = {k: int(v) for k, v in ends.items() if isinstance(k, str) and isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0} if isinstance(ends, dict) else {}
        meta = data.get("meta")
        state.cand_meta = {k: (v[0], float(v[1])) for k, v in meta.items()
                           if isinstance(k, str) and isinstance(v, list) and len(v) == 2 and v[0] in ("YES", "NO")
                           and isinstance(v[1], (int, float)) and not isinstance(v[1], bool) and 0 <= v[1] <= 1} if isinstance(meta, dict) else {}
        state.cand_at = time.monotonic()
        note = None
    except asyncio.CancelledError:
        raise
    except Exception as e:
        note = "candidate list unavailable: %s" % (f"status {e.status}" if isinstance(e, UpstreamError) else type(e).__name__)
    if note != state.book_log:
        state.book_log = note
        if note:
            log.warning(note)


async def fetch_book(cfg, session, slug):
    """Return (status, text); text is the public book JSON when status is 200."""
    async with session.get(f"{cfg.gateway_base}/markets/{quote(slug, safe='')}/book",
                           timeout=ClientTimeout(total=8)) as r:
        if r.status != 200:
            return r.status, None
        text = await r.text()
    json.loads(text)  # must be JSON; garbage is treated as a failure
    return 200, text


async def _pace(state, gap):
    """Space out our REST book requests: one every `gap` seconds across all workers."""
    now = time.monotonic()
    at = max(state.rest_next, now)
    state.rest_next = at + gap
    if at > now:
        await asyncio.sleep(at - now)


async def refresh_books(app, only=None):
    """One pass over candidates + held markets (or just `only`), a few at a time. Returns (wanted, stats)."""
    cfg, state, session = app["cfg"], app["state"], app["session"]
    wanted = list(dict.fromkeys(state.cand + list(state.positions)))[: cfg.books_max]
    stats = {"ok": 0, "bad": 0, "throttled": 0, "bytes": 0, "codes": {}}
    queue = list(wanted if only is None else only)
    held = set(state.positions)
    queue = [x for x in queue if x not in held] + [x for x in queue if x in held]   # popped from the end: held markets first
    t_start = time.time()

    async def worker():
        while queue and not stats["throttled"]:
            slug = queue.pop()
            await _pace(state, cfg.rest_gap)
            if stats["throttled"]:
                break
            try:
                status, text = await fetch_book(cfg, session, slug)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                status, text = type(e).__name__, None
            stats["codes"][status] = stats["codes"].get(status, 0) + 1
            if text is not None:
                cur = state.books.get(slug)
                if cur is None or cur[0] <= t_start:     # a stream message that arrived meanwhile is newer than this copy
                    state.books[slug] = (time.time(), text)
                stats["ok"] += 1
                stats["bytes"] += len(text)
            else:
                stats["bad"] += 1
                if status == 429:
                    stats["throttled"] = 1
                    state.rest_cool_until = time.monotonic() + 30

    await asyncio.gather(*(worker() for _ in range(max(1, cfg.book_workers))))
    if only is None:
        for slug in [k for k in state.books if k not in set(wanted)]:
            del state.books[slug]   # no longer a candidate or held
    return wanted, stats


def _wanted(app):
    cfg, state = app["cfg"], app["state"]
    return list(dict.fromkeys(state.cand + list(state.positions)))[: cfg.books_max]


async def _subscribe_new(app, ws):
    """Subscribe (full books, at most 100 markets per message) to every wanted market not yet subscribed."""
    state = app["state"]
    wanted = _wanted(app)
    state.wanted = set(wanted)
    for k in [k for k in state.books if k not in state.wanted]:
        del state.books[k]                 # dropped candidates stay subscribed (no unsubscribe) but are no longer kept or served
    new = [x for x in wanted if x not in state.subscribed]
    for i in range(0, len(new), 100):
        chunk = new[i:i + 100]
        state.sub_counter += 1
        await ws.send_json({"subscribe": {"requestId": f"books-{state.sub_counter}",
                                          "subscriptionType": "SUBSCRIPTION_TYPE_MARKET_DATA", "marketSlugs": chunk}})
        state.subscribed.update(chunk)
    return new


def _on_stream_message(app, data):
    state = app["state"]
    try:
        msg = json.loads(data)
    except ValueError:
        return
    md = msg.get("marketData") if isinstance(msg, dict) else None
    if isinstance(md, dict):
        slug = md.get("marketSlug")
        if slug in state.subscribed and slug in state.wanted:
            # every message is a complete book (verified by the probe), so the stored book is simply replaced
            state.books[slug] = (time.time(), json.dumps({"marketData": md}, separators=(",", ":")))
            state.stream_msgs += 1
            state.stream_seen.add(slug)
        return
    kind = "+".join(sorted(msg)) if isinstance(msg, dict) else type(msg).__name__
    if kind not in state.stream_kinds and "heartbeat" not in kind:
        state.stream_kinds.add(kind)
        log.info("stream: message kind with fields %s", kind)


def _stream_stats(app, force=False):
    cfg, state = app["cfg"], app["state"]
    now = time.monotonic()
    if not force and now < state.stats_next:
        return
    state.stats_next = now + cfg.stats_seconds
    log.info("stream stats: msgs=%d (+%d) distinct=%d subscribed=%d books=%d wanted=%d cap=%d",
             state.stream_msgs, state.stream_msgs - state.stream_msgs_prev, len(state.stream_seen),
             len(state.subscribed), len(state.books), len(state.wanted), cfg.books_max)
    state.stream_msgs_prev = state.stream_msgs


async def stream_run(app):
    """One connection to the markets stream: subscribe (each subscription answers with a full book), then apply updates as they arrive."""
    cfg, state, key = app["cfg"], app["state"], app["key"]
    url = cfg.api_base.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/v1/ws/markets"
    state.stream_state, state.subscribed = "starting", set()
    try:
        async with ClientSession(timeout=ClientTimeout(total=None, sock_connect=15)) as ws_session, \
                ws_session.ws_connect(url, headers=sign_headers(cfg.key_id, key, "GET", "/v1/ws/markets"), heartbeat=20) as ws:
            await _subscribe_new(app, ws)
            state.stream_state, state.stream_failures, state.reconcile_at = "ok", 0, time.monotonic()
            state.stream_msgs = state.stream_msgs_prev = 0
            state.stream_seen = set()
            state.stats_next = time.monotonic() + min(10.0, cfg.stats_seconds)   # first counts after 10 s: do subscriptions send a book at once?
            log.info("stream: connected, subscribed=%d", len(state.subscribed))
            while True:
                try:
                    msg = await ws.receive(timeout=min(cfg.book_seconds, 5.0))
                except asyncio.TimeoutError:
                    await _subscribe_new(app, ws)          # pick up newly published candidates and newly held markets
                    _stream_stats(app)
                    continue
                if msg.type == WSMsgType.TEXT:
                    _on_stream_message(app, msg.data)
                    _stream_stats(app)
                elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR):
                    log.warning("stream: closed by server (code %s)", ws.close_code)
                    break
    except asyncio.CancelledError:
        raise
    except WSServerHandshakeError as e:
        log.warning("stream: handshake refused with status %s", e.status)
    except Exception as e:
        log.warning("stream: failed: %s", type(e).__name__)
    finally:
        state.stream_failures += 1
        state.stream_backoff_until = time.monotonic() + min(cfg.ws_backoff * 2 ** (state.stream_failures - 1), 60.0)
        state.stream_state, state.subscribed = "backoff", set()


def ensure_stream(app):
    cfg, state = app["cfg"], app["state"]
    task = state.stream_task
    if (task is None or task.done()) and time.monotonic() >= state.stream_backoff_until:
        state.stream_state = "starting"
        state.stream_task = asyncio.create_task(stream_run(app))


async def stop_stream(app):
    state = app["state"]
    task = state.stream_task
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    state.stream_task, state.stream_state = None, "off"
    state.subscribed, state.stream_failures, state.stream_backoff_until = set(), 0, 0.0


async def reconcile(app):
    """Compare a rotating sample of streamed books with fresh REST copies (paced; stops on a 429). A mismatch on a book
    the stream has not touched for 45 s (longer than the edge cache) means missed updates: take the REST copy."""
    cfg, state, session = app["cfg"], app["state"], app["session"]
    state.reconcile_at = time.monotonic()
    if time.monotonic() < state.rest_cool_until:
        return
    slugs = sorted(x for x in state.subscribed if x in state.books)
    n = min(len(slugs), max(1, cfg.reconcile_sample))
    start = state.reconcile_cursor % len(slugs) if slugs else 0
    pick = [slugs[(start + i) % len(slugs)] for i in range(n)]
    state.reconcile_cursor = start + n
    stats = {"same": 0, "replaced": 0, "recent": 0, "failed": 0, "throttled": 0}
    queue = list(pick)

    async def worker():
        while queue and not stats["throttled"]:
            slug = queue.pop()
            await _pace(state, cfg.rest_gap)
            if stats["throttled"] or slug not in state.books:
                continue
            at, stored = state.books[slug]
            try:
                status, text = await fetch_book(cfg, session, slug)
                if status == 429:
                    stats["throttled"] = 1
                    state.rest_cool_until = time.monotonic() + 30
                    continue
                if text is None:
                    raise ValueError(status)
                rest = json.loads(text)
                same = _book_sig(rest.get("marketData", rest)) == _book_sig(json.loads(stored).get("marketData", {}))
            except asyncio.CancelledError:
                raise
            except Exception:
                stats["failed"] += 1
                continue
            if same:
                stats["same"] += 1
            elif time.time() - at > 45 and state.books.get(slug, (None,))[0] == at:
                state.books[slug] = (time.time(), text)
                stats["replaced"] += 1
            else:
                stats["recent"] += 1

    await asyncio.gather(*(worker() for _ in range(max(1, cfg.book_workers))))
    log.info("stream reconcile: compared=%d of=%d identical=%d replaced=%d differing_but_recent=%d failed=%d throttled=%d",
             stats["same"] + stats["replaced"] + stats["recent"], len(slugs), stats["same"], stats["replaced"], stats["recent"],
             stats["failed"], stats["throttled"])


async def book_loop(app):
    cfg, state = app["cfg"], app["state"]
    backoff = 0.0
    while True:
        active = state.demand_at is not None and time.monotonic() - state.demand_at <= cfg.demand_seconds
        if not active:
            await stop_stream(app)      # nobody is looking: no stream and no polling until a request arrives
            state.wake.clear()
            await state.wake.wait()
            continue
        started = time.monotonic()
        try:
            await read_candidates(app)
            if cfg.ws_books and app.get("key") is not None:
                ensure_stream(app)
            if state.stream_state in ("starting", "ok"):
                # the stream feeds the books; the loop only double-checks them against REST now and then
                if state.stream_state == "ok" and time.monotonic() - (state.reconcile_at or 0) >= cfg.reconcile_seconds:
                    await reconcile(app)
            else:
                wanted, st = await refresh_books(app)    # no stream (off, refused, reconnecting): poll REST
                log.info("books: wanted=%d ok=%d failed=%d bytes=%d took=%.1fs codes=%s%s",
                         len(wanted), st["ok"], st["bad"], st["bytes"], time.monotonic() - started, dict(st["codes"]),
                         " THROTTLED" if st["throttled"] else "")
                backoff = min(max(backoff * 2, 30.0), 300.0) if st["throttled"] else 0.0
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning("books pass failed: %s", type(e).__name__)
        await asyncio.sleep(backoff or max(0.05, cfg.book_seconds - (time.monotonic() - started)))


# ---- markets WebSocket probe: learn the stream's message shapes. Read-only; logs counts, timings, field names and types only ----

WS_TYPES = ("SUBSCRIPTION_TYPE_MARKET_DATA", "SUBSCRIPTION_TYPE_MARKET_DATA_LITE", "SUBSCRIPTION_TYPE_TRADE")
_ENUM = re.compile(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+")


def _enums(v, out):
    """Collect protocol constants such as MARKET_STATE_OPEN (never slugs, titles or numbers) from message values."""
    if isinstance(v, str):
        if len(v) < 60 and _ENUM.fullmatch(v):
            out.add(v)
    elif isinstance(v, list):
        for x in v:
            _enums(x, out)
    elif isinstance(v, dict):
        for x in v.values():
            _enums(x, out)


def _levels(payload):
    """(bids, offers) when this looks like an order book message, else None."""
    if isinstance(payload, dict) and isinstance(payload.get("bids"), list) and isinstance(payload.get("offers"), list):
        return payload["bids"], payload["offers"]
    return None


def _px_qty(level):
    px = _num(level.get("px")) if isinstance(level, dict) else None
    qty = _num(level.get("qty")) if isinstance(level, dict) else None
    return (None if px is None else str(px), None if qty is None else str(qty))


def _spread(xs):
    return "-" if not xs else "%.1f/%.1f/%.1f" % (min(xs), statistics.median(xs), max(xs))


class WsProbe:
    """Aggregates what the stream sends. Everything it reports is a count, a timing, a field name or a type."""

    def __init__(self):
        self.kinds = {}      # top-level keys of a message -> {n, t[], shape, enums}
        self.books = {}      # market (kept in memory only) -> [signature of each book message]
        self.level_counts = {"first": [], "later": []}
        self.order_ok = True
        self.t0 = time.monotonic()

    def add(self, msg):
        if not isinstance(msg, dict):
            self.kinds.setdefault("non-object", {"n": 0, "t": [], "shape": type(msg).__name__, "enums": set()})["n"] += 1
            return
        kind = "+".join(sorted(msg)) or "empty"
        k = self.kinds.setdefault(kind, {"n": 0, "t": [], "shape": None, "enums": set()})
        k["n"] += 1
        k["t"].append(time.monotonic() - self.t0)
        _enums(msg, k["enums"])
        if k["shape"] is None:
            k["shape"] = _describe(msg)   # the payload's own fields with their types
            inner = next((x for x in msg.values() if isinstance(x, dict)), None)   # messages also carry requestId and subscriptionType
            lv = _levels(inner)
            if lv:
                k["shape"] += " | level=" + (_describe(lv[0][0]) if lv[0] else "none") + " | stats=" + _describe(inner.get("stats"))
            elif inner:
                k["shape"] += " | nested=" + ",".join("%s:%s" % (n, _describe(v)) for n, v in sorted(inner.items()) if isinstance(v, dict))
        for inner in msg.values():
            lv = _levels(inner)
            if not lv:
                continue
            bids, offers = lv
            sig = tuple(_px_qty(x) for x in bids) + (None,) + tuple(_px_qty(x) for x in offers)
            hist = self.books.setdefault(str(inner.get("marketSlug")), [])
            (self.level_counts["later"] if hist else self.level_counts["first"]).append((len(bids), len(offers)))
            hist.append(sig)
            try:
                bp = [Decimal(_px_qty(x)[0]) for x in bids if _px_qty(x)[0] is not None]
                op = [Decimal(_px_qty(x)[0]) for x in offers if _px_qty(x)[0] is not None]
                self.order_ok &= bp == sorted(bp, reverse=True) and op == sorted(op)
            except Exception:
                self.order_ok = False

    def lines(self):
        out = []
        for kind, k in sorted(self.kinds.items()):
            gaps = [b - a for a, b in zip(k["t"], k["t"][1:])]
            out.append("ws probe message %s: count=%d gap_s(min/median/max)=%s enums=%s shape=%s"
                       % (kind, k["n"], _spread(gaps), sorted(k["enums"]), k["shape"]))
        if self.books:
            ident = diff = 0
            for hist in self.books.values():
                for a, b in zip(hist, hist[1:]):
                    if a == b:
                        ident += 1
                    else:
                        diff += 1
            f, l = self.level_counts["first"], self.level_counts["later"]
            rng = lambda c, i: "-" if not c else "%d..%d" % (min(x[i] for x in c), max(x[i] for x in c))
            out.append("ws probe book messages: markets=%d first_message_levels bids=%s offers=%s | later_messages=%d levels bids=%s offers=%s "
                       "| same_as_previous=%d different=%d | best_first_order=%s"
                       % (len(self.books), rng(f, 0), rng(f, 1), len(l), rng(l, 0), rng(l, 1), ident, diff, self.order_ok))
        return out


async def ws_probe(app):
    cfg, state, key = app["cfg"], app["state"], app["key"]
    await asyncio.sleep(cfg.ws_probe_delay)
    slugs = []
    for _ in range(5):                       # the candidate list appears after the next scan; held markets are the fallback
        await read_candidates(app)
        slugs = (state.cand + list(state.positions))[:3]
        if slugs:
            break
        await asyncio.sleep(60)
    if not slugs:
        log.info("ws probe: no markets to subscribe to (no candidate list and no held markets)")
        return
    url = cfg.api_base.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/v1/ws/markets"
    probe, closed = WsProbe(), None
    try:
        # its own session: the shared one has a 15 s total timeout, which must not cut a long-lived stream short
        async with ClientSession(timeout=ClientTimeout(total=None, sock_connect=15)) as ws_session, \
                ws_session.ws_connect(url, headers=sign_headers(cfg.key_id, key, "GET", "/v1/ws/markets"), heartbeat=20) as ws:
            for i, typ in enumerate(WS_TYPES):
                await ws.send_json({"subscribe": {"requestId": f"probe-{i}", "subscriptionType": typ, "marketSlugs": slugs}})
            end = time.monotonic() + cfg.ws_probe_seconds
            while (left := end - time.monotonic()) > 0:
                try:
                    msg = await ws.receive(timeout=left)
                except asyncio.TimeoutError:
                    break
                if msg.type == WSMsgType.TEXT:
                    try:
                        probe.add(json.loads(msg.data))
                    except ValueError:
                        probe.add("not json")
                elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR):
                    closed = "closed by server (code %s)" % ws.close_code
                    break
        log.info("ws probe: connected, subscribed to %d markets x %d types, listened %.0fs, messages=%d, %s",
                 len(slugs), len(WS_TYPES), time.monotonic() - probe.t0, sum(k["n"] for k in probe.kinds.values()),
                 closed or "still open at the end")
    except asyncio.CancelledError:
        raise
    except WSServerHandshakeError as e:
        log.warning("ws probe: handshake refused with status %s", e.status)
    except Exception as e:
        log.warning("ws probe: failed: %s", type(e).__name__)
    for line in probe.lines():
        log.info(line)
    if probe.books:
        log.info(await _compare_with_rest(app, probe))


def _book_sig(md):
    return tuple(_px_qty(x) for x in md.get("bids", [])) + (None,) + tuple(_px_qty(x) for x in md.get("offers", []))


async def _compare_with_rest(app, probe):
    """Fetch the REST book of each probed market and compare level counts and contents with the last stream message."""
    cfg, session = app["cfg"], app["session"]
    n = same = 0
    rest_b, rest_o, ws_b, ws_o = [], [], [], []
    for slug, hist in probe.books.items():
        try:
            status, text = await fetch_book(cfg, session, slug)
            if text is None:
                continue
            j = json.loads(text)
            md = j.get("marketData", j) if isinstance(j, dict) else {}
            sig = _book_sig(md)
        except asyncio.CancelledError:
            raise
        except Exception:
            continue
        n += 1
        last = hist[-1]
        cut = last.index(None)
        ws_b.append(cut)
        ws_o.append(len(last) - cut - 1)
        cut2 = sig.index(None)
        rest_b.append(cut2)
        rest_o.append(len(sig) - cut2 - 1)
        same += sig == last
    return ("ws probe vs REST book: compared=%d identical=%d | rest_levels bids=%s offers=%s | last_ws_levels bids=%s offers=%s"
            % (n, same, rest_b, rest_o, ws_b, ws_o))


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


def _demand(state):
    state.demand_at = time.monotonic()
    if state.wake is not None:
        state.wake.set()


async def books(request):
    """Public books (JSON text kept as fetched) for candidates + held markets, each with the epoch it was fetched."""
    cfg, state = request.app["cfg"], request.app["state"]
    if not _bearer_ok(request, cfg.token):
        return web.json_response({"error": "unauthorized"}, status=401, headers={"Cache-Control": "no-store"})
    _demand(state)
    now = int(time.time())
    live = state.stream_state == "ok"   # a quiet market's last message may be old, but its book is current while the stream is up
    parts = ['"%s":{"at":%d,"d":%s}' % (json.dumps(k)[1:-1], int(now if live and k in state.subscribed else at), text)
             for k, (at, text) in state.books.items()]
    body = '{"asOf":%d,"staleAfter":%d,"books":{%s}}' % (now, int(cfg.book_stale_seconds), ",".join(parts))
    resp = web.Response(text=body, content_type="application/json", headers={"Cache-Control": "no-store"})
    resp.enable_compression()
    return resp


def _rows_scope(request):
    """'full' for the relay token, 'public' for the optional public token, else None."""
    cfg = request.app["cfg"]
    if _bearer_ok(request, cfg.token):
        return "full"
    if cfg.public_token and _bearer_ok(request, cfg.public_token):
        return "public"
    return None


def row_summaries(app):
    """slug -> (at, summary) for every book held: the page's per-row numbers for every win size, computed here once."""
    cfg, state = app["cfg"], app["state"]
    now = int(time.time())
    live = state.stream_state == "ok"
    out, bad = {}, 0
    for slug, (at, text) in list(state.books.items()):
        meta = state.cand_meta.get(slug)
        hit = state.rows_cache.get(slug)
        if hit is not None and hit[0] is text and hit[1] == meta:
            summ = hit[2]
        else:
            try:
                j = json.loads(text)
                summ = rowmath.summarize(j.get("marketData", j), meta[0] if meta else None, meta[1] if meta else None, cfg.tiers)
            except Exception:
                summ = None
            state.rows_cache[slug] = (text, meta, summ)
        if summ is None:
            bad += 1
            continue
        out[slug] = (int(now if live and slug in state.subscribed else at), summ)
    for k in [k for k in state.rows_cache if k not in state.books]:
        del state.rows_cache[k]
    note = "rows: served=%d unreadable=%d with_meta=%d" % (len(out), bad, sum(1 for k in out if k in state.cand_meta))
    if note != state.rows_log:
        state.rows_log = note
        log.info(note)
    return out


async def rows(request):
    """Per-row summaries (public market data) for candidates + held markets; the relay token or the optional public token may read it."""
    cfg, state = request.app["cfg"], request.app["state"]
    scope = _rows_scope(request)
    if scope is None:
        return web.json_response({"error": "unauthorized"}, status=401, headers={"Cache-Control": "no-store"})
    _demand(state)
    summ = row_summaries(request.app)
    body = {"asOf": int(time.time()), "staleAfter": int(cfg.book_stale_seconds), "scope": scope, "tiers": cfg.tiers,
            "rows": {k: ({"at": at, "s": s, "m": list(state.cand_meta[k])} if k in state.cand_meta else {"at": at, "s": s})
                     for k, (at, s) in summ.items()}}
    resp = web.Response(text=json.dumps(body, separators=(",", ":")), content_type="application/json", headers={"Cache-Control": "no-store"})
    resp.enable_compression()
    return resp


async def positions(request):
    cfg, state = request.app["cfg"], request.app["state"]
    if not _bearer_ok(request, cfg.token):
        return web.json_response({"error": "unauthorized"}, status=401,
                                 headers={"Cache-Control": "no-store"})
    _demand(state)
    fresh = state.ok_at is not None and (time.monotonic() - state.ok_at) <= cfg.stale_seconds
    if not fresh:
        # Never serve stale markers as if they were current.
        return web.json_response({"error": "stale"}, status=503, headers={"Cache-Control": "no-store"})
    cash_fresh = state.balance_at is not None and (time.monotonic() - state.balance_at) <= cfg.stale_seconds
    ends = state.cand_ends   # the scan's end time for a market that is also a candidate; else the one looked up from the market record
    held = {}
    for k, p in state.positions.items():
        q = dict(p)
        if k in ends:
            q["end"] = ends[k]
        ev = state.event_of.get(k)
        if isinstance(ev, str) and ev:
            q["event"] = ev   # the event's slug (public): the page links a position to its market page with it
        held[k] = q
    return web.json_response({"asOf": int(state.ok_epoch), "positions": held,
                              "balance": state.balance if cash_fresh else None},
                             headers={"Cache-Control": "no-store"})


async def preflight(request):
    return web.Response(status=204)


async def on_startup(app):
    cfg = app["cfg"]
    if len(cfg.token) < 24:
        log.error("RELAY_TOKEN missing or shorter than 24 characters; /positions will refuse requests")
    app["session"] = ClientSession(timeout=ClientTimeout(total=15))
    app["state"].wake = asyncio.Event()
    app["booker"] = asyncio.create_task(book_loop(app))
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
    if cfg.ws_probe:
        app["wsprobe"] = asyncio.create_task(ws_probe(app))


async def on_cleanup(app):
    await stop_stream(app)
    for name in ("poller", "booker", "wsprobe"):
        task = app.get(name)
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    await app["session"].close()


def make_app(cfg=None):
    app = web.Application(middlewares=[cors_middleware])
    app["cfg"] = cfg or Config()
    app["state"] = State()
    app.router.add_get("/health", health)
    app.router.add_get("/positions", positions)
    app.router.add_get("/books", books)
    app.router.add_get("/rows", rows)
    app.router.add_route("OPTIONS", "/{tail:.*}", preflight)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = Config()
    web.run_app(make_app(cfg), host="0.0.0.0", port=cfg.port, access_log=None)
