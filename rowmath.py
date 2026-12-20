"""Per-row summaries of a public market book: what the page draws for each row, computed once here instead of in every browser.

The same numbers are also computed by the scan (polymarket_scan_v2.py, walk_ladder) and by the page's own JavaScript (summarize, used when
the relay is not available). tests/fixtures/rows.json holds sample books with the expected summaries, generated from the scan's Python;
this module and the page's JavaScript must both reproduce it (copy of polywatch/dev/fixtures/rows.json; regenerate with dev/make_fixtures.py).

summarize(md, side, fee, tiers) -> {
    "o": 1 if the market is open else 0,
    "p": the YES probability (book mid, or the last trade when the spread is over 10c), or None,
    "L": None, or {"p0": best buy price, "w": {"50": [stake, contracts], ...} for each win size the book can pay,
                   "T": [stake, profit] for the whole book up to CAP},
    "st": None, or {"oi": open interest, "sh": shares traded, "lt": last trade time as sent}}
"""
CAP = 0.99          # never walk the book past this price per contract (the top of the 75-99% band)
ND = 6              # decimals kept


def _num(v):
    if isinstance(v, dict):
        v = v.get("value")
    try:
        x = float(v)
    except (TypeError, ValueError):
        return 0.0
    return x if x == x else 0.0


def _pxv(v):
    p = _num(v)
    return p if 0 < p < 1 else None


def _r(x):
    return round(x, ND)


def cost(p, f):
    return p + f * p * (1 - p)


def walk(ladder, target):
    """Buy up the ladder from the best price until the after-fee profit reaches target. Returns (stake, profit, contracts)."""
    stake = prof = n = 0.0
    for p, q, f in ladder:
        c = cost(p, f)
        per = 1 - c
        if per <= 0:
            break
        take = q if prof + per * q < target else (target - prof) / per
        stake += c * take
        prof += per * take
        n += take
        if prof >= target - 1e-9:
            break
    return stake, prof, n


def _levels(arr):
    out = []
    for x in arr or []:
        if not isinstance(x, dict):
            continue
        p, q = _pxv(x.get("px")), _num(x.get("qty"))
        if p and q > 0:
            out.append((p, q))
    return out


def probability(md):
    """The YES probability from the book (same rule as the scan and the page): mid, or the last trade when the spread is over 10c."""
    if md.get("state") and md.get("state") != "MARKET_STATE_OPEN":
        return None
    bids = [p for p in (_pxv((x or {}).get("px")) for x in md.get("bids") or []) if p]
    offers = [p for p in (_pxv((x or {}).get("px")) for x in md.get("offers") or []) if p]
    lp = _pxv((md.get("stats") or {}).get("lastTradePx"))
    bb = max(bids) if bids else None
    ba = min(offers) if offers else None
    if bb is not None and ba is not None:
        y = lp if (ba - bb > 0.10 and lp is not None and bb <= lp <= ba) else (bb + ba) / 2
    else:
        y = lp if lp is not None else (bb if bb is not None else ba)
    return y


def ladder_for(md, side, fee):
    """The buy side of the book, cheapest first, as (price, quantity, fee): YES buys the offers, NO buys against the bids at 1 - bid."""
    if md.get("state") and md.get("state") != "MARKET_STATE_OPEN":
        return None
    bids, asks = _levels(md.get("bids")), _levels(md.get("offers"))
    if not bids or not asks:
        return None
    src = asks if side == "YES" else [(1 - p, q) for p, q in bids]
    return [(p, q, fee) for p, q in sorted((x for x in src if x[0] <= CAP + 1e-9), key=lambda x: x[0])]


def summarize(md, side, fee, tiers):
    if not isinstance(md, dict):
        return None
    is_open = 0 if (md.get("state") and md.get("state") != "MARKET_STATE_OPEN") else 1
    p = probability(md)
    lines = None
    lad = ladder_for(md, side, fee) if side in ("YES", "NO") and fee is not None else None
    if lad:
        stake_all, prof_all, _ = walk(lad, float("inf"))
        w = {}
        for t in tiers:
            if t <= prof_all + 1e-6:
                s, _, n = walk(lad, t)
                w[str(t)] = [_r(s), _r(n)]
        lines = {"p0": _r(lad[0][0]), "w": w, "T": [_r(stake_all), _r(prof_all)]}
    st = md.get("stats")
    stats = None
    if isinstance(st, dict) and st.get("openInterest") is not None:
        lt = st.get("lastTradeSetTime")
        sh = st.get("sharesTraded")
        stats = {"oi": _r(_num(st.get("openInterest"))), "sh": None if sh is None else _r(_num(sh)),
                 "lt": lt if isinstance(lt, str) else None}
    return {"o": is_open, "p": None if p is None else _r(p), "L": lines, "st": stats}
