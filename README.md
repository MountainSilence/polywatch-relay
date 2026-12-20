# polywatch-relay

> **Moved.** This repo is archived. The relay's code now lives in
> [`relay/` of MountainSilence/polywatch](https://github.com/MountainSilence/polywatch/tree/main/relay)
> (moved at this repo's commit `6e85095`, which is where this history ends). Railway deploys from there.
> This README is kept below as it was when the code moved.

Small always-on service for [Polywatch](https://github.com/MountainSilence/polywatch). It holds the
Polymarket US API key server-side, polls the account's positions, and serves a minimal,
token-protected `GET /positions` to the Polywatch page so rows can show a HELD marker.
Positions never go into the public page or repo.

This is the seed of a larger relay: later the same process can own a WebSocket connection for
live order books. Today it only does REST polling.

## Endpoints

- `GET /health` — no auth; `{ok, lastSuccessAgeSec, lastError}`. No position data.
- `GET /positions` — requires `Authorization: Bearer <RELAY_TOKEN>`. Returns
  `{"asOf": <epoch s>, "positions": {"<market slug>": {"side": "YES"|"NO", "qty": <contracts>, "cost": <dollars paid or null>, "value": <dollars it is worth now (API cashValue) or null>, "title": "<market title>", "outcome": "<outcome, empty for plain Yes/No markets>", "event": "<the event's slug, when known; the page builds the market link from it>"}}}`. Returns 503 if the last
  successful poll is older than `STALE_SECONDS`, so the page never shows stale markers as current.
  `balance` is the numeric fields of the account's USD entry from `GET /v1/account/balances` (e.g. buying power), or null if that call is failing or stale. Expired (settled) positions are left out; only live ones count as held.
- `GET /books` — requires the same bearer token. Returns `{"asOf": <epoch s>, "staleAfter": <s>, "books": {"<slug>": {"at": <epoch s fetched>, "d": <the gateway book JSON as fetched>}}}`, gzip-compressed when the client accepts it. The books are public data: the scan's candidate markets (read from `CANDIDATES_URL`, the `candidates.json` the scan publishes next to the page) plus the held markets. A book that failed to fetch is absent; the page treats a book older than `staleAfter` seconds as missing and fetches that one directly.
- **End times in `/positions`:** each position's `end` (epoch seconds) comes from, in order: the end time the scan publishes for that market in `candidates.json` (`ends`); otherwise the earliest of the market record's `endDate`, a deadline written in its title or slug (11:59 PM Eastern), and the event's own `endDate` (`GET {gateway}/events?slug=<eventSlug>`, cached 1 h; log line `event end lookup: resolved= unresolved=`). Market `endDate`s are padded about two weeks past the real end, which is why the event's date is looked up.

- `GET /rows` — requires `Authorization: Bearer <RELAY_TOKEN>` or, if set, `<PUBLIC_TOKEN>`. Per-row summaries computed here (`rowmath.py`) from the same books, so the page doesn't have to: `{"asOf", "staleAfter", "scope": "full"|"public", "tiers": [5,10,20,50,100,200,500,1000], "rows": {"<slug>": {"at": <epoch s>, "m": [side, fee] (present only when the scan published them for that slug; the page uses the lines only if they match its own row), "s": {"o": 1|0 open, "p": YES probability, "L": null | {"p0": best buy price, "w": {"<win size>": [stake, contracts]} for each size the book can pay, "T": [stake, profit] for the whole book up to 99c}, "st": null | {"oi", "sh", "lt"}}}}}`. `L` needs the side and fee the scan publishes per candidate (`meta` in `candidates.json`); held markets that are not candidates carry the probability only. `scope: "public"` (the public token) means the page must not ask for `/positions`; the public token is rejected by `/positions` and `/books`. The same numbers are computed by the scan and the page's own JavaScript: `tests/fixtures/rows.json` (a copy of `polywatch/dev/fixtures/rows.json`, generated from the scan's Python) is the shared reference.
  **Books come from the markets WebSocket** (`wss://api.polymarket.us/v1/ws/markets`, same `X-PM-*` signature as REST, signed path `/v1/ws/markets`), when `WS_BOOKS` is not `0` and the key is loaded. On first demand the relay connects, subscribes to every wanted market (full books, at most 100 per subscribe message), and replaces a book whenever a message arrives (each message is a complete book, verified by the probe; subscribing answers with one for every market within about 10 s, so no REST loading is done). While the stream is up no REST polling happens, and the `at` served for every subscribed book is "now" (a quiet market's last message may be old, but its book is current). New candidates and newly held markets are subscribed on the same connection; markets that drop out are forgotten (the stream has no unsubscribe we rely on). If the stream is refused, fails or closes, the relay polls REST as before and reconnects with backoff (`WS_BACKOFF_SECONDS`, doubling to 60 s). Every `RECONCILE_SECONDS` (300) it compares a rotating sample (`RECONCILE_SAMPLE`) of streamed books with fresh REST copies; a book that differs and has had no stream message for 45 s (longer than the edge cache) is replaced from REST, so silently missed updates heal. Log lines: `stream: connected, subscribed=N`, `stream: closed/failed/handshake refused ...`, `stream stats: msgs=N (+N) distinct=N subscribed=N books=N wanted=N cap=N` (counts only), `stream reconcile: compared=N of=N identical=N replaced=N differing_but_recent=N failed=N throttled=N`.
  **On demand only:** the relay polls books (every `BOOK_SECONDS`, 6 at a time) only while `/books` or `/positions` has been requested within `DEMAND_SECONDS`; otherwise it makes no book requests at all. A 429 from the gateway stops the pass and backs off 30 s, doubling to 300 s.
- CORS allows only `ALLOWED_ORIGIN`.

## Configuration (environment variables; set in Railway, never in the repo)

| Name | Required | Notes |
|---|---|---|
| `PM_KEY_ID` | yes | Polymarket US API key ID |
| `PM_SECRET` | yes | base64 Ed25519 secret (32 or 64 bytes). Seal it in Railway |
| `RELAY_TOKEN` | yes | Long random string (24+ chars) the page sends as a bearer token. Seal it |
| `PUBLIC_TOKEN` | no | A second long random string (24+ chars) that may read `/rows` (public market data) but never `/positions` or `/books`; for a phone that should not see your positions. Seal it |
| `TIERS` | no | Default `5,10,20,50,100,200,500,1000`: the win sizes ($) every row summary carries |
| `PM_API_BASE` | no | Default `https://api.polymarket.us` |
| `ALLOWED_ORIGIN` | no | Default `https://mountainsilence.github.io` |
| `POLL_SECONDS` | no | Default 20 |
| `STALE_SECONDS` | no | Default 300 |
| `GATEWAY_BASE` | no | Default `https://gateway.polymarket.us/v1`; the public API used once per held market (cached) to get its outcome name, since the position metadata only has the shared question and a Yes/No flag |
| `CANDIDATES_URL` | no | Default `https://mountainsilence.github.io/polywatch/candidates.json` (public; slugs only) |
| `BOOK_SECONDS` | no | Default 30: book refresh interval while the page is asking |
| `DEMAND_SECONDS` | no | Default 120: keep refreshing this long after the last request |
| `CANDIDATE_SECONDS` | no | Default 60: re-read the candidate list at most this often |
| `BOOK_STALE_SECONDS` | no | Default 90: sent to the page as `staleAfter` |
| `BOOK_WORKERS` / `BOOKS_MAX` | no | Defaults 6 / 600 |
| `WS_BOOKS` | no | Default on; `0` forces REST polling only |
| `WS_BACKOFF_SECONDS` / `RECONCILE_SECONDS` | no | Defaults 2 / 300 |
| `REST_GAP_SECONDS` | no | Default 0.25: minimum spacing between the relay's own REST book requests (the gateway throttles bursts of about 10 with a 429). A 429 stops the pass and pauses REST book requests (fallback polling, reconcile) for 30 s |
| `RECONCILE_SAMPLE` | no | Default 20: books compared per reconcile, rotating through all of them over time |
| `STREAM_STATS_SECONDS` | no | Default 60: how often `stream stats:` is logged (first one 10 s after connecting) |
| `WS_PROBE` | no | Default OFF now (it has done its job); `1` enables it. Once per start, 30 s (`WS_PROBE_DELAY`) after boot, the relay opens one read-only connection to `wss://api.polymarket.us/v1/ws/markets` for `WS_PROBE_SECONDS` (90), subscribes to 3 markets x 3 subscription types, and logs only message kinds, counts, timings, field names and types, level counts and protocol constants (never slugs, prices, quantities or times). It exists to learn the stream's shapes before building on it |
| `PORT` | no | Railway sets this |

## Privacy rules

Logs contain only counts, status codes, byte totals, timings and field names (never market slugs or sizes). No access log.

## Signing (unverified against the live API until the first deploy)

`X-PM-Access-Key` = key ID; `X-PM-Timestamp` = ms epoch; `X-PM-Signature` = base64 Ed25519 over
`<timestamp><METHOD><path without query>`. The first deploy logs the response field names so the
parser can be confirmed.

## Tests

`python -m unittest discover -s tests` (needs `aiohttp` and `cryptography`).
