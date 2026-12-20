# polywatch-relay

Small always-on service for [Polywatch](https://github.com/MountainSilence/polywatch). It holds the
Polymarket US API key server-side, polls the account's positions, and serves a minimal,
token-protected `GET /positions` to the Polywatch page so rows can show a HELD marker.
Positions never go into the public page or repo.

This is the seed of a larger relay: later the same process can own a WebSocket connection for
live order books. Today it only does REST polling.

## Endpoints

- `GET /health` — no auth; `{ok, lastSuccessAgeSec, lastError}`. No position data.
- `GET /positions` — requires `Authorization: Bearer <RELAY_TOKEN>`. Returns
  `{"asOf": <epoch s>, "positions": {"<market slug>": {"side": "YES"|"NO", "qty": <contracts>, "cost": <dollars paid or null>, "value": <dollars it is worth now (API cashValue) or null>, "title": "<market title>", "outcome": "<outcome, empty for plain Yes/No markets>"}}}`. Returns 503 if the last
  successful poll is older than `STALE_SECONDS`, so the page never shows stale markers as current.
  `balance` is the numeric fields of the account's USD entry from `GET /v1/account/balances` (e.g. buying power), or null if that call is failing or stale. Expired (settled) positions are left out; only live ones count as held.
- `GET /books` — requires the same bearer token. Returns `{"asOf": <epoch s>, "staleAfter": <s>, "books": {"<slug>": {"at": <epoch s fetched>, "d": <the gateway book JSON as fetched>}}}`, gzip-compressed when the client accepts it. The books are public data: the scan's candidate markets (read from `CANDIDATES_URL`, the `candidates.json` the scan publishes next to the page) plus the held markets. A book that failed to fetch is absent; the page treats a book older than `staleAfter` seconds as missing and fetches that one directly.
  **On demand only:** the relay polls books (every `BOOK_SECONDS`, 6 at a time) only while `/books` or `/positions` has been requested within `DEMAND_SECONDS`; otherwise it makes no book requests at all. A 429 from the gateway stops the pass and backs off 30 s, doubling to 300 s.
- CORS allows only `ALLOWED_ORIGIN`.

## Configuration (environment variables; set in Railway, never in the repo)

| Name | Required | Notes |
|---|---|---|
| `PM_KEY_ID` | yes | Polymarket US API key ID |
| `PM_SECRET` | yes | base64 Ed25519 secret (32 or 64 bytes). Seal it in Railway |
| `RELAY_TOKEN` | yes | Long random string (24+ chars) the page sends as a bearer token. Seal it |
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
| `WS_PROBE` | no | Default on; set `0` to disable. Once per start, 30 s (`WS_PROBE_DELAY`) after boot, the relay opens one read-only connection to `wss://api.polymarket.us/v1/ws/markets` for `WS_PROBE_SECONDS` (90), subscribes to 3 markets x 3 subscription types, and logs only message kinds, counts, timings, field names and types, level counts and protocol constants (never slugs, prices, quantities or times). It exists to learn the stream's shapes before building on it |
| `PORT` | no | Railway sets this |

## Privacy rules

Logs contain only counts, status codes, byte totals, timings and field names (never market slugs or sizes). No access log.

## Signing (unverified against the live API until the first deploy)

`X-PM-Access-Key` = key ID; `X-PM-Timestamp` = ms epoch; `X-PM-Signature` = base64 Ed25519 over
`<timestamp><METHOD><path without query>`. The first deploy logs the response field names so the
parser can be confirmed.

## Tests

`python -m unittest discover -s tests` (needs `aiohttp` and `cryptography`).
