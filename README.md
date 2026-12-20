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
| `PORT` | no | Railway sets this |

## Privacy rules

Logs contain only counts, status codes and field names (never market slugs or sizes). No access log.

## Signing (unverified against the live API until the first deploy)

`X-PM-Access-Key` = key ID; `X-PM-Timestamp` = ms epoch; `X-PM-Signature` = base64 Ed25519 over
`<timestamp><METHOD><path without query>`. The first deploy logs the response field names so the
parser can be confirmed.

## Tests

`python -m unittest discover -s tests` (needs `aiohttp` and `cryptography`).
