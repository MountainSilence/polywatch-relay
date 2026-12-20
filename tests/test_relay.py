"""Offline tests: signing round-trip, auth, CORS, staleness, parsing.

Run from the repo root:  python -m unittest discover -s tests
The fake upstream only checks that our signature verifies under the matching
public key; it cannot prove the real API accepts it (that is the live shape check).
"""

import asyncio
import base64
from datetime import datetime, timezone
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import rowmath
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import relay
from signer import load_private_key, sign_headers

SEED = bytes(range(32))
SECRET_32 = base64.b64encode(SEED).decode()
PUB = Ed25519PrivateKey.from_private_bytes(SEED).public_key()
TOKEN = "t" * 32
ORIGIN = "https://mountainsilence.github.io"


class SignerTests(unittest.TestCase):
    def test_32_and_64_byte_secrets_give_same_key(self):
        k32 = load_private_key(SECRET_32)
        k64 = load_private_key(base64.b64encode(SEED + bytes(32)).decode())
        self.assertEqual(k32.sign(b"x"), k64.sign(b"x"))

    def test_bad_length_rejected_without_leaking(self):
        secret = base64.b64encode(b"short-secret-value").decode()
        with self.assertRaises(ValueError) as cm:
            load_private_key(secret)
        self.assertNotIn("short-secret", str(cm.exception))

    def test_signature_verifies_over_ts_method_path(self):
        key = load_private_key(SECRET_32)
        h = sign_headers("kid", key, "get", "/v1/portfolio/positions", now_ms=1700000000000)
        PUB.verify(base64.b64decode(h["X-PM-Signature"]), b"1700000000000GET/v1/portfolio/positions")
        self.assertEqual(h["X-PM-Access-Key"], "kid")


class ParseTests(unittest.TestCase):
    def test_map_shape_signs_and_zero(self):
        payload = {"positions": {
            "a-market": {"netPositionDecimal": "12.5"},
            "b-market": {"netPositionDecimal": "-3"},
            "c-market": {"netPositionDecimal": "0"},
            "d-market": {"netPositionDecimal": "oops"},
            "e-market": {"netPositionDecimal": "9", "expired": True},
            "f-market": {"netPositionDecimal": "2", "expired": False},
        }, "nextCursor": ""}
        out, stats, top, pos = relay.parse_positions(payload)
        self.assertEqual({k: v["side"] for k, v in out.items()},
                         {"a-market": "YES", "b-market": "NO", "f-market": "YES"})
        self.assertEqual(out["a-market"]["qty"], 12.5)
        self.assertEqual(out["b-market"]["qty"], 3.0)
        self.assertIsNone(out["a-market"]["cost"])
        self.assertEqual(stats, {"unparsed": 1, "expired": 1})
        self.assertEqual(top, ["nextCursor", "positions"])

    def test_money_and_name(self):
        payload = {"positions": {
            "x": {"netPositionDecimal": "-20.0000", "cost": {"currency": "USD", "value": "6.5000"},
                  "cashValue": {"currency": "USD", "value": "18.2000"},
                  "marketMetadata": {"title": "Top Movie", "outcome": "Movie A"}},
            "y": {"netPositionDecimal": "5", "cost": {"currency": "USD", "value": "4.1"},
                  "marketMetadata": {"title": "Fed holds rates in January", "outcome": "Yes"}},
        }}
        out = relay.parse_positions(payload)[0]
        self.assertEqual(out["x"], {"side": "NO", "qty": 20.0, "cost": 6.5, "value": 18.2, "title": "Top Movie", "outcome": "Movie A"})
        self.assertEqual((out["y"]["title"], out["y"]["outcome"]), ("Fed holds rates in January", ""))
        self.assertEqual(out["y"]["cost"], 4.1)
        self.assertIsNone(out["y"]["value"])   # no cashValue -> null, the page falls back to contracts x odds

    def test_missing_positions_raises(self):
        with self.assertRaises(ValueError):
            relay.parse_positions({"nope": 1})


class BalanceTests(unittest.TestCase):
    def test_shapes_and_no_leak_in_description(self):
        self.assertEqual(relay.parse_balances({"buyingPower": {"value": "5.5", "currency": "USD"}}), {"buyingPower": 5.5})
        self.assertEqual(relay.parse_balances({"balances": {"currency": "USD", "x": "2"}}), {"x": 2.0})
        self.assertIsNone(relay.parse_balances({"balances": []}))
        self.assertNotIn("123.45", relay._describe({"balances": [{"buyingPower": "123.4500"}]}))


class OutcomeTests(unittest.TestCase):
    def test_market_end_takes_the_earlier_of_enddate_and_the_deadline_in_the_slug_or_title(self):
        ep = lambda *a: int(datetime(*a, tzinfo=timezone.utc).timestamp())
        self.assertEqual(relay.market_end({"endDate": "2026-12-21T05:00:00Z"}), ep(2026, 12, 21, 5))
        self.assertEqual(relay.market_end({"endDate": "2027-01-05T04:00:00Z", "slug": "rotc-t-dune3-2026-12-21-gte78"}), ep(2026, 12, 22, 4, 59))   # padded endDate loses to the slug's date, 11:59 PM Eastern
        self.assertEqual(relay.market_end({"endDate": "2027-09-01T00:00:00Z", "title": "Done by June 30, 2027?"}), ep(2027, 7, 1, 3, 59))        # summer: UTC-4
        self.assertEqual(relay.market_end({"endDate": "2026-12-21", "slug": "x-2026-12-31"}), ep(2026, 12, 21, 23, 59, 59))                    # endDate earlier than the slug's date wins
        self.assertIsNone(relay.market_end({"slug": "plain-market"}))
        self.assertIsNone(relay.market_end({"endDate": "garbage"}))

    def test_parse_positions_keeps_the_event_slug_for_the_end_lookup(self):
        out = relay.parse_positions({"positions": {"x": {"netPositionDecimal": "3", "marketMetadata": {"title": "T", "outcome": "Yes", "eventSlug": "ev-x"}},
                                                    "y": {"netPositionDecimal": "2", "marketMetadata": {"title": "T"}}}})[0]
        self.assertEqual(out["x"]["eventSlug"], "ev-x")
        self.assertNotIn("eventSlug", out["y"])

    def test_pick_outcome_matches_scan_rule(self):
        q = "UFC Lightweight Champion on Dec 31, 2026"
        self.assertEqual(relay.pick_outcome({"title": "Justin Gaethje"}, q), "Justin Gaethje")
        self.assertEqual(relay.pick_outcome({"title": q}, q), "")                     # plain yes/no market
        self.assertEqual(relay.pick_outcome({"title": "Yes"}, q), "")
        self.assertEqual(relay.pick_outcome({"title": q, "subtitle": "Above 80"}, q), "Above 80")
        self.assertEqual(relay.pick_outcome({"title": q, "marketSides": [{"long": True, "description": "Over"}]}, q), "Over")


def upstream_app(calls):
    async def handler(request):
        h = request.headers
        PUB.verify(base64.b64decode(h["X-PM-Signature"]),
                   f'{h["X-PM-Timestamp"]}GET{request.path}'.encode())
        calls.append(request.query.get("cursor"))
        if request.query.get("cursor") == "p2":
            return web.json_response({"positions": {"two": {"netPositionDecimal": "-1"}}})
        return web.json_response({"positions": {"one": {"netPositionDecimal": "5", "marketMetadata": {"eventSlug": "ev-one"}}}, "nextCursor": "p2"})
    async def market(request):
        if request.match_info["slug"] == "one":
            return web.json_response({"market": {"title": "Connor Closs", "question": "The Voice Winner", "endDate": "2026-12-21T05:00:00Z"}})
        return web.json_response({"error": "nope"}, status=404)
    async def events(request):
        # the event's own endDate is the real one; the market record's endDate (above) is padded later
        if request.query.get("slug") == "ev-one":
            return web.json_response([{"slug": "ev-one", "endDate": "2026-12-20T04:59:00Z"}])
        return web.json_response([])
    async def balances(request):
        return web.json_response({"balances": [{"currency": "USD", "buyingPower": "123.4500", "currentBalance": "150.0000",
                                                "lastUpdated": "2026-12-20T00:00:00Z"}]})
    app = web.Application()
    app.router.add_get(relay.BALANCES_PATH, balances)
    app.router.add_get(relay.POSITIONS_PATH, handler)
    app.router.add_get("/gw/market/slug/{slug}", market)
    app.router.add_get("/gw/events", events)
    return app


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.calls = []
        self.up = TestServer(upstream_app(self.calls))
        await self.up.start_server()
        env = {"PM_KEY_ID": "kid", "PM_SECRET": SECRET_32, "RELAY_TOKEN": TOKEN,
               "PM_API_BASE": str(self.up.make_url("")).rstrip("/"), "POLL_SECONDS": "0.05",
               "GATEWAY_BASE": str(self.up.make_url("")).rstrip("/") + "/gw",
               "CANDIDATES_URL": str(self.up.make_url("")).rstrip("/") + "/none"}
        self.client = TestClient(TestServer(relay.make_app(relay.Config(env))))
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        await self.up.close()

    async def wait_fresh(self):
        for _ in range(100):
            r = await self.client.get("/positions", headers={"Authorization": f"Bearer {TOKEN}"})
            if r.status == 200:
                return r
            await asyncio.sleep(0.02)
        self.fail("never became fresh")

    async def test_positions_paginated_signed_and_authed(self):
        r = await self.wait_fresh()
        body = await r.json()
        self.assertEqual({k: v["side"] for k, v in body["positions"].items()}, {"one": "YES", "two": "NO"})
        self.assertIn("p2", self.calls)
        self.assertEqual(r.headers["Cache-Control"], "no-store")

    async def test_end_from_the_scans_candidate_list_beats_the_market_record_lookup(self):
        body = await (await self.wait_fresh()).json()
        for _ in range(100):
            body = await (await self.client.get("/positions", headers={"Authorization": f"Bearer {TOKEN}"})).json()
            if body["positions"]["one"].get("end"):
                break
            await asyncio.sleep(0.02)
        self.assertEqual(body["positions"]["one"]["end"], int(datetime(2026, 12, 20, 4, 59, tzinfo=timezone.utc).timestamp()))   # the event's own end beats the market record's padded one
        self.assertNotIn("eventSlug", body["positions"]["one"])                          # internal, never served
        self.assertEqual(body["positions"]["one"]["event"], "ev-one")                    # the event's slug is served so the page can link the position to its market
        self.assertNotIn("event", body["positions"]["two"])                              # no event slug known: no link
        self.client.app["state"].cand_ends = {"one": 1797000000}
        body = await (await self.client.get("/positions", headers={"Authorization": f"Bearer {TOKEN}"})).json()
        self.assertEqual(body["positions"]["one"]["end"], 1797000000)                    # the scan's published time wins
        self.assertNotIn("end", body["positions"]["two"])

    async def test_outcome_comes_from_public_market_record(self):
        body = await (await self.wait_fresh()).json()
        for _ in range(100):
            body = await (await self.client.get("/positions", headers={"Authorization": f"Bearer {TOKEN}"})).json()
            if body["positions"]["one"].get("outcome"):
                break
            await asyncio.sleep(0.02)
        self.assertEqual((body["positions"]["one"]["title"], body["positions"]["one"]["outcome"]),
                         ("The Voice Winner", "Connor Closs"))
        self.assertEqual(body["positions"]["two"]["outcome"], "")   # lookup failed: keeps the metadata fallback
        self.assertEqual(body["positions"]["one"]["end"], int(datetime(2026, 12, 20, 4, 59, tzinfo=timezone.utc).timestamp()))
        self.assertNotIn("end", body["positions"]["two"])           # no market record, no end time

    async def test_balance_served_with_positions(self):
        body = await (await self.wait_fresh()).json()
        self.assertEqual(body["balance"], {"buyingPower": 123.45, "currentBalance": 150.0})

    async def test_page_stats_counts_only(self):
        await self.wait_fresh()
        st = self.client.app["state"]
        self.assertEqual(st.summary, (2, 0, 0, 2, None, False))

    async def test_requires_bearer(self):
        await self.wait_fresh()
        for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN}):
            r = await self.client.get("/positions", headers=headers)
            self.assertEqual(r.status, 401)

    async def test_cors_only_for_allowed_origin(self):
        r = await self.client.get("/health", headers={"Origin": ORIGIN})
        self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), ORIGIN)
        r = await self.client.get("/health", headers={"Origin": "https://evil.example"})
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)
        r = await self.client.options("/positions", headers={
            "Origin": ORIGIN, "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization"})
        self.assertEqual(r.status, 204)
        self.assertEqual(r.headers.get("Access-Control-Allow-Headers"), "Authorization")

    async def test_health_has_no_position_data(self):
        await self.wait_fresh()
        text = await (await self.client.get("/health")).text()
        self.assertNotIn("one", text.replace("lastSuccessAgeSec", ""))
        self.assertNotIn("YES", text)

    async def test_stale_returns_503(self):
        await self.wait_fresh()
        self.client.app["state"].ok_at -= 10_000
        self.client.app["poller"].cancel()
        r = await self.client.get("/positions", headers={"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(r.status, 503)



class BooksTests(unittest.IsolatedAsyncioTestCase):
    """The book mirror: public books for the scan's candidates plus held markets, polled only while the page is asking."""

    async def asyncSetUp(self):
        self.calls, self.bookcalls, self.candcalls = [], [], []
        self.cand_ok = True
        up = upstream_app(self.calls)

        async def book(request):
            slug = request.match_info["slug"]
            self.bookcalls.append(slug)
            if slug == "bad":
                return web.json_response({"error": "x"}, status=500)
            if slug == "limited":
                return web.json_response({"error": "slow down"}, status=429)
            return web.json_response({"marketData": {"state": "MARKET_STATE_OPEN", "slug": slug,
                                                     "bids": [{"px": {"value": "0.90"}, "qty": "10"}] * 20, "offers": []}})

        async def cand(request):
            self.candcalls.append(1)
            if not self.cand_ok:
                return web.json_response({"error": "gone"}, status=500)
            return web.json_response({"generated": 1, "slugs": ["c1", "c2", "bad", "one"]})

        up.router.add_get("/gw/markets/{slug}/book", book)
        up.router.add_get("/cand.json", cand)
        self.up = TestServer(up)
        await self.up.start_server()
        base = str(self.up.make_url("")).rstrip("/")
        env = {"PM_KEY_ID": "kid", "PM_SECRET": SECRET_32, "RELAY_TOKEN": TOKEN, "PM_API_BASE": base, "POLL_SECONDS": "0.05",
               "GATEWAY_BASE": base + "/gw", "CANDIDATES_URL": base + "/cand.json", "BOOK_SECONDS": "0.05", "REST_GAP_SECONDS": "0",
               "DEMAND_SECONDS": "0.5", "CANDIDATE_SECONDS": "0.05", "WS_BOOKS": "0"}
        self.client = TestClient(TestServer(relay.make_app(relay.Config(env))))
        await self.client.start_server()
        self.auth = {"Authorization": f"Bearer {TOKEN}"}

    async def asyncTearDown(self):
        await self.client.close()
        await self.up.close()

    async def get_books(self, want=None):
        for _ in range(150):
            r = await self.client.get("/books", headers=self.auth)
            body = await r.json()
            if want is None or set(want) <= set(body["books"]):
                return r, body
            await asyncio.sleep(0.02)
        self.fail("books never arrived: %s" % sorted(body["books"]))

    async def test_idle_means_no_polling(self):
        await asyncio.sleep(0.3)
        self.assertEqual((self.bookcalls, self.candcalls), ([], []))

    async def test_books_require_bearer(self):
        for headers in ({}, {"Authorization": "Bearer wrong"}):
            self.assertEqual((await self.client.get("/books", headers=headers)).status, 401)
        await asyncio.sleep(0.2)
        self.assertEqual(self.bookcalls, [])          # an unauthorized request does not wake the loop

    async def test_serves_candidates_and_held_books(self):
        r, body = await self.get_books(["c1", "c2", "one", "two"])
        self.assertNotIn("bad", body["books"])         # a failing book is simply absent
        self.assertIn("two", body["books"])            # held market that is not a candidate
        b = body["books"]["c1"]
        self.assertEqual(b["d"]["marketData"]["slug"], "c1")
        self.assertAlmostEqual(b["at"], body["asOf"], delta=5)
        self.assertEqual(body["staleAfter"], 90)
        self.assertEqual(r.headers["Cache-Control"], "no-store")

    async def test_compressed_when_client_accepts(self):
        await self.get_books(["c1"])
        async with self.client.session.get(self.client.make_url("/books"), headers=dict(self.auth, **{"Accept-Encoding": "gzip"}),
                                           auto_decompress=False) as r:
            self.assertEqual(r.headers.get("Content-Encoding"), "gzip")

    async def test_stops_polling_after_demand_ends(self):
        await self.get_books(["c1"])
        await asyncio.sleep(0.9)                       # demand window is 0.5 s
        n = len(self.bookcalls)
        await asyncio.sleep(0.4)
        self.assertEqual(len(self.bookcalls), n)
        await self.get_books(["c1"])                   # a new request wakes it again
        await asyncio.sleep(0.3)
        self.assertGreater(len(self.bookcalls), n)

    async def test_candidate_list_failure_keeps_last_list(self):
        await self.get_books(["c1"])
        self.cand_ok = False
        await asyncio.sleep(0.3)
        _, body = await self.get_books(["c1", "c2"])
        self.assertIn("c1", body["books"])

    async def test_throttle_stops_the_pass_and_backs_off(self):
        st = self.client.app["state"]
        st.cand = ["limited", "c1", "c2", "c3", "c4"]
        wanted, stats = await relay.refresh_books(self.client.app)
        self.assertEqual(stats["throttled"], 1)
        self.assertLess(stats["ok"] + stats["bad"], len(wanted) + 1)

    async def test_dropped_candidates_are_forgotten(self):
        _, body = await self.get_books(["c1"])
        st = self.client.app["state"]
        st.cand = ["c2"]
        st.cand_at = time.monotonic() + 3600           # do not re-read the list in this test
        for _ in range(100):
            if "c1" not in st.books:
                break
            await asyncio.sleep(0.02)
        self.assertNotIn("c1", st.books)

    async def test_logs_carry_no_slugs(self):
        with self.assertLogs("relay", level="INFO") as cm:
            await self.get_books(["c1"])
            await asyncio.sleep(0.2)
        lines = [x for x in cm.output if "relay:books:" in x]
        self.assertTrue(lines)
        for line in lines:
            for slug in ("c1", "c2", "bad", "one", "two"):
                self.assertNotIn("'%s'" % slug, line)
                self.assertNotIn(slug + "'", line)
            self.assertRegex(line, r"books: wanted=\d+ ok=\d+ failed=\d+ bytes=\d+ took=[\d.]+s codes=\{[^a-z]*\}")


class WsProbeTests(unittest.IsolatedAsyncioTestCase):
    """The markets-stream probe against a fake stream: signed handshake, three subscriptions, counts-only logging."""

    async def run_probe(self, refuse=False):
        self.seen = {}
        up = upstream_app([])

        async def ws_markets(request):
            h = request.headers
            PUB.verify(base64.b64decode(h["X-PM-Signature"]), f'{h["X-PM-Timestamp"]}GET{request.path}'.encode())
            self.seen["key"] = h["X-PM-Access-Key"]
            if refuse:
                return web.Response(status=401)
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            self.seen["subs"] = [await ws.receive_json() for _ in range(3)]
            px = lambda v: {"value": v, "currency": "USD"}
            book = lambda n: {"marketData": {"marketSlug": "c1", "state": "MARKET_STATE_OPEN",
                                             "bids": [{"px": px("0.90"), "qty": "10"}, {"px": px("0.89"), "qty": "5"}][:n],
                                             "offers": [{"px": px("0.92"), "qty": "7"}],
                                             "stats": {"lastTradePx": px("0.91"), "sharesTraded": "100", "openInterest": "50"},
                                             "transactTime": "2026-12-19T00:00:00Z"}}
            await ws.send_json({"heartbeat": {}})
            for n in (2, 2, 1):
                await ws.send_json(book(n))
            await ws.send_json({"marketDataLite": {"marketSlug": "c1", "currentPx": px("0.91"), "bestBid": px("0.90")}})
            async for _ in ws:
                pass
            return ws

        async def cand(request):
            return web.json_response({"slugs": ["c1", "c2", "bad", "one"]})

        async def rest_book(request):   # same as the last stream message
            px = lambda v: {"value": v, "currency": "USD"}
            return web.json_response({"marketData": {"bids": [{"px": px("0.90"), "qty": "10"}], "offers": [{"px": px("0.92"), "qty": "7"}]}})

        up.router.add_get("/v1/ws/markets", ws_markets)
        up.router.add_get("/cand.json", cand)
        up.router.add_get("/gw/markets/{slug}/book", rest_book)
        server = TestServer(up)
        await server.start_server()
        base = str(server.make_url("")).rstrip("/")
        env = {"PM_KEY_ID": "kid", "PM_SECRET": SECRET_32, "RELAY_TOKEN": TOKEN, "PM_API_BASE": base, "POLL_SECONDS": "5",
               "GATEWAY_BASE": base + "/gw", "CANDIDATES_URL": base + "/cand.json", "WS_PROBE": "1", "WS_BOOKS": "0", "WS_PROBE_DELAY": "0", "WS_PROBE_SECONDS": "0.6"}
        try:
            with self.assertLogs("relay", level="INFO") as cm:
                client = TestClient(TestServer(relay.make_app(relay.Config(env))))
                await client.start_server()
                await asyncio.wait_for(client.app["wsprobe"], timeout=10)
                await client.close()
        finally:
            await server.close()
        return "\n".join(x for x in cm.output if "ws probe" in x)

    async def test_probe_learns_shapes_and_logs_counts_only(self):
        text = await self.run_probe()
        self.assertEqual(self.seen["key"], "kid")
        subs = [m["subscribe"] for m in self.seen["subs"]]
        self.assertEqual([s["subscriptionType"] for s in subs], list(relay.WS_TYPES))
        self.assertEqual(len({s["requestId"] for s in subs}), 3)
        self.assertEqual(subs[0]["marketSlugs"], ["c1", "c2", "bad"])
        self.assertIn("connected, subscribed to 3 markets x 3 types", text)
        self.assertIn("ws probe message marketData: count=3", text)
        self.assertIn("ws probe message heartbeat: count=1", text)
        self.assertIn("ws probe message marketDataLite: count=1", text)
        self.assertIn("bids:list[2]", text)                    # shape: field names with types
        self.assertIn("MARKET_STATE_OPEN", text)               # protocol constants are fine to log
        self.assertIn("markets=1 first_message_levels bids=2..2 offers=1..1 | later_messages=2 levels bids=1..2 offers=1..1 | same_as_previous=1 different=1 | best_first_order=True", text)
        self.assertIn("ws probe vs REST book: compared=1 identical=1 | rest_levels bids=[1] offers=[1] | last_ws_levels bids=[1] offers=[1]", text)
        self.assertIn("lastTradePx:dict{", text)               # stats field names are visible
        self.assertIn("nested=bestBid:dict{", text)            # lite message: nested objects described
        for slug in ("c1", "c2", "bad", "one"):
            self.assertNotRegex(text, r"\b%s\b" % slug)       # no market names
        for value in ("0.90", "0.92", "0.91", "2026-12-19"):
            self.assertNotIn(value, text)                      # no prices, quantities or times

    async def test_refused_handshake_is_reported_with_its_status(self):
        text = await self.run_probe(refuse=True)
        self.assertIn("handshake refused with status 401", text)


class RowMathFixtureTests(unittest.TestCase):
    """rowmath.summarize must reproduce tests/fixtures/rows.json (a copy of polywatch/dev/fixtures/rows.json, generated from the scan's own Python)."""

    def close(self, a, b):
        if isinstance(a, dict):
            return isinstance(b, dict) and set(a) == set(b) and all(self.close(a[k], b[k]) for k in a)
        if isinstance(a, list):
            return isinstance(b, list) and len(a) == len(b) and all(self.close(x, y) for x, y in zip(a, b))
        if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
            return abs(a - b) <= 2e-6
        return a == b

    def test_every_fixture_case(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "rows.json"), encoding="utf-8") as f:
            fx = json.load(f)
        self.assertGreaterEqual(len(fx["cases"]), 80)
        self.assertEqual(rowmath.CAP, fx["cap"])
        bad = []
        for c in fx["cases"]:
            got = rowmath.summarize(c["md"], c["side"], c["fee"], fx["tiers"])
            if not self.close(json.loads(json.dumps(got)), c["expected"]):
                bad.append(c["name"])
        self.assertEqual(bad, [])


class StreamBooksTests(unittest.IsolatedAsyncioTestCase):
    """Books fed by the markets stream: the book each subscription answers with, live updates, REST fallback, reconnects, reconcile."""

    PX = staticmethod(lambda v: {"value": v, "currency": "USD"})

    def book(self, bid="0.90", ask="0.92", slug=None):
        px = self.PX
        md = {"state": "MARKET_STATE_OPEN", "bids": [{"px": px(bid), "qty": "10"}], "offers": [{"px": px(ask), "qty": "7"}],
              "stats": {"sharesTraded": "5", "openInterest": "9"}}
        if slug:
            md["marketSlug"] = slug
        return md

    async def start(self, cands=("c1", "c2", "c3"), refuse=False, close_after_subscribe=False, throttle_after=None, **extra):
        self.throttle_after = throttle_after
        self.rest = {}              # slug -> (bid, ask) served by the REST book route
        self.rest_calls, self.handshakes, self.subs, self.sockets = [], 0, [], []
        self.cands = list(cands)
        up = upstream_app([])

        async def ws_markets(request):
            h = request.headers
            PUB.verify(base64.b64decode(h["X-PM-Signature"]), f'{h["X-PM-Timestamp"]}GET{request.path}'.encode())
            self.handshakes += 1
            if refuse:
                return web.Response(status=404)
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            self.sockets.append(ws)
            async for m in ws:
                if m.type == web.WSMsgType.TEXT:
                    sub = json.loads(m.data)["subscribe"]
                    self.subs.append(sub)
                    for slug in sub["marketSlugs"]:                # like the real stream: subscribing answers with a full book per market
                        bid, ask = self.rest.get(slug, ("0.90", "0.92"))
                        await ws.send_json({"marketData": self.book(bid, ask, slug), "requestId": sub["requestId"],
                                            "subscriptionType": "SUBSCRIPTION_TYPE_MARKET_DATA"})
                    if close_after_subscribe and self.handshakes == 1:
                        await ws.close()
            return ws

        async def rest_book(request):
            slug = request.match_info["slug"]
            self.rest_calls.append(slug)
            if self.throttle_after is not None and len(self.rest_calls) > self.throttle_after:
                return web.Response(status=429)
            bid, ask = self.rest.get(slug, ("0.90", "0.92"))
            return web.json_response({"marketData": self.book(bid, ask)})

        async def cand(request):
            return web.json_response({"slugs": self.cands, "ends": {"c1": 1797915600, "c2": "soon", "c3": -5},
                                      "meta": {"c1": ["YES", 0.10], "c2": ["NO", 0.11], "c3": ["MAYBE", 0.1], "late": ["YES", 5], "zz": "junk"}})

        up.router.add_get("/v1/ws/markets", ws_markets)
        up.router.add_get("/gw/markets/{slug}/book", rest_book)
        up.router.add_get("/cand.json", cand)
        self.up = TestServer(up)
        await self.up.start_server()
        base = str(self.up.make_url("")).rstrip("/")
        env = {"PM_KEY_ID": "kid", "PM_SECRET": SECRET_32, "RELAY_TOKEN": TOKEN, "PM_API_BASE": base, "POLL_SECONDS": "5",
               "GATEWAY_BASE": base + "/gw", "CANDIDATES_URL": base + "/cand.json", "BOOK_SECONDS": "0.1",
               "DEMAND_SECONDS": "1.5", "CANDIDATE_SECONDS": "0.05", "WS_BACKOFF_SECONDS": "0.05", "RECONCILE_SECONDS": "3600", "REST_GAP_SECONDS": "0", "STREAM_STATS_SECONDS": "0.2"}
        env.update(extra)
        self.client = TestClient(TestServer(relay.make_app(relay.Config(env))))
        await self.client.start_server()
        self.auth = {"Authorization": f"Bearer {TOKEN}"}
        self.state = self.client.app["state"]
        for _ in range(200):                                       # the held markets (one, two) are known before anything asks for books
            if {"one", "two"} <= set(self.state.positions):
                break
            await asyncio.sleep(0.01)

    async def asyncTearDown(self):
        await self.client.close()
        await self.up.close()

    async def books(self, want=(), until=lambda b: True, tries=200):
        for _ in range(tries):
            body = await (await self.client.get("/books", headers=self.auth)).json()
            if set(want) <= set(body["books"]) and until(body):
                return body
            await asyncio.sleep(0.02)
        self.fail("books never matched: %s" % sorted(body["books"]))

    async def push(self, slug, bid, ask="0.92"):
        for ws in self.sockets:
            await ws.send_json({"marketData": self.book(bid, ask, slug), "requestId": "x", "subscriptionType": "SUBSCRIPTION_TYPE_MARKET_DATA"})

    def bid_of(self, body, slug):
        return body["books"][slug]["d"]["marketData"]["bids"][0]["px"]["value"]

    async def test_connects_on_demand_subscribes_and_stops_polling(self):
        await self.start()
        await asyncio.sleep(0.3)
        self.assertEqual(self.handshakes, 0)                       # nobody asked: no connection
        await self.books(["c1", "c2", "c3", "one", "two"])
        self.assertEqual(self.handshakes, 1)
        wanted = {s for sub in self.subs for s in sub["marketSlugs"]}
        self.assertEqual(wanted, {"c1", "c2", "c3", "one", "two"})
        self.assertTrue(all(s["subscriptionType"] == "SUBSCRIPTION_TYPE_MARKET_DATA" for s in self.subs))
        n = len(self.rest_calls)
        await self.books(["c1"])
        await asyncio.sleep(0.5)
        self.assertEqual(len(self.rest_calls), n)                  # the stream feeds the books: no REST polling now
        self.assertEqual(self.state.stream_state, "ok")

    async def test_candidate_end_times_are_read_and_junk_is_dropped(self):
        await self.start()
        await self.books(["c1"])
        self.assertEqual(self.state.cand_ends, {"c1": 1797915600})

    async def test_subscriptions_are_chunked_at_100(self):
        await self.start(cands=["m%d" % i for i in range(150)])
        await self.books(["m0", "m149"])
        sizes = sorted(len(s["marketSlugs"]) for s in self.subs)
        self.assertEqual(sizes, [52, 100])                         # 150 candidates + 2 held markets
        self.assertEqual(len({s["requestId"] for s in self.subs}), 2)

    async def test_stream_message_replaces_book_and_quiet_books_stay_current(self):
        await self.start()
        body = await self.books(["c1", "c2"])
        self.assertEqual(self.bid_of(body, "c1"), "0.90")
        await self.push("c1", "0.85")
        body = await self.books(["c1"], until=lambda b: self.bid_of(b, "c1") == "0.85")
        self.assertEqual(self.bid_of(body, "c1"), "0.85")
        await asyncio.sleep(1.1)                                   # c2 has had no message for a while
        body = await self.books(["c2"])
        self.assertLess(self.state.books["c2"][0], time.time() - 1.0)
        self.assertGreaterEqual(body["books"]["c2"]["at"], body["asOf"] - 1)   # but its book is current while the stream is up

    async def test_message_for_unsubscribed_market_is_ignored(self):
        await self.start()
        await self.books(["c1"])
        await self.push("zzz", "0.50")
        await asyncio.sleep(0.2)
        self.assertNotIn("zzz", self.state.books)

    async def test_refused_stream_falls_back_to_rest_polling(self):
        await self.start(refuse=True)
        await self.books(["c1", "c2"])
        n = len(self.rest_calls)
        await asyncio.sleep(0.5)
        self.assertGreater(len(self.rest_calls), n)                # polling continues
        self.assertGreaterEqual(self.handshakes, 2)                # and the stream is retried with backoff
        self.assertNotEqual(self.state.stream_state, "ok")

    async def test_reconnects_after_the_server_closes(self):
        await self.start(close_after_subscribe=True)
        await self.books(["c1"])
        for _ in range(200):
            if self.handshakes >= 2 and self.state.stream_state == "ok":
                break
            await asyncio.sleep(0.02)
        self.assertGreaterEqual(self.handshakes, 2)
        self.assertEqual(self.state.stream_state, "ok")

    async def test_stream_closes_when_demand_ends(self):
        await self.start(DEMAND_SECONDS="0.4")
        await self.books(["c1"])
        await asyncio.sleep(1.0)
        self.assertEqual(self.state.stream_state, "off")
        self.assertTrue(all(ws.closed for ws in self.sockets))
        await self.books(["c1"])                                   # a new request brings it back
        for _ in range(100):
            if self.handshakes == 2:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(self.handshakes, 2)

    async def test_new_candidates_are_subscribed_while_connected(self):
        await self.start()
        await self.books(["c1"])
        self.cands.append("late")
        self.state.cand_at = None                                  # let the next pass re-read the list
        await self.books(["late"])
        self.assertIn("late", [s for sub in self.subs for s in sub["marketSlugs"]])
        self.assertEqual(self.handshakes, 1)                       # same connection

    async def test_rest_refresh_never_overwrites_a_newer_stream_book(self):
        await self.start()
        await self.books(["c1"])
        self.state.books["c1"] = (time.time() + 60, json.dumps({"marketData": self.book("0.11")}))
        await relay.refresh_books(self.client.app)
        self.assertEqual(json.loads(self.state.books["c1"][1])["marketData"]["bids"][0]["px"]["value"], "0.11")

    async def test_reconcile_replaces_only_books_the_stream_has_missed(self):
        await self.start()
        await self.books(["c1", "c2", "c3"])
        old = json.dumps({"marketData": self.book("0.50")})
        self.state.books["c1"] = (time.time() - 120, old)          # silent for 2 min and different from REST: missed updates
        self.state.books["c2"] = (time.time() - 5, old)            # different but touched 5 s ago: REST may just be cached
        with self.assertLogs("relay", level="INFO") as cm:
            await relay.reconcile(self.client.app)
        body = await self.books(["c1", "c2", "c3"])
        self.assertEqual(self.bid_of(body, "c1"), "0.90")          # replaced from REST
        self.assertEqual(self.bid_of(body, "c2"), "0.50")          # left alone
        text = "\n".join(cm.output)
        self.assertIn("compared=5 of=5 identical=3 replaced=1 differing_but_recent=1 failed=0 throttled=0", text)

    async def test_dropped_candidates_leave_memory_and_responses(self):
        await self.start()
        await self.books(["c1", "c3"])
        self.cands.remove("c3")
        self.state.cand_at = None
        for _ in range(100):
            if "c3" not in self.state.books:
                break
            await asyncio.sleep(0.03)
        self.assertNotIn("c3", self.state.books)
        await self.push("c3", "0.40")                              # still subscribed on the wire, but ignored
        await asyncio.sleep(0.2)
        self.assertNotIn("c3", (await self.books(["c1"]))["books"])

    async def test_stream_fills_every_book_with_no_rest_requests_even_when_rest_is_throttled(self):
        await self.start(throttle_after=0)                                     # every REST book request would get a 429
        body = await self.books(["c1", "c2", "c3", "one", "two"])
        self.assertEqual(self.rest_calls, [])                                  # the stream alone filled them
        self.assertEqual(self.state.stream_state, "ok")
        await self.push("c1", "0.77")
        body = await self.books(["c1"], until=lambda b: self.bid_of(b, "c1") == "0.77")
        self.assertEqual(self.rest_calls, [])

    async def rows(self, tok=None, want=(), until=lambda b: True, tries=200):
        hdr = self.auth if tok is None else {"Authorization": f"Bearer {tok}"}
        for _ in range(tries):
            r = await self.client.get("/rows", headers=hdr)
            if r.status != 200:
                return r.status, None
            body = await r.json()
            if set(want) <= set(body["rows"]) and until(body):
                return 200, body
            await asyncio.sleep(0.02)
        self.fail("rows never matched")

    async def test_rows_carry_summaries_for_every_tier_and_only_for_candidates_with_meta(self):
        await self.start()
        status, body = await self.rows(want=["c1", "c2", "c3", "one", "two"])
        self.assertEqual(body["scope"], "full")
        self.assertEqual(body["tiers"], [5, 10, 20, 50, 100, 200, 500, 1000])
        c1, c2, c3, one = (body["rows"][k]["s"] for k in ("c1", "c2", "c3", "one"))
        self.assertEqual(c1["o"], 1)
        self.assertAlmostEqual(c1["p"], 0.91)
        self.assertEqual(body["rows"]["c1"]["m"], ["YES", 0.10])     # the side and fee the lines were computed for: the page checks them against its own row
        self.assertNotIn("m", body["rows"]["c3"])
        self.assertNotIn("m", body["rows"]["one"])
        self.assertEqual(c1["L"]["p0"], 0.92)                        # YES buys the offers
        self.assertEqual(c1["L"]["w"], {})                           # a 7-contract offer pays nothing near $10
        self.assertEqual(c2["L"]["p0"], 0.10)                        # NO buys against the bids at 1 - bid
        self.assertIsNone(c3["L"])                                   # meta with an unknown side is dropped: no lines, the probability still comes
        self.assertAlmostEqual(c3["p"], 0.91)
        self.assertIsNone(one["L"])                                  # held market that is not a candidate: probability only
        self.assertAlmostEqual(one["p"], 0.91)
        self.assertEqual(c1["st"]["oi"], 9.0)
        self.assertNotIn("late", self.state.cand_meta)               # fee out of range
        self.assertNotIn("zz", self.state.cand_meta)

    async def test_rows_follow_the_stream_and_deep_books_pay_each_tier(self):
        await self.start()
        await self.rows(want=["c1"])
        deep = {"state": "MARKET_STATE_OPEN", "marketSlug": "c1", "bids": [{"px": self.PX("0.90"), "qty": "500"}],
                "offers": [{"px": self.PX("0.92"), "qty": "4000"}], "stats": {"openInterest": "7", "sharesTraded": "99"}}
        for ws in self.sockets:
            await ws.send_json({"marketData": deep, "requestId": "x", "subscriptionType": "SUBSCRIPTION_TYPE_MARKET_DATA"})
        status, body = await self.rows(want=["c1"], until=lambda b: len(b["rows"]["c1"]["s"]["L"]["w"]) == 6)
        w = body["rows"]["c1"]["s"]["L"]["w"]
        self.assertEqual(sorted(w, key=int), ["5", "10", "20", "50", "100", "200"])
        self.assertAlmostEqual(w["10"][0], rowmath.walk([(0.92, 4000.0, 0.10)], 10)[0], places=4)   # stake to win $10 at the 92c offer with a 10% fee
        self.assertEqual(body["rows"]["c1"]["s"]["st"]["oi"], 7.0)

    async def test_rows_tokens_public_token_reads_rows_only(self):
        pub = "P" * 30
        await self.start(PUBLIC_TOKEN=pub)
        status, _ = await self.rows(tok="nope")
        self.assertEqual(status, 401)
        r = await self.client.get("/rows")
        self.assertEqual(r.status, 401)
        status, body = await self.rows(tok=pub, want=["c1"])
        self.assertEqual((status, body["scope"]), (200, "public"))
        for path in ("/positions", "/books"):
            r = await self.client.get(path, headers={"Authorization": f"Bearer {pub}"})
            self.assertEqual(r.status, 401, path)
        r = await self.client.get("/rows", headers={"Authorization": "Bearer " + "x" * 30})
        self.assertEqual(r.status, 401)

    async def test_public_token_is_off_unless_configured(self):
        await self.start()
        r = await self.client.get("/rows", headers={"Authorization": "Bearer "})
        self.assertEqual(r.status, 401)

    async def test_tiers_can_be_configured_and_junk_is_dropped(self):
        await self.start(TIERS="5, 25,x,-3,25")
        status, body = await self.rows(want=["c1"])
        self.assertEqual(body["tiers"], [5, 25])

    async def test_rows_log_counts_only(self):
        with self.assertLogs("relay", level="INFO") as cm:
            await self.start()
            await self.rows(want=["c1", "c2", "c3", "one", "two"])
        lines = [x for x in cm.output if "rows: served=" in x]
        self.assertTrue(lines)
        self.assertRegex(lines[-1], r"rows: served=5 unreadable=0 with_meta=2")
        for line in lines:
            for slug in ("c1", "c2", "c3", "one", "two"):
                self.assertNotRegex(line, r"\b%s\b" % slug)

    async def test_stats_line_counts_messages_without_slugs(self):
        with self.assertLogs("relay", level="INFO") as cm:
            await self.start()
            await self.books(["c1", "c2", "c3"])
            await self.push("c1", "0.80")
            await self.push("c2", "0.81")
            await self.books(["c1"], until=lambda b: self.bid_of(b, "c2") == "0.81")
            await asyncio.sleep(0.6)
        lines = [x for x in cm.output if "stream stats:" in x]
        self.assertTrue(lines)
        self.assertRegex(lines[-1], r"msgs=7 \(\+\d+\) distinct=5 subscribed=5 books=5 wanted=5 cap=600")
        for line in lines:
            for slug in ("c1", "c2", "c3", "one", "two"):
                self.assertNotRegex(line, r"\b%s\b" % slug)

    async def test_reconcile_compares_a_rotating_sample(self):
        await self.start(RECONCILE_SAMPLE="2")
        await self.books(["c1", "c2", "c3", "one", "two"])
        seen = []
        for _ in range(3):
            self.rest_calls.clear()
            with self.assertLogs("relay", level="INFO") as cm:
                await relay.reconcile(self.client.app)
            self.assertIn("compared=2 of=5", "\n".join(cm.output))
            self.assertEqual(len(self.rest_calls), 2)
            seen.append(list(self.rest_calls))
        self.assertEqual(len({s for batch in seen[:2] for s in batch}), 4)     # the first two rounds cover different books
        self.assertEqual(len({s for batch in seen for s in batch}), 5)         # and three rounds wrap around the whole set

    async def test_throttled_reconcile_is_not_counted_as_failure(self):
        await self.start()
        await self.books(["c1", "c2", "c3", "one", "two"])
        self.throttle_after = 0
        with self.assertLogs("relay", level="INFO") as cm:
            await relay.reconcile(self.client.app)
        text = "\n".join(cm.output)
        self.assertIn("failed=0 throttled=1", text)
        self.assertGreater(self.state.rest_cool_until, time.monotonic())

    async def test_logs_carry_no_slugs(self):
        with self.assertLogs("relay", level="INFO") as cm:
            await self.start(close_after_subscribe=True)
            await self.books(["c1"])
            await asyncio.sleep(0.4)
        lines = [x for x in cm.output if "relay:stream" in x]
        self.assertTrue(lines)
        for line in lines:
            for slug in ("c1", "c2", "c3", "one", "two"):
                self.assertNotRegex(line, r"\b%s\b" % slug)


class ProbeTests(unittest.TestCase):
    def test_probe_reports_types_not_values(self):
        payload = {"positions": {"secret-slug": {
            "netPositionDecimal": "-12.5", "avgPx": "0.2731", "cost": {"value": "3.41", "currency": "USD"},
            "marketMetadata": {"title": "Private Title"}}}}
        out = repr(relay.probe_payload(payload))
        for leaked in ("secret-slug", "12.5", "0.2731", "3.41", "Private Title", "USD"):
            self.assertNotIn(leaked, out)
        self.assertIn("title:str(text)", out)
        self.assertIn("decimals=4", out)

if __name__ == "__main__":
    unittest.main()
