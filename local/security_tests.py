"""Security tests: the same attacks against all three auth modes.

Each scenario opens a real MCP session (initialize -> initialized ->
tools/call), so a request only counts as ACCEPTED when the server actually
returned a tool result. REJECTED means HTTP 401 from the auth layer.

The attacker never has the agent's private key or client secret. For the
two "captured request" scenarios it copies a request it observed on the
wire (for example at a TLS-terminating proxy or in logs) while the
legitimate session is still open.

Scenarios marked n/a do not apply to that scheme (for example there is no
token endpoint in sacva mode).

Output: results/security_results.csv
"""
import asyncio
import csv
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
from pathlib import Path

import httpx2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core.auth import BearerAuth, SacvaAuth, _b64d, _b64e, fetch_token, mint_token  # noqa: E402
from core.keys import load_agent_identity, load_server_keystore  # noqa: E402

PORT = 8000
BASE_URL = f"http://127.0.0.1:{PORT}"
MCP_HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
DROP_ON_REPLAY = {"content-length", "host", "transfer-encoding", "connection"}

SCENARIOS = [
    ("valid_request", "control: legitimate agent, correct slice"),
    ("missing_credentials", "no credentials at all"),
    ("forged_credential", "attacker-made signature / token"),
    ("tampered_credential", "valid credential with the slice changed"),
    ("stale_credential", "expired token / 60 s old signature"),
    ("future_timestamp", "pre-signed request dated 25 s ahead"),
    ("cross_slice_call", "credential for mmtc used on slice urllc"),
    ("anonymous_token_request", "POST /token without client credentials"),
    ("replay_captured_request", "captured request re-sent unchanged"),
    ("modify_captured_request", "captured request re-sent with changed arguments"),
]


class TamperAuth(httpx2.Auth):
    """Applies an inner auth, then overwrites one header (breaks the signature)."""

    requires_request_body = True

    def __init__(self, inner, header: str, value: str):
        self.inner, self.header, self.value = inner, header, value

    def auth_flow(self, request):
        request = next(self.inner.auth_flow(request))
        request.headers[self.header] = self.value
        yield request


class RecordingAuth(httpx2.Auth):
    """Applies an inner auth and records each final request, as an eavesdropper would."""

    requires_request_body = True

    def __init__(self, inner):
        self.inner, self.log = inner, []

    def auth_flow(self, request):
        if self.inner is not None:
            request = next(self.inner.auth_flow(request))
        self.log.append((request.method, str(request.url), dict(request.headers), request.content))
        yield request


def classify(response: httpx2.Response) -> tuple[str, str]:
    text = response.text
    if response.status_code == 401:
        try:
            return "REJECTED", json.loads(text).get("error", "401")
        except ValueError:
            return "REJECTED", "401"
    if response.status_code == 200 and '"result"' in text and '"isError":true' not in text:
        return "ACCEPTED", "tool result returned"
    return "ERROR", f"HTTP {response.status_code}: {text[:80]}"


class RawSession:
    """Minimal MCP client so every HTTP status is visible."""

    def __init__(self, auth):
        self.client = httpx2.AsyncClient(base_url=BASE_URL, auth=auth, timeout=15)
        self.session_id, self.next_id = None, 1

    async def _post(self, payload: dict) -> httpx2.Response:
        headers = dict(MCP_HEADERS)
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        return await self.client.post("/mcp", json=payload, headers=headers)

    async def open(self) -> httpx2.Response:
        r = await self._post({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "security-tests", "version": "1"}}})
        if r.status_code == 200:
            self.session_id = r.headers.get("mcp-session-id")
            await self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    async def call(self, tool: str, args: dict) -> httpx2.Response:
        self.next_id += 1
        return await self._post({"jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
                                 "params": {"name": tool, "arguments": args}})

    async def close(self):
        await self.client.aclose()


async def attempt(auth, tool="get_slice_status", args=None) -> tuple[str, str]:
    session = RawSession(auth)
    try:
        r = await session.open()
        if r.status_code != 200:
            return classify(r)
        return classify(await session.call(tool, args or {"slice_name": "urllc"}))
    finally:
        await session.close()


async def captured_request_attack(legit_auth, modify: bool) -> tuple[str, str]:
    """Legit agent calls request_bandwidth(500); attacker re-sends that request."""
    recorder = RecordingAuth(legit_auth)
    session = RawSession(recorder)
    try:
        r = await session.open()
        if r.status_code != 200:
            return "ERROR", f"legit session failed: HTTP {r.status_code}"
        outcome, detail = classify(await session.call("request_bandwidth", {"mbps": 500}))
        if outcome != "ACCEPTED":
            return "ERROR", f"legit call failed: {detail}"
        method, url, headers, body = next(e for e in recorder.log if b"request_bandwidth" in e[3])
        if modify:
            message = json.loads(body)
            message["params"]["arguments"]["mbps"] = 999
            body = json.dumps(message).encode()
        replay_headers = {k: v for k, v in headers.items() if k.lower() not in DROP_ON_REPLAY}
        async with httpx2.AsyncClient(timeout=15) as attacker:
            return classify(await attacker.request(method, url, headers=replay_headers, content=body))
    finally:
        await session.close()


def legit_auth(mode: str, identity: dict | None, slice_name: str = "urllc"):
    if mode == "oauth":
        token, _ = fetch_token(BASE_URL, identity["client_id"], identity["client_secret"], slice_name)
        return BearerAuth(token)
    if mode == "sacva":
        return SacvaAuth(identity["agent_id"], identity["private_key"], slice_name)
    return None


def tampered_token(token: str, scope: str) -> str:
    payload, _, sig = token.partition(".")
    claims = json.loads(_b64d(payload))
    claims["scope"] = scope
    return f"{_b64e(json.dumps(claims, separators=(',', ':')).encode())}.{sig}"


async def run_scenario(name: str, mode: str, identity: dict | None, keystore: dict | None) -> tuple[str, str]:
    if name == "valid_request":
        return await attempt(legit_auth(mode, identity))
    if name == "missing_credentials":
        return await attempt(None)
    if name == "forged_credential":
        if mode == "sacva":
            return await attempt(SacvaAuth(identity["agent_id"], Ed25519PrivateKey.generate(), "urllc"))
        if mode == "oauth":
            return await attempt(BearerAuth(mint_token(os.urandom(32), identity["client_id"], "urllc")))
        return await attempt(None)
    if name == "tampered_credential":
        if mode == "sacva":
            inner = SacvaAuth(identity["agent_id"], identity["private_key"], "urllc")
            return await attempt(TamperAuth(inner, "X-6G-Slice", "embb"), args={"slice_name": "embb"})
        if mode == "oauth":
            token, _ = fetch_token(BASE_URL, identity["client_id"], identity["client_secret"], "urllc")
            return await attempt(BearerAuth(tampered_token(token, "embb")), args={"slice_name": "embb"})
        return await attempt(None, args={"slice_name": "embb"})
    if name == "stale_credential":
        if mode == "sacva":
            return await attempt(SacvaAuth(identity["agent_id"], identity["private_key"], "urllc", ts_offset_s=-60))
        if mode == "oauth":
            # Stands in for a token captured earlier that has since expired.
            return await attempt(BearerAuth(mint_token(keystore["oauth_signing_key"],
                                                       identity["client_id"], "urllc", ttl_s=-1)))
        return await attempt(None)
    if name == "future_timestamp":
        if mode != "sacva":
            return "n/a", "no timestamp in this scheme"
        return await attempt(SacvaAuth(identity["agent_id"], identity["private_key"], "urllc", ts_offset_s=25))
    if name == "cross_slice_call":
        return await attempt(legit_auth(mode, identity, "mmtc"), args={"slice_name": "urllc"})
    if name == "anonymous_token_request":
        if mode != "oauth":
            return "n/a", "no token endpoint in this scheme"
        try:
            token, _ = fetch_token(BASE_URL, None, None, "urllc")
        except urllib.error.HTTPError as exc:
            return ("REJECTED", "invalid_client") if exc.code == 401 else ("ERROR", f"HTTP {exc.code}")
        return await attempt(BearerAuth(token), tool="request_bandwidth", args={"mbps": 999})
    if name == "replay_captured_request":
        return await captured_request_attack(legit_auth(mode, identity), modify=False)
    if name == "modify_captured_request":
        return await captured_request_attack(legit_auth(mode, identity), modify=True)
    raise ValueError(name)


def wait_for_port(port: int, timeout_s: float = 20.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"server did not open port {port}")


def main() -> int:
    identity = load_agent_identity()
    keystore = load_server_keystore()
    out_path = Path(os.getenv("OUT", REPO / "results" / "security_results.csv"))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows, control_failed = [], False

    for mode in ("none", "oauth", "sacva"):
        server = subprocess.Popen([sys.executable, "-m", "core.server"], cwd=REPO,
                                  env={**os.environ, "AUTH_MODE": mode, "HOST": "127.0.0.1",
                                       "PORT": str(PORT)})
        try:
            wait_for_port(PORT)
            for name, description in SCENARIOS:
                outcome, detail = asyncio.run(run_scenario(name, mode, identity, keystore))
                if name == "valid_request" and outcome != "ACCEPTED":
                    control_failed = True
                rows.append({"scenario": name, "description": description, "auth_mode": mode,
                             "outcome": outcome, "detail": detail})
        finally:
            server.terminate()
            server.wait(timeout=10)

    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["scenario", "description", "auth_mode", "outcome", "detail"])
        writer.writeheader()
        writer.writerows(rows)

    table = {(r["scenario"], r["auth_mode"]): r for r in rows}
    print(f"\n{'scenario':26s} | {'none':10s} | {'oauth':24s} | sacva")
    print("-" * 92)
    for name, _ in SCENARIOS:
        cells = []
        for mode in ("none", "oauth", "sacva"):
            r = table[(name, mode)]
            cells.append(r["outcome"] if r["outcome"] in ("ACCEPTED", "n/a") or mode == "none"
                         else f"{r['outcome']} ({r['detail']})")
        print(f"{name:26s} | {cells[0]:10s} | {cells[1]:24s} | {cells[2]}")
    print(f"\nResults: {out_path}")
    if control_failed:
        print("ERROR: the valid_request control failed in at least one mode; results are not meaningful.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
