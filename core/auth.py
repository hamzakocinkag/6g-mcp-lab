"""The three authentication schemes compared in the testbed.

none   No authentication.

oauth  OAuth 2.1 client-credentials grant. The agent authenticates to
       POST /token with client_secret_basic and receives a bearer access
       token (HMAC-SHA256 signed, JWT-like) carrying subject, slice scope,
       audience and expiry. Whoever holds the token can use it until it
       expires: this is the standard bearer-token property, not a bug.

sacva  Every HTTP request is signed with the agent's Ed25519 key. The
       signature covers agent id, timestamp, a one-time nonce, the slice,
       HTTP method, path and the SHA-256 hash of the request body (the
       body carries the MCP tool name and its arguments). The server checks
       the timestamp window and keeps a replay cache of nonces.

Both oauth and sacva also reject a tool call whose slice_name argument does
not match the slice the credential was issued for.

The slice-adaptive credential lifetime planned for SA-CVA is NOT
implemented here; the window is a fixed SACVA_WINDOW_S.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request

import httpx2

AUDIENCE = "6g-mcp-testbed"
SACVA_WINDOW_S = int(os.getenv("SACVA_WINDOW_S", "30"))
SACVA_MAX_SKEW_S = int(os.getenv("SACVA_MAX_SKEW_S", "2"))
OAUTH_TTL_S = int(os.getenv("OAUTH_TTL_S", "60"))
OAUTH_REFRESH_MARGIN_S = float(os.getenv("OAUTH_REFRESH_MARGIN_S", "5"))


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def sacva_canonical(agent_id: str, ts: str, nonce: str, slice_name: str,
                    method: str, path: str, body: bytes) -> bytes:
    """The exact bytes an SA-CVA signature covers (client and server)."""
    return "\n".join([
        "SACVA-v1", agent_id, ts, nonce, slice_name,
        method.upper(), path, hashlib.sha256(body).hexdigest(),
    ]).encode()


def requested_slices(body: bytes) -> set[str]:
    """slice_name arguments of every tools/call in a JSON-RPC body."""
    if not body:
        return set()
    try:
        message = json.loads(body)
    except ValueError:
        return set()
    found = set()
    for m in message if isinstance(message, list) else [message]:
        if isinstance(m, dict) and m.get("method") == "tools/call":
            args = (m.get("params") or {}).get("arguments") or {}
            if isinstance(args, dict) and "slice_name" in args:
                found.add(str(args["slice_name"]))
    return found


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mint_token(key: bytes, subject: str, scope: str, ttl_s: int | None = None) -> str:
    now = int(time.time())
    claims = {
        "sub": subject, "scope": scope, "aud": AUDIENCE, "iat": now,
        "exp": now + (OAUTH_TTL_S if ttl_s is None else ttl_s),
        "jti": secrets.token_hex(8),
    }
    payload = _b64e(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_token(key: bytes, token: str) -> tuple[bool, str, dict | None]:
    payload, _, sig = token.partition(".")
    expected = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
    if not sig or not hmac.compare_digest(sig, expected):
        return False, "invalid_token", None
    try:
        claims = json.loads(_b64d(payload))
    except ValueError:
        return False, "invalid_token", None
    if claims.get("aud") != AUDIENCE:
        return False, "invalid_audience", None
    if time.time() >= claims.get("exp", 0):
        return False, "expired_token", None
    return True, "ok", claims


# --------------------------------------------------------------------------
# Server side
# --------------------------------------------------------------------------

class NonceCache:
    """Remembers SA-CVA nonces until their timestamp can no longer be valid."""

    def __init__(self, ttl_s: float):
        self.ttl_s = ttl_s
        self._seen: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self._last_prune = time.monotonic()

    def add_if_new(self, key: tuple[str, str]) -> bool:
        now = time.monotonic()
        with self._lock:
            if now - self._last_prune > 5:
                self._seen = {k: exp for k, exp in self._seen.items() if exp > now}
                self._last_prune = now
            if self._seen.get(key, 0) > now:
                return False
            self._seen[key] = now + self.ttl_s
            return True


def new_nonce_cache() -> NonceCache:
    return NonceCache(SACVA_WINDOW_S + SACVA_MAX_SKEW_S + 1)


async def _buffer_body(receive):
    chunks, more = [], True
    while more:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunks.append(message.get("body", b""))
        more = message.get("more_body", False)
    body = b"".join(chunks)
    replayed = False

    async def replay():
        nonlocal replayed
        if not replayed:
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return body, replay


async def _send_json(send, status: int, payload: dict, extra_headers: tuple = ()) -> None:
    raw = json.dumps(payload).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(raw)).encode()), *extra_headers]})
    await send({"type": "http.response.body", "body": raw})


class AuthMiddleware:
    """Pure ASGI middleware, so the body can be hashed without breaking SSE."""

    def __init__(self, app, mode: str, keystore: dict | None = None,
                 nonce_cache: NonceCache | None = None):
        self.app = app
        self.mode = mode
        self.keystore = keystore
        self.nonces = nonce_cache or new_nonce_cache()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or self.mode == "none" or scope["path"] == "/token":
            return await self.app(scope, receive, send)
        body, receive = await _buffer_body(receive)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if self.mode == "oauth":
            ok, reason = self._check_oauth(headers, body)
        else:
            ok, reason = self._check_sacva(scope["method"], scope["path"], headers, body)
        if not ok:
            self._log_rejection(scope, headers, reason)
            scheme = "Bearer" if self.mode == "oauth" else "SACVA"
            challenge = f'{scheme} error="{reason}"'.encode()
            return await _send_json(send, 401, {"error": reason},
                                    ((b"www-authenticate", challenge),))
        return await self.app(scope, receive, send)

    def _log_rejection(self, scope, headers: dict, reason: str) -> None:
        """Every 401 goes to stderr, so failed benchmark sessions can be explained."""
        detail = ""
        if self.mode == "sacva" and headers.get("x-sacva-ts", "").lstrip("-").isdigit():
            detail = f" signature_age={time.time() - int(headers['x-sacva-ts']):.1f}s"
        print(f"auth[{self.mode}] 401 {scope['method']} {scope['path']} {reason}{detail}",
              file=sys.stderr, flush=True)

    def _check_oauth(self, headers: dict, body: bytes) -> tuple[bool, str]:
        auth = headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return False, "missing_token"
        ok, reason, claims = verify_token(self.keystore["oauth_signing_key"], auth[7:])
        if not ok:
            return False, reason
        if claims.get("sub") not in self.keystore["agents"]:
            return False, "unknown_client"
        if requested_slices(body) - {claims.get("scope")}:
            return False, "slice_mismatch"
        return True, "ok"

    def _check_sacva(self, method: str, path: str, headers: dict, body: bytes) -> tuple[bool, str]:
        agent_id = headers.get("x-sacva-agent", "")
        ts = headers.get("x-sacva-ts", "")
        nonce = headers.get("x-sacva-nonce", "")
        slice_name = headers.get("x-6g-slice", "")
        sig = headers.get("x-sacva-sig", "")
        if not (agent_id and ts and len(nonce) >= 16 and slice_name and sig):
            return False, "missing_sacva_headers"
        agent = self.keystore["agents"].get(agent_id)
        if agent is None:
            return False, "unknown_agent"
        try:
            ts_value = int(ts)
        except ValueError:
            return False, "invalid_timestamp"
        now = time.time()
        if now - ts_value > SACVA_WINDOW_S:
            return False, "stale_timestamp"
        if ts_value - now > SACVA_MAX_SKEW_S:
            return False, "future_timestamp"
        if slice_name not in agent["slices"]:
            return False, "slice_not_allowed"
        try:
            agent["public_key"].verify(
                bytes.fromhex(sig),
                sacva_canonical(agent_id, ts, nonce, slice_name, method, path, body),
            )
        except Exception:
            return False, "invalid_signature"
        # Only after the signature is valid, so forged requests cannot fill the cache.
        if not self.nonces.add_if_new((agent_id, nonce)):
            return False, "replayed_nonce"
        if requested_slices(body) - {slice_name}:
            return False, "slice_mismatch"
        return True, "ok"


# --------------------------------------------------------------------------
# Client side
# --------------------------------------------------------------------------

def rejection_reason(response: httpx2.Response) -> str:
    """The error code of a 401 (from WWW-Authenticate), read without the body."""
    match = re.search(r'error="([^"]+)"', response.headers.get("www-authenticate", ""))
    return match.group(1) if match else "unauthorized"


class SacvaAuth(httpx2.Auth):
    """Signs every HTTP request of an MCP session (including GET/DELETE)."""

    requires_request_body = True

    def __init__(self, agent_id: str, private_key, slice_name: str, ts_offset_s: int = 0):
        self.agent_id = agent_id
        self.private_key = private_key
        self.slice_name = slice_name
        self.ts_offset_s = ts_offset_s
        self.sign_ms = 0.0
        self.requests = 0
        self.rejections: list[str] = []

    def auth_flow(self, request):
        start = time.perf_counter()
        ts = str(int(time.time()) + self.ts_offset_s)
        nonce = secrets.token_hex(16)
        message = sacva_canonical(self.agent_id, ts, nonce, self.slice_name,
                                  request.method, request.url.path, request.content)
        request.headers["X-SACVA-Agent"] = self.agent_id
        request.headers["X-SACVA-TS"] = ts
        request.headers["X-SACVA-Nonce"] = nonce
        request.headers["X-6G-Slice"] = self.slice_name
        request.headers["X-SACVA-Sig"] = self.private_key.sign(message).hex()
        self.sign_ms += (time.perf_counter() - start) * 1000
        self.requests += 1
        response = yield request
        if response.status_code == 401:
            self.rejections.append(rejection_reason(response))


class BearerAuth(httpx2.Auth):
    """A fixed bearer token (used by the security tests)."""

    def __init__(self, token: str):
        self.token = token

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


class OAuthClientCredentialsAuth(httpx2.Auth):
    """What a real OAuth client does: get a token, refresh it when it is about
    to expire or gets rejected, over the same connection as the MCP traffic.

    token_ms / token_requests record the time and number of token requests,
    so the cost of short token lifetimes shows up in the measurements.
    """

    def __init__(self, base_url: str, client_id: str, client_secret: str, scope: str,
                 token: str | None = None, expires_at: float = 0.0,
                 refresh_margin_s: float = OAUTH_REFRESH_MARGIN_S):
        self.token_url = f"{base_url}/token"
        self.basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        self.scope = scope
        self.token, self.expires_at = token, expires_at
        self.margin = refresh_margin_s
        self.token_ms, self.token_requests = 0.0, 0
        self.rejections: list[str] = []

    def _token_request(self) -> httpx2.Request:
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": self.scope}).encode()
        return httpx2.Request("POST", self.token_url, content=body, headers={
            "Authorization": f"Basic {self.basic}",
            "Content-Type": "application/x-www-form-urlencoded"})

    def _store(self, response: httpx2.Response, started: float) -> None:
        response.raise_for_status()
        payload = response.json()
        self.token = payload["access_token"]
        self.expires_at = time.time() + payload["expires_in"]
        self.token_ms += (time.perf_counter() - started) * 1000
        self.token_requests += 1

    def _stale(self) -> bool:
        return self.token is None or self.expires_at - time.time() < self.margin

    async def async_auth_flow(self, request):
        await request.aread()
        if self._stale():
            started = time.perf_counter()
            response = yield self._token_request()
            await response.aread()
            self._store(response, started)
        request.headers["Authorization"] = f"Bearer {self.token}"
        response = yield request
        if response.status_code == 401:
            self.rejections.append(rejection_reason(response))
            await response.aread()
            started = time.perf_counter()
            token_response = yield self._token_request()
            await token_response.aread()
            self._store(token_response, started)
            request.headers["Authorization"] = f"Bearer {self.token}"
            response = yield request
            if response.status_code == 401:
                self.rejections.append(rejection_reason(response))

    def sync_auth_flow(self, request):
        request.read()
        if self._stale():
            started = time.perf_counter()
            response = yield self._token_request()
            response.read()
            self._store(response, started)
        request.headers["Authorization"] = f"Bearer {self.token}"
        response = yield request
        if response.status_code == 401:
            self.rejections.append(rejection_reason(response))
            response.read()
            started = time.perf_counter()
            token_response = yield self._token_request()
            token_response.read()
            self._store(token_response, started)
            request.headers["Authorization"] = f"Bearer {self.token}"
            response = yield request
            if response.status_code == 401:
                self.rejections.append(rejection_reason(response))


def fetch_token(base_url: str, client_id: str | None, client_secret: str | None,
                scope: str, timeout_s: float = 60) -> tuple[str, float]:
    """client_credentials grant. Returns (access_token, expires_at_epoch)."""
    data = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": scope}).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if client_id is not None:
        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        headers["Authorization"] = f"Basic {basic}"
    req = urllib.request.Request(f"{base_url}/token", data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        payload = json.loads(resp.read().decode())
    return payload["access_token"], time.time() + payload["expires_in"]
