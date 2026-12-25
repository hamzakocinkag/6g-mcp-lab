"""Mock 6G MCP server with a selectable auth scheme.

Run directly:  AUTH_MODE=sacva PORT=8000 python -m core.server
"""
import base64
import hashlib
import hmac
import os
import urllib.parse

import uvicorn
from fastmcp import FastMCP
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from core.auth import OAUTH_TTL_S, AuthMiddleware, NonceCache, mint_token
from core.keys import load_server_keystore

SLICE_LATENCY_TARGET_MS = {"urllc": 1.0, "embb": 10.0, "mmtc": 50.0}
# uvicorn closes idle keep-alive connections after 5 s by default. On slow
# profiles that races the next request and shows up as client ReadErrors.
KEEP_ALIVE_S = int(os.getenv("KEEP_ALIVE_S", "75"))


def _token_error(status: int, error: str) -> JSONResponse:
    headers = {"WWW-Authenticate": 'Basic realm="token"'} if status == 401 else None
    return JSONResponse({"error": error}, status_code=status, headers=headers)


def build_app(mode: str, keystore: dict | None = None, nonce_cache: NonceCache | None = None):
    if mode not in ("none", "oauth", "sacva"):
        raise ValueError(f"unknown AUTH_MODE {mode!r}")
    if mode != "none" and keystore is None:
        keystore = load_server_keystore()

    mcp = FastMCP(f"6G-MCP-{mode}")

    @mcp.tool()
    def get_slice_status(slice_name: str = "urllc") -> dict:
        return {"slice": slice_name, "status": "active",
                "latency_target_ms": SLICE_LATENCY_TARGET_MS.get(slice_name, 20.0)}

    @mcp.tool()
    def request_bandwidth(mbps: int) -> dict:
        return {"requested_mbps": mbps, "granted_mbps": min(mbps, 1000), "status": "granted"}

    if mode == "oauth":
        @mcp.custom_route("/token", methods=["POST"])
        async def issue_token(request: Request) -> JSONResponse:
            auth = request.headers.get("authorization", "")
            if not auth.startswith("Basic "):
                return _token_error(401, "invalid_client")
            try:
                client_id, client_secret = base64.b64decode(auth[6:]).decode().split(":", 1)
            except Exception:
                return _token_error(401, "invalid_client")
            agent = keystore["agents"].get(client_id)
            secret_hash = hashlib.sha256(client_secret.encode()).hexdigest()
            if agent is None or not hmac.compare_digest(secret_hash, agent["client_secret_sha256"]):
                return _token_error(401, "invalid_client")
            form = urllib.parse.parse_qs((await request.body()).decode())
            if form.get("grant_type", [""])[0] != "client_credentials":
                return _token_error(400, "unsupported_grant_type")
            scope = form.get("scope", [""])[0]
            if scope not in agent["slices"]:
                return _token_error(400, "invalid_scope")
            token = mint_token(keystore["oauth_signing_key"], client_id, scope)
            return JSONResponse(
                {"access_token": token, "token_type": "Bearer",
                 "expires_in": OAUTH_TTL_S, "scope": scope},
                headers={"Cache-Control": "no-store"},
            )

    middleware = [Middleware(AuthMiddleware, mode=mode, keystore=keystore, nonce_cache=nonce_cache)]
    return mcp.http_app(path="/mcp", middleware=middleware)


def main() -> None:
    mode = os.getenv("AUTH_MODE", "none")
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    print(f"6G-MCP server | AUTH_MODE={mode} | {host}:{port}", flush=True)
    uvicorn.run(build_app(mode), host=host, port=port, log_level="warning",
                timeout_keep_alive=KEEP_ALIVE_S)


if __name__ == "__main__":
    main()
