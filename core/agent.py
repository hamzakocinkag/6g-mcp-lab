"""One MCP agent session, run as its own process by the benchmarks.

The session lists the tools and then makes CALLS tool calls. It prints a
single line "RESULT {json}" with:
  ok             false if the session failed (error says why)
  wall_ms        total time of the session
  cpu_ms         process CPU time over the same span
  auth_ms        oauth: time spent on token requests (first one and refreshes)
                 sacva: time spent signing requests
  auth_requests  oauth: number of token requests; sacva: signed requests
  auth_rejected  requests the server answered with 401 (oauth retries once
                 with a new token; the reasons are appended to error)
  session_ms     the MCP session (connect, list_tools, tool calls, close)

Environment: BASE_URL, AUTH_MODE (none|oauth|sacva), SLICE, CALLS,
OAUTH_TOKEN / OAUTH_TOKEN_EXP (optional token fetched earlier; without it
the agent requests one inside the timed session).
"""
import asyncio
import json
import os
import time

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from core.auth import OAuthClientCredentialsAuth, SacvaAuth
from core.keys import load_agent_identity

CALL_TIMEOUT_S = float(os.getenv("CALL_TIMEOUT_S", "120"))


def _root_cause(exc: BaseException) -> BaseException:
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return exc


async def run_session(base_url: str, mode: str, slice_name: str, calls: int,
                      cached_token: str | None = None, cached_exp: float = 0.0) -> dict:
    identity = load_agent_identity() if mode != "none" else None
    auth = None
    if mode == "oauth":
        auth = OAuthClientCredentialsAuth(base_url, identity["client_id"], identity["client_secret"],
                                          slice_name, token=cached_token, expires_at=cached_exp)
    elif mode == "sacva":
        auth = SacvaAuth(identity["agent_id"], identity["private_key"], slice_name)

    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    result = {"ok": True, "error": ""}
    try:
        transport = StreamableHttpTransport(url=f"{base_url}/mcp", auth=auth)
        async with Client(transport, timeout=CALL_TIMEOUT_S) as client:
            await client.list_tools()
            for i in range(calls):
                if i % 2 == 0:
                    await client.call_tool("get_slice_status", {"slice_name": slice_name})
                else:
                    await client.call_tool("request_bandwidth", {"mbps": 500})
    except BaseException as exc:  # noqa: BLE001 - report every failure as data
        cause = _root_cause(exc)
        result = {"ok": False, "error": f"{type(cause).__name__}: {cause}"}
    elapsed_ms = (time.perf_counter() - wall_start) * 1000
    rejections = auth.rejections if auth is not None else []
    if rejections:
        result["error"] = f"{result['error']} [401: {', '.join(rejections)}]".strip()
    result["error"] = result["error"][:200]

    if mode == "oauth":
        auth_ms, auth_requests = auth.token_ms, auth.token_requests
    elif mode == "sacva":
        auth_ms, auth_requests = auth.sign_ms, auth.requests
    else:
        auth_ms, auth_requests = 0.0, 0
    return {
        **result,
        "wall_ms": round(elapsed_ms, 3),
        "cpu_ms": round((time.process_time() - cpu_start) * 1000, 3),
        "auth_ms": round(auth_ms, 3),
        "auth_requests": auth_requests,
        "auth_rejected": len(rejections),
        "session_ms": round(elapsed_ms, 3),
    }


def main() -> None:
    result = asyncio.run(run_session(
        base_url=os.getenv("BASE_URL", "http://127.0.0.1:8000"),
        mode=os.getenv("AUTH_MODE", "none"),
        slice_name=os.getenv("SLICE", "urllc"),
        calls=int(os.getenv("CALLS", "2")),
        cached_token=os.getenv("OAUTH_TOKEN") or None,
        cached_exp=float(os.getenv("OAUTH_TOKEN_EXP", "0") or 0),
    ))
    print("RESULT " + json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
