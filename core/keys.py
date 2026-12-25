"""Loading the key material written by keygen.py.

keys/server/agents.json  -> server side only: agent public keys, allowed
                            slices, hashed OAuth client secrets, token key
keys/agent/              -> agent side only: Ed25519 private key and the
                            OAuth client credentials

In the two-device setup only keys/agent/ is copied to the Raspberry Pi and
only keys/server/ needs to stay on the host.
"""
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization

REPO_ROOT = Path(__file__).resolve().parents[1]


def keys_dir() -> Path:
    return Path(os.getenv("KEYS_DIR", REPO_ROOT / "keys"))


def _read_json(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"{path} not found; run keygen.py first (see README)")
    return json.loads(path.read_text(encoding="utf-8"))


def load_server_keystore() -> dict:
    data = _read_json(keys_dir() / "server" / "agents.json")
    agents = {
        agent_id: {
            "public_key": serialization.load_pem_public_key(a["public_key_pem"].encode()),
            "slices": set(a["slices"]),
            "client_secret_sha256": a["oauth_client_secret_sha256"],
        }
        for agent_id, a in data["agents"].items()
    }
    return {"agents": agents, "oauth_signing_key": bytes.fromhex(data["oauth_signing_key"])}


def load_agent_identity() -> dict:
    folder = keys_dir() / "agent"
    meta = _read_json(folder / "agent.json")
    private_key = serialization.load_pem_private_key(
        (folder / meta["private_key_file"]).read_bytes(), password=None
    )
    return {
        "agent_id": meta["agent_id"],
        "private_key": private_key,
        "client_id": meta["oauth_client_id"],
        "client_secret": meta["oauth_client_secret"],
    }
