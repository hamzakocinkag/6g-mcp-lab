"""Generate the key material for one agent.

    python keygen.py [--agent-id agent-01] [--slices urllc,embb,mmtc] [--force]

Writes:
  keys/agent/agent_private.pem  agent only (Raspberry Pi in mode B)
  keys/agent/agent.json         agent id + OAuth client credentials
  keys/server/agents.json       server only: public key, allowed slices,
                                SHA-256 of the client secret, token key
"""
import argparse
import hashlib
import json
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--agent-id", default="agent-01")
    parser.add_argument("--slices", default="urllc,embb,mmtc")
    parser.add_argument("--out", default=str(REPO_ROOT / "keys"))
    parser.add_argument("--force", action="store_true", help="overwrite existing keys")
    args = parser.parse_args()

    out = Path(args.out)
    agent_dir, server_dir = out / "agent", out / "server"
    if (server_dir / "agents.json").exists() and not args.force:
        raise SystemExit(f"{server_dir / 'agents.json'} already exists; use --force to overwrite")
    agent_dir.mkdir(parents=True, exist_ok=True)
    server_dir.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    (agent_dir / "agent_private.pem").write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    client_secret = secrets.token_urlsafe(32)
    (agent_dir / "agent.json").write_text(json.dumps({
        "agent_id": args.agent_id,
        "private_key_file": "agent_private.pem",
        "oauth_client_id": args.agent_id,
        "oauth_client_secret": client_secret,
    }, indent=2), encoding="utf-8")

    (server_dir / "agents.json").write_text(json.dumps({
        "oauth_signing_key": secrets.token_hex(32),
        "agents": {
            args.agent_id: {
                "public_key_pem": public_pem,
                "slices": [s.strip() for s in args.slices.split(",") if s.strip()],
                "oauth_client_secret_sha256": hashlib.sha256(client_secret.encode()).hexdigest(),
            }
        },
    }, indent=2), encoding="utf-8")

    print(f"Keys written for {args.agent_id}:")
    print(f"  {agent_dir}   -> agent side only (copy to the Raspberry Pi in mode B)")
    print(f"  {server_dir}  -> server side only")


if __name__ == "__main__":
    main()
