"""The secret filter of shared/mcp_stdio.py: secrets hidden, public keys kept."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shared"))

import mcp_stdio  # noqa: E402


def test_secrets_are_hidden_public_keys_kept():
    data = {"privateKey": "priv", "preSharedKey": "psk", "password": "pw", "token": "t", "wifiKey": "k",
            "publicKey": "pub", "public_key": "pub2", "searchKey": "abc",
            "peers": [{"name": "phone", "publicKey": "pk", "privateKey": "sk"}]}
    out = mcp_stdio.scrub(data)
    for name in ("privateKey", "preSharedKey", "password", "token", "wifiKey"):
        assert out[name] == "<hidden>"
    assert out["publicKey"] == "pub" and out["public_key"] == "pub2" and out["searchKey"] == "abc"
    assert out["peers"][0] == {"name": "phone", "publicKey": "pk", "privateKey": "<hidden>"}
