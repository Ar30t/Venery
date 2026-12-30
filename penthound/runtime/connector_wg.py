"""Cross-account connector: mint the WireGuard env a sandbox needs to relay egress.

When a scan names a connector, the k8s runtime calls ``build_connector_wg()``: it
resolves the connector's allowlisted CIDRs + the hub endpoint/pubkey, generates a
per-scan WireGuard keypair (Curve25519 via ``cryptography`` — no ``wg`` binary needed),
and returns the ``PENTHOUND_WG_*`` env the sandbox entrypoint consumes, plus the pubkey +
overlay IP to program as a peer on the hub.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from penthound.config import Config


def generate_wg_keypair() -> tuple[str, str]:
    """Return ``(private_b64, public_b64)`` — valid WireGuard (Curve25519) keys."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(priv_raw).decode(), base64.b64encode(pub_raw).decode()


def overlay_ip(seed: str) -> str:
    """Deterministic per-sandbox overlay IP in 10.99.16.0/20 (avoids .0/.1 and the hub)."""
    h = hashlib.sha256(seed.encode("utf-8")).digest()
    return f"10.99.{16 + (h[0] % 16)}.{1 + (h[1] % 254)}"


@dataclass
class ConnectorWG:
    env: dict[str, str]  # PENTHOUND_WG_* injected into the sandbox pod
    public_key: str  # program this as a hub peer (allowed-ips = overlay_ip/32)
    overlay_ip: str


def build_connector_wg(connector_id: str, seed: str) -> ConnectorWG | None:
    """Resolve connector + hub and mint the sandbox's WireGuard env.

    Returns ``None`` (caller logs + runs without the relay) if the connector is unknown
    or the hub isn't configured — a missing relay must not silently break a scan.
    """
    # Lazy import: importing penthound.web pulls the app graph (which imports runtime) →
    # a top-level import here would cycle. Deferring it breaks the cycle.
    from penthound.web.auth.connectors import connector_registry  # noqa: PLC0415

    connector = connector_registry.get(connector_id)
    if connector is None or not connector.scope_cidrs:
        return None
    hub_endpoint = Config.get("penthound_connector_hub_endpoint")
    hub_pubkey = Config.get("penthound_connector_hub_pubkey")
    if not hub_endpoint or not hub_pubkey:
        return None

    priv_b64, pub_b64 = generate_wg_keypair()
    ip = overlay_ip(seed)
    env = {
        "PENTHOUND_WG_ADDRESS": f"{ip}/32",
        "PENTHOUND_WG_PRIVATE_KEY": priv_b64,
        "PENTHOUND_WG_HUB_PUBKEY": str(hub_pubkey),
        "PENTHOUND_WG_HUB_ENDPOINT": str(hub_endpoint),
        "PENTHOUND_WG_TARGET_CIDRS": ",".join(connector.scope_cidrs),
    }
    return ConnectorWG(env=env, public_key=pub_b64, overlay_ip=ip)
