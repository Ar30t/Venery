"""DefectDojo integration feature flags."""

from penthound.config import Config
from penthound.telemetry.flags import _is_enabled


def is_defectdojo_enabled() -> bool:
    explicit = Config.get("penthound_defectdojo_enabled")
    if explicit is not None:
        return _is_enabled(explicit, default="0")
    return False


def is_defectdojo_configured() -> bool:
    if not is_defectdojo_enabled():
        return False
    url = (Config.get("penthound_defectdojo_url") or "").strip()
    api_key = (Config.get("penthound_defectdojo_api_key") or "").strip()
    product = (Config.get("penthound_defectdojo_product_id") or "").strip()
    engagement = (Config.get("penthound_defectdojo_engagement_id") or "").strip()
    return bool(url and api_key and product and engagement)


def should_redact_poc() -> bool:
    return _is_enabled(Config.get("penthound_defectdojo_redact_poc"), default="0")


def defectdojo_push_mode() -> str:
    """How findings are exported: realtime, batch, or both (default)."""
    raw = (Config.get("penthound_defectdojo_push_mode") or "both").strip().lower()
    if raw in ("realtime", "batch", "both"):
        return raw
    return "both"


def should_push_realtime() -> bool:
    return defectdojo_push_mode() in ("realtime", "both")


def should_push_batch() -> bool:
    return defectdojo_push_mode() in ("batch", "both")
