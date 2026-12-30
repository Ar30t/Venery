"""Lymer — AI threat-modeling module of the Venery Security suite.

P0: text-in -> STRIDE enumeration -> risk-ranked threat register.
See docs/lymer-plan.md for the full plan.
"""

from lymer.engine import ThreatModelError, model_threats
from lymer.schemas import (
    Component,
    DataFlow,
    Threat,
    ThreatModelResult,
    TrustBoundary,
)
from lymer.sources import (
    SourceError,
    extract_pdf_text,
    fetch_confluence_page,
    fetch_github_code_context,
    fetch_github_file,
)


__all__ = [
    "Component",
    "DataFlow",
    "SourceError",
    "Threat",
    "ThreatModelError",
    "ThreatModelResult",
    "TrustBoundary",
    "extract_pdf_text",
    "fetch_confluence_page",
    "fetch_github_code_context",
    "fetch_github_file",
    "model_threats",
]
