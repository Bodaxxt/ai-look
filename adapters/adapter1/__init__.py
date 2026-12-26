"""Adapter 1: deterministic offline SAST/SCA (Abdallah) + bridge to Adapter 2."""
from .bridge import findings_to_source_hints, ingest_into_orchestrator, run_code_analysis
from .deps import DependencyAdapter, LocalAdvisoryProvider
from .sast import SASTAdapter

__all__ = [
    "SASTAdapter", "DependencyAdapter", "LocalAdvisoryProvider",
    "run_code_analysis", "findings_to_source_hints", "ingest_into_orchestrator",
]
