"""AI Look Local Web Platform API package.

Provides a loopback-bound, security-hardened FastAPI layer over the existing
Core Engine and Adapter 2 services without duplicating security authority.
"""
from __future__ import annotations

__all__ = ["create_app"]


def create_app(*args, **kwargs):
    from .app import create_app as _create_app

    return _create_app(*args, **kwargs)
