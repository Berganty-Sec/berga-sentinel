"""Collectors emit observations only; no Core rules, findings or risk imports."""
from .windows import WindowsCollector

__all__ = ['WindowsCollector']
