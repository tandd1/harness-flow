"""
nautilus_harness_runtime.lease

Atomic mutation lease manager enforcing Invariant I3 and Rule 4 (Atomic DB Lease).
"""

from .lease_manager import LeaseManager

__all__ = ["LeaseManager"]
