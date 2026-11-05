"""
nautilus_harness_runtime.artifact

Artifact Registry resolution enforcing Two-Tier resolution semantics:
distinguishing ARTIFACT_NOT_FOUND from ARTIFACT_CONTEXT_MISMATCH.
"""

from .artifact_resolver import ArtifactResolver, ArtifactRecord

__all__ = ["ArtifactResolver", "ArtifactRecord"]
