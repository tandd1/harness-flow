"""
Nautilus Harness Runtime (NHR) Event-Driven Architecture (EDA-P1) Package.
Contains outbox ledger, publisher daemon, projection consumer, shadow replay engine, and parity checker.
"""

from nautilus_harness_runtime.eda.outbox_ledger import OutboxLedgerService, OutboxEnvelope
from nautilus_harness_runtime.eda.outbox_publisher import OutboxPublisherDaemon
from nautilus_harness_runtime.eda.projection_consumer import ProjectionConsumerEngine
from nautilus_harness_runtime.eda.shadow_replay import ShadowReplayEngine
from nautilus_harness_runtime.eda.parity_assurance import ParityAssuranceEngine

__all__ = [
    "OutboxLedgerService",
    "OutboxEnvelope",
    "OutboxPublisherDaemon",
    "ProjectionConsumerEngine",
    "ShadowReplayEngine",
    "ParityAssuranceEngine",
]
