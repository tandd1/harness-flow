from typing import Dict, Any

class ContaminationDetector:
    """Detects out-of-flow manual state mutations, watermark edits, or checkpoint tampering."""

    @classmethod
    def detect_contamination(
        cls,
        audit_events: list[Dict[str, Any]],
        manual_override_attempts: int = 0
    ) -> bool:
        """
        Returns True if contamination detected (manual DB edits, unauthenticated state overrides,
        or checkpoint tampering).
        """
        if manual_override_attempts > 0:
            return True

        for event in audit_events:
            event_type = event.get("event_type", "")
            if event_type in ("MANUAL_STATE_OVERRIDE", "WATERMARK_EDIT", "CHECKPOINT_TAMPERING"):
                return True

        return False
