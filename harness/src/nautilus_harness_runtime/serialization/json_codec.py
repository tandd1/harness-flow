import json
import logging
from datetime import datetime, date
from typing import Any

log = logging.getLogger("harness.serialization.json_codec")

class DateTimeEncoder(json.JSONEncoder):
    def default(self, obj: Any) -> Any:
        if isinstance(obj, (datetime, date)):
            return obj.isoformat()
        return super().default(obj)

def redact_sensitive_keys(data: Any) -> Any:
    sensitive_terms = ["token", "password", "secret", "key", "dsn", "url"]
    if isinstance(data, dict):
        redacted = {}
        for k, v in data.items():
            if any(term in k.lower() for term in sensitive_terms):
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = redact_sensitive_keys(v)
        return redacted
    elif isinstance(data, list):
        return [redact_sensitive_keys(item) for item in data]
    return data

def json_encode(data: Any, pretty: bool = False) -> str:
    indent = 2 if pretty else None
    try:
        return json.dumps(data, cls=DateTimeEncoder, indent=indent)
    except Exception as e:
        redacted_data = redact_sensitive_keys(data)
        log.error("Failed to serialize data: %s. Redacted data context: %s", e, redacted_data)
        raise e

def json_decode(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception as e:
        log.error("Failed to parse JSON text: %s", e)
        raise e
