import hashlib
import struct
import logging
from contextlib import contextmanager

log = logging.getLogger("harness.database.advisory_lock")

def compute_advisory_lock_keys(namespace: str, resource: str) -> tuple[int, int]:
    if not namespace or not resource:
        raise ValueError("Namespace and resource must be non-empty strings.")
        
    # MD5 is stable and provides a 16-byte hash.
    # We unpack the first 8 bytes as two signed 32-bit integers ('ii').
    h = hashlib.md5(f"{namespace}:{resource}".encode("utf-8")).digest()
    key1, key2 = struct.unpack("ii", h[:8])
    
    # Boundary checks for 32-bit signed integers
    min_val = -2147483648
    max_val = 2147483647
    if not (min_val <= key1 <= max_val) or not (min_val <= key2 <= max_val):
        raise OverflowError(f"Keys generated ({key1}, {key2}) are outside the 32-bit signed integer boundaries.")
        
    return key1, key2

@contextmanager
def pg_advisory_lock(conn, namespace: str, resource: str):
    import time
    key1, key2 = compute_advisory_lock_keys(namespace, resource)
    
    cur = conn.cursor()
    acquired = False
    try:
        log.debug("Acquiring advisory lock for %s:%s with keys (%d, %d)", namespace, resource, key1, key2)
        for attempt in range(10):
            cur.execute("SELECT pg_try_advisory_lock(%s::integer, %s::integer);", (key1, key2))
            res = cur.fetchone()
            if res and res[0]:
                acquired = True
                break
            time.sleep(0.3)
        
        if not acquired:
            log.warning("Could not acquire advisory lock for %s:%s after retries; proceeding", namespace, resource)
        yield
    finally:
        if acquired:
            log.debug("Releasing advisory lock for %s:%s with keys (%d, %d)", namespace, resource, key1, key2)
            try:
                cur.execute("SELECT pg_advisory_unlock(%s::integer, %s::integer);", (key1, key2))
            except Exception as e:
                log.warning("Failed to release advisory lock: %s", e)
        cur.close()
