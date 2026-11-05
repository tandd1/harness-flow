import logging
from contextlib import contextmanager

log = logging.getLogger("harness.database.transaction")

@contextmanager
def transaction_scope(conn):
    """
    Context manager for atomic database transaction blocks.
    Enforces application-level management of commit and rollback.
    """
    original_autocommit = conn.autocommit
    if original_autocommit:
        conn.autocommit = False
        
    try:
        yield
        conn.commit()
        log.debug("Database transaction committed successfully.")
    except Exception as e:
        log.warning("Database transaction failed, rolling back. Error: %s", e)
        try:
            conn.rollback()
        except Exception as re:
            log.error("Failed to rollback transaction: %s", re)
        raise e
    finally:
        if original_autocommit:
            conn.autocommit = True
