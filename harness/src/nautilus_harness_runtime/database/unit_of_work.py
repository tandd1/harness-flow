from nautilus_harness_runtime.errors import TransactionRolledBackError, DatabaseUnavailableError

class UnitOfWork:
    """
    P3C Unit of Work & Transaction Boundary Manager.
    Controls PostgreSQL transactions to ensure single transaction ownership,
    no autocommit on domain mutations, explicit rollbacks, and clean connection handling.
    """
    def __init__(self, repo):
        self.repo = repo
        self.conn = None
        self.in_transaction = False

    def __enter__(self):
        self.conn = self.repo._get_pg_conn()
        if not self.conn:
            raise DatabaseUnavailableError("DATABASE_UNAVAILABLE: Unable to acquire PostgreSQL connection for UnitOfWork.", "DATABASE_UNAVAILABLE")
        self.conn.autocommit = False
        self.in_transaction = True
        return self.conn

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self.conn:
            return False
            
        try:
            if exc_type is not None:
                self.conn.rollback()
            else:
                self.conn.commit()
        except Exception as err:
            raise TransactionRolledBackError(f"TRANSACTION_ROLLED_BACK: Transaction failed: {err}", "TRANSACTION_ROLLED_BACK") from err
        finally:
            self.in_transaction = False
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None
        return False
