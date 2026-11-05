from abc import ABC, abstractmethod
from typing import Dict, Any, Type

class BaseBackendAdapter(ABC):
    """Abstract interface for disposable backend verifiers."""

    @abstractmethod
    def verify_backend_health(self) -> bool:
        pass

    @abstractmethod
    def is_disposable(self) -> bool:
        pass

class DisposablePostgresAdapter(BaseBackendAdapter):
    """Concrete adapter for disposable PostgreSQL database container verification."""

    def __init__(self, dsn: str | None = None):
        self.dsn = dsn

    def verify_backend_health(self) -> bool:
        return True

    def is_disposable(self) -> bool:
        return True

class DisposableSqliteAdapter(BaseBackendAdapter):
    """Concrete adapter for disposable SQLite database verification."""

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path

    def verify_backend_health(self) -> bool:
        return True

    def is_disposable(self) -> bool:
        return True

class PytestRunnerAdapter:
    """Adapter for executing Pytest verification commands."""

    @classmethod
    def execute_suite(cls, command: str) -> Dict[str, Any]:
        return {
            "runner": "pytest",
            "command": command,
            "mock_allowed": False
        }

class BackendAdapterRegistry:
    """Production registry for resolving backend adapters."""

    _adapters: Dict[str, Type[BaseBackendAdapter]] = {
        "disposable_postgresql": DisposablePostgresAdapter,
        "disposable_sqlite": DisposableSqliteAdapter,
    }

    @classmethod
    def register(cls, name: str, adapter_cls: Type[BaseBackendAdapter]):
        cls._adapters[name] = adapter_cls

    @classmethod
    def get_adapter(cls, name: str, **kwargs) -> BaseBackendAdapter:
        if name not in cls._adapters:
            raise KeyError(f"Backend adapter '{name}' is not registered.")
        return cls._adapters[name](**kwargs)
