"""
platform/nautilus_harness_runtime/adapters/command_adapter.py
"""
from pathlib import Path
from typing import Optional, Any
from nautilus_harness_runtime.engine.governed_execution_engine import GovernedExecutionEngine

class CommandAdapter:
    def __init__(self, root_dir: Path, engine: Optional[GovernedExecutionEngine] = None, context: Optional[Any] = None):
        self.root_dir = root_dir
        self.engine = engine or GovernedExecutionEngine(root_dir=self.root_dir)
        self.context = context

    def execute(self, argv: list[str], cwd: Path = None, timeout: int = 300, context: Optional[Any] = None) -> tuple[int, str, str]:
        work_dir = cwd if cwd else self.root_dir
        ctx = context or self.context
        res = self.engine.run(context=ctx, argv=argv, cwd=work_dir, timeout_secs=timeout)
        return res.exit_code, res.stdout, res.stderr
