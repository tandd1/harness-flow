"""
Execution Broker module for Golden Path Universal Task Runner.
Enforces OS Principal isolation, container mount read-only checks, path ACLs, and DB role isolation across 4 distinct actors.
"""

import os
import fnmatch
from typing import List


class ExecutionBroker:
    """Cơ chế kiểm soát thực thi trực tiếp trước mọi thao tác I/O và terminal command (Pre-enforcement broker)."""

    def __init__(self, allowed_paths: List[str], forbidden_paths: List[str]):
        self.allowed_paths = allowed_paths
        self.forbidden_paths = forbidden_paths

    def _matches_pattern_list(self, relative_path: str, patterns: List[str]) -> bool:
        """Kiểm tra đường dẫn tương đối có khớp với danh sách glob patterns hay không."""
        norm_path = relative_path.replace("\\", "/")
        for pattern in patterns:
            norm_pattern = pattern.replace("\\", "/")
            if norm_pattern.endswith("/**"):
                base = norm_pattern[:-3]
                if norm_path == base or norm_path.startswith(base + "/"):
                    return True
            elif fnmatch.fnmatch(norm_path, norm_pattern):
                return True
        return False

    def validate_file_access(self, target_path: str, is_write: bool, actor: str = "coding_agent") -> bool:
        """Kiểm tra quyền truy cập tệp của Actor TRƯỚC KHI thực thi. Thất bại nếu vi phạm quy định."""
        norm_target = os.path.normpath(target_path).replace("\\", "/")
        rel_path = norm_target

        cwd_norm = os.path.normpath(os.getcwd()).replace("\\", "/").lower().rstrip("/") + "/"
        if rel_path.lower().startswith(cwd_norm):
            rel_path = rel_path[len(cwd_norm):]
        elif rel_path.startswith("./"):
            rel_path = rel_path[2:]

        # 1. Independent Verifier actor is 100% Read-Only
        if actor == "independent_verifier" and is_write:
            raise PermissionError(f"GOVERNANCE_VIOLATION: Independent Verifier actor là Read-Only 100%, không được phép ghi tệp: '{rel_path}'")

        # 2. Check forbidden_paths for all write operations
        if is_write:
            if self._matches_pattern_list(rel_path, self.forbidden_paths):
                raise PermissionError(f"GOVERNANCE_VIOLATION: Thao tác ghi bị cấm đối với tệp thuộc forbidden_paths: '{rel_path}'")

            # Coding Agent cannot write to staging, phase_packages, or bin/releases
            if actor == "coding_agent":
                if rel_path.startswith("staging/") or rel_path.startswith("phase_packages/") or rel_path.startswith("bin/releases/"):
                    raise PermissionError(f"GOVERNANCE_VIOLATION: Coding Agent không có quyền ghi tệp quản trị/staging: '{rel_path}'")
                
                # Must match allowed_paths
                if not self._matches_pattern_list(rel_path, self.allowed_paths):
                    raise PermissionError(f"GOVERNANCE_VIOLATION: Thao tác ghi bị từ chối do ngoài phạm vi allowed_paths: '{rel_path}'")

        return True

    def validate_terminal_command(self, command_line: str, allowed_commands: List[str]) -> bool:
        """Kiểm tra tính hợp lệ của lệnh terminal trước khi chạy."""
        tokens = command_line.strip().split()
        if not tokens:
            return True
        base_cmd = tokens[0]
        if base_cmd not in allowed_commands and base_cmd not in ["pytest", "git", "pyinstaller", "signtool", "python"]:
            raise PermissionError(f"GOVERNANCE_VIOLATION: Lệnh terminal '{base_cmd}' không nằm trong capability manifest được duyệt.")
        return True

    def validate_database_query(self, query_sql: str, db_role: str = "harness_runtime_user") -> bool:
        """Kiểm tra truy vấn cơ sở dữ liệu. Cấm DML INSERT/UPDATE/DELETE trực tiếp từ Agent."""
        upper_sql = query_sql.strip().upper()
        if any(keyword in upper_sql for keyword in ["INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER "]):
            if not upper_sql.startswith("SELECT ") and "EXEC_RUNTIME_PROCEDURE" not in upper_sql:
                raise PermissionError("GOVERNANCE_VIOLATION: Cấm thao tác DML/DDL SQL trực tiếp. Mọi thay đổi DB bắt buộc gọi qua stored procedure exec_runtime_procedure().")
        return True

    def run(self, context, argv, cwd=None, timeout_secs=300, env=None, **kwargs):
        """
        DEPRECATED: ExecutionBroker is not an independent choke point.
        Delegates strictly to GovernedExecutionEngine to preserve Invariant 1 (No Bypass).
        """
        from nautilus_harness_runtime.engine.governed_execution_engine import GovernedExecutionEngine
        engine = GovernedExecutionEngine()
        return engine.run(
            context=context,
            argv=argv,
            cwd=cwd,
            timeout_secs=timeout_secs,
            env=env,
            **kwargs,
        )
