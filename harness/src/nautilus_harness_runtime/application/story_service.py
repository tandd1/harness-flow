"""
platform/nautilus_harness_runtime/application/story_service.py

Application service for managing Story Lifecycle (START command).
"""

import logging
import re
from pathlib import Path
import psycopg2


log = logging.getLogger("harness.runtime.story_service")


class StoryService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.docs_root = root_dir / "docs"
        self.stories_dir = self.docs_root / "Stories"

    def _get_pg_conn(self):
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=10, options="-c statement_timeout=15000")

    def start_story(self, issue: str, title: str, risk_lane: str, objective: str) -> str:
        """Starts a story by invoking BootstrapService directly."""
        issue_clean = re.sub(r"^(?:issue[-_]?|#)+", "", str(issue or "").strip(), flags=re.IGNORECASE).strip("-_")
        if not issue_clean:
            issue_clean = "0"
        log.info(f"Starting story for issue #{issue_clean}: {title}")

        from nautilus_harness_runtime.git_service import GitService
        git_service = GitService(self.root_dir)
        git_service.assert_clean_worktree("START_BLOCKED: Working tree is dirty. Clean worktree required to start.")

        from nautilus_harness_runtime.application.bootstrap_service import BootstrapService
        bootstrapper = BootstrapService(self.root_dir)

        phase_id = f"ISSUE-{issue_clean}"[:24].rstrip("-_")
        task_id = bootstrapper.identity_service.generate_canonical_id(phase_id, title)

        bootstrapper.bootstrap_phase(task_id=task_id, risk=risk_lane)
        return task_id
