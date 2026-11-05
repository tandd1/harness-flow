"""
harness/src/nautilus_harness_runtime/application/agent_policy_service.py

Authoritative packaged service for agent policy management and thin redirect synchronization.
Enforces Single Source of Truth: root AGENTS.md is canonical human/governance input (read-only),
and all redirect files are generated/verified with atomic, no-op-aware, fail-closed operations.
"""

import hashlib
import os
import sys
import uuid
from pathlib import Path

CANONICAL_ENTRYPOINT_CHAIN = (
    "harness.cmd -> scripts/harness_cli.ps1 -> scripts/bin/harness-cli.exe -> scripts/bin/nautilus-harness-runtime.exe"
)

REDIRECT_AGENTS = """# Agent Policy

The canonical repository agent instructions are defined in `../AGENTS.md`.
Do not duplicate or override Harness routing rules here.
"""

REDIRECT_CLAUDE = """# CLAUDE.md

Canonical workflow, architecture, and governance rules live in `./AGENTS.md`.

## Instructions for Claude

- **Authority**: Always read and follow `./AGENTS.md` before taking action.
- **Canonical Entrypoint**: Agents must invoke only `harness-cli` commands.
- **Prohibited Wrappers**: Direct execution of retired legacy wrappers (`agent_assistant.py`, `import_story.py`, `import_trace.py` or legacy harness scripts) or unmanaged scratch scripts is strictly forbidden.
- **Security**: Never write credentials, tokens, real DSNs, or passwords to code, docs, tests, logs, or evidence.
- **Task Flow**: All high_risk or normal tasks require an active Issue/Task Contract and explicit Owner approval before implementation.
"""

REDIRECT_CLINERULES = """# Cline Rules

Canonical workflow, architecture, and governance rules live in `./AGENTS.md`.

## Instructions for Cline

- **Authority**: Always read and follow `./AGENTS.md` before taking action.
- **Canonical Entrypoint**: Agents must invoke only `harness-cli` commands.
- **Prohibited Wrappers**: Direct execution of retired legacy wrappers (`agent_assistant.py`, `import_story.py`, `import_trace.py` or legacy harness scripts) or unmanaged scratch scripts is strictly forbidden.
- **Security**: Never write credentials, tokens, real DSNs, or passwords to code, docs, tests, logs, or evidence.
- **Task Flow**: All high_risk or normal tasks require an active Issue/Task Contract and explicit Owner approval before implementation.
"""

REDIRECT_CURSORRULES = """Start from ./AGENTS.md, then follow the active Project Adapter and task source of truth. Use only harness-cli for execution.
"""

REDIRECT_WINDSURFRULES = """Start from ./AGENTS.md, then follow the active Project Adapter and task source of truth. Use only harness-cli for execution.
"""

REDIRECT_EXPERIMENTAL = """# Agent Instructions — Harness Experimental Subsystem

## Inheritance & Scope

This document governs the `harness-experimental/` subsystem and inherits all root invariants from `../AGENTS.md`.
Root security invariants, credential protection, zero secrets, and fail-closed runtime immutability defined in `../AGENTS.md` cannot be overridden or relaxed here.

## Subsystem Rules

- When the requested outcome is read-only (review, diagnosis, plan, or report): keep the task read-only.
- For changes inside `harness-experimental/`: follow the canonical `harness-cli` workflow.
- Do not invoke retired legacy wrappers or unmanaged scratch scripts.
"""

GENERATED_POLICY_START_MARKER = "<!-- BEGIN GENERATED HARNESS POLICY -->"
GENERATED_POLICY_END_MARKER = "<!-- END GENERATED HARNESS POLICY -->"

GENERATED_POLICY_BLOCK = """<!-- BEGIN GENERATED HARNESS POLICY -->

## Harness Runtime

Use only:

```powershell
harness-cli <command> ...
```

Do not invoke `nautilus-harness-runtime.exe` directly, nor source modules, migration scripts, retired wrappers, or scratch scripts directly during normal task execution.

The active runtime is resolved exclusively through the canonical Harness router and registry.

Never invoke versioned runtime binaries, source modules, source mode, or legacy archive files during normal tasks.

See: `harness/FLOW.md`

<!-- END GENERATED HARNESS POLICY -->"""


class AgentPolicyService:
    """Packaged canonical service for agent policy verification and synchronization."""

    def __init__(self, root_dir: Path):
        self.root_dir = Path(root_dir).resolve()

    def get_target_files(self) -> dict[Path, str]:
        """Returns the mapping of absolute file paths to expected exact content strings."""
        targets = {
            self.root_dir / ".agents" / "AGENTS.md": REDIRECT_AGENTS,
            self.root_dir / "CLAUDE.md": REDIRECT_CLAUDE,
            self.root_dir / ".clinerules": REDIRECT_CLINERULES,
            self.root_dir / ".cursorrules": REDIRECT_CURSORRULES,
            self.root_dir / ".windsurfrules": REDIRECT_WINDSURFRULES,
        }
        if (self.root_dir / "harness-experimental").exists():
            targets[self.root_dir / "harness-experimental" / "AGENTS.md"] = REDIRECT_EXPERIMENTAL
        return targets

    def verify_registry_mirrors(self) -> tuple[bool, list[str]]:
        """Verify byte-for-byte parity between harness/config/runtime_registry.yaml and docs/governance/runtime_registry.yaml."""
        reg_a = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        reg_b = self.root_dir / "docs" / "governance" / "runtime_registry.yaml"
        if not reg_a.exists() or not reg_b.exists():
            return True, []
        sha_a = hashlib.sha256(reg_a.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        sha_b = hashlib.sha256(reg_b.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if sha_a != sha_b:
            return False, [
                f"runtime_registry.yaml mirror drift: harness/config ({sha_a[:12]}) != docs/governance ({sha_b[:12]})"
            ]
        return True, []

    def _atomic_write_if_changed(self, target_path: Path, new_content: str) -> bool:
        """
        Writes new_content to target_path atomically only if content has changed.
        Preserves mtime and file metadata if content is byte-identical (no-op aware).
        Fail-closed: raises OSError on read failure or replacement failure.
        """
        encoded_bytes = new_content.encode("utf-8")

        if target_path.exists():
            current_bytes = target_path.read_bytes().replace(b"\r\n", b"\n")
            current_text = current_bytes.decode("utf-8", errors="replace")
            marker = "<!-- graphify:start -->" if "<!-- graphify:start -->" in current_text else "<!-- gitnexus:start -->"
            if target_path.name == "CLAUDE.md" and marker in current_text:
                custom_part = current_text[current_text.find(marker) :]
                new_content = new_content.rstrip() + "\n\n" + custom_part
                encoded_bytes = new_content.encode("utf-8")
            if current_bytes == encoded_bytes.replace(b"\r\n", b"\n"):
                return False

        target_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = target_path.parent / f".{target_path.name}.tmp_{uuid.uuid4().hex}"

        try:
            with open(temp_path, "wb") as f:
                f.write(encoded_bytes)
                f.flush()
                os.fsync(f.fileno())

            os.replace(temp_path, target_path)
            return True
        finally:
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError as ex:
                    print(f"[ERROR] Failed to cleanup temporary file {temp_path}: {ex}", file=sys.stderr)
                    raise

    def generate(self) -> bool:
        """
        Generates and synchronizes the generated block in root AGENTS.md and all thin redirect files.
        Preserves all Owner-authored content in AGENTS.md outside the generated block markers.
        """
        agents_md_path = self.root_dir / "AGENTS.md"
        if not agents_md_path.exists():
            print(f"[ERROR] Canonical root AGENTS.md not found at {agents_md_path}", file=sys.stderr)
            return False

        content = agents_md_path.read_text(encoding="utf-8")

        if GENERATED_POLICY_START_MARKER in content and GENERATED_POLICY_END_MARKER in content:
            start_idx = content.find(GENERATED_POLICY_START_MARKER)
            end_idx = content.find(GENERATED_POLICY_END_MARKER) + len(GENERATED_POLICY_END_MARKER)
            new_content = content[:start_idx] + GENERATED_POLICY_BLOCK + content[end_idx:]
        else:
            comm_marker = "## Agent Communication During Implementation"
            if comm_marker in content:
                idx = content.find(comm_marker)
                new_content = content[:idx].rstrip() + "\n\n" + GENERATED_POLICY_BLOCK + "\n\n" + content[idx:]
            else:
                new_content = content.rstrip() + "\n\n" + GENERATED_POLICY_BLOCK + "\n"

        agents_changed = self._atomic_write_if_changed(agents_md_path, new_content)
        if agents_changed:
            print("✓ Updated root policy block: AGENTS.md")
        else:
            print("✓ Preserved unchanged root policy block: AGENTS.md")

        targets = self.get_target_files()
        updated_count = 0

        for path, expected_content in targets.items():
            changed = self._atomic_write_if_changed(path, expected_content)
            if changed:
                updated_count += 1
                print(f"✓ Updated redirect file: {path.relative_to(self.root_dir)}")
            else:
                print(f"✓ Preserved unchanged redirect file: {path.relative_to(self.root_dir)}")

        print(
            f"✓ Agent policy synchronization complete ({updated_count} redirects updated, {len(targets) - updated_count} preserved)."
        )
        return True

    def verify(self) -> tuple[bool, list[str]]:
        """
        Verifies that root AGENTS.md contains the exact generated policy block and all redirect files match byte templates.
        Read-only: causes zero workspace mutation.
        """
        errors = []
        agents_md_path = self.root_dir / "AGENTS.md"

        if not agents_md_path.exists():
            return False, [f"Canonical root AGENTS.md not found at {agents_md_path}"]

        try:
            content = agents_md_path.read_text(encoding="utf-8")
        except OSError as ex:
            print(f"[ERROR] Failed to read AGENTS.md: {ex}", file=sys.stderr)
            return False, [f"Failed to read AGENTS.md: {ex}"]

        if "harness-cli <command> ..." not in content:
            errors.append("AGENTS.md does not declare canonical 'harness-cli <command> ...' entrypoint.")

        if (
            "Root Security Invariants, Credential Protection, Zero Secrets, and Fail-Closed Runtime Immutability"
            not in content
        ):
            errors.append("AGENTS.md does not declare non-overridable Root Security Invariants.")

        if GENERATED_POLICY_START_MARKER not in content:
            errors.append(f"AGENTS.md is missing start marker '{GENERATED_POLICY_START_MARKER}'.")
        if GENERATED_POLICY_END_MARKER not in content:
            errors.append(f"AGENTS.md is missing end marker '{GENERATED_POLICY_END_MARKER}'.")

        if GENERATED_POLICY_START_MARKER in content and GENERATED_POLICY_END_MARKER in content:
            start_idx = content.find(GENERATED_POLICY_START_MARKER)
            end_idx = content.find(GENERATED_POLICY_END_MARKER) + len(GENERATED_POLICY_END_MARKER)
            actual_block = content[start_idx:end_idx].strip()
            if actual_block != GENERATED_POLICY_BLOCK.strip():
                errors.append("AGENTS.md generated policy block content has drifted from canonical definition.")

        targets = self.get_target_files()
        for path, expected_content in targets.items():
            if not path.exists():
                errors.append(f"Missing redirect file: {path.relative_to(self.root_dir)}")
                continue

            try:
                actual_bytes = path.read_bytes().replace(b"\r\n", b"\n")
                actual_text = actual_bytes.decode("utf-8", errors="replace")
                marker = "<!-- graphify:start -->" if "<!-- graphify:start -->" in actual_text else "<!-- gitnexus:start -->"
                if path.name == "CLAUDE.md" and marker in actual_text:
                    actual_text = actual_text.split(marker)[0].rstrip()
                    expected_text = expected_content.replace("\r\n", "\n").rstrip()
                    if actual_text != expected_text:
                        errors.append(f"Byte-level drift detected in {path.relative_to(self.root_dir)}.")
                else:
                    expected_bytes = expected_content.replace("\r\n", "\n").encode("utf-8")
                    if actual_bytes != expected_bytes:
                        errors.append(f"Byte-level drift detected in {path.relative_to(self.root_dir)}.")
            except OSError as ex:
                print(f"[ERROR] Failed to read {path.relative_to(self.root_dir)}: {ex}", file=sys.stderr)
                errors.append(f"Failed to read {path.relative_to(self.root_dir)}: {ex}")

        reg_ok, reg_errs = self.verify_registry_mirrors()
        if not reg_ok:
            errors.extend(reg_errs)

        return len(errors) == 0, errors
