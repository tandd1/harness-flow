# Nautilus Harness OS Plugin & Capability Architecture

This directory defines the modular **Plugin Packs** for Pure-Rust Harness OS (`D:\harness-flow` and `D:\nautilus-rust-v2`), inspired by the declarative container patterns of `cursor/plugins` and the `agent-plugins.org` specification.

---

## 1. Architectural Philosophy (3-Tier Layering)

1. **Tier 1: Global Invariants (Immutable Root)**
   - `AGENTS.md` and root rules (`credential-safety.md`, `maker_checker_policy.md`, `ssot-and-atlas-governance.md`) remain authoritative and globally active.
   - Enforced by deterministic hooks at runtime.
2. **Tier 2: Domain-Specific Plugin Packs (Virtual Bundles)**
   - All physical skills continue to live in `.agents/skills/` to maintain 100% backward compatibility and prevent broken references.
   - Each plugin in `.agents/plugins/<pack-id>/plugin.json` groups related rules, skills, MCP servers, and hooks into a cohesive capability pack.
   - Indexed in `.agents/catalog.json` for lightweight discovery and lazy loading.
3. **Tier 3: User Profiles**
   - Personal developer preferences remain in `~/.gemini/config/skills/` (language, session restore, coding style).

---

## 2. Directory Structure

```
.agents/
├── AGENTS.md                          # Root constitution
├── catalog.json                       # Master catalog index
├── rules/                             # Authoritative global & scoped rules
├── skills/                            # Physical canonical skill repositories (Untouched)
├── hooks/                             # Deterministic machine verifiers
│   ├── pre_tool_guard.ps1             # Enforces immutable roots & Zero Secrets
│   └── post_tool_lint.ps1             # Syntax compiler & Graphify freshness
└── plugins/                           # Declarative domain packs
    ├── security-guard-pack/           # Pre-tool safety & secret prevention
    ├── quant-research-pack/           # Quant trading, indicators & onboarding
    ├── harness-governance-pack/       # Harness OS, worktrees, 2PC & HSM8
    └── platform-engineering-pack/     # CodeGraph, testing & infrastructure
```

---

## 3. Deterministic Hooks

Hooks execute machine-level validation before and after tool calls:

### `pre_tool_guard.ps1`
* **Trigger:** Pre-mutation (`edit`, `create`, `delete`).
* **Invariants Enforced:**
  1. **Immutable Files:** Blocks edits to `AGENTS.md`, `ssot-and-atlas-governance.md`, `credential-safety.md`, and `phase_registry.md`.
  2. **Zero-Secrets:** Scans content for unmasked API keys, private keys, or raw database connection strings.
  3. **Mutation Boundary:** Verifies against `task_contract.json.allowed_paths` when active.

### `post_tool_lint.ps1`
* **Trigger:** Post-mutation.
* **Invariants Enforced:**
  1. **Rust Anti-Stub & `@doct` Guard:** Scans non-test Rust production lines (brace-depth `#[cfg(test)]` filtering) for `todo!()`, `unimplemented!()`, naked `.unwrap()`/`.expect()`, fail-open `.unwrap_or(...)`, and all 8 DO-178C `@tag:` headers; validates `.ps1` & `.json` syntax.
  2. **Session Dirty-State & Output Sanitization:** Tracks dirty files in `.harness/session_verify_state.json` for `stop_verify_gate.ps1` and redacts secrets/caps output (`<= 1,000` chars) via `Sanitize-HookMessage` in both `-AntigravityJson` and CLI modes.

---

## 4. How to Add a New Plugin Pack

1. Create a folder `.agents/plugins/<your-pack-name>/`.
2. Add a `plugin.json` following the schema format:
   ```json
   {
     "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
     "name": "your-pack-name",
     "version": "1.0.0",
     "description": "...",
     "scopes": ["path/to/domain/**"],
     "components": {
       "rules": [".agents/rules/..."],
       "skills": [".agents/skills/..."],
       "mcp_servers": ["codegraph"],
       "hooks": {
         "pre_tool": ".agents/hooks/pre_tool_guard.ps1"
       }
     }
   }
   ```
3. Register the new pack in `.agents/catalog.json`.
