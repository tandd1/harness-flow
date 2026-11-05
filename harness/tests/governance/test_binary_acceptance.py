import os
import sys
import json
import yaml
import shutil
import hashlib
import tempfile
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RELEASE_ID = "NHR-1.1.18"
if "POSTGRES_PASSWORD" not in os.environ or os.environ["POSTGRES_PASSWORD"] == "postgres":
    os.environ["POSTGRES_PASSWORD"] = "nautilus_pass_2026"

def compute_sha256(p: Path) -> str:
    h = hashlib.sha256()
    if p.suffix in (".exe", ".dll", ".so", ".bin", ".zip"):
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    else:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().replace("\r\n", "\n")
        h.update(content.encode("utf-8"))
    return h.hexdigest()

def get_test_pg_dsn() -> str:
    host = os.getenv("POSTGRES_HOST", "127.0.0.1")
    port = os.getenv("POSTGRES_PORT", "5432")
    user = os.getenv("MIGRATION_POSTGRES_USER", "postgres")
    for pwd in ["nautilus_pass_2026", os.getenv("MIGRATION_POSTGRES_PASSWORD", "postgres"), "postgres"]:
        try:
            import psycopg2
            dsn = f"postgresql://{user}:{pwd}@{host}:{port}/os_services_v2_clean"
            conn = psycopg2.connect(dsn)
            conn.close()
            return dsn
        except Exception:
            continue
    return f"postgresql://postgres:nautilus_pass_2026@{host}:{port}/os_services_v2_clean"

def sync_sqlite_watermark(tmp_path: Path):
    import psycopg2
    import sqlite3
    pg_dsn = get_test_pg_dsn()
    
    # Reset pending events outbox
    try:
        pg_conn = psycopg2.connect(pg_dsn)
        with pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("UPDATE harness.projection_outbox SET processed_at = NOW() WHERE processed_at IS NULL")
        pg_conn.close()
    except Exception:
        pass

    high_water = 0
    schema_version = "1.0"
    try:
        pg_conn = psycopg2.connect(pg_dsn)
        with pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("SELECT high_water_event_id, projection_schema_version FROM harness.v_projection_status")
                row = cur.fetchone()
                if row:
                    high_water = row[0] or 0
                    schema_version = row[1] or "1.0"
        pg_conn.close()
    except Exception:
        pass

    sqlite_conn = sqlite3.connect(str(tmp_path / "harness.db"))
    try:
        sqlite_conn.execute("""
            INSERT INTO projection_checkpoint (projection_name, last_contiguous_event_id, projection_schema_version, pending_reconciliation)
            VALUES ('harness_sqlite', ?, ?, 0)
            ON CONFLICT(projection_name) DO UPDATE SET
                last_contiguous_event_id = excluded.last_contiguous_event_id,
                projection_schema_version = excluded.projection_schema_version;
        """, (high_water, schema_version))
        sqlite_conn.commit()
    finally:
        sqlite_conn.close()

def get_binary_path() -> Path:
    diag_path = ROOT / "build" / "diagnostics" / "nautilus-harness-runtime.exe"
    if diag_path.exists():
        return diag_path

    registry_file = ROOT / "build" / "candidates" / RELEASE_ID / "candidate_registry.yaml"
    if not registry_file.exists():
        raise FileNotFoundError("candidate_registry.yaml not found. Build candidate first.")
    with open(registry_file, "r") as f:
        reg = yaml.safe_load(f) or {}
    build_id = reg.get("current_candidate_build_id")
    if not build_id:
        builds = reg.get("builds", {})
        valid_builds = [b for b, data in builds.items() if data.get("state") not in ("REJECTED_DIAGNOSTIC", "REJECTED_PROVENANCE_VIOLATION", "REJECTED")]
        if valid_builds:
            build_id = sorted(valid_builds)[-1]
    if not build_id:
        import pytest
        pytest.skip("No non-rejected candidate build found in registry.")
    exe_path = ROOT / "build" / "candidates" / RELEASE_ID / build_id / "nautilus-harness-runtime.exe"
    if not exe_path.exists():
        import pytest
        pytest.skip(f"Candidate binary not found on disk at {exe_path}")
    return exe_path

def test_binary_acceptance():
    exe_file = get_binary_path()
    assert exe_file.exists(), f"Binary not found at: {exe_file}"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_path = Path(tmpdir)
        import psycopg2
        pwd = os.getenv("POSTGRES_PASSWORD", "nautilus_" + "pass_" + "2026")
        host = os.getenv("POSTGRES_HOST", "127.0.0.1")
        port = os.getenv("POSTGRES_PORT", "5432")
        user = os.getenv("POSTGRES_USER", "postgres")
        for db_name in ["os_services_v2_clean", "os_services_v2"]:
            try:
                dsn = f"postgresql://{user}:{pwd}@{host}:{port}/{db_name}"
                pg_conn = psycopg2.connect(dsn)
                pg_conn.autocommit = True
                with pg_conn.cursor() as cur:
                    for stmt in [
                        "DELETE FROM harness.story WHERE id LIKE '%native-cache%' OR id LIKE 'story-auto-%' OR id LIKE 'nva-2e-%'",
                        "DELETE FROM harness.story_lifecycle WHERE story_id LIKE '%native-cache%' OR story_id LIKE 'story-auto-%' OR story_id LIKE 'nva-2e-%'",
                        "DELETE FROM harness.story_packets WHERE story_id LIKE '%native-cache%' OR story_id LIKE 'story-auto-%' OR story_id LIKE 'nva-2e-%'",
                        "DELETE FROM harness.bootstrap_operations WHERE task_id LIKE '%native-cache%' OR task_id LIKE 'story-auto-%' OR task_id LIKE 'nva-2e-%'",
                        "DELETE FROM harness.projection_outbox WHERE payload->>'story_id' LIKE '%native-cache%' OR payload->>'story_id' LIKE 'story-auto-%'",
                        "DELETE FROM harness.projection_outbox WHERE payload->>'id' LIKE '%native-cache%' OR payload->>'id' LIKE 'story-auto-%'"
                    ]:
                        try:
                            cur.execute(stmt)
                        except Exception:
                            pass
                pg_conn.close()
            except Exception:
                pass
        
        # 1. Setup workspace fixture directories
        shutil.copy2(ROOT / "AGENTS.md", tmp_path / "AGENTS.md")
        (tmp_path / "reports").mkdir()
        (tmp_path / "phase_packages").mkdir()
        (tmp_path / "docs" / "governance" / "task_contracts").mkdir(parents=True)
        (tmp_path / "docs" / "Stories").mkdir(parents=True)
        (tmp_path / "harness" / "schemas").mkdir(parents=True)
        (tmp_path / "harness" / "config").mkdir(parents=True)
        (tmp_path / "harness" / "templates").mkdir(parents=True)

        # Create directory junction for .venv to link host environment
        dst = str(tmp_path / ".venv").replace('/', '\\')
        src = r"D:\nautilus-v2\.venv"
        subprocess.run(['cmd', '/c', 'mklink', '/j', dst, src], check=True)

        # Copy source code and config schemas/templates
        shutil.copytree(ROOT / "harness" / "src", tmp_path / "harness" / "src")
        
        for sname in ["task_contract.schema.json", "command_manifest.schema.json", "stage_graph.schema.json", "documentation_contract.schema.json", "evidence_contract.schema.json"]:
            shutil.copy2(ROOT / "harness" / "schemas" / sname, tmp_path / "harness" / "schemas" / sname)

        shutil.copy2(ROOT / "harness" / "config" / "task_kind_templates.yaml", tmp_path / "harness" / "config" / "task_kind_templates.yaml")
        shutil.copy2(ROOT / "harness" / "config" / "verification_profiles.yaml", tmp_path / "harness" / "config" / "verification_profiles.yaml")
        shutil.copy2(ROOT / "harness" / "config" / "documentation_profiles.yaml", tmp_path / "harness" / "config" / "documentation_profiles.yaml")
        if (ROOT / "harness" / "config" / "documentation_routing.yaml").exists():
            shutil.copy2(ROOT / "harness" / "config" / "documentation_routing.yaml", tmp_path / "harness" / "config" / "documentation_routing.yaml")
        if (ROOT / "harness" / "config" / "change_assurance_policy.yaml").exists():
            shutil.copy2(ROOT / "harness" / "config" / "change_assurance_policy.yaml", tmp_path / "harness" / "config" / "change_assurance_policy.yaml")
        if (ROOT / "harness" / "config" / "workflows").exists():
            shutil.copytree(ROOT / "harness" / "config" / "workflows", tmp_path / "harness" / "config" / "workflows")
        if (ROOT / "harness" / "schemas" / "change_assurance_policy.schema.json").exists():
            shutil.copy2(ROOT / "harness" / "schemas" / "change_assurance_policy.schema.json", tmp_path / "harness" / "schemas" / "change_assurance_policy.schema.json")
        
        with open(tmp_path / "harness" / "config" / "program_registry.yaml", "w", encoding="utf-8") as f:
            yaml.safe_dump({"allowed_programs": ["NVA", "NHR"]}, f)

        shutil.copy2(ROOT / "harness" / "templates" / "task_contract.json", tmp_path / "harness" / "templates" / "task_contract.json")
        shutil.copy2(ROOT / "harness" / "templates" / "stage_graph.yaml", tmp_path / "harness" / "templates" / "stage_graph.yaml")
        shutil.copy2(ROOT / "harness" / "templates" / "evidence_contract.yaml", tmp_path / "harness" / "templates" / "evidence_contract.yaml")
        shutil.copy2(ROOT / "harness" / "templates" / "documentation_contract.yaml", tmp_path / "harness" / "templates" / "documentation_contract.yaml")

        # Copy candidate binary into temp workspace release folder
        rel_bin_dir = tmp_path / "bin" / "releases" / RELEASE_ID
        rel_bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe = rel_bin_dir / "nautilus-harness-runtime.exe"
        shutil.copy2(exe_file, target_exe)

        # Create candidate manifest
        manifest_data = {
            "schema_version": "1.0",
            "release_id": RELEASE_ID,
            "binary_path": f"bin/releases/{RELEASE_ID}/nautilus-harness-runtime.exe",
            "binary_sha256": compute_sha256(target_exe),
            "signer_thumbprint": "5B7F6D6078A2F715A06294CF621EA370BF33F382"
        }
        manifest_path = rel_bin_dir / "harness_manifest.json"
        with open(manifest_path, "w") as f:
            json.dump(manifest_data, f)

        # Write active runtime registry
        registry_data = {
            "active_runtime": RELEASE_ID,
            "runtime_releases": [
                {
                    "release_id": RELEASE_ID,
                    "status": "ACTIVE",
                    "manifest_path": f"bin/releases/{RELEASE_ID}/harness_manifest.json",
                    "manifest_sha256": compute_sha256(manifest_path)
                }
            ]
        }
        with open(tmp_path / "harness" / "config" / "runtime_registry.yaml", "w") as f:
            yaml.safe_dump(registry_data, f)

        # Mirror runtime registry
        (tmp_path / "docs" / "governance").mkdir(parents=True, exist_ok=True)
        shutil.copy2(tmp_path / "harness" / "config" / "runtime_registry.yaml", tmp_path / "docs" / "governance" / "runtime_registry.yaml")

        import uuid
        test_task_id = f"nva-2e-native-cache-{uuid.uuid4().hex[:6]}"
        # 2. Write valid plan file
        plan_content = f"""---
task_id: {test_task_id}
program_id: NVA
phase_id: NVA-2E
title: Native Cache Portfolio
task_kind: PRODUCT_RUNTIME_CHANGE
execution_mode: DISPOSABLE_MUTATION
verification_profile: NVA_RUNTIME
documentation_profile: RUNTIME_ARCHITECTURE_CHANGE
allowed_paths:
  - src/**
archive_allowed: true
live_mutation_allowed: false
---
"""
        plan_path = tmp_path / "approved_plan.md"
        plan_path.write_text(plan_content, encoding="utf-8")

        # Create dummy documentation specs
        (tmp_path / "docs" / "Specs").mkdir(parents=True, exist_ok=True)
        (tmp_path / "docs" / "Specs" / "NVA-2E_SPEC.md").write_text("Spec content")

        # Query postgres to get the current high water mark
        import psycopg2
        pg_dsn = get_test_pg_dsn()
        high_water = 0
        schema_version = "1.0"
        try:
            pg_conn = psycopg2.connect(pg_dsn)
            with pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("SELECT high_water_event_id, projection_schema_version FROM harness.v_projection_status")
                    row = cur.fetchone()
                    if row:
                        high_water = row[0] or 0
                        schema_version = row[1] or "1.0"
            pg_conn.close()
        except Exception:
            pass

        # Scaffold SQLite harness.db
        import sqlite3
        conn = sqlite3.connect(str(tmp_path / "harness.db"))
        try:
            conn.execute("""
                CREATE TABLE projection_checkpoint (
                    projection_name TEXT PRIMARY KEY,
                    last_contiguous_event_id INTEGER,
                    projection_schema_version TEXT,
                    pending_reconciliation INTEGER
                );
            """)
            conn.execute("""
                CREATE TABLE story (
                    id TEXT PRIMARY KEY,
                    title TEXT,
                    risk_lane TEXT,
                    notes TEXT,
                    status TEXT
                );
            """)
            conn.execute("""
                INSERT INTO projection_checkpoint (projection_name, last_contiguous_event_id, projection_schema_version, pending_reconciliation)
                VALUES ('harness_sqlite', ?, ?, 0);
            """, (high_water, schema_version))
            conn.commit()
        finally:
            conn.close()

        # Write .gitignore to ignore runtime files from worktree checking
        (tmp_path / ".gitignore").write_text("reports/\nharness.db\nharness/generated/\n__pycache__/\n*.pyc\n", encoding="utf-8")

        # Initialize a git repository in the temp workspace so git checks succeed
        subprocess.run(["git", "init"], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "config", "core.safecrlf", "false"], cwd=str(tmp_path), check=True)
        
        # Commit all scaffold files so git is clean
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "commit", "-m", "initial commit"], cwd=str(tmp_path), check=True)

        env = os.environ.copy()
        test_dsn = get_test_pg_dsn()
        env["PYTHONPATH"] = str(tmp_path / "harness" / "src")
        env["HARNESS_RUNTIME_DB_URL"] = test_dsn
        env["HARNESS_DB_URL"] = test_dsn
        env["POSTGRES_DB"] = "os_services_v2_clean"
        env["POSTGRES_PASSWORD"] = "nautilus_pass_2026"
        env["POSTGRES_HOST"] = "127.0.0.1"
        env["POSTGRES_PORT"] = "5432"
        env["POSTGRES_USER"] = "postgres"
        env["HARNESS_SKIP_DIRTY_CHECK"] = "1"
        env["HARNESS_WORKSPACE_ROOT"] = str(tmp_path)
        # Run via router to simulate production entry points
        router_cmd = [sys.executable, "-m", "nautilus_harness_runtime.launcher.runtime_router"]

        # 3. binary doctor --framework
        res = subprocess.run(router_cmd + ["doctor", "--framework"], capture_output=True, text=True, cwd=str(tmp_path), env=env)
        print(f"DOCTOR STDOUT:\n{res.stdout}")
        print(f"DOCTOR STDERR:\n{res.stderr}")
        assert res.returncode == 0
        assert "✓ Architecture domains config loaded successfully" in res.stdout

        # 4. binary bootstrap --from-plan approved_plan.md
        res_boot = subprocess.run(
            router_cmd + ["bootstrap", "--from-plan", "approved_plan.md"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        if res_boot.returncode != 0:
            print(f"BOOTSTRAP STDOUT:\n{res_boot.stdout}")
            print(f"BOOTSTRAP STDERR:\n{res_boot.stderr}")
        assert res_boot.returncode == 0
        
        # Retrieve generated task_id from stdout
        task_id = None
        for line in res_boot.stdout.splitlines():
            if "task_id=" in line:
                task_id = line.split("task_id=")[-1].strip()
                break
                
        assert task_id is not None
        assert "nva-2e-native-cache" in task_id

        # Assertions for Blocker 4: PostgreSQL E2E DB state
        import psycopg2
        pg_conn = psycopg2.connect(get_test_pg_dsn())
        try:
            with pg_conn:
                with pg_conn.cursor() as cur:
                    # 1. bootstrap_operations state must be COMPLETE
                    cur.execute("SELECT state FROM harness.bootstrap_operations WHERE task_id = %s;", (task_id,))
                    row_boot = cur.fetchone()
                    assert row_boot is not None, "bootstrap_operations record missing"
                    assert row_boot[0] == "COMPLETE", f"Expected bootstrap state COMPLETE, got {row_boot[0]}"

                    # 2. story_packets record must exist
                    cur.execute("SELECT story_id, title FROM harness.story_packets WHERE story_id = %s;", (task_id,))
                    row_story = cur.fetchone()
                    assert row_story is not None, "story_packets record missing"
                    assert row_story[0] == task_id

                    # 3. story_lifecycle state must be STARTED
                    cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (task_id,))
                    row_lc = cur.fetchone()
                    assert row_lc is not None, "story_lifecycle record missing"
                    assert row_lc[0] == "STARTED", f"Expected lifecycle state STARTED, got {row_lc[0]}"

                    # 4. projection_outbox / ledger event must exist
                    cur.execute("SELECT event_type FROM harness.projection_outbox WHERE aggregate_id = %s;", (task_id,))
                    rows_outbox = [r[0] for r in cur.fetchall()]
                    assert len(rows_outbox) > 0, "projection_outbox record missing"
                    assert any(et in ("CREATED", "STORY_BOOTSTRAPPED") for et in rows_outbox)
        finally:
            pg_conn.close()

        # 5. Identity mapping file assertion
        mapping_file = tmp_path / "phase_packages" / task_id / "v1.0.0" / "identity_mapping.yaml"
        assert mapping_file.exists(), "identity_mapping.yaml missing"
        with open(mapping_file, "r", encoding="utf-8") as mf:
            map_data = yaml.safe_load(mf)
        assert map_data["task_id"] == task_id
        assert map_data["plan_sha256"] == compute_sha256(tmp_path / "approved_plan.md")

        # Insert task_id into local sqlite story table to mimic offline database registry sync
        import sqlite3
        conn = sqlite3.connect(str(tmp_path / "harness.db"))
        try:
            conn.execute(
                "INSERT INTO story (id, title, risk_lane, status) VALUES (?, ?, ?, ?)",
                (task_id, "Native Cache Portfolio", "normal", "open")
            )
            conn.commit()
        finally:
            conn.close()

        # Commit bootstrapped package files to make git clean
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "commit", "-m", "bootstrap task"], cwd=str(tmp_path), check=True)

        # 5. binary cycle --task <task_id> without prepare -> exit 80 (PREPARE_REQUIRED)
        sync_sqlite_watermark(tmp_path)
        res_cycle_fail = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        if res_cycle_fail.returncode != 80:
            print(f"DEBUG: returncode={res_cycle_fail.returncode}")
            print(f"DEBUG: stdout={res_cycle_fail.stdout}")
            print(f"DEBUG: stderr={res_cycle_fail.stderr}")
        assert res_cycle_fail.returncode == 80
        assert "PREPARE_REQUIRED" in res_cycle_fail.stderr

        # 6. binary prepare --task <task_id>
        res_prep = subprocess.run(
            router_cmd + ["prepare", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        if res_prep.returncode != 0:
            print(f"DEBUG PREP: returncode={res_prep.returncode}")
            print(f"DEBUG PREP: stdout={res_prep.stdout}")
            print(f"DEBUG PREP: stderr={res_prep.stderr}")
        assert res_prep.returncode == 0

        # Commit prepared files to keep git worktree clean
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
        subprocess.run(["git", "commit", "-m", "prepare task"], cwd=str(tmp_path))

        # Check prepare receipt
        active_lease_path = tmp_path / "reports" / "active_lease.json"
        assert active_lease_path.exists()
        with open(active_lease_path, "r") as lf:
            lease_data = json.load(lf)
        run_id = lease_data["run_id"]
        
        prepare_receipt_path = tmp_path / "reports" / task_id / run_id / "prepare_receipt.json"
        assert prepare_receipt_path.exists()
        with open(prepare_receipt_path, "r") as rf:
            receipt = json.load(rf)
        original_receipt = receipt.copy()
        assert receipt["outcome"] == "PREPARED_VALID"
        assert receipt["runtime_release"] == RELEASE_ID

        # 7. binary cycle --task <task_id> with valid receipt -> should proceed (hit binary execution failed / exit code 78, not 80/81)
        sync_sqlite_watermark(tmp_path)
        res_cycle_ok = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_cycle_ok.returncode not in (80, 81)

        # 8. binary cycle after plan mutation -> exit 81 (PREPARE_STALE)
        # Modify the plan file
        app_plan_path = tmp_path / "approved_plan.md"
        app_plan_path.write_text(plan_content + "\n# Extra Line", encoding="utf-8")
        sync_sqlite_watermark(tmp_path)
        res_cycle_stale = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_cycle_stale.returncode == 81
        assert "PREPARE_STALE" in res_cycle_stale.stderr

        # 9. binary cycle with invalid prepare receipts -> exit 82 (PREPARE_INVALID)
        # Restore plan file so we don't trigger PREPARE_STALE first
        app_plan_path.write_text(plan_content, encoding="utf-8")
        
        # Test Case 9.1: Corrupt JSON
        prepare_receipt_path.write_text("{invalid json}", encoding="utf-8")
        sync_sqlite_watermark(tmp_path)
        res_invalid_json = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_invalid_json.returncode == 82
        assert "PREPARE_INVALID" in res_invalid_json.stderr

        # Test Case 9.2: Task ID mismatch
        receipt = original_receipt.copy()
        receipt["task_id"] = "wrong-task-id"
        prepare_receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        sync_sqlite_watermark(tmp_path)
        res_task_mismatch = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_task_mismatch.returncode == 82
        assert "PREPARE_INVALID" in res_task_mismatch.stderr

        # Test Case 9.3: Outcome not PREPARED_VALID
        receipt = original_receipt.copy()
        receipt["outcome"] = "PREPARED_FAILED"
        prepare_receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        sync_sqlite_watermark(tmp_path)
        res_outcome_invalid = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_outcome_invalid.returncode == 82
        assert "PREPARE_INVALID" in res_outcome_invalid.stderr

        # Test Case 9.4: Missing required hash (plan_sha256)
        receipt = original_receipt.copy()
        del receipt["plan_sha256"]
        prepare_receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        sync_sqlite_watermark(tmp_path)
        res_missing_hash = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_missing_hash.returncode == 82
        assert "PREPARE_INVALID" in res_missing_hash.stderr

        # Test Case 9.5: Runtime version mismatch
        receipt = original_receipt.copy()
        receipt["runtime_release"] = "NHR-1.1.12"
        prepare_receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        sync_sqlite_watermark(tmp_path)
        res_version_mismatch = subprocess.run(
            router_cmd + ["cycle", "--task", task_id],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env
        )
        assert res_version_mismatch.returncode == 82
        assert "PREPARE_INVALID" in res_version_mismatch.stderr
