#!/usr/bin/env python3
"""
tools/harness/organize_harness.py
─────────────────────────────────
Sắp xếp các tệp tin Obsidian của Harness OS từ thư mục phẳng Harness_OS cũ:
- Traces, Stories, Specs, Decisions (nội bộ dự án) -> đưa về Repo local tại docs/
- Playbooks (tri thức chung) -> đưa về Obsidian chung tại Knowledge_Layer/Playbooks/

Hỗ trợ:
- Dry-run: Xem trước thay đổi.
- Execute: Thực thi di chuyển và sinh file migration_manifest.json.
- Rollback: Đọc file manifest để hoàn tác di chuyển về vị trí ban đầu.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [harness-organizer] %(levelname)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("harness.organizer")

# Thư mục gốc Obsidian & Repo
DEFAULT_OBSIDIAN_BASE = r"D:\Obsidian\MyVault\00_System\Personal_Engineering_OS"
OBSIDIAN_BASE = Path(os.getenv("HARNESS_OBSIDIAN_TRACES_DIR", DEFAULT_OBSIDIAN_BASE))
LEGACY_DIR = OBSIDIAN_BASE / "Harness_OS"

DOCS_ROOT = Path(os.getenv("HARNESS_DOCS_ROOT", "./docs"))
MANIFEST_PATH = DOCS_ROOT / "migration_manifest.json"

# Định nghĩa ánh xạ phân loại tệp tin và xác định nơi lưu (Obsidian hay Repo)
# Trả về bộ (subfolder, target_type) với target_type: 'obsidian' hoặc 'repo'
def classify_file(file_path: Path) -> tuple[str, str] | tuple[None, None]:
    name = file_path.name.lower()
    
    # 1. Playbooks (Shared Knowledge -> Obsidian)
    if name.startswith("playbook-") and name.endswith(".md"):
        return "Knowledge_Layer/Playbooks", "obsidian"
        
    # 2. Traces (Project specific -> Repo docs)
    if name.endswith("-trace.md") or name.endswith("-completion-trace.md"):
        return "Traces", "repo"
        
    # 3. Stories (Project specific -> Repo docs)
    if (name.startswith("story-") or name.endswith("-story.md") or "story-packet" in name) and name.endswith(".md"):
        if "template" not in name:
            return "Stories", "repo"
            
    # 4. Specs & Plans (Project specific -> Repo docs)
    if name.endswith("-spec.md"):
        return "Specs", "repo"
        
    if name.endswith("-implementation-plan.md"):
        return "Implementation_Plans", "repo"

    # 5. Project specific Decisions (Repo docs)
    if name.startswith("dec-") and name.endswith(".md"):
        return "Decisions", "repo"
        
    # 6. Templates (Repo docs)
    if "template" in name and name.endswith(".md"):
        return "Specs/Templates", "repo"

    return None, None

def run_dry_run() -> None:
    if not LEGACY_DIR.exists():
        log.warning("Legacy directory does not exist: %s. Nothing to dry-run.", LEGACY_DIR)
        return
        
    log.info("--- DRY RUN: Previewing Harness OS Multi-Project File Migration ---")
    log.info("Obsidian Base: %s", OBSIDIAN_BASE)
    log.info("Repo Docs Root: %s", DOCS_ROOT.absolute())
    log.info("Legacy Folder: %s", LEGACY_DIR)
    
    files = [f for f in LEGACY_DIR.iterdir() if f.is_file()]
    if not files:
        log.info("No files found in legacy directory.")
        return
        
    categorized_count = 0
    for file in sorted(files):
        dest_subfolder, target_type = classify_file(file)
        if dest_subfolder and target_type:
            dest_root = OBSIDIAN_BASE if target_type == "obsidian" else DOCS_ROOT
            log.info("  [MOVE] %s -> [%s] %s/", file.name, target_type.upper(), dest_subfolder)
            categorized_count += 1
        else:
            log.info("  [KEEP] %s (Unclassified)", file.name)
            
    log.info("Dry-run complete. Total files to move: %d/%d", categorized_count, len(files))

def run_execute() -> None:
    if not LEGACY_DIR.exists():
        log.error("Legacy directory does not exist: %s", LEGACY_DIR)
        return
        
    files = [f for f in LEGACY_DIR.iterdir() if f.is_file()]
    if not files:
        log.info("No files in legacy directory to migrate.")
        return
        
    log.info("Starting file migration to Repo Docs and Obsidian...")
    DOCS_ROOT.mkdir(parents=True, exist_ok=True)
    
    # Khởi tạo manifest
    manifest_data = {
        "migration_time": datetime.now(timezone.utc).isoformat(),
        "obsidian_base": str(OBSIDIAN_BASE.absolute()),
        "repo_docs_root": str(DOCS_ROOT.absolute()),
        "moves": []
    }
    
    moved_count = 0
    for file in sorted(files):
        dest_subfolder, target_type = classify_file(file)
        if not dest_subfolder or not target_type:
            log.info("Skipping unclassified file: %s", file.name)
            continue
            
        dest_root = OBSIDIAN_BASE if target_type == "obsidian" else DOCS_ROOT
        target_dir = dest_root / dest_subfolder
        target_dir.mkdir(parents=True, exist_ok=True)
        
        target_path = target_dir / file.name
        
        try:
            log.info("Moving [%s]: %s -> %s", target_type.upper(), file.name, dest_subfolder)
            shutil.move(str(file.absolute()), str(target_path.absolute()))
            
            # Ghi nhận vào manifest (lưu đường dẫn tuyệt đối để rollback chính xác liên ổ đĩa)
            manifest_data["moves"].append({
                "filename": file.name,
                "from_path": str(file.absolute()),
                "to_path": str(target_path.absolute())
            })
            moved_count += 1
        except Exception as exc:
            log.error("Failed to move file %s: %s", file.name, exc)
            
    # Ghi manifest nếu có di chuyển
    if moved_count > 0:
        try:
            MANIFEST_PATH.write_text(json.dumps(manifest_data, indent=2, ensure_ascii=False), encoding="utf-8")
            log.info("✓ Migration complete. Manifest written to: %s", MANIFEST_PATH)
        except Exception as exc:
            log.error("Failed to write migration manifest: %s", exc)
    else:
        log.info("No files were moved.")
        
    log.info("Successfully migrated %d files.", moved_count)

def run_rollback() -> None:
    if not MANIFEST_PATH.exists():
        log.error("Migration manifest file not found: %s. Cannot rollback.", MANIFEST_PATH)
        return
        
    log.info("Starting rollback using manifest: %s", MANIFEST_PATH)
    
    try:
        manifest_data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        log.error("Failed to read manifest file: %s", exc)
        return
        
    moves = manifest_data.get("moves", [])
    if not moves:
        log.warning("No move records found in manifest.")
        return
        
    log.info("Found %d file moves in manifest. Restoring...", len(moves))
    
    rollback_count = 0
    for move in reversed(moves):
        filename = move["filename"]
        current_path = Path(move["to_path"])
        legacy_path = Path(move["from_path"])
        
        if not current_path.exists():
            log.warning("File to restore not found: %s. Skipping.", current_path)
            continue
            
        # Đảm bảo thư mục đích cũ tồn tại
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        
        try:
            log.info("Restoring: %s -> %s", current_path.name, legacy_path)
            shutil.move(str(current_path.absolute()), str(legacy_path.absolute()))
            rollback_count += 1
        except Exception as exc:
            log.error("Failed to restore file %s: %s", filename, exc)
            
    log.info("Restored %d/%d files.", rollback_count, len(moves))
    
    # Xóa manifest sau khi rollback thành công
    if rollback_count == len(moves):
        try:
            MANIFEST_PATH.unlink()
            log.info("✓ Rollback complete. Manifest file deleted.")
        except Exception as exc:
            log.error("Failed to delete manifest file: %s", exc)
    else:
        log.warning("Rollback partially completed. Manifest file preserved.")

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="organize_harness",
        description="Sắp xếp và tổ chức các tệp Obsidian và Repo cho Harness OS."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="Xem trước các thay đổi và vị trí di chuyển file."
    )
    group.add_argument(
        "--execute",
        action="store_true",
        help="Thực thi di chuyển file và ghi nhận manifest."
    )
    group.add_argument(
        "--rollback",
        action="store_true",
        help="Đọc manifest để trả các file về vị trí ban đầu."
    )
    
    args = parser.parse_args()
    
    if args.dry_run:
        run_dry_run()
    elif args.execute:
        run_execute()
    elif args.rollback:
        run_rollback()

if __name__ == "__main__":
    main()
