"""Manage Nautilus resume cards and checklist index.

This helper is intentionally non-invasive: it reads and writes only
`.harness/resume` by default and does not call Harness lifecycle commands.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_ROOT = Path(".harness") / "resume"
SECRET_NAME_RE = re.compile(r"(?i)(password|token|secret|dsn|db_url|credential)")
STATUS_VALUES = {
    "ready_to_resume",
    "waiting_user",
    "waiting_owner",
    "blocked",
    "in_progress",
    "closed",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def mask_secret_like(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: "***" if SECRET_NAME_RE.search(str(key)) else mask_secret_like(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [mask_secret_like(item) for item in value]
    if isinstance(value, str) and SECRET_NAME_RE.search(value):
        return "***"
    return value


def run_git(args: list[str]) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return ""
    return result.stdout.strip()


def repo_defaults() -> dict[str, str]:
    return {
        "worktree_path": str(Path.cwd()),
        "branch": run_git(["branch", "--show-current"]),
        "head_sha": run_git(["rev-parse", "HEAD"]),
    }


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    tmp_path.replace(path)


def load_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def card_path(root: Path, task_id: str) -> Path:
    safe_id = task_id.replace("/", "_").replace("\\", "_")
    return root / "cards" / f"{safe_id}.json"


def index_path(root: Path) -> Path:
    return root / "index.json"


def build_card(args: argparse.Namespace, existing: dict[str, Any] | None = None) -> dict[str, Any]:
    defaults = repo_defaults()
    base = existing or {}
    now = utc_now()
    task_id = args.task_id
    title = args.title or base.get("title") or task_id
    next_action = args.next_action if args.next_action is not None else base.get("next_action", "")
    card = {
        "schema_version": 1,
        "task_id": task_id,
        "title": title,
        "status": args.status or base.get("status", "ready_to_resume"),
        "phase": args.phase if args.phase is not None else base.get("phase", "unknown"),
        "worktree_path": args.worktree_path or base.get("worktree_path") or defaults["worktree_path"],
        "branch": args.branch or base.get("branch") or defaults["branch"],
        "head_sha": args.head_sha or base.get("head_sha") or defaults["head_sha"],
        "objective": args.objective if args.objective is not None else base.get("objective", ""),
        "last_verified_command": (
            args.last_verified_command
            if args.last_verified_command is not None
            else base.get("last_verified_command", "")
        ),
        "durable_artifacts": args.artifact or base.get("durable_artifacts", []),
        "decisions": args.decision or base.get("decisions", []),
        "blockers": args.blocker or base.get("blockers", []),
        "next_action": next_action,
        "forbidden_actions": args.forbidden_action
        or base.get(
            "forbidden_actions",
            [
                "Do not search for secrets or credentials.",
                "Do not mutate Harness lifecycle gates without an approved task contract.",
            ],
        ),
        "resume_prompt": args.resume_prompt
        or base.get(
            "resume_prompt",
            f"Resume {task_id} from .harness/resume/cards/{task_id}.json. "
            "Verify branch, HEAD, task state, and next_action before making changes.",
        ),
        "updated_at": now,
    }
    optional_fields = {
        "run_id": args.run_id,
        "issue_id": args.issue_id,
        "risk_lane": args.risk_lane,
        "notes": args.note,
    }
    for key, value in optional_fields.items():
        if value is not None:
            card[key] = value
        elif key in base:
            card[key] = base[key]
    if card["status"] not in STATUS_VALUES:
        raise SystemExit(f"Unsupported status: {card['status']}")
    return mask_secret_like(card)


def rebuild_index(root: Path) -> dict[str, Any]:
    cards_dir = root / "cards"
    items = []
    if cards_dir.exists():
        for path in sorted(cards_dir.glob("*.json")):
            card = load_json(path, {})
            if not card:
                continue
            items.append(
                {
                    "task_id": card.get("task_id", path.stem),
                    "title": card.get("title", path.stem),
                    "status": card.get("status", "ready_to_resume"),
                    "phase": card.get("phase", "unknown"),
                    "worktree_path": card.get("worktree_path", ""),
                    "next_action": card.get("next_action", ""),
                    "card_path": str(path.as_posix()),
                    "updated_at": card.get("updated_at", ""),
                }
            )
    items.sort(key=lambda item: item.get("updated_at", ""), reverse=True)
    index = {"schema_version": 1, "updated_at": utc_now(), "items": items}
    atomic_write_json(index_path(root), index)
    return index


def upsert(args: argparse.Namespace) -> None:
    root = Path(args.root)
    path = card_path(root, args.task_id)
    existing = load_json(path, {}) if path.exists() else {}
    card = build_card(args, existing=existing)
    atomic_write_json(path, card)
    rebuild_index(root)
    print(f"updated {path.as_posix()}")


def render_list(args: argparse.Namespace) -> None:
    root = Path(args.root)
    index = rebuild_index(root)
    items = index["items"]
    if args.status:
        items = [item for item in items if item["status"] == args.status]
    if args.json:
        print(json.dumps({"schema_version": 1, "items": items}, indent=2))
        return
    if not items:
        print("No resume cards found.")
        return
    for item in items:
        print(f"[ ] {item['task_id']} {item['status']} - {item['title']}")
        print(f"    phase: {item['phase']} | worktree: {item['worktree_path']}")
        print(f"    next: {item['next_action']}")


def show(args: argparse.Namespace) -> None:
    root = Path(args.root)
    path = card_path(root, args.task_id)
    if not path.exists():
        raise SystemExit(f"Resume card not found: {path.as_posix()}")
    print(path.read_text(encoding="utf-8"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="resume state root")
    subparsers = parser.add_subparsers(dest="command", required=True)

    upsert_parser = subparsers.add_parser("upsert", help="create or update one resume card")
    upsert_parser.add_argument("--task-id", required=True)
    upsert_parser.add_argument("--title")
    upsert_parser.add_argument("--status", choices=sorted(STATUS_VALUES))
    upsert_parser.add_argument("--phase")
    upsert_parser.add_argument("--worktree-path")
    upsert_parser.add_argument("--branch")
    upsert_parser.add_argument("--head-sha")
    upsert_parser.add_argument("--objective")
    upsert_parser.add_argument("--last-verified-command")
    upsert_parser.add_argument("--artifact", action="append")
    upsert_parser.add_argument("--decision", action="append")
    upsert_parser.add_argument("--blocker", action="append")
    upsert_parser.add_argument("--next-action")
    upsert_parser.add_argument("--forbidden-action", action="append")
    upsert_parser.add_argument("--resume-prompt")
    upsert_parser.add_argument("--run-id")
    upsert_parser.add_argument("--issue-id")
    upsert_parser.add_argument("--risk-lane")
    upsert_parser.add_argument("--note", action="append")
    upsert_parser.set_defaults(func=upsert)

    list_parser = subparsers.add_parser("list", help="render the resume checklist")
    list_parser.add_argument("--status", choices=sorted(STATUS_VALUES))
    list_parser.add_argument("--json", action="store_true")
    list_parser.set_defaults(func=render_list)

    show_parser = subparsers.add_parser("show", help="print one resume card")
    show_parser.add_argument("--task-id", required=True)
    show_parser.set_defaults(func=show)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
