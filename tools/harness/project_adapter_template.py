#!/usr/bin/env python3
"""
tools/harness/project_adapter_template.py
─────────────────────────────────────────
Mẫu tích hợp (Adapter) cho các dự án bên ngoài hoặc các module con của Nautilus
để ghi nhận trace và nạp tự động vào PostgreSQL DB của Harness OS.

Cách sử dụng:
1. Sao chép tệp này vào dự án của bạn làm adapter.
2. Thiết lập biến môi trường HARNESS_DB_URL hoặc POSTGRES_* trong tệp .env.
3. Sử dụng `HarnessAdapter` để ghi nhận các trace chạy test, tối ưu hóa hoặc triển khai.
"""

import os
import sys
import logging
from datetime import datetime, timezone
from pathlib import Path

# Cấu hình log tối giản
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("harness.adapter")

class HarnessAdapter:
    def __init__(self, db_url: str | None = None):
        """Khởi tạo adapter kết nối Harness DB."""
        self.db_url = db_url or os.getenv("HARNESS_DB_URL")
        if not self.db_url:
            # Fallback sang cấu hình của trading stack
            host = os.getenv("POSTGRES_HOST", "localhost")
            port = os.getenv("POSTGRES_PORT", "5432")
            db = os.getenv("POSTGRES_DB", "nautilus_trading")
            user = os.getenv("POSTGRES_USER", "nautilus_user")
            pw = os.getenv("POSTGRES_PASSWORD", "")
            self.db_url = f"postgresql://{user}:{pw}@{host}:{port}/{db}"

    def write_trace_markdown(
        self,
        output_dir: Path | str,
        trace_id: str,
        project: str,
        status: str,
        story_id: str | None = None,
        github_issue: str | None = None,
        risk_lane: str = "normal",
        objective: str = "",
        files_modified: list[str] = None,
        decisions: list[str] = None,
        proof_artifacts: list[str] = None,
        friction_tags: list[str] = None,
        lessons: list[str] = None,
    ) -> Path:
        """Sinh ra tệp trace Markdown chuẩn hóa trong thư mục output_dir."""
        output_path = Path(output_dir) / f"{trace_id}.md"
        
        now_str = datetime.now(timezone.utc).isoformat()
        
        lines = [
            f"# Trace: {trace_id}",
            "",
            f"- Status: {status}",
            f"- Project: {project}",
            f"- Risk lane: {risk_lane}",
        ]
        
        if story_id:
            lines.append(f"- Story Packet: {story_id}")
        if github_issue:
            lines.append(f"- GitHub Issue: {github_issue}")
            
        lines.extend([
            "- Agent: adapter-automation",
            f"- Started: {now_str}",
            f"- Ended: {now_str}",
            "",
            "## Objective",
            objective or "Không có mô tả mục tiêu.",
            "",
            "## Files modified",
        ])
        
        for f in (files_modified or []):
            lines.append(f"- `{f}`")
        if not files_modified:
            lines.append("Không có.")
            
        lines.extend(["", "## Decisions"])
        for d in (decisions or []):
            lines.append(f"- {d}")
        if not decisions:
            lines.append("Không có.")
            
        lines.extend(["", "## Proof"])
        for p in (proof_artifacts or []):
            lines.append(f"- {p}")
        if not proof_artifacts:
            lines.append("Không có.")
            
        lines.extend(["", "## Friction"])
        for fr in (friction_tags or []):
            lines.append(f"- `{fr}`")
        if not friction_tags:
            lines.append("`none`")
            
        lines.extend(["", "## Lesson"])
        for l in (lessons or []):
            lines.append(f"- {l}")
        if not lessons:
            lines.append("Không có.")
            
        output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        log.info("✓ Trace file generated at: %s", output_path)
        return output_path

    def import_to_db(self, trace_file: Path) -> bool:
        """Nạp trực tiếp tệp trace vừa tạo vào database Harness OS."""
        # Gọi trực tiếp import_trace từ tools/harness/import_trace.py
        sys.path.append(str(Path(__file__).parent.resolve()))
        try:
            from import_trace import import_trace
            success = import_trace(trace_file)
            if success:
                log.info("✓ Trace successfully imported into PostgreSQL DB.")
            return success
        except ImportError:
            log.error("import_trace.py not found on sys.path. Please copy it beside this adapter.")
            return False


if __name__ == "__main__":
    # Smoke test adapter
    adapter = HarnessAdapter()
    output_dir = Path("scratch")
    output_dir.mkdir(exist_ok=True)
    
    trace_path = adapter.write_trace_markdown(
        output_dir=output_dir,
        trace_id="trace-adapter-test",
        project="adapter-smoke-test",
        status="completed",
        objective="Smoke test project adapter automation.",
        decisions=["type=process decision=\"Chạy thử nghiệm Adapter mẫu\" review_after_days=7"],
        proof_artifacts=["unit_test: scratch/trace-adapter-test.md (pass)"]
    )
    print(f"Generated test file: {trace_path}")
