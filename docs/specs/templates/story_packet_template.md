---
story_id: story-YYYY-MM-DD-short-description
title: "Tên Story Packet Rõ Ràng"
project: nautilus-v2
github_issue: "#issue_number"
risk_lane: normal           # tiny | normal | high_risk
risk_flags:
  - "low_risk"
status: open                # open | in_progress | completed | cancelled
---

# Objective
Mô tả tóm tắt mục tiêu nghiệp vụ hoặc kỹ thuật mà Story này hướng tới (những gì cần giải quyết).

# Acceptance Criteria
Các tiêu chí nghiệm thu rõ ràng để xác nhận Story đã hoàn thành:
- [ ] Tiêu chí 1 (ví dụ: Tỷ lệ giao dịch chạy đúng logic).
- [ ] Tiêu chí 2 (ví dụ: Không xảy ra hiện tượng trễ timestamp).

# Proof Required
Các bằng chứng thực nghiệm bắt buộc phải có trong trace nghiệm thu:
- unit_test: tests/test_feature_xyz.py (pass)
- backtest: output/backtest_results_xyz.log (pass)

# Rollback Plan
Kịch bản và các bước phục hồi trạng thái hệ thống nếu triển khai thất bại:
1. Chạy lệnh: `git checkout main && git pull`
2. Restore cấu hình cũ từ tệp backup.
