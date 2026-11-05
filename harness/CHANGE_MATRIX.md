# Harness Change Matrix

Tài liệu này hướng dẫn khi sửa đổi thành phần nào của Harness thì bắt buộc phải chạy bộ kiểm thử tương ứng và cập nhật tài liệu liên quan.

| Thay đổi | File source cần sửa | Kiểm thử bắt buộc | Tài liệu phải cập nhật |
|---|---|---|---|
| Thêm CLI command | `src/.../cli.py` | CLI parity, binary smoke | `FLOW.md`, command policy |
| Đổi runtime routing | `runtime_router.py`, `runtime_registry.yaml` | fail-closed matrix | `FLOW.md` |
| Đổi phase lifecycle | application services | lifecycle tests | `FLOW.md` |
| Đổi task contract | schema + template | schema tests | `FLOW.md`, README |
| Đổi docs routing | `documentation_routing.yaml` | docs routing tests | `FLOW.md` |
| Đổi exit code | `exit_codes.yaml` | negative-path tests | README |
| Đổi retry policy | `retry_policy.yaml` | Bounded retry tests | FLOW.md |
| Đổi release build | `build_release.py` | binary reproducibility | README |
