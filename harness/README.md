# Harness Hub

Thư mục quản lý tập trung toàn bộ mã nguồn, cấu hình, template, schema, script, kiểm thử của Harness.

Xem các tài liệu chi tiết:
- [FLOW.md](FLOW.md): Sơ đồ luồng hoạt động canonical của Harness.
- [CHANGE_MATRIX.md](CHANGE_MATRIX.md): Hướng dẫn chỉnh sửa các thành phần và ma trận kiểm thử bắt buộc.
- [harness_manifest.yaml](harness_manifest.yaml): Khai báo tất cả các vị trí tài nguyên thuộc Harness.

## Cấu trúc thư mục

```text
harness/
├── config/             # Các tệp cấu hình hệ thống
├── src/                # Mã nguồn Python của Harness runtime
├── schemas/            # Định nghĩa JSON schemas
├── templates/          # Các tệp mẫu task contract, doc contract...
├── scripts/            # Scripts tự động hóa, build và smoke test
├── tests/              # Bộ kiểm thử unit, integration, adversarial
└── generated/          # Tài liệu tự động sinh
```
