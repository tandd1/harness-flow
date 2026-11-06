# SỔ CÁI BÀI HỌC KỸ THUẬT LIÊN KHO (`ENGINEERING_LESSONS_LEDGER.md`)
## Trí Nhớ Dài Hạn `HSM8 Learning Loop` Được Tự Động Nạp Vào Bước `Prepare Worktree` (`WT-1` $\longrightarrow$ `WT-6`)

- **Tài liệu gốc tại `D:\harness-flow`**: [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md)
- **Bản đồng bộ thực thi tại `D:\nautilus-rust-v2`**: [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/nautilus-rust-v2/docs/traces/ENGINEERING_LESSONS_LEDGER.md)
- **Cơ chế kích hoạt tự động**:
  1. **Khi chạy `--prepare-wt <WT-1..WT-6>`**: Máy tự động lọc các bài học có nhãn `[ALL]` và `[WT-X]` dưới đây để in ra màn hình bắt buộc Agent đọc trước khi viết dòng code đầu tiên.
  2. **Khi chạy `--complete-seal <WT-1..WT-6>`**: Máy tự động trích xuất mục `## [LESSON_CANDIDATES]` từ file `docs/traces/TRACE_WT<X>_*.md` và ghi nối (append) vào sổ cái này để các Worktree tiếp theo tự động thừa hưởng!

---

## 1. Các Bài Học Xương Máu Cốt Lõi Đúc Kết Từ Quá Khứ (`Past Failure Signatures`)

| Mã Bài Học | Phạm Vi Áp Dụng | Lỗi Từng Vấp Phải (`Failure Signature`) | Quy Tắc Phòng Tránh Bắt Buộc Khi Code (`Mandatory Prevention Rule`) |
| :---: | :---: | :--- | :--- |
| **`L-001`** | `[ALL]` | **Bịa giá trị mặc định khi thiếu dữ liệu đầu vào (`Silent Fallback / Fake Default`)**: Agent tự ý gán `equity = 10000.0` hoặc trả về `0.0` khi gặp `None`/`NaN` làm sai lệch hoàn toàn tính toán rủi ro. | Mọi hàm nhận số thực (`f64`) phải kiểm tra `.is_finite()` ngay ở dòng đầu tiên; nếu thiếu dữ liệu hoặc gặp `NaN`/`Inf` hoặc vượt biên `[min, max]`, bắt buộc trả về `Err(...)` hoặc `Reject` (`Fail-Closed`). |
| **`L-002`** | `[ALL]` | **Gắn tên phiên bản chiến lược cứng (`v7`, `v11`, `v7_v11`) vào file thành phần dùng chung**: Làm cho các bộ lọc/cổng kiểm tra không thể tái sử dụng khi thêm chiến lược mới. | Chỉ đặt code điều phối chiến thuật ở file chính (`main.rs` & `module-b-strategy-core/src/lib.rs`). Toàn bộ file thành phần phải bắt đầu bằng `shared_` và tuyệt đối không chứa `v7` hay `v11`. |
| **`L-003`** | `[WT-1]` | **Lệch tên trường JSON giữa struct Rust và file cấu hình thật trong `configs/symbols/*.json`**: Viết struct tưởng tượng không đọc được file `BTCUSDT.json` thật. | Trong bài test của `WT-1` (`common-icd`), bắt buộc dùng `std::fs::read_to_string` nạp trực tiếp file `configs/symbols/BTCUSDT.json` thật trên đĩa để kiểm chứng `serde_json::from_str`. |
| **`L-004`** | `[WT-2]` | **Lệch tên bảng/cột SQL giữa code Rust và file `.sql` trong `sql/postgres_trading/` & `sql/timescale_ticks/`**: Viết câu lệnh SQL bằng trí nhớ dẫn đến lỗi lúc chạy thật. | Trong bài test của `WT-2` (`module-a-data-plane`), bắt buộc đọc trực tiếp nội dung file `.sql` thật trên đĩa và đối chiếu tên bảng/cột với câu truy vấn của Repository. |
| **`L-005`** | `[WT-3]` | **Đặt tên các bộ lọc/cổng kiểm tra lộn xộn không biết file nào chạy trước, file nào chạy sau**: Gây nhầm lẫn thứ tự đường ống chiến thuật và cấp phát bộ nhớ động (`Vec`/`HashMap`) trên luồng nóng. | Bắt buộc đặt tên theo đúng thứ tự `shared_step00_symbol_param_loader.rs` $\to$ `shared_step06_four_way_exit_router_gate.rs` và không cấp phát bộ nhớ động trên luồng nóng (`Zero-Allocation Hot-Path`). |
| **`L-006`** | `[WT-4]` | **Rò rỉ dữ liệu tương lai (`Lookahead Bias`) khi chia cửa sổ Walk-Forward**: Cửa sổ Out-of-Sample chồng lấn lên cửa sổ In-Sample làm kết quả Backtest đẹp giả tạo. | Trong `shared_walk_forward_optimizer.rs` (`WT-4`), bắt buộc kiểm tra điều kiện bất biến `train_end_ts < test_start_ts` và kiểm định độ bền hàng xóm `neighbor_ratio <= 1.35`. |
| **`L-007`** | `[WT-5]` | **Bão tin nhắn Telegram hoặc mất cảnh báo khẩn cấp (`Critical`) khi bộ đệm Redis đầy**: Khi thị trường biến động mạnh, tin nhắn thông thường làm tràn hàng đợi, đẩy mất tin cảnh báo ngắt mạch. | Trong `WT-5` (`module-d-telemetry`), bộ đệm `BoundedTelemetrySpooler` khi đầy chỉ được phép loại bỏ tin `Low`/`Normal`, tuyệt đối bảo toàn 100% tin `Critical`. |
| **`L-008`** | `[WT-6]` | **Đặt lệnh mở vị thế trước khi ghi nhật ký WAL hoặc quên kiểm tra 4 tầng cổng rủi ro theo thứ tự**: Khi mất điện hoặc rớt mạng, vị thế nằm trần trên sàn không có Stop-Loss. | Trong `WT-6` (`module-e-risk-recon`), bắt buộc thực thi theo đúng thứ tự `shared_risk_gate01` (Drawdown) $\to$ `gate02` (Portfolio Exposure) $\to$ `gate03` (Persist-Before-Dispatch WAL) $\to$ `gate04` (60s 3-Way Reconciler). |
