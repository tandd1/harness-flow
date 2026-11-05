# Anti-Patchwork, Bidirectional Symmetry & Control Flow Integrity Policy

> **Trạng thái:** NORMATIVE (Bắt buộc)  
> **Cơ chế áp dụng:** Ràng buộc toàn bộ Agent (Maker, Checker, Arbiter) trong quá trình Phân tích (Analysis), Đặc tả (Specification), Viết mã (Implementation) và Kiểm định mã nguồn (Code Audit).

---

## 1. Bối Cảnh & Mục Tiêu

Trong các hệ thống giao dịch tự động phức tạp như Nautilus-V2, các lỗi logic thường bị "vá víu" bằng cách:
1. Thêm cờ bỏ qua cục bộ (`bypass_flag`, `neutral_pass`) để giải quyết tạm thời một hướng lệnh (ví dụ: cho qua lệnh SHORT vì chưa viết luận điểm cho Short).
2. Thêm các nhánh `if/else` can thiệp chéo tầng (ví dụ: biến State Machine vốn chỉ kiểm tra điều kiện tĩnh thành trọng tài phán xử xung đột giữa HMM và EdgeEngine).
3. Đưa ra các giải pháp "ăn xổi" (Duct-Tape / Patchwork) làm biến dạng luồng điều khiển, dẫn tới bùng nổ tổ hợp điều kiện ($O(N \times M)$) và biến code thành một ma trận spaghetti không thể bảo trì.

Chính sách này xác lập các nguyên tắc và chốt chặn bắt buộc để **ngăn chặn triệt để tư duy chắp vá** và **đảm bảo tính đối xứng đa chiều từ nguyên lý đầu (first-principles)**.

---

## 2. Các Bất Biến Cốt Lõi (Core Invariants)

### Invariant 1: First-Principles Bidirectional Symmetry (Tính Đối Xứng Đa Chiều Từ Gốc)
- Mọi logic liên quan đến:
  - Hướng vị thế: `LONG` $\leftrightarrow$ `SHORT`
  - Chế độ thị trường: `BULL` $\leftrightarrow$ `BEAR` (và `EXPANSION` $\leftrightarrow$ `COMPRESSION`)
  - Vòng đời lệnh: `ENTRY` $\leftrightarrow$ `EXIT`
  - Động lượng dòng tiền: `OBI > 0` $\leftrightarrow$ `OBI < 0`, `CVD Slope > 0` $\leftrightarrow$ `CVD Slope < 0`
- **BẮT BUỘC** phải được thiết kế và kiểm thử đối xứng ở cấp độ mô hình và toán học.
- **NGHIÊM CẤM** áp đặt giả định một chiều ("Long-only bias"), ví dụ như xây dựng ma trận hội tụ (Confluence Matrix) chỉ cho LONG rồi cho SHORT đi qua "cửa ngách", hoặc hardcode chỉ số volume/orderbook theo chiều Mua.

### Invariant 2: Anti-Patchwork & Control Flow Integrity (Chống Chắp Vá & Bảo Toàn Luồng)
- **Sửa đúng Canonical Owner**: Sửa lỗi tại đúng module/class sở hữu logic đó. Tuyệt đối không thêm các nhánh rẽ lách luật (workaround) ở tầng hạ nguồn.
- **Không xâm phạm ranh giới tầng (Layer Purity)**:
  - Tầng **Signal / Edge Engine**: Phát hiện cơ hội và độ tin cậy.
  - Tầng **Consensus / Fusion**: Phân xử bất đồng giữa các mô hình (ví dụ: HMM ngược chiều EdgeEngine).
  - Tầng **State Machine / Gate**: Chỉ kiểm tra các điều kiện an toàn, margin, cooldown, và trạng thái tĩnh của tài khoản/ký quỹ. **CẤM** biến State Machine thành trọng tài phân xử tín hiệu.
  - Tầng **Sizing**: Tính toán khối lượng dựa trên ma trận rủi ro đồng nhất, không chứa logic quyết định vào/ra lệnh.
- **Chống bùng nổ tổ hợp (Combinatorial Explosion)**: Cấm thêm các nhánh `if/else` lồng nhau đa cấp giữa nhiều engine phân tích độc lập. Khi phát sinh xung đột giữa 2 engine, phải đưa về một Arbiter chuẩn hóa hoặc hàm tính trọng số Bayesian rõ ràng.
- **Thang Quyết Định Tối Giản (The Minimalist Decision Ladder — Ponytail Invariant)**:
  Trước khi viết hoặc thêm bất kỳ dòng mã nào, Agent bắt buộc phải leo qua 5 nấc quyết định và dừng ở nấc tối thiểu đầu tiên thỏa mãn:
  1. **YAGNI (You Aren't Gonna Need It)**: Task/Issue có thực sự yêu cầu không? Tuyệt đối không tự suy diễn thêm tính năng ngoại vi hay tạo thêm abstraction trừu tượng không ai đòi hỏi.
  2. **In-Codebase Reuse (Tái sử dụng có sẵn)**: Tìm trong codebase xem đã có hàm, class, hay gate tương đương chưa (dùng CodeGraph/Graphify). Tuyệt đối không viết lại logic trùng lặp (Zero Duplicate Implementations).
  3. **Standard Library First**: Sử dụng thư viện chuẩn của ngôn ngữ (Python stdlib, Rust core) trước khi tự viết helper functions hoặc utility files riêng.
  4. **Zero New Dependencies**: Không cài thêm package bên ngoài (`pip`, `cargo`) nếu hệ sinh thái hiện tại giải quyết được.
  5. **Shortest Working Diff (Sửa Đúng Canonical Owner)**: Sửa trực tiếp tại đúng file sở hữu logic với số dòng thay đổi tối thiểu cần thiết để đạt yêu cầu. Nghiêm cấm tạo wrapper, adapter hoặc file mới nếu in-place edit giải quyết được.
- **Giới Hạn Bất Khả Xâm Phạm (Hard Boundaries — Never Cut)**:
  Triết lý tối giản TUYỆT ĐỐI KHÔNG BAO GIỜ được dùng làm lý do để cắt giảm:
  1. Ranh giới an toàn Fail-Closed (Nghiêm cấm `except Exception: pass` hoặc gán fallback im lặng).
  2. Bất biến đơn vị vật lý và dải biên `[min, max]`.
  3. Kiểm thử đối xứng 2 chiều (Bidirectional Symmetry).

### Invariant 3: Zero Asymmetric Bypass (Không Cửa Ngách Bất Đối Xứng)
- Không được phép tạo ra các cơ chế bypass kiểu "nếu là SHORT thì bỏ qua kiểm tra vì chưa hỗ trợ".
- Nếu một tính năng chưa hỗ trợ đầy đủ 2 chiều (ví dụ: hệ thống chưa sẵn sàng cho SHORT), hệ thống phải **Fail-Closed** một cách minh bạch hoặc phải được thiết kế đầy đủ ma trận cho cả 2 chiều trước khi đưa vào sản xuất. Mọi giải pháp chuyển tiếp (interim bypass) nếu thực sự cần thiết đều bị coi là **Nợ Kỹ Thuật (Technical Debt)** và phải có thời hạn hoàn thành trong Story kế tiếp.

### Invariant 4: Aerospace Interface Coupling & Bilateral Contract (Bất Biến Ghép Nối Giao Diện Hàng Không Vũ Trụ — NASA/SP-2016-6105 & DO-178C §6.4.4.2)
- **Bilateral Contract Symmetry (Thỏa Thuận Ghép Nối Song Phương)**:
  - Cấm tuyệt đối việc thay đổi cấu trúc dữ liệu đơn phương (Unilateral schema change). Mọi thay đổi trường dữ liệu (DB column, JSON payload, Redis key, Event schema) phải được cập nhật đồng thời ở cả Producer và Consumer trong cùng một Task/Commit nguyên tử.
- **Physical Unit & Range Invariant (Bất Biến Đơn Vị & Giới Hạn Vật Lý)**:
  - Mọi trường dữ liệu số khi truyền qua ranh giới phân hệ (liên process, container, DB) bắt buộc phải có đơn vị vật lý tường minh (USD, bps, ns, base quantity) và dải biên giá trị `[min, max]`.
  - Nghiêm cấm ép kiểu ngầm không kiểm tra tràn số (như lỗi float64 sang int16 của Ariane 5). Nghiêm cấm chấp nhận `NaN`, `Infinity`, hoặc số âm đối với các đại lượng vật lý không âm (giá, khối lượng, độ trễ).
- **Fail-Closed Interface Boundary (Ranh Giới Ngắt An Toàn)**:
  - Khi phân hệ Consumer nhận dữ liệu sai schema, sai kiểu, thiếu trường bắt buộc, hoặc ngoài dải biên `[min, max]`: hệ thống **BẮT BUỘC NGẮT AN TOÀN (Safe Hold / Fail-Closed)** và bắn cảnh báo rõ ràng.
  - Nghiêm cấm dùng `try...except:` để gán giá trị giả (`0.0`, `True`) hoặc âm thầm bỏ qua (`pass`), vì điều này sẽ biến lỗi giao diện thành thảm họa ngầm ở tầng vận hành lệnh thực tế.

---

## 3. Checklist Tự Vấn Đa Chiều (Multi-Dimensional Self-Audit Checklist)

Trước khi thực hiện bất kỳ thay đổi mã nguồn nào, Agent (Maker) và Kiểm định viên (Checker/Arbiter) **bắt buộc phải trả lời 4 câu hỏi** sau trong tài liệu phân tích (`SPEC.md` / `Implementation Plan`):

| STT | Câu hỏi tự vấn | Tiêu chí đạt (Pass Criteria) | Dấu hiệu vi phạm (Red Flags) |
| :---: | :--- | :--- | :--- |
| **1** | **Tính Đối Xứng (Symmetry)** | Logic này khi lật ngược chiều (Long $\leftrightarrow$ Short, Bull $\leftrightarrow$ Bear) có hoạt động công bằng và chính xác không? | Chỉ test chiều Long; hardcode công thức dương (`> 0`); bỏ qua chiều Short. |
| **2** | **Tính Chắp Vá (Anti-Patchwork)** | Đây là giải pháp tận gốc (First-Principles) hay chỉ là một cờ bypass/quick-patch che đậy triệu chứng? | Dùng flag `is_short` để bypass gate; thêm `try...except pass` để lờ lỗi. |
| **3** | **Bảo Toàn Luồng (Control Flow)** | Trách nhiệm của class/function này có bị méo mó không? Có kéo logic của tầng khác vào đây không? | Đọc Redis của engine khác trong State Machine để tự quyết định override; biến filter thành decider. |
| **4** | **Nợ Kỹ Thuật (Future Debt)** | Đoạn code này có khiến lần sửa sau phải viết thêm hàng loạt `elif` phức tạp không? | Sinh ra cây điều kiện lồng nhau $O(N \times M)$ giữa các biến trạng thái không đồng nhất. |
| **5** | **Khớp Nối Giao Diện (Coupling & Units)** | Giao tiếp giữa module này với module khác có đảm bảo đơn vị vật lý, dải biên `[min, max]`, và fail-closed khi sai schema không? | Tự ý đổi tên cột/key mà không sửa Consumer; ép kiểu float sang int không kiểm tra; gán `0.0` khi lỗi ranh giới. |

---

## 4. Cơ Chế Kiểm Soát & Chế Tài Vi Phạm

1. **Sub-Gate 1D (Code Audit Policy)**:
   - Vi phạm Invariant 1 (Bất đối xứng logic gây tê liệt lệnh) $\rightarrow$ Phân loại lỗi **High**. Bắt buộc sửa trước khi commit.
   - Vi phạm Invariant 2 (Chắp vá phá vỡ ranh giới tầng hoặc biến dạng luồng) $\rightarrow$ Phân loại lỗi **High**. Bắt buộc refactor theo đúng canonical owner.
2. **C3 Arbiter Review**:
   - C3 Arbiter có quyền **VETO (Bác bỏ)** bất kỳ pull request/candidate commit nào có dấu hiệu "duct-tape" (chắp vá) mà không có lý do kiến trúc thỏa đáng được phê duyệt bởi Owner.

---

## 5. Chân Trang Trách Nhiệm Bắt Buộc (Mandatory Accountability Footer)

Nhằm thực thi nghiêm ngặt bất biến *Claims are Not Evidence* và loại bỏ triệt để ảo tưởng hoàn thành (Hallucinated Completion):
Mọi báo cáo kết quả của Agent (Maker) khi hoàn tất một Work Package, cũng như trong thẻ trạng thái `TASK_STATE_CARD.txt` và biên bản đóng task `docs/Traces/TRACE-*.md` trước khi gọi `harness close --action prepare`, **bắt buộc phải kết thúc bằng Chân Trang Trách Nhiệm**:

```markdown
### [ACCOUNTABILITY FOOTER]
- SKIPPED: [Những gì chủ động không làm để giữ diff tối giản và triệt tiêu scope creep]
- UNCHECKED: [Những gì máy chưa chạy thực tế, vd: chưa restart container Docker thật, mới chạy unit test mock]
- RISKS: [Rủi ro kỹ thuật tiềm ẩn hoặc điểm cần Owner chú ý khi phê duyệt]
```
