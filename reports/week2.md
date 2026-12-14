# Báo cáo Tuần 2 - SP32: Phát hiện agent Byzantine [WP7, EXT]

- Học viên: Nguyễn Phương Anh Tú (MSHV: 2611328, lớp KMT26A)
- GitHub: `8syncdev`
- Nhánh trên `phunghx/BlockChain`: `sp32-nguyen-phuong-anh-tu` (`subprojects/sp32-byzantine-agent-detection/`)
- Repo công khai đối chiếu: `https://github.com/8syncdev/sp32-byzantine-agent-detection`
- Kỳ báo cáo: Tuần 2 (M2: mở rộng bộ phát hiện, tích hợp dữ liệu Week 6, đo thực nghiệm tải cao và độ nhạy nhiễu)

## 1. Bảng số giờ thực hiện Tuần 2

| Hạng mục công việc | Số giờ | Kết quả cụ thể |
|---|---:|---|
| Đưa SP32 vào cấu trúc repo lớp `phunghx/BlockChain` và cấu hình CI `.github/workflows/sp32.yml` | 1.5 | Tạo thư mục `subprojects/sp32-byzantine-agent-detection/`, đẩy nhánh `sp32-nguyen-phuong-anh-tu` và mở PR về `main` |
| Bổ sung phát hiện equivocation, theo dõi `ABSTAIN` kéo dài và adapter payload SP08 | 3.0 | Cập nhật `detector.py`, `signals.py`, `slashing_adapter.py`, giữ nguyên tương thích schema v1.0.0 |
| Viết adapter tích hợp dữ liệu và 3 analyst của `labs/week06/agentchain.py` | 2.0 | Tạo `week06_adapter.py`, chạy trên `labs/week06/data/flows.csv`, bắt đúng `analyst-x` ở alert thứ 5 |
| Chạy 3 bộ đo thực nghiệm (quét nhiễu 0-25%, phân bố độ trễ 30 seed, tải 20.000 quan sát) | 2.5 | Tạo `benchmark_w2.py`, lưu log tái lập trong `evidence/week2/` |
| Bổ sung 8 test mới (tổng 23 test) và tổng hợp báo cáo Tuần 2 | 1.5 | `pytest -v` qua 23/23 trong 0.26s, ghi nhận rõ giới hạn khi nhiễu ngẫu nhiên đạt 15-25% |
| **Tổng cộng Tuần 2** | **10.5** | Hoàn tất đủ mục tiêu kế hoạch Tuần 2 |

## 2. Những điểm đã hoàn thành trong Tuần 2

1. **Đưa SP32 vào repo lớp `phunghx/BlockChain` theo bố cục chuẩn:**
   - Tạo nhánh `sp32-nguyen-phuong-anh-tu` từ `main`, đặt mã nguồn tại `subprojects/sp32-byzantine-agent-detection/` và thêm workflow `.github/workflows/sp32.yml` chạy `pytest -v`, `demo.py` và `week06_adapter.py`.
   - Đọc trực tiếp schema `reputation_event.schema.json` và `_defs.schema.json` từ PR #1 (`sp08-kien`) để viết hàm `to_sp08_update_payload()` xuất đúng trường `agent_did`, `outcome="ByzantineVote"` (`outcome_index=2`), `delta_bp` (basis points trong `[-10000, 0]`) và `ref` 32-byte.

2. **Mở rộng bộ phát hiện nhưng giữ nguyên schema v1.0.0 đã chốt ở M1:**
   - **Phát hiện equivocation tức thì:** khi cùng một cặp `(agent_id, alert_id)` xuất hiện hai lần với lá phiếu xung đột (`CONFIRM` vs `REJECT`) hoặc `evidence_digest` khác nhau, detector lưu bằng chứng vào `equivocation_proofs` và phát ngay cờ `CRITICAL` gửi SP20 (`alerts_observed=1`), thay vì bỏ qua như bản tin lặp giống hệt nhau.
   - **Theo dõi `ABSTAIN` kéo dài (tùy chọn bật qua `abstain_rate_threshold`):** giữ mặc định `None` để không phá hành vi v1.0.0; khi bật ngưỡng `0.70`, agent né biểu quyết kéo dài bị gắn cờ `WARNING` gửi SP08, trong khi agent trung thực chỉ bỏ phiếu trắng rải rác (25%) không bị gắn cờ nhầm.
   - **Kiểm thử tấn công bật-tắt (on-off) và agent vào muộn (late joiner):** cửa sổ trượt `window_size=12` đẩy dần các vòng trung thực cũ ra ngoài nên bắt được agent đổi trạng thái sau giai đoạn khởi động; agent trung thực tham gia muộn không bị phạt nhầm.

3. **Tích hợp chạy thật với `labs/week06/agentchain.py` (`week06_adapter.py`):**
   - Đọc trực tiếp `labs/week06/data/flows.csv`, tái dựng đúng logic phán đoán của `RuleAnalyst`, `ReasoningAnalyst` và `CompromisedAnalyst` (`analyst-x`) qua 4 chu kỳ (8 alert).
   - Kết quả ghi lại tại `evidence/week2/week06_integration.txt`: SP32 bắt đúng `analyst-x` sau 5 alert (`SP32-FLAG-0001`, mức `CRITICAL`, `delta_bp=-3500`, `outcome="ByzantineVote"`), 0 cảnh báo giả trên `rule-analyst` và `llm-analyst`.

## 3. Kết quả đo thực nghiệm và kiểm thử (tái lập trong `evidence/week2/`)

- **Kiểm thử tự động (`evidence/week2/pytest_sp32.txt`):** `23 passed in 0.26s` (12 test cốt lõi + 3 test schema Draft 2020-12 + 8 test mở rộng Tuần 2).

### 3.1. Quét nhiễu `honest-but-wrong` nhiều mức (30 seed x 30 alert x 4 agent = 120 agent/mức)

| Tỷ lệ lỗi ngẫu nhiên | Số cảnh báo giả | Tổng số agent trung thực | FPR | Số seed có FP |
|---:|---:|---:|---:|---:|
| 0% | 0 | 120 | 0.0000 | 0/30 |
| 5% | 0 | 120 | 0.0000 | 0/30 |
| 10% | 0 | 120 | 0.0000 | 0/30 |
| 15% | 6 | 120 | 0.0500 | 6/30 |
| 20% | 13 | 120 | 0.1083 | 11/30 |
| 25% | 23 | 120 | 0.1917 | 16/30 |

**Phân tích trung thực giới hạn phát hiện được:** ở mức nhiễu 0-10%, FPR bằng 0 tuyệt đối. Tuy nhiên từ 15% trở lên, FPR tăng từ 5.0% lên 19.2%. Nguyên nhân trực tiếp là mẫu khởi tạo `min_alerts_before_flag=5` còn nhỏ: với lỗi Bernoulli độc lập 20-25%, xác suất rơi trúng một cụm 3 lỗi liên tiếp trong 5 alert đầu (`3/5 = 0.60 >= divergence_threshold = 0.55`) đủ lớn để kích hoạt nhầm dù tỷ lệ lỗi dài hạn vẫn dưới ngưỡng. Đây là đánh đổi rõ ràng giữa độ trễ bắt sớm và tỷ lệ báo nhầm khi nhiễu cao; Tuần 3 em sẽ thử tăng `min_alerts_before_flag` lên 8 và thêm cận tin cậy nhị thức (Wilson lower bound) rồi so sánh lại đường cong FPR và độ trễ.

### 3.2. Phân bố độ trễ phát hiện theo loại tấn công (30 seed x 30 alert, 0/90 FP trên agent trung thực)

| Hồ sơ tấn công | Tỷ lệ phát hiện | Min (alert) | Trung vị | P95 | Max |
|---|---:|---:|---:|---:|---:|
| `byz_liar` (lệch phiếu + bằng chứng giả, p=0.85) | 30/30 (100%) | 5 | 5.0 | 5.0 | 5 |
| `byz_staller` (trễ > 800 ms, p=0.80) | 30/30 (100%) | 5 | 5.0 | 12.2 | 18 |
| `byz_colluder_a` (thông đồng phiếu sai, p=0.75) | 30/30 (100%) | 5 | 5.0 | 6.0 | 6 |
| `byz_abstain` (bỏ phiếu trắng kéo dài, p=0.85) | 30/30 (100%) | 5 | 5.0 | 8.65 | 17 |
| `byz_on_off` (6 vòng đầu trung thực, từ vòng 6 tấn công) | 30/30 (100%) | 12 | 13.0 | 13.0 | 13 |

### 3.3. Chạy tải cao (1.000 vòng x 20 agent = 20.000 quan sát)

- Thời gian xử lý toàn bộ 20.000 quan sát: `2279.8 ms` (`8772.7 obs/s`).
- Bộ nhớ đỉnh theo `tracemalloc`: `552.0 KB`.
- Kết quả phát hiện: bắt đủ `4/4` agent Byzantine (đều ở alert thứ 5), `0` cảnh báo giả trên 16 agent trung thực (trong đó có 1 agent nhiễu định kỳ 10%).

## 4. Khó khăn, điểm cần theo dõi và kế hoạch Tuần 3

- **Khó khăn và điểm mở:**
  1. Như bảng 3.1 chỉ ra, ngưỡng cố định `min_alerts_before_flag=5` gây FPR 5-19% khi agent trung thực gặp nhiễu ngẫu nhiên 15-25%.
  2. Chưa có PR của SP20 (slashing) trên `phunghx/BlockChain` nên payload gửi SP20 hiện theo schema cục bộ của SP32; phần SP08 đã đối chiếu xong với PR #1 (`sp08-kien`).
- **Kế hoạch Tuần 3 (dự kiến 10-12 giờ):**
  1. Bổ sung cận tin cậy nhị thức (hoặc tăng cửa sổ tối thiểu cho nhánh chỉ lệch phiếu không giả bằng chứng) để kéo FPR mức nhiễu 15-20% xuống dưới 2% mà không làm chậm nhánh phát hiện giả bằng chứng/equivocation.
  2. Thử nối vòng khép kín với `ReputationLedger.sol` của SP08 trên EVM cục bộ (khi SP32 phát cờ `ByzantineVote`, gọi trực tiếp `update()` trên contract SP08 và kiểm tra điểm uy tin giảm thật).
  3. Chuẩn bị script xuất biểu đồ PNG so sánh FPR và độ trễ phục vụ báo cáo M3 và demo Tuần 5.
