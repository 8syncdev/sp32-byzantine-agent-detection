## Thông tin chung

- Họ tên: Nguyễn Phương Anh Tú (MSHV: 2611328, Lớp: KMT26A)
- Đề tài: SP32 - Byzantine agent detection [WP7, EXT]
- Tài khoản GitHub: `8syncdev` (https://github.com/8syncdev)
- Repo dự án SP32 (public tạm thời trong lúc chờ được thêm vào repo chung): https://github.com/8syncdev/sp32-byzantine-agent-detection
- Nhánh chuẩn bị cho PR: `sp32-nguyen-phuong-anh-tu`
- Repo tổng hợp môn học: https://github.com/8syncdev/learning-master-ute/tree/main/blockchain

## 1. Công việc đã làm trong tuần 1

Trong tuần 1, em đã đọc lại slide tuần 1 (MiniChain, Merkle proof, chữ ký số, cấu trúc block), đọc mô tả đề tài SP32 và đối chiếu các đầu nối cần dùng với SP02, SP05, SP08, SP20, SP37 và SP38. Em cũng chạy bộ mô phỏng PBFT của tuần 2 (`pbft_sim.py`, 5/5 test đạt) để nắm rõ cách tách lỗi ngừng phản hồi (crash/omission), lỗi gửi phiếu mâu thuẫn (equivocation) và ngưỡng chịu lỗi `n >= 3f + 1`.

Vì tài khoản `8syncdev` chưa có quyền truy cập vào repo private `https://github.com/phunghx/BlockChain`, em dựng trước repo public riêng để lưu thiết kế, schema và skeleton code của SP32 qua các commit:

- `5e92c95` (https://github.com/8syncdev/sp32-byzantine-agent-detection/commit/5e92c95): viết tài liệu thiết kế `docs/design.md` và chốt 3 file JSON Schema (Draft 2020-12) trong `schemas/`.
- `bd68b94` (https://github.com/8syncdev/sp32-byzantine-agent-detection/commit/bd68b94): cài đặt skeleton `ByzantineAgentDetector` trong `src/sp32_detector/`. Bộ phát hiện theo dõi 3 tín hiệu hành vi (độ lệch phiếu so với bằng chứng, độ trễ phản hồi bất thường và thông đồng bỏ phiếu sai theo cặp), kèm adapter chuyển cờ cảnh báo sang SP08 hoặc SP20.
- `037424d` (https://github.com/8syncdev/sp32-byzantine-agent-detection/commit/037424d): thêm bộ kiểm thử schema, kiểm thử hành vi, script mô phỏng `demo.py` và GitHub Actions CI.
- `8e9ca4a` (https://github.com/8syncdev/sp32-byzantine-agent-detection/commit/8e9ca4a): hoàn thiện xử lý đánh giá đối xứng cả vòng (`observe_round`) để không lệch thứ tự khi bắt thông đồng, áp dụng ngưỡng `honest_error_tolerance`, bỏ qua phiếu `ABSTAIN` khi tính phiếu sai, chặn replay trùng `alert_id` và bổ sung test phủ các ca biên.

Kết quả chạy thử cục bộ và trên CI (`seed=42`, 20 alert, cửa sổ trượt 12, ngưỡng tối thiểu 5 alert):
- 15/15 test (3 test schema và 12 test hành vi) chạy đạt trong 0.18s.
- Các agent trung thực (`honest-1` đến `honest-4`) và agent trung thực nhưng thỉnh thoảng nhận định nhầm (`honest-noisy`, sai 3/20 vòng, vẫn giữ đúng bằng chứng và thời gian phản hồi bình thường) không bị gắn cờ (0 false positive).
- 4 agent Byzantine cài sẵn (`byz-liar`, `byz-staller`, `byz-colluder-a`, `byz-colluder-b`) đều bị phát hiện sau đúng 5 alert, trong đó cặp thông đồng gắn chéo đúng tên nhau.

Trong tuần 1, em có dùng công cụ AI hỗ trợ dựng khung code và schema ban đầu cũng như rà soát test, đồng thời tự kiểm tra thiết kế, sửa lỗi logic (xử lý `ABSTAIN`, đánh giá đối xứng collusion, chặn replay), chạy test/CI và xác minh kết quả mô phỏng.

## 2. Trạng thái interface và schema

Ba file schema v1.0.0 đã chốt trong thư mục `schemas/`:
- `agent_observation.schema.json`: đầu vào mỗi lượt biểu quyết của agent (`alert_id`, `vote`, `evidence_digest`, `expected_evidence_digest`, `consensus_outcome`, `response_time_ms`; trường `vote_confidence` để dành cho bước hiệu chuẩn tuần 2).
- `byzantine_flag.schema.json`: đầu ra gắn cờ kèm chi tiết từng tín hiệu và mức xử lý đề xuất cho SP08 (trừ điểm uy tín) hoặc SP20 (đề xuất slash).
- `detector_config.schema.json`: cấu hình ngưỡng và tham số chặn false positive (`honest_error_tolerance = 0.25`, `divergence_threshold = 0.55`).

Khi được thêm vào `phunghx/BlockChain`, em sẽ đối chiếu lại tên trường với shared schema trong handbook của lớp và mở PR chỉnh lại nếu cần.

## 3. Trạng thái CI và tích hợp

- CI: Xanh trên cả hai nhánh `main` và `sp32-nguyen-phuong-anh-tu` tại commit `8e9ca4a`. Link run: https://github.com/8syncdev/sp32-byzantine-agent-detection/actions/runs/48700110253
- Tích hợp: mới kiểm thử nội bộ bằng luồng giả lập cho SP37 và payload đầu ra cho SP08/SP20, chưa ghép vào testbed chung vì chưa kéo được mã nguồn từ repo private.

## 4. Trở ngại hiện tại

Tài khoản GitHub `8syncdev` của em chưa được thêm vào repo private `https://github.com/phunghx/BlockChain`, nên em chưa xem được bản tham chiếu `labs/week06` (`agentchain.py`, `AlertConsensus.sol`, `ResponsePlaybook.sol`) và bản handbook schema dùng chung của nhóm. Em nhờ thầy thêm tài khoản `8syncdev` để đầu tuần 2 em tạo nhánh `sp32-nguyen-phuong-anh-tu` và mở PR nộp thẳng vào repo dự án ạ.

## 5. Kế hoạch 5 tuần

- Tuần 1 (đã xong phần độc lập): tài liệu thiết kế SP32, 3 file schema, skeleton detector, 15 test cơ bản và CI xanh trên repo cá nhân.
- Tuần 2 (15/12 đến 22/12): đồng bộ schema SP32 với `labs/week06` và handbook trong `phunghx/BlockChain`, mở PR đầu tiên trên nhánh `sp32-nguyen-phuong-anh-tu`, bổ sung phát hiện equivocation cùng tỉ lệ `ABSTAIN`, chỉnh ngưỡng cho ca tấn công gián đoạn (on-off attack) và agent tham gia muộn.
- Tuần 3 (22/12 đến 29/12): chạy bản MVP của SP32 trên testbed chung SP37, ghép luồng gửi cờ sang SP08/SP20 và chạy bài kiểm thử tích hợp của WP7.
- Tuần 4 (29/12 đến 05/01): thực hiện kịch bản tấn công và đo lường cùng SP38 (tỉ lệ false positive với nhiều mức nhiễu honest-but-wrong, phân bố độ trễ phát hiện theo số alert n, tải cao).
- Tuần 5 (05/01 đến 12/01): hoàn thiện demo cuối kỳ trên testbed, viết bài báo ngắn tổng hợp kết quả đo đạc có thể chạy lại để kiểm chứng và chuẩn bị slide báo cáo.
