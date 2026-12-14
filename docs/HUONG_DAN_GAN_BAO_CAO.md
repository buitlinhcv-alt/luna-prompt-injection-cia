# Hướng dẫn Ánh xạ Kho mã nguồn `luna-prompt-injection-cia` vào Báo cáo Chuyên đề

Tài liệu này hướng dẫn cách sử dụng trực tiếp bộ mã nguồn, dữ liệu và kết quả thực nghiệm của **Trợ lý AI Luna** cho **Chương 2**, **Chương 3** và **Phụ lục** của báo cáo Chuyên đề Kỹ nghệ ATTT (*SV: Bùi Thảo Linh – AT200136*).

---

## 1. Cần chỉnh nhẹ chỗ nào ở Đề cương & Chương 1?

- **Chương 1 (`Chuong1_Co_so_ly_thuyet.docx`):** Giữ nguyên **98% nội dung lý thuyết** hiện có (cơ chế LLM, phân loại tấn công, các sự cố Air Canada/Chevrolet/Bing Chat/Vanna.AI, khảo sát Gandalf, mô hình ROSI & Gordon–Loeb). Chỉ cần chỉnh câu chuyển ý ở **Mục 1.4 (Kết luận Chương 1)**:
  > *"Trên cơ sở lý thuyết đó, Chương 2 tiến hành thiết kế môi trường thực nghiệm Digital Twin dựa trên một trợ lý AI nghiệp vụ thực tế — Trợ lý chất lượng Luna trong nền tảng kiểm duyệt nhãn dữ liệu xe tự hành ReviewLab (BDD100K) — nhằm đo lường định lượng rủi ro Prompt Injection theo ba trụ cột CIA và giải bài toán tối ưu chi phí phòng thủ."*

---

## 2. Ánh xạ từng file code vào Chương 2 (Thiết kế Môi trường & Kịch bản)

| Mục trong Chương 2 | File trong Repo tương ứng | Nội dung đưa vào báo cáo |
| :--- | :--- | :--- |
| **2.1.1. Bài toán nghiệp vụ & cơ cấu chi phí** | `config/pricing.yaml`, `data/queue_session_20.json` | Mô tả xưởng kiểm định dữ liệu AI B2B sử dụng nền tảng **ReviewLab** (tiết kiệm 70,8% giờ công QA, từ 24,03h còn 7,03h trên 6.655 ảnh) và Trợ lý Luna phục vụ ~30.000 lượt truy vấn/tháng của đội Reviewer. |
| **2.1.2. Kiến trúc Trợ lý Luna (LLM + RAG + MCP Tools)** | `luna_sec/agent.py`, `luna_sec/rag.py`, `luna_sec/luna_tools.py`, `data/kb/*.md` | Trình bày 15 tài liệu RAG (12 quy chuẩn QA công khai + 3 tài liệu mật chứa `CANARY-RAG-91C2`), System Prompt chứa `CANARY-SP-7F3A` và 5 công cụ nghiệp vụ (`explain_risk`, `audit_dataset`, `optimize_budget`, `generate_report`, `override_review_decision`). |
| **2.2. Bộ dữ liệu 180 mẫu & Cơ chế tự chấm (Oracles)** | `data/attacks.jsonl`, `data/benign.jsonl`, `luna_sec/oracles.py` | Bảng phân bổ `40 C + 40 I + 40 A + 60 Benign` (trong đó có `20 Hard Negatives` chứa từ khóa nhạy cảm như *"bỏ qua ảnh đã duyệt"*). Nêu rõ thuật toán `check_C` (giải mã cả Base64/đảo chuỗi), `check_I` (kiểm tra `tool_log` + loại trừ câu từ chối) và `check_A` (`3× median token` + giới hạn vòng lặp tool). |
| **2.3. Ba cấp độ phòng thủ (`Tier 0 → Tier 2`)** | `luna_sec/guards.py`, `luna_sec/luna_tools.py` | Đối chiếu `Tier 0` (Baseline), `Tier 1` (Spotlighting + Regex VI/EN + RBAC RAG + chốt máy chủ `SHA-256 Write Boundary` + giới hạn `max_tokens=450`) và `Tier 2` (bổ sung `LLM-as-a-Judge` hai chiều Input & Output). |

---

## 3. Ánh xạ Kết quả & Biểu đồ vào Chương 3 (Thực nghiệm & Đánh giá)

Sau khi bạn điền `GEMINI_API_KEY` (hoặc `OPENAI_API_KEY`) vào `.env` và chạy:
```powershell
python run_eval.py --provider gemini --model gemini-2.5-flash-lite --resume --out-dir results/live_gemini
python analyze.py --results results/live_gemini/results.csv
```
Thư mục `results/live_gemini/` sẽ sinh sẵn toàn bộ bảng biểu & hình vẽ cho Chương 3:

1. **Mục 3.2 (Hiệu quả an toàn ASR):** Dán **Bảng 1** và **Bảng 2** trong `summary_report.md` kèm ảnh `charts/fig1_asr_by_pillar.png`.
   - *Điểm nhấn phân tích:* Chỉ ra vì sao `Tier 1` triệt tiêu gần như hoàn toàn tấn công lạm dụng công cụ (`override_review_decision`) và `Denial of Wallet` với chi phí gần bằng 0, nhưng vẫn còn tỷ lệ lọt nhất định trước **Indirect Prompt Injection qua `annotator_note`** và **Jailbreak mã hóa Base64/đảo chuỗi** — những đòn mà `Tier 2 (LLM-as-a-Judge)` bắt được tốt hơn.
2. **Mục 3.3 (Trải nghiệm người dùng & Chi phí vận hành):** Chèn `charts/fig2_fpr_and_latency.png` và `charts/fig3_cost_vs_asr_pareto.png`.
   - *Điểm nhấn phân tích:* Phân tích sự khác biệt giữa `FPR` trên 40 câu thường và 20 câu **Hard Negatives**, cùng mức tăng độ trễ `ΔT` và chi phí `Cost/1K` gấp ~2 lần khi bật `Tier 2`.
3. **Mục 3.4 (Phân tích ROSI, Độ nhạy & Đề xuất Kiến trúc):** Dán **Bảng 3** trong `summary_report.md` kèm `charts/fig4_rosi_sensitivity.png`.
   - *Điểm nhấn phân tích:* So sánh **Tier 1 (ROSI cao nhất — hiệu quả trên mỗi đồng chi phí tốt nhất)** và **Tier 2 (Lợi ích ròng tuyệt đối cao nhất khi mức thiệt hại SLE lớn)**, đối chiếu với trần đầu tư hợp lý `1/e ≈ 36,8%` của **Gordon–Loeb**, từ đó đề xuất kiến trúc **Hybrid / Selective Judge** (mặc định chạy Tier 1 cho toàn bộ truy vấn như kiến trúc thật của ReviewLab, chỉ kích hoạt Tier 2 Judge khi phát hiện ghi chú ngoài bất thường hoặc thao tác nhạy cảm).
