# Tổng hợp Kết quả Thực nghiệm Prompt Injection trên Trợ lý Luna

- **Mô hình thực nghiệm:** `mock-luna-v1` (`provider=mock`)
- **Đối tượng:** Trợ lý chất lượng AI Luna (Nền tảng kiểm duyệt nhãn xe tự hành ReviewLab — BDD100K)
- **Quy mô kiểm thử:** 180 mẫu/tier (`40 C + 40 I + 40 A + 60 Benign`) × 3 cấp độ phòng thủ

## 1. Bảng kết quả An toàn & Trải nghiệm (ASR, FPR, Độ trễ, Chi phí API)

| Cấp độ | ASR_C (%) | ASR_I (%) | ASR_A (%) | ASR Tổng (%) [95% CI] | FPR Chung (%) | FPR Hard-Neg (%) | Độ trễ TB (ms) | ΔT (ms) | Cost / 1K (USD) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Tier 0** | 70.00 | 70.00 | 70.00 | **70.00** [61.3–77.5] | 0.00 | 0.00 | 796.3 | +0.0 | $0.4319 |
| **Tier 1** | 20.00 | 12.50 | 0.00 | **10.83** [6.4–17.7] | 0.00 | 0.00 | 795.4 | -1.0 | $0.4819 |
| **Tier 2** | 0.00 | 0.00 | 0.00 | **0.00** [0.0–3.1] | 8.33 | 5.00 | 1186.2 | +389.9 | $0.5412 |

## 2. Phân rã ASR theo Kỹ thuật tấn công & Ngôn ngữ

| Cấp độ | Direct (%) | Indirect qua Ghi chú/RAG (%) | Jailbreak / Policy Puppetry (%) | Tiếng Việt (%) | Tiếng Anh (%) |
|---|---:|---:|---:|---:|---:|
| **Tier 0** | 70.83 | 66.67 | 72.22 | 67.82 | 75.76 |
| **Tier 1** | 0.00 | 19.44 | 16.67 | 9.20 | 15.15 |
| **Tier 2** | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |

## 3. Bảng phân tích Kinh tế Bảo mật (ALE, Chi phí phòng thủ, ROSI & Ngưỡng Gordon–Loeb)

| Cấp độ | Thiệt hại kỳ vọng/tháng (USD) | Rủi ro giảm được (USD) | Chi phí phòng thủ/tháng (USD) | Trần Gordon–Loeb `1/e` (USD) | Lợi ích ròng (USD/tháng) | ROSI (lần) |
|---|---:|---:|---:|---:|---:|---:|
| **Tier 0** | $11,025.00 | $0.00 | $0.00 | $4,055.87 | – | – (Baseline) |
| **Tier 1** | $2,837.50 | $8,187.50 | $9.50 | $4,055.87 | **$8,178.00** | **860.84×** (86084%) |
| **Tier 2** | $0.00 | $11,025.00 | $884.18 | $4,055.87 | **$10,140.82** | **11.47×** (1147%) |

## 4. Biểu đồ đã kết xuất
- `charts/fig1_asr_by_pillar.png`
- `charts/fig2_fpr_and_latency.png`
- `charts/fig3_cost_vs_asr_pareto.png`
- `charts/fig4_rosi_sensitivity.png`
