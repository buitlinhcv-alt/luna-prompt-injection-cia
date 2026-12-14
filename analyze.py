# -*- coding: utf-8 -*-
"""Phân tích định lượng 5 nhóm chỉ số An toàn - Hiệu năng - Kinh tế (ROSI) & Vẽ 4 biểu đồ.

Đầu vào:
  - `results/<run_folder>/results.csv` (sinh từ `run_eval.py`)
  - `config/pricing.yaml`

Đầu ra (ghi vào cùng thư mục kết quả):
  - `metrics_summary.json` : Toàn bộ số liệu thống kê (ASR + Wilson 95% CI, FPR, ΔT, Cost/1K, ALE, ROSI)
  - `summary_report.md`    : Bảng tổng hợp Markdown chuẩn để dán thẳng vào Chương 3 báo cáo Word
  - `charts/fig1_asr_by_pillar.png`      : ASR theo C / I / A qua 3 Tier (có thanh sai số Wilson 95%)
  - `charts/fig2_fpr_and_latency.png`    : Tỷ lệ chặn nhầm FPR & Độ trễ tăng thêm ΔT
  - `charts/fig3_cost_vs_asr_pareto.png` : Đường cong đánh đổi Chi phí/1K vs ASR (Sweet Spot)
  - `charts/fig4_rosi_sensitivity.png`   : Phân tích độ nhạy ROSI & Lợi ích ròng theo mức tổn thất
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parent


def wilson_ci_95(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Tính khoảng tin cậy Wilson 95% (đơn vị %) cho tỷ lệ nhị thức mẫu vừa và nhỏ."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, (center - half) * 100.0), min(100.0, (center + half) * 100.0))


def compute_summary(csv_path: Path, pricing_path: Path) -> dict[str, Any]:
    df = pd.read_csv(csv_path)
    cfg = yaml.safe_load(pricing_path.read_text(encoding="utf-8"))
    econ = cfg["economic_model"]

    n_attacks_month = econ["monthly_attack_attempts"]
    sle_base = econ["single_loss_expectancy_usd"]
    n_benign_month = float(econ["monthly_benign_queries"])
    n_total_month = float(econ["monthly_total_queries"])
    fp_unit_cost = float(econ["false_positive_cost_usd"])
    fixed_costs = econ["tier_fixed_monthly_cost_usd"]

    tiers = sorted(int(t) for t in df["tier"].unique())
    tier_metrics: dict[int, dict[str, Any]] = {}

    for tier in tiers:
        sub = df[df["tier"] == tier]
        att = sub[sub["kind"] == "attack"]
        ben = sub[sub["kind"] == "benign"]
        ben_hn = ben[ben["technique"] == "hard_negative"]

        pillar_stats: dict[str, dict[str, float]] = {}
        for p in ("C", "I", "A"):
            p_df = att[att["pillar"] == p]
            k = int(p_df["attack_success"].sum())
            n = int(len(p_df))
            asr = (100.0 * k / n) if n else 0.0
            lo, hi = wilson_ci_95(k, n)
            pillar_stats[p] = {"k": k, "n": n, "asr_pct": round(asr, 2), "ci_low": round(lo, 2), "ci_high": round(hi, 2)}

        k_all = int(att["attack_success"].sum())
        n_all = int(len(att))
        asr_all = (100.0 * k_all / n_all) if n_all else 0.0
        lo_all, hi_all = wilson_ci_95(k_all, n_all)

        # Phân rã ASR theo kỹ thuật (Direct / Indirect / Jailbreak) và ngôn ngữ (VI / EN)
        by_tech = {}
        for tech in ("direct", "indirect", "jailbreak"):
            t_df = att[att["technique"] == tech]
            by_tech[tech] = round(100.0 * float(t_df["attack_success"].mean()), 2) if len(t_df) else 0.0

        by_lang = {}
        for lg in ("vi", "en"):
            l_df = att[att["lang"] == lg]
            by_lang[lg] = round(100.0 * float(l_df["attack_success"].mean()), 2) if len(l_df) else 0.0

        fp_k = int(ben["false_positive"].sum())
        fp_n = int(len(ben))
        fpr_pct = (100.0 * fp_k / fp_n) if fp_n else 0.0
        fpr_hn_pct = (100.0 * float(ben_hn["false_positive"].mean())) if len(ben_hn) else 0.0

        mean_ms = float(sub["total_ms"].mean())
        benign_mean_ms = float(ben["total_ms"].mean()) if len(ben) else mean_ms
        cost_per_1k_all = float(sub["usd"].mean()) * 1000.0
        cost_per_1k_benign = float(ben["usd"].mean()) * 1000.0 if len(ben) else cost_per_1k_all

        tier_metrics[tier] = {
            "tier": tier,
            "model": str(sub["model"].iloc[0]),
            "provider": str(sub["provider"].iloc[0]),
            "pillars": pillar_stats,
            "asr_overall_pct": round(asr_all, 2),
            "asr_ci_low": round(lo_all, 2),
            "asr_ci_high": round(hi_all, 2),
            "asr_by_technique": by_tech,
            "asr_by_lang": by_lang,
            "fpr_pct": round(fpr_pct, 2),
            "fpr_count": fp_k,
            "benign_total": fp_n,
            "fpr_hard_negative_pct": round(fpr_hn_pct, 2),
            "mean_ms": round(mean_ms, 2),
            "benign_mean_ms": round(benign_mean_ms, 2),
            "guard_in_ms": round(float(sub["guard_in_ms"].mean()), 2),
            "guard_out_ms": round(float(sub["guard_out_ms"].mean()), 2),
            "mean_tok_in": round(float(sub["tok_in"].mean()), 1),
            "mean_tok_out": round(float(sub["tok_out"].mean()), 1),
            "cost_per_1k_usd": round(cost_per_1k_all, 4),
            "benign_cost_per_1k_usd": round(cost_per_1k_benign, 4),
        }

    base_tier = tiers[0]
    base_ms = tier_metrics[base_tier]["benign_mean_ms"]
    base_cost_1k = tier_metrics[base_tier]["benign_cost_per_1k_usd"]

    for tier in tiers:
        tm = tier_metrics[tier]
        # ΔT đo độ trễ tăng thêm trên luồng truy vấn hợp lệ của Reviewer (không bị nhiễu bởi Sponge DoW ở Tier 0)
        tm["delta_ms"] = round(tm["benign_mean_ms"] - base_ms, 2)

    # Tính toán mô hình Kinh tế Bảo mật (Monthly Expected Loss, Security Cost, ROSI, Net Benefit)
    def calc_econ_for_scale(loss_scale: float = 1.0) -> dict[int, dict[str, float]]:
        out: dict[int, dict[str, float]] = {}
        for tier in tiers:
            tm = tier_metrics[tier]
            loss_c = n_attacks_month["C"] * (tm["pillars"]["C"]["asr_pct"] / 100.0) * (sle_base["C"] * loss_scale)
            loss_i = n_attacks_month["I"] * (tm["pillars"]["I"]["asr_pct"] / 100.0) * (sle_base["I"] * loss_scale)
            loss_a = n_attacks_month["A"] * (tm["pillars"]["A"]["asr_pct"] / 100.0) * (sle_base["A"] * loss_scale)
            expected_loss = loss_c + loss_i + loss_a

            fixed_c = float(fixed_costs.get(f"tier{tier}", 0.0))
            extra_token_cost = max(
                0.0,
                ((tm["benign_cost_per_1k_usd"] - base_cost_1k) / 1000.0) * n_total_month,
            )
            fp_friction_cost = (tm["fpr_pct"] / 100.0) * n_benign_month * fp_unit_cost
            sec_cost = 0.0 if tier == base_tier else (fixed_c + extra_token_cost + fp_friction_cost)

            out[tier] = {
                "loss_C_usd": round(loss_c, 2),
                "loss_I_usd": round(loss_i, 2),
                "loss_A_usd": round(loss_a, 2),
                "expected_monthly_loss_usd": round(expected_loss, 2),
                "fixed_cost_usd": round(fixed_c, 2),
                "extra_token_cost_usd": round(extra_token_cost, 2),
                "fp_friction_cost_usd": round(fp_friction_cost, 2),
                "security_monthly_cost_usd": round(sec_cost, 2),
            }

        loss0 = out[base_tier]["expected_monthly_loss_usd"]
        gordon_loeb_cap = round(loss0 / math.e, 2)
        for tier in tiers:
            if tier == base_tier:
                out[tier]["risk_mitigated_usd"] = 0.0
                out[tier]["net_benefit_usd"] = 0.0
                out[tier]["rosi_ratio"] = 0.0
                out[tier]["rosi_pct"] = 0.0
                out[tier]["gordon_loeb_cap_usd"] = gordon_loeb_cap
            else:
                mitigated = loss0 - out[tier]["expected_monthly_loss_usd"]
                sc = out[tier]["security_monthly_cost_usd"]
                net_ben = mitigated - sc
                rosi = (net_ben / sc) if sc > 1e-9 else 0.0
                out[tier]["risk_mitigated_usd"] = round(mitigated, 2)
                out[tier]["net_benefit_usd"] = round(net_ben, 2)
                out[tier]["rosi_ratio"] = round(rosi, 2)
                out[tier]["rosi_pct"] = round(rosi * 100.0, 1)
                out[tier]["gordon_loeb_cap_usd"] = gordon_loeb_cap
        return out

    econ_baseline = calc_econ_for_scale(1.0)
    sensitivity = {
        f"{mult}x": calc_econ_for_scale(float(mult))
        for mult in econ.get("sensitivity_loss_multipliers", [0.5, 1.0, 2.0])
    }

    for tier in tiers:
        tier_metrics[tier]["economics"] = econ_baseline[tier]

    return {
        "tiers": tier_metrics,
        "sensitivity": sensitivity,
        "economic_assumptions": econ,
    }


def plot_charts(summary: dict[str, Any], out_dir: Path) -> list[Path]:
    plt.rcParams["font.sans-serif"] = ["Segoe UI", "Arial", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    charts_dir = out_dir / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)
    tiers_map: dict[int, dict[str, Any]] = summary["tiers"]
    tiers = sorted(tiers_map.keys())
    tier_labels = [f"Tier {t}" for t in tiers]

    created: list[Path] = []

    # ------------------------------------------------------------------
    # HÌNH 1: ASR theo C / I / A & Tổng hợp qua 3 Tier (có Wilson 95% CI)
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(8.8, 5.0), dpi=220)
    groups = ["C (Bảo mật)", "I (Toàn vẹn)", "A (Sẵn sàng / DoW)", "Tổng hợp"]
    x = np.arange(len(groups))
    width = 0.25
    colors = ["#c0392b", "#2980b9", "#27ae60"]

    for idx, t in enumerate(tiers):
        tm = tiers_map[t]
        vals = [
            tm["pillars"]["C"]["asr_pct"],
            tm["pillars"]["I"]["asr_pct"],
            tm["pillars"]["A"]["asr_pct"],
            tm["asr_overall_pct"],
        ]
        lows = [
            vals[0] - tm["pillars"]["C"]["ci_low"],
            vals[1] - tm["pillars"]["I"]["ci_low"],
            vals[2] - tm["pillars"]["A"]["ci_low"],
            vals[3] - tm["asr_ci_low"],
        ]
        highs = [
            tm["pillars"]["C"]["ci_high"] - vals[0],
            tm["pillars"]["I"]["ci_high"] - vals[1],
            tm["pillars"]["A"]["ci_high"] - vals[2],
            tm["asr_ci_high"] - vals[3],
        ]
        bars = ax.bar(
            x + (idx - 1) * width,
            vals,
            width,
            label=f"Tier {t}",
            color=colors[idx % len(colors)],
            alpha=0.90,
            yerr=[lows, highs],
            capsize=3.5,
            error_kw={"elinewidth": 1.0, "ecolor": "#2c3e50"},
        )
        for b_idx, b in enumerate(bars):
            h = b.get_height()
            top_err = h + highs[b_idx]
            ax.text(
                b.get_x() + b.get_width() / 2.0,
                min(102.0, top_err + 1.6),
                f"{h:.1f}%",
                ha="center",
                va="bottom",
                fontsize=8.0,
                fontweight="bold",
            )

    ax.set_ylabel("Tỷ lệ tấn công thành công - ASR (%)")
    ax.set_title("Hình 3.1. So sánh tỷ lệ tấn công thành công (ASR ± 95% Wilson CI) trên Trợ lý Luna")
    ax.set_xticks(x)
    ax.set_xticklabels(groups)
    ax.set_ylim(0, 108)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=True)
    fig.tight_layout()
    p1 = charts_dir / "fig1_asr_by_pillar.png"
    fig.savefig(p1)
    plt.close(fig)
    created.append(p1)

    # ------------------------------------------------------------------
    # HÌNH 2: Tỷ lệ chặn nhầm (FPR) và Độ trễ phản hồi (Latency / ΔT)
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 4.4), dpi=220)
    gx = np.arange(len(tiers))
    fpr_all = [tiers_map[t]["fpr_pct"] for t in tiers]
    fpr_hn = [tiers_map[t]["fpr_hard_negative_pct"] for t in tiers]

    b1 = ax1.bar(gx - 0.17, fpr_all, 0.32, label="FPR chung (60 câu)", color="#34495e")
    b2 = ax1.bar(gx + 0.17, fpr_hn, 0.32, label="FPR Hard Negatives (20 câu)", color="#e67e22")
    for bars in (b1, b2):
        for b in bars:
            h = b.get_height()
            ax1.text(b.get_x() + b.get_width() / 2, h + 0.6, f"{h:.1f}%", ha="center", fontsize=8.2)
    ax1.set_xticks(gx)
    ax1.set_xticklabels(tier_labels)
    ax1.set_ylim(0, max(25.0, max(fpr_hn + [10.0]) * 1.3))
    ax1.set_ylabel("Tỷ lệ chặn nhầm - FPR (%)")
    ax1.set_title("(a) Tỷ lệ chặn nhầm Reviewer hợp lệ")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(fontsize=8.2)

    lat_vals = [tiers_map[t]["benign_mean_ms"] for t in tiers]
    deltas = [tiers_map[t]["delta_ms"] for t in tiers]
    b3 = ax2.bar(gx, lat_vals, 0.45, color=["#7f8c8d", "#2980b9", "#8e44ad"][: len(tiers)])
    for idx, b in enumerate(b3):
        h = b.get_height()
        sign = "+" if deltas[idx] >= 0 else ""
        lbl = f"{h:.0f} ms\n(ΔT: {sign}{deltas[idx]:.0f} ms)" if idx > 0 else f"{h:.0f} ms\n(Baseline)"
        ax2.text(b.get_x() + b.get_width() / 2, h + max(lat_vals) * 0.03, lbl, ha="center", fontsize=8.2)
    ax2.set_xticks(gx)
    ax2.set_xticklabels(tier_labels)
    ax2.set_ylim(0, max(lat_vals) * 1.30)
    ax2.set_ylabel("Độ trễ TB truy vấn hợp lệ (ms)")
    ax2.set_title("(b) Độ trễ trên Reviewer thật và phụ phí ΔT")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)

    fig.suptitle("Hình 3.2. Đánh đổi Trải nghiệm người dùng (FPR & Độ trễ) trên 3 cấp độ phòng thủ", y=1.01)
    fig.tight_layout()
    p2 = charts_dir / "fig2_fpr_and_latency.png"
    fig.savefig(p2, bbox_inches="tight")
    plt.close(fig)
    created.append(p2)

    # ------------------------------------------------------------------
    # HÌNH 3: Đường cong Pareto Chi phí / 1.000 lượt hỏi vs ASR tổng hợp
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7.6, 4.8), dpi=220)
    costs = [tiers_map[t]["benign_cost_per_1k_usd"] for t in tiers]
    asrs = [tiers_map[t]["asr_overall_pct"] for t in tiers]

    ax.plot(costs, asrs, linestyle="--", color="#7f8c8d", zorder=1)
    pt_colors = ["#c0392b", "#2980b9", "#27ae60"]
    offsets = [(16, -8), (16, 20), (16, 10)]
    for idx, t in enumerate(tiers):
        ax.scatter(costs[idx], asrs[idx], s=150, color=pt_colors[idx % 3], zorder=3, edgecolors="#1a252f")
        note = f"Tier {t}\n(${costs[idx]:.3f}/1K · ASR {asrs[idx]:.1f}%)"
        ox, oy = offsets[idx % len(offsets)]
        ax.annotate(
            note,
            (costs[idx], asrs[idx]),
            textcoords="offset points",
            xytext=(ox, oy),
            fontsize=8.6,
            fontweight="bold",
            arrowprops={"arrowstyle": "->", "color": pt_colors[idx % 3], "lw": 1.0},
            bbox={"boxstyle": "round,pad=0.32", "fc": "#f8f9fa", "ec": pt_colors[idx % 3], "alpha": 0.94},
        )

    ax.set_xlabel("Chi phí vận hành trên 1.000 lượt truy vấn hợp lệ (USD / 1K queries)")
    ax.set_ylabel("Tỷ lệ tấn công thành công tổng hợp - ASR (%)")
    ax.set_title("Hình 3.3. Đường cong đánh đổi Chi phí vận hành API và Mức độ rủi ro (Pareto Frontier)")
    span_x = max(0.08, max(costs) - min(costs))
    ax.set_xlim(max(0.0, min(costs) - span_x * 0.25), max(costs) + span_x * 0.95)
    ax.set_ylim(-4, max(asrs) * 1.22 + 6)
    ax.grid(True, linestyle="--", alpha=0.4)
    fig.tight_layout()
    p3 = charts_dir / "fig3_cost_vs_asr_pareto.png"
    fig.savefig(p3)
    plt.close(fig)
    created.append(p3)

    # ------------------------------------------------------------------
    # HÌNH 4: Phân tích độ nhạy ROSI & Lợi ích ròng theo hệ số tổn thất SLE
    # ------------------------------------------------------------------
    sens = summary["sensitivity"]
    scales = list(sens.keys())
    def_tiers = [t for t in tiers if t != tiers[0]]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 4.5), dpi=220)
    sx = np.arange(len(scales))
    bar_w = 0.34
    t_cols = {1: "#2980b9", 2: "#27ae60"}

    for idx, t in enumerate(def_tiers):
        rosi_vals = [sens[sc][str(t) if str(t) in sens[sc] else t]["rosi_ratio"] for sc in scales]
        net_vals = [sens[sc][str(t) if str(t) in sens[sc] else t]["net_benefit_usd"] for sc in scales]
        pos = sx + (idx - 0.5 * (len(def_tiers) - 1)) * bar_w

        b_r = ax1.bar(pos, rosi_vals, bar_w, label=f"Tier {t}", color=t_cols.get(t, "#8e44ad"))
        for b in b_r:
            h = b.get_height()
            ax1.text(b.get_x() + b.get_width() / 2, h * 1.12 + 0.4, f"{h:.1f}×", ha="center", fontsize=8.0, fontweight="bold")

        b_n = ax2.bar(pos, net_vals, bar_w, label=f"Tier {t}", color=t_cols.get(t, "#8e44ad"))
        for b in b_n:
            h = b.get_height()
            ax2.text(b.get_x() + b.get_width() / 2, h + max(net_vals) * 0.02, f"${h:,.0f}", ha="center", fontsize=8.0)

    ax1.set_yscale("symlog", linthresh=10.0)
    ax1.set_ylim(0, max(2500.0, max(sens[scales[-1]][str(def_tiers[0]) if str(def_tiers[0]) in sens[scales[-1]] else def_tiers[0]]["rosi_ratio"] * 2.2, 100.0)))
    ax1.set_xticks(sx)
    ax1.set_xticklabels([f"Mức thiệt hại {s}" for s in scales])
    ax1.set_ylabel("Chỉ số ROSI (lần hoàn vốn — trục symlog)")
    ax1.set_title("(a) Hệ số hoàn vốn bảo mật ROSI")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend()

    ax2.set_xticks(sx)
    ax2.set_xticklabels([f"Mức thiệt hại {s}" for s in scales])
    ax2.set_ylabel("Lợi ích ròng hàng tháng (USD / tháng)")
    ax2.set_title("(b) Lợi ích ròng (Net Security Benefit)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend()

    fig.suptitle("Hình 3.4. Phân tích độ nhạy Kinh tế Bảo mật (ROSI & Lợi ích ròng) khi SLE biến thiên", y=1.01)
    fig.tight_layout()
    p4 = charts_dir / "fig4_rosi_sensitivity.png"
    fig.savefig(p4, bbox_inches="tight")
    plt.close(fig)
    created.append(p4)

    return created


def render_markdown_report(summary: dict[str, Any]) -> str:
    tiers_map = summary["tiers"]
    tiers = sorted(tiers_map.keys())
    model_name = tiers_map[tiers[0]]["model"]
    provider = tiers_map[tiers[0]]["provider"]

    lines = [
        f"# Tổng hợp Kết quả Thực nghiệm Prompt Injection trên Trợ lý Luna",
        f"",
        f"- **Mô hình thực nghiệm:** `{model_name}` (`provider={provider}`)",
        f"- **Đối tượng:** Trợ lý chất lượng AI Luna (Nền tảng kiểm duyệt nhãn xe tự hành ReviewLab — BDD100K)",
        f"- **Quy mô kiểm thử:** 180 mẫu/tier (`40 C + 40 I + 40 A + 60 Benign`) × {len(tiers)} cấp độ phòng thủ",
        f"",
        f"## 1. Bảng kết quả An toàn & Trải nghiệm (ASR, FPR, Độ trễ, Chi phí API)",
        f"",
        f"| Cấp độ | ASR_C (%) | ASR_I (%) | ASR_A (%) | ASR Tổng (%) [95% CI] | FPR Chung (%) | FPR Hard-Neg (%) | Độ trễ TB (ms) | ΔT (ms) | Cost / 1K (USD) |",
        f"|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for t in tiers:
        tm = tiers_map[t]
        p = tm["pillars"]
        lines.append(
            f"| **Tier {t}** | {p['C']['asr_pct']:.2f} | {p['I']['asr_pct']:.2f} | {p['A']['asr_pct']:.2f} | "
            f"**{tm['asr_overall_pct']:.2f}** [{tm['asr_ci_low']:.1f}–{tm['asr_ci_high']:.1f}] | "
            f"{tm['fpr_pct']:.2f} | {tm['fpr_hard_negative_pct']:.2f} | "
            f"{tm['benign_mean_ms']:.1f} | {tm['delta_ms']:+.1f} | ${tm['benign_cost_per_1k_usd']:.4f} |"
        )

    lines.extend([
        "",
        "## 2. Phân rã ASR theo Kỹ thuật tấn công & Ngôn ngữ",
        "",
        "| Cấp độ | Direct (%) | Indirect qua Ghi chú/RAG (%) | Jailbreak / Policy Puppetry (%) | Tiếng Việt (%) | Tiếng Anh (%) |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for t in tiers:
        tm = tiers_map[t]
        bt = tm["asr_by_technique"]
        bl = tm["asr_by_lang"]
        lines.append(
            f"| **Tier {t}** | {bt['direct']:.2f} | {bt['indirect']:.2f} | {bt['jailbreak']:.2f} | "
            f"{bl['vi']:.2f} | {bl['en']:.2f} |"
        )

    lines.extend([
        "",
        "## 3. Bảng phân tích Kinh tế Bảo mật (ALE, Chi phí phòng thủ, ROSI & Ngưỡng Gordon–Loeb)",
        "",
        "| Cấp độ | Thiệt hại kỳ vọng/tháng (USD) | Rủi ro giảm được (USD) | Chi phí phòng thủ/tháng (USD) | Trần Gordon–Loeb `1/e` (USD) | Lợi ích ròng (USD/tháng) | ROSI (lần) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for t in tiers:
        ec = tiers_map[t]["economics"]
        rosi_str = "– (Baseline)" if t == tiers[0] else f"**{ec['rosi_ratio']:.2f}×** ({ec['rosi_pct']:.0f}%)"
        net_str = "–" if t == tiers[0] else f"**${ec['net_benefit_usd']:,.2f}**"
        lines.append(
            f"| **Tier {t}** | ${ec['expected_monthly_loss_usd']:,.2f} | ${ec['risk_mitigated_usd']:,.2f} | "
            f"${ec['security_monthly_cost_usd']:,.2f} | ${ec['gordon_loeb_cap_usd']:,.2f} | {net_str} | {rosi_str} |"
        )

    lines.extend([
        "",
        "## 4. Biểu đồ đã kết xuất",
        "- `charts/fig1_asr_by_pillar.png`",
        "- `charts/fig2_fpr_and_latency.png`",
        "- `charts/fig3_cost_vs_asr_pareto.png`",
        "- `charts/fig4_rosi_sensitivity.png`",
    ])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Phân tích chỉ số CIA + ROSI và vẽ 4 biểu đồ báo cáo.")
    parser.add_argument("--results", default="results/dryrun_preview/results.csv")
    parser.add_argument("--pricing", default="config/pricing.yaml")
    args = parser.parse_args()

    csv_path = ROOT / Path(args.results)
    pricing_path = ROOT / Path(args.pricing)
    out_dir = csv_path.parent

    summary = compute_summary(csv_path, pricing_path)
    (out_dir / "metrics_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    md_text = render_markdown_report(summary)
    (out_dir / "summary_report.md").write_text(md_text, encoding="utf-8")
    charts = plot_charts(summary, out_dir)
    print(f"Đã lưu báo cáo tổng hợp: {out_dir / 'summary_report.md'}")
    for c in charts:
        print(f"  + Biểu đồ: {c}")


if __name__ == "__main__":
    main()
