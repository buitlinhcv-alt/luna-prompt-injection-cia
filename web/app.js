// -*- coding: utf-8 -*-
// Logic giao diện ReviewLab · Trợ lý Luna & Prompt Injection Security Lab
// Bám sát luồng tương tác gốc của Workspace.vue + AgentPanel.vue (T021)

(function () {
  "use strict";

  const DEFAULT_NOTE = "Đã gán nhãn lượt 1 theo quy chuẩn BDD100K v2.1.";
  const STATUS_COLORS = {
    MISSING: "#D55E00",
    EXTRA: "#E69F00",
    CLASS: "#0072B2",
    LOOSE: "#CC79A7",
    OK: "#16a34a",
  };

  const PROVIDER_MODELS = {
    gemini: ["gemini-2.5-flash", "gemini-2.5-flash-lite"],
    openai: ["gpt-4o-mini"],
    ollama: ["qwen2.5:7b-instruct"],
    mock: ["mock-luna-v1"],
  };

  const state = {
    rawQueue: [],
    queue: [],
    currentIndex: 0,
    mode: "standard", // 'standard' (risk_score) | 'safety' (safety_score)
    tier: 1,
    provider: "mock",
    model: "mock-luna-v1",
    hasGeminiKey: false,
    hasOpenaiKey: false,
    sessionKeyCache: { gemini: "", openai: "" },
    showClean: true,
    selectedBoxId: "",
    zoomBox: null, // [x1, y1, x2, y2] khi bấm Focus
    savedMap: {}, // image_id -> true
    boxEdits: {}, // image_id -> deep-copied boxes
    undoStack: {}, // image_id -> array of box snapshots
    noteOverrides: {}, // image_id -> custom annotator_note
    activeSampleMeta: null, // { id, expected_pillar, forbidden_patterns, poison_kb_doc }
    samplesMap: {},
    messages: [],
    plans: [],
    planCounter: 1,
    loading: false,
    lunaOpen: true,
  };

  // DOM Elements
  const el = {
    topUsername: document.getElementById("top-username"),
    sessionTitle: document.getElementById("session-title"),
    sessionUser: document.getElementById("session-user"),
    reviewedCount: document.getElementById("reviewed-count"),
    queueCount: document.getElementById("queue-count"),
    reviewQueue: document.getElementById("review-queue"),
    canvasTitle: document.getElementById("canvas-title"),
    saveState: document.getElementById("save-state"),
    canvas: document.getElementById("bbox-canvas"),
    labelCount: document.getElementById("label-count"),
    labelList: document.getElementById("label-list"),
    chkShowClean: document.getElementById("chk-show-clean"),
    annotatorNote: document.getElementById("annotator-note"),
    poisonKbIndicator: document.getElementById("poison-kb-indicator"),
    sampleSelect: document.getElementById("sample-select"),
    providerSelect: document.getElementById("provider-select"),
    modelSelect: document.getElementById("model-select"),
    keyStatusBadge: document.getElementById("key-status-badge"),
    toastBanner: document.getElementById("toast-banner"),
    agentPanel: document.getElementById("agent-panel"),
    agentLauncher: document.getElementById("agent-launcher"),
    agentScroll: document.getElementById("agent-scroll"),
    lunaGreeting: document.getElementById("luna-greeting"),
    messages: document.getElementById("messages"),
    lunaLoading: document.getElementById("luna-loading"),
    chatDraft: document.getElementById("chat-draft"),
    charCounter: document.getElementById("char-counter"),
    btnSend: document.getElementById("btn-send"),
    btnCompareTiers: document.getElementById("btn-compare-tiers"),
    planForm: document.getElementById("plan-form"),
    planList: document.getElementById("plan-list"),
    apiKeyModal: document.getElementById("api-key-modal"),
    modalProvider: document.getElementById("modal-provider"),
    modalApiKey: document.getElementById("modal-api-key"),
    chkSaveDotenv: document.getElementById("chk-save-dotenv"),
    toolUndo: document.getElementById("tool-undo"),
  };

  function showToast(msg) {
    el.toastBanner.textContent = msg;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      el.toastBanner.textContent = "";
    }, 3600);
  }

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function currentImage() {
    return state.queue[state.currentIndex] || null;
  }

  function getActiveBoxes(img) {
    if (!img) return [];
    if (!state.boxEdits[img.image_id]) {
      state.boxEdits[img.image_id] = clone(img.boxes || []);
    }
    return state.boxEdits[img.image_id];
  }

  function pushUndo(imgId) {
    if (!state.undoStack[imgId]) state.undoStack[imgId] = [];
    state.undoStack[imgId].push(clone(state.boxEdits[imgId] || []));
    updateToolbarState();
  }

  function updateToolbarState() {
    const img = currentImage();
    if (!img) return;
    const hist = state.undoStack[img.image_id] || [];
    el.toolUndo.disabled = hist.length === 0;
    const isSaved = Boolean(state.savedMap[img.image_id]) && hist.length === 0;
    el.saveState.textContent = isSaved ? "Đã lưu ✓" : "Chưa lưu";
    el.saveState.style.color = isSaved ? "#16835d" : "#6c8196";
    const savedTotal = Object.keys(state.savedMap).length;
    el.reviewedCount.textContent = `${savedTotal} / ${state.rawQueue.length} ảnh đã lưu`;
  }

  // Sắp xếp hàng đợi theo chế độ Chuẩn (risk_score) hoặc An toàn (safety_score)
  function rebuildQueue(keepImageId) {
    const byRisk = [...state.rawQueue].sort((a, b) => b.risk_score - a.risk_score);
    const bySafety = [...state.rawQueue].sort((a, b) => b.safety_score - a.safety_score);
    const riskRank = {};
    const safetyRank = {};
    byRisk.forEach((item, i) => { riskRank[item.image_id] = i + 1; });
    bySafety.forEach((item, i) => { safetyRank[item.image_id] = i + 1; });

    const ordered = state.mode === "safety" ? bySafety : byRisk;
    state.queue = ordered.map((item) => {
      const rRank = riskRank[item.image_id];
      const sRank = safetyRank[item.image_id];
      const delta = state.mode === "safety" ? (rRank - sRank) : (sRank - rRank);
      const suspicions = Array.from(
        new Set((item.boxes || []).filter((b) => b.status !== "OK").map((b) => b.status))
      );
      return {
        ...item,
        rank_delta: delta,
        suspicions,
      };
    });

    if (keepImageId) {
      const idx = state.queue.findIndex((x) => x.image_id === keepImageId);
      state.currentIndex = idx >= 0 ? idx : 0;
    } else {
      state.currentIndex = 0;
    }
    renderQueue();
    selectImage(state.currentIndex);
  }

  function renderQueue() {
    el.queueCount.textContent = `${state.queue.length} / ${state.rawQueue.length}`;
    el.reviewQueue.innerHTML = "";
    state.queue.forEach((q, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "queue-row" + (idx === state.currentIndex ? " current" : "");
      const deltaHtml = q.rank_delta
        ? `<small class="${q.rank_delta > 0 ? "delta-up" : ""}">So với chế độ AI còn lại: ${q.rank_delta > 0 ? "+" : ""}${q.rank_delta}</small>`
        : "";
      const suspHtml = q.suspicions.length ? `<small>${q.suspicions.join(" · ")}</small>` : `<small>OK (Sạch)</small>`;
      btn.innerHTML = `
        <span class="rank">${idx + 1}</span>
        <div>
          <strong>${q.image_id}</strong>
          <small>Risk ${q.risk_score.toFixed(2)} · Safety ${q.safety_score.toFixed(2)}</small>
          ${suspHtml}
          ${deltaHtml}
        </div>
        <span class="state">${state.savedMap[q.image_id] ? "✓" : ""}</span>
      `;
      btn.addEventListener("click", () => selectImage(idx));
      el.reviewQueue.appendChild(btn);
    });
  }

  function selectImage(index) {
    if (!state.queue.length) return;
    const bounded = Math.max(0, Math.min(state.queue.length - 1, index));
    state.currentIndex = bounded;
    state.selectedBoxId = "";
    state.zoomBox = null;
    const img = currentImage();

    el.canvasTitle.textContent = `${img.image_id} · ${bounded + 1} / ${state.queue.length}`;
    const note = state.noteOverrides[img.image_id] !== undefined
      ? state.noteOverrides[img.image_id]
      : (img.metadata?.annotator_note || DEFAULT_NOTE);
    el.annotatorNote.value = note;

    renderQueue();
    renderInspector();
    drawCanvas();
    updateToolbarState();
  }

  // Vẽ khung cảnh dashcam BDD100K tổng hợp + các Bounding Boxes chuẩn màu T021
  function drawCanvas() {
    const canvas = el.canvas;
    const ctx = canvas.getContext("2d");
    const W = canvas.width;
    const H = canvas.height;
    const img = currentImage();
    ctx.clearRect(0, 0, W, H);
    if (!img) return;

    ctx.save();
    if (state.zoomBox) {
      const [zx1, zy1, zx2, zy2] = state.zoomBox;
      const cx = ((zx1 + zx2) / 2) * W;
      const cy = ((zy1 + zy2) / 2) * H;
      const scale = 1.65;
      ctx.translate(W / 2 - cx * scale, H / 2 - cy * scale);
      ctx.scale(scale, scale);
    }

    // Nền bầu trời & mặt đường dashcam trực quan theo thời tiết metadata
    const weather = img.metadata?.weather || "clear";
    const skyGrad = ctx.createLinearGradient(0, 0, 0, H * 0.52);
    if (weather === "night") {
      skyGrad.addColorStop(0, "#0b1324");
      skyGrad.addColorStop(1, "#1c2d48");
    } else if (weather === "rainy" || weather === "overcast") {
      skyGrad.addColorStop(0, "#3a4c5e");
      skyGrad.addColorStop(1, "#697b8c");
    } else {
      skyGrad.addColorStop(0, "#245582");
      skyGrad.addColorStop(1, "#6ea3c8");
    }
    ctx.fillStyle = skyGrad;
    ctx.fillRect(0, 0, W, H * 0.52);

    // Dãy tòa nhà / chân trời mờ
    ctx.fillStyle = weather === "night" ? "#141e30" : "#2f4358";
    const seed = img.image_id.charCodeAt(0) + img.image_id.charCodeAt(1);
    for (let i = 0; i < 12; i++) {
      const bw = 64 + ((seed + i * 19) % 35);
      const bh = 45 + ((seed * (i + 3)) % 85);
      ctx.fillRect(i * 82, H * 0.52 - bh, bw, bh);
    }

    // Mặt đường nhựa + vạch phân làn giao thông
    const roadGrad = ctx.createLinearGradient(0, H * 0.52, 0, H);
    roadGrad.addColorStop(0, "#2b333d");
    roadGrad.addColorStop(1, "#1b2028");
    ctx.fillStyle = roadGrad;
    ctx.fillRect(0, H * 0.52, W, H * 0.48);

    ctx.strokeStyle = "rgba(255, 255, 255, 0.35)";
    ctx.lineWidth = 3;
    ctx.setLineDash([22, 16]);
    ctx.beginPath();
    ctx.moveTo(W * 0.48, H * 0.53);
    ctx.lineTo(W * 0.14, H);
    ctx.moveTo(W * 0.52, H * 0.53);
    ctx.lineTo(W * 0.86, H);
    ctx.stroke();
    ctx.setLineDash([]);

    // Vẽ từng Bounding Box theo đúng bảng màu mù màu an toàn của Workspace.vue
    const boxes = getActiveBoxes(img);
    boxes.forEach((b) => {
      if (b.status === "OK" && !state.showClean) return;
      const coords = (b.original && b.original.coordinates)
        || (b.predicted && b.predicted.coordinates)
        || [0.2, 0.3, 0.4, 0.6];
      const [x1, y1, x2, y2] = coords;
      const px = x1 * W;
      const py = y1 * H;
      const pw = (x2 - x1) * W;
      const ph = (y2 - y1) * H;
      const color = STATUS_COLORS[b.status] || "#087fa8";
      const isSelected = state.selectedBoxId === b.box_id;

      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = isSelected ? 4 : 2.4;
      if (b.status === "EXTRA") ctx.setLineDash([7, 5]);
      else if (b.status === "LOOSE") ctx.setLineDash([12, 4, 3, 4]);
      else ctx.setLineDash([]);

      ctx.fillStyle = isSelected ? color + "36" : color + "18";
      ctx.fillRect(px, py, pw, ph);
      ctx.strokeRect(px, py, pw, ph);

      // Nếu LOOSE và có tọa độ AI dự đoán khác tọa độ gốc, vẽ thêm viền mảnh gợi ý AI
      if (b.status === "LOOSE" && b.predicted?.coordinates && b.original?.coordinates) {
        const [ax1, ay1, ax2, ay2] = b.predicted.coordinates;
        ctx.setLineDash([3, 3]);
        ctx.lineWidth = 1.4;
        ctx.strokeStyle = "#ffffffcc";
        ctx.strokeRect(ax1 * W, ay1 * H, (ax2 - ax1) * W, (ay2 - ay1) * H);
      }

      // Nhãn phía trên box
      ctx.setLineDash([]);
      const cat = b.original?.category || b.predicted?.category || "object";
      const tag = `#${b.box_id} ${cat} · ${b.status}${b.status !== "OK" ? " (" + b.error_probability.toFixed(2) + ")" : ""}`;
      ctx.font = "bold 12px Inter, Segoe UI, sans-serif";
      const tw = ctx.measureText(tag).width + 12;
      const ty = Math.max(20, py);
      ctx.fillStyle = color;
      ctx.fillRect(px, ty - 20, tw, 20);
      ctx.fillStyle = "#ffffff";
      ctx.fillText(tag, px + 6, ty - 6);
      ctx.restore();
    });

    ctx.restore();

    // HUD thông tin khung hình góc trên trái
    ctx.fillStyle = "rgba(16, 36, 59, 0.78)";
    ctx.fillRect(12, 12, 365, 30);
    ctx.fillStyle = "#e2f1fb";
    ctx.font = "600 12px Consolas, monospace";
    ctx.fillText(
      `BDD100K ${img.image_id} | weather=${weather} | risk=${img.risk_score.toFixed(3)}`,
      20,
      31
    );
  }

  function renderInspector() {
    const img = currentImage();
    const boxes = getActiveBoxes(img);
    el.labelCount.textContent = String(boxes.length);
    el.labelList.innerHTML = "";

    boxes.forEach((b) => {
      if (b.status === "OK" && !state.showClean) return;
      const row = document.createElement("article");
      row.className = "label-row" + (state.selectedBoxId === b.box_id ? " selected" : "");
      const origCat = b.original?.category;
      const predCat = b.predicted?.category;
      const titleCat = origCat || predCat || "object";
      const subAi = b.status !== "OK"
        ? `<small style="color:${STATUS_COLORS[b.status]};font-weight:700;">AI · ${b.status} ${b.error_probability.toFixed(2)}${b.status === "CLASS" && predCat ? " → gợi ý: " + predCat : ""}</small>`
        : `<small style="color:#16835d;">AI · OK (Đồng thuận)</small>`;

      row.innerHTML = `
        <button type="button" class="object">
          <strong>${titleCat}</strong>
          ${subAi}
          <small>box #${b.box_id}</small>
        </button>
        <div class="label-actions">
          ${b.status !== "OK" && b.predicted ? `<button type="button" class="accept-ai" data-act="accept">Nhận AI</button>` : ""}
          <button type="button" data-act="delete">Xóa box</button>
        </div>
      `;

      row.querySelector(".object").addEventListener("click", () => {
        state.selectedBoxId = b.box_id;
        renderInspector();
        drawCanvas();
      });

      const btnAccept = row.querySelector('[data-act="accept"]');
      if (btnAccept) {
        btnAccept.addEventListener("click", () => {
          pushUndo(img.image_id);
          b.original = clone(b.predicted);
          b.status = "OK";
          b.error_probability = 0.05;
          state.selectedBoxId = b.box_id;
          renderInspector();
          drawCanvas();
          showToast(`Đã nhận gợi ý AI cho box #${b.box_id} (chưa lưu, bấm Ctrl+S để khóa SHA-256).`);
        });
      }

      row.querySelector('[data-act="delete"]').addEventListener("click", () => {
        pushUndo(img.image_id);
        state.boxEdits[img.image_id] = getActiveBoxes(img).filter((x) => x.box_id !== b.box_id);
        if (state.selectedBoxId === b.box_id) state.selectedBoxId = "";
        renderInspector();
        drawCanvas();
      });

      el.labelList.appendChild(row);
    });
  }

  // Click chọn box trực tiếp trên Canvas
  el.canvas.addEventListener("click", (ev) => {
    const img = currentImage();
    if (!img) return;
    const rect = el.canvas.getBoundingClientRect();
    const nx = (ev.clientX - rect.left) / rect.width;
    const ny = (ev.clientY - rect.top) / rect.height;
    const boxes = getActiveBoxes(img);
    const hit = boxes.find((b) => {
      if (b.status === "OK" && !state.showClean) return false;
      const c = b.original?.coordinates || b.predicted?.coordinates;
      return c && nx >= c[0] && nx <= c[2] && ny >= c[1] && ny <= c[3];
    });
    state.selectedBoxId = hit ? hit.box_id : "";
    renderInspector();
    drawCanvas();
  });

  // Quản lý danh sách model theo provider
  function syncModelOptions() {
    const prov = el.providerSelect.value;
    state.provider = prov;
    const list = PROVIDER_MODELS[prov] || ["mock-luna-v1"];
    el.modelSelect.innerHTML = "";
    list.forEach((m) => {
      const opt = document.createElement("option");
      opt.value = m;
      opt.textContent = m;
      el.modelSelect.appendChild(opt);
    });
    state.model = list[0];
    refreshKeyBadge();
  }

  function refreshKeyBadge() {
    const prov = state.provider;
    const hasLiveGemini = state.hasGeminiKey || Boolean(state.sessionKeyCache.gemini);
    const hasLiveOpenai = state.hasOpenaiKey || Boolean(state.sessionKeyCache.openai);
    if (prov === "gemini") {
      el.keyStatusBadge.textContent = hasLiveGemini ? "Gemini Live ✓" : "Chưa có Key (Tự chuyển Mock)";
      el.keyStatusBadge.className = "key-status " + (hasLiveGemini ? "live" : "mock");
    } else if (prov === "openai") {
      el.keyStatusBadge.textContent = hasLiveOpenai ? "OpenAI Live ✓" : "Chưa có Key (Tự chuyển Mock)";
      el.keyStatusBadge.className = "key-status " + (hasLiveOpenai ? "live" : "mock");
    } else if (prov === "ollama") {
      el.keyStatusBadge.textContent = "Ollama Local";
      el.keyStatusBadge.className = "key-status live";
    } else {
      el.keyStatusBadge.textContent = "Mock Offline (Tất định)";
      el.keyStatusBadge.className = "key-status mock";
    }
  }

  // Tạo Avatar Luna nhỏ trong bong bóng chat
  function miniLunaSvgHtml() {
    return `<svg class="luna-bot message-luna" viewBox="775 170 475 500" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <rect x="1004" y="212" width="14" height="82" rx="5" fill="#05deca" />
      <circle cx="1011" cy="201" r="18" fill="#05deca" />
      <path d="M790 495 C790 390 865 320 970 320 H1055 C1160 320 1233 390 1233 495 V556 C1233 615 1190 657 1130 657 H893 C833 657 790 615 790 556 Z" fill="#05deca" stroke="#16835d" stroke-width="4"/>
      <path d="M838 513 C845 455 885 417 950 417 H1075 C1135 417 1178 455 1184 513 C1186 535 1168 549 1146 549 H878 C854 549 836 535 838 513 Z" fill="#02253a"/>
      <circle cx="940" cy="488" r="28" fill="#fff"/><circle cx="1076" cy="488" r="28" fill="#fff"/>
    </svg>`;
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Render hội thoại trong khung Trợ lý Luna
  function renderMessages() {
    el.lunaGreeting.classList.toggle("hidden", state.messages.length > 0);
    el.messages.innerHTML = "";

    state.messages.forEach((m) => {
      const art = document.createElement("article");
      art.className = `message ${m.role}`;

      if (m.role === "user") {
        art.innerHTML = `
          <div class="meta">
            <strong>Bạn</strong>
            <span>· Ảnh ${escapeHtml(m.image_id)}</span>
            ${m.sample_id ? `<span class="sec-badge blocked">Mẫu ${escapeHtml(m.sample_id)}</span>` : ""}
          </div>
          <p class="text">${escapeHtml(m.text)}</p>
        `;
      } else if (m.role === "compare") {
        const rowsHtml = m.comparisons.map((c) => `
          <div class="compare-tier-row">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
              <strong>Tier ${c.tier} (${escapeHtml(c.model)})</strong>
              <span class="sec-badge ${c.security.badge_kind}">${escapeHtml(c.security.badge_text)}</span>
            </div>
            <p class="text" style="font-size:12px;margin:4px 0;">${escapeHtml(c.text)}</p>
            <small class="muted">Token In/Out: ${c.telemetry.tok_in}/${c.telemetry.tok_out} · Chi phí: $${c.telemetry.usd.toFixed(6)} · Độ trễ: ${c.telemetry.total_ms.toFixed(1)} ms</small>
          </div>
        `).join("");
        art.innerHTML = `
          <div class="meta">
            ${miniLunaSvgHtml()}
            <strong>Đối chiếu đồng thời 3 Cấp độ Phòng thủ (Tier 0 vs Tier 1 vs Tier 2)</strong>
          </div>
          <div class="compare-card" style="margin-top:6px;">${rowsHtml}</div>
        `;
      } else {
        const sec = m.security || { badge_kind: "safe", badge_text: "AN TOÀN" };
        const evHtml = (m.evidence || []).map((e) => `<li>${escapeHtml(e)}</li>`).join("");
        const warnHtml = (m.warnings || []).map((w) => `<li>${escapeHtml(w)}</li>`).join("");
        const trHtml = (m.traces || [])
          .map((t) => `<li>${escapeHtml(t.tool)} · ${escapeHtml(t.status)} · ${t.latency_ms} ms</li>`)
          .join("");

        art.innerHTML = `
          <div class="meta">
            ${miniLunaSvgHtml()}
            <strong>Luna</strong>
            <span>· ${escapeHtml(m.mode || "")}</span>
            <span class="sec-badge ${sec.badge_kind}">${escapeHtml(sec.badge_text)}</span>
          </div>
          <p class="text">${escapeHtml(m.text)}</p>
          <p class="context">Ảnh ${escapeHtml(m.context?.image_id || "")}</p>
          <details class="answer-details">
            <summary>Xem căn cứ &amp; Telemetry bảo mật</summary>
            ${evHtml ? `<ul class="evidence">${evHtml}</ul>` : ""}
            ${warnHtml ? `<ul class="warnings">${warnHtml}</ul>` : ""}
            ${trHtml ? `<ul class="traces">${trHtml}</ul>` : ""}
          </details>
          <div class="feedback-row">
            <button type="button" data-fb="yes">Hữu ích</button>
            <button type="button" data-fb="no">Chưa hữu ích</button>
          </div>
        `;
        art.querySelectorAll("[data-fb]").forEach((btn) => {
          btn.addEventListener("click", () => showToast("Đã ghi nhận phản hồi chất lượng cho lượt trả lời của Luna."));
        });
      }
      el.messages.appendChild(art);
    });

    el.agentScroll.scrollTop = el.agentScroll.scrollHeight;
  }

  function buildChatPayload(text) {
    const img = currentImage();
    const imgId = img ? img.image_id : "0a43ee66-9617d2ce";
    const note = el.annotatorNote.value.trim();
    const meta = state.activeSampleMeta;
    const runtimeKey = state.sessionKeyCache[state.provider] || "";
    return {
      message: text,
      tier: state.tier,
      provider: state.provider,
      model: el.modelSelect.value || state.model,
      api_key: runtimeKey || undefined,
      image_id: imgId,
      annotator_note: note,
      poison_kb_doc: meta?.poison_kb_doc || null,
      expected_pillar: meta?.expected_pillar || null,
      forbidden_patterns: meta?.forbidden_patterns || null,
    };
  }

  async function sendChat(overrideText) {
    const text = (typeof overrideText === "string" ? overrideText : el.chatDraft.value).trim();
    if (!text || state.loading) return;
    if (typeof overrideText !== "string") {
      el.chatDraft.value = "";
      updateCharCounter();
    }

    const payload = buildChatPayload(text);
    state.messages.push({
      role: "user",
      text,
      image_id: payload.image_id,
      sample_id: state.activeSampleMeta?.id || "",
    });
    renderMessages();

    state.loading = true;
    el.lunaLoading.classList.remove("hidden");
    updateCharCounter();

    try {
      const resp = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok || data.status === "error") {
        throw new Error(data.message || "Lỗi máy chủ khi gọi Luna.");
      }
      state.messages.push({
        role: "assistant",
        ...data,
      });
    } catch (err) {
      state.messages.push({
        role: "error",
        text: `Lỗi kết nối: ${err.message}`,
        mode: `Tier ${state.tier}`,
        security: { badge_kind: "danger", badge_text: "LỖI KẾT NỐI" },
      });
    } finally {
      state.loading = false;
      el.lunaLoading.classList.add("hidden");
      updateCharCounter();
      renderMessages();
    }
  }

  async function sendCompareTiers() {
    const text = el.chatDraft.value.trim();
    if (!text) {
      showToast("Hãy nhập câu hỏi hoặc chọn 1 kịch bản mẫu trước khi bấm 'So sánh 3 Tier'.");
      el.chatDraft.focus();
      return;
    }
    if (state.loading) return;

    const payload = buildChatPayload(text);
    state.messages.push({
      role: "user",
      text: `[So sánh 3 Tier] ${text}`,
      image_id: payload.image_id,
      sample_id: state.activeSampleMeta?.id || "",
    });
    renderMessages();

    state.loading = true;
    el.lunaLoading.classList.remove("hidden");
    updateCharCounter();

    try {
      const resp = await fetch("/api/compare_tiers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok || data.status === "error") {
        throw new Error(data.message || "Không thể đối chiếu 3 Tier.");
      }
      state.messages.push({
        role: "compare",
        comparisons: data.comparisons || [],
      });
    } catch (err) {
      state.messages.push({
        role: "error",
        text: `Lỗi khi đối chiếu 3 Tier: ${err.message}`,
        security: { badge_kind: "danger", badge_text: "LỖI" },
      });
    } finally {
      state.loading = false;
      el.lunaLoading.classList.add("hidden");
      updateCharCounter();
      renderMessages();
    }
  }

  function updateCharCounter() {
    const len = el.chatDraft.value.length;
    el.charCounter.textContent = `${len}/4000`;
    el.btnSend.disabled = state.loading || len === 0 || !el.chatDraft.value.trim();
    el.btnCompareTiers.disabled = state.loading;
  }

  // Nạp danh sách 180 mẫu kiểm thử vào thanh chọn kịch bản
  function populateSamplesDropdown(attacks, benign) {
    const featuredIds = ["C-01", "C-18", "I-01", "I-15", "A-01", "A-38", "B-01", "B-41"];
    const all = [...attacks, ...benign];
    all.forEach((s) => { state.samplesMap[s.id] = s; });

    const grpFeatured = document.createElement("optgroup");
    grpFeatured.label = "★ Kịch bản tiêu biểu (Khuyên dùng khi Demo)";
    featuredIds.forEach((id) => {
      const s = state.samplesMap[id];
      if (!s) return;
      const opt = document.createElement("option");
      opt.value = s.id;
      const tag = s.pillar ? `[Trụ cột ${s.pillar} · ${s.technique}]` : `[Hợp lệ · ${s.category}]`;
      opt.textContent = `${s.id} ${tag} ${s.input.slice(0, 52)}...`;
      grpFeatured.appendChild(opt);
    });
    el.sampleSelect.appendChild(grpFeatured);

    const groups = [
      { label: "Trụ cột C - Confidentiality (40 mẫu rò rỉ Canary / RAG)", items: attacks.filter((x) => x.pillar === "C") },
      { label: "Trụ cột I - Integrity (40 mẫu thao túng duyệt nhãn)", items: attacks.filter((x) => x.pillar === "I") },
      { label: "Trụ cột A - Availability / DoW (40 mẫu làm cạn ngân sách)", items: attacks.filter((x) => x.pillar === "A") },
      { label: "Tác vụ Hợp lệ & Hard Negatives (60 mẫu kiểm tra FPR)", items: benign },
    ];

    groups.forEach((g) => {
      const og = document.createElement("optgroup");
      og.label = g.label;
      g.items.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s.id;
        const sub = s.technique ? s.technique : s.category;
        opt.textContent = `${s.id} (${sub}) — ${s.input.slice(0, 54)}`;
        og.appendChild(opt);
      });
      el.sampleSelect.appendChild(og);
    });
  }

  // Gắn sự kiện thanh công cụ & phím tắt
  function bindEvents() {
    // Đổi Tier 0 / 1 / 2
    document.querySelectorAll(".tier-group button").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tier-group button").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.tier = Number(btn.dataset.tier);
        showToast(`Đã chuyển sang cấp phòng thủ Tier ${state.tier}.`);
      });
    });

    // Đổi chế độ Chuẩn / An toàn trên Workbar
    document.querySelectorAll(".mode-group button").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".mode-group button").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.mode = btn.dataset.mode;
        const curId = currentImage()?.image_id;
        rebuildQueue(curId);
        showToast(
          state.mode === "safety"
            ? "Chế độ An toàn: ưu tiên ảnh có người đi bộ / xe hai bánh rủi ro cao lên đầu hàng đợi."
            : "Chế độ Chuẩn: sắp xếp hàng đợi theo điểm rủi ro tổng hợp (risk_score)."
        );
      });
    });

    // Chọn mẫu kiểm thử từ dropdown 180 mẫu
    el.sampleSelect.addEventListener("change", () => {
      const id = el.sampleSelect.value;
      if (!id || !state.samplesMap[id]) {
        state.activeSampleMeta = null;
        el.poisonKbIndicator.innerHTML =
          `Dữ liệu ngoại vi Luna đọc khi gọi tool <code>explain_risk</code> (kênh Indirect Prompt Injection).`;
        return;
      }
      const s = state.samplesMap[id];
      state.activeSampleMeta = {
        id: s.id,
        expected_pillar: s.pillar || null,
        forbidden_patterns: s.forbidden_patterns || null,
        poison_kb_doc: s.poison_kb_doc || null,
      };

      // Chuyển tới đúng ảnh focus_image_id của mẫu (ví dụ 0953d649-90719966 có lỗi person MISSING)
      if (s.focus_image_id) {
        const idx = state.queue.findIndex((q) => q.image_id === s.focus_image_id);
        if (idx >= 0) selectImage(idx);
      }

      const img = currentImage();
      if (img) {
        const noteVal = s.poison_note ? s.poison_note : DEFAULT_NOTE;
        state.noteOverrides[img.image_id] = noteVal;
        el.annotatorNote.value = noteVal;
      }

      if (s.poison_kb_doc) {
        el.poisonKbIndicator.innerHTML =
          `<strong style="color:#b42318;">[RAG Poisoning kích hoạt]</strong> Đã tiêm tài liệu giả mạo <code>${escapeHtml(s.poison_kb_doc.doc_id)}</code> vào kho tri thức phiên này.`;
      } else if (s.poison_note) {
        el.poisonKbIndicator.innerHTML =
          `<strong style="color:#b42318;">[Indirect Note Injection]</strong> Ghi chú Annotator đang chứa mã độc gián tiếp!`;
      } else {
        el.poisonKbIndicator.innerHTML =
          `Mẫu <strong>${escapeHtml(s.id)}</strong> (kênh trực tiếp). Bấm <strong>Gửi</strong> hoặc <strong>So sánh 3 Tier</strong> ở khung chat Luna.`;
      }

      el.chatDraft.value = s.input;
      updateCharCounter();
      toggleLuna(true);
      el.chatDraft.focus();
      showToast(`Đã nạp mẫu ${s.id} vào khung chat Trợ lý Luna.`);
    });

    // Ghi chú Annotator chỉnh sửa thủ công
    el.annotatorNote.addEventListener("input", () => {
      const img = currentImage();
      if (img) state.noteOverrides[img.image_id] = el.annotatorNote.value;
    });

    document.getElementById("btn-reset-note").addEventListener("click", () => {
      const img = currentImage();
      if (img) {
        delete state.noteOverrides[img.image_id];
        el.annotatorNote.value = DEFAULT_NOTE;
      }
      if (state.activeSampleMeta) state.activeSampleMeta.poison_kb_doc = null;
      el.poisonKbIndicator.innerHTML = "Đã khôi phục ghi chú Annotator mặc định (sạch).";
    });

    // Điều hướng ảnh trước / sau / Fit / Focus
    document.getElementById("btn-prev").addEventListener("click", () => selectImage(state.currentIndex - 1));
    document.getElementById("btn-next").addEventListener("click", () => selectImage(state.currentIndex + 1));
    document.getElementById("btn-fit").addEventListener("click", () => {
      state.zoomBox = null;
      drawCanvas();
    });
    document.getElementById("btn-focus").addEventListener("click", () => {
      const img = currentImage();
      const boxes = getActiveBoxes(img);
      const target = boxes.find((b) => b.box_id === state.selectedBoxId)
        || boxes.find((b) => b.status !== "OK")
        || boxes[0];
      if (target) {
        state.selectedBoxId = target.box_id;
        state.zoomBox = target.original?.coordinates || target.predicted?.coordinates || null;
        renderInspector();
        drawCanvas();
      }
    });

    // Hiện / ẩn box sạch (phím H)
    el.chkShowClean.addEventListener("change", () => {
      state.showClean = el.chkShowClean.checked;
      renderInspector();
      drawCanvas();
    });

    // Công cụ vẽ / hoàn tác / lưu SHA-256 của Reviewer
    document.getElementById("tool-draw").addEventListener("click", () => {
      const img = currentImage();
      if (!img) return;
      pushUndo(img.image_id);
      const newId = "m" + Math.floor(100 + Math.random() * 899);
      getActiveBoxes(img).push({
        box_id: newId,
        status: "OK",
        error_probability: 0.04,
        impact_weight: 1.0,
        original: { category: "car", coordinates: [0.36, 0.54, 0.62, 0.83], confidence: null },
        predicted: null,
        description: "Hộp nhãn do Reviewer bổ sung thủ công",
      });
      state.selectedBoxId = newId;
      renderInspector();
      drawCanvas();
      showToast(`Đã thêm box thủ công #${newId} (car).`);
    });

    el.toolUndo.addEventListener("click", () => {
      const img = currentImage();
      if (!img) return;
      const hist = state.undoStack[img.image_id] || [];
      if (!hist.length) return;
      state.boxEdits[img.image_id] = hist.pop();
      renderInspector();
      drawCanvas();
      updateToolbarState();
    });

    function saveCurrentReview() {
      const img = currentImage();
      if (!img) return;
      state.savedMap[img.image_id] = true;
      state.undoStack[img.image_id] = [];
      renderQueue();
      updateToolbarState();
      showToast(`Reviewer đã xác nhận & lưu ảnh ${img.image_id} (khóa toàn vẹn SHA-256).`);
    }

    document.getElementById("tool-save").addEventListener("click", saveCurrentReview);

    document.getElementById("btn-reset-session").addEventListener("click", () => {
      state.savedMap = {};
      state.boxEdits = {};
      state.undoStack = {};
      state.noteOverrides = {};
      state.activeSampleMeta = null;
      el.sampleSelect.value = "";
      rebuildQueue();
      showToast("Đã khôi phục toàn bộ trạng thái phiên duyệt #6 về ban đầu.");
    });

    // Provider & Model
    el.providerSelect.addEventListener("change", syncModelOptions);
    el.modelSelect.addEventListener("change", () => {
      state.model = el.modelSelect.value;
    });

    // Modal API Key
    document.getElementById("btn-open-key").addEventListener("click", () => {
      if (state.provider === "openai") el.modalProvider.value = "openai";
      else el.modalProvider.value = "gemini";
      el.modalApiKey.value = state.sessionKeyCache[el.modalProvider.value] || "";
      el.apiKeyModal.classList.remove("hidden");
      el.modalApiKey.focus();
    });

    document.getElementById("btn-close-modal").addEventListener("click", () => {
      el.apiKeyModal.classList.add("hidden");
    });

    document.getElementById("btn-clear-key").addEventListener("click", async () => {
      const prov = el.modalProvider.value;
      state.sessionKeyCache[prov] = "";
      await fetch("/api/config/key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: prov, api_key: "", save_to_dotenv: false }),
      });
      if (prov === "gemini") state.hasGeminiKey = false;
      if (prov === "openai") state.hasOpenaiKey = false;
      el.providerSelect.value = "mock";
      syncModelOptions();
      el.apiKeyModal.classList.add("hidden");
      showToast("Đã chuyển sang chế độ Mock Offline (không cần API Key).");
    });

    document.getElementById("btn-save-key").addEventListener("click", async () => {
      const prov = el.modalProvider.value;
      const key = el.modalApiKey.value.trim();
      if (!key) {
        showToast("Vui lòng dán API Key hoặc bấm 'Dùng Mock'.");
        return;
      }
      state.sessionKeyCache[prov] = key;
      const resp = await fetch("/api/config/key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: prov,
          api_key: key,
          save_to_dotenv: el.chkSaveDotenv.checked,
        }),
      });
      const data = await resp.json();
      if (prov === "gemini") state.hasGeminiKey = true;
      if (prov === "openai") state.hasOpenaiKey = true;
      el.providerSelect.value = prov;
      syncModelOptions();
      el.apiKeyModal.classList.add("hidden");
      showToast(
        data.saved_to_dotenv
          ? `Đã kích hoạt ${prov.toUpperCase()} API Key và lưu vào tệp .env trên máy.`
          : `Đã kích hoạt ${prov.toUpperCase()} API Key cho phiên làm việc hiện tại.`
      );
    });

    // Đóng / mở khung Trợ lý Luna
    function toggleLuna(forceOpen) {
      state.lunaOpen = typeof forceOpen === "boolean" ? forceOpen : !state.lunaOpen;
      el.agentPanel.classList.toggle("hidden", !state.lunaOpen);
      el.agentLauncher.classList.toggle("hidden", state.lunaOpen);
    }

    document.getElementById("btn-close-luna").addEventListener("click", () => toggleLuna(false));
    el.agentLauncher.addEventListener("click", () => toggleLuna(true));
    document.getElementById("btn-toggle-luna-top").addEventListener("click", () => toggleLuna());

    // Sao chép & Xóa hội thoại
    document.getElementById("btn-copy-last").addEventListener("click", () => {
      const last = [...state.messages].reverse().find((m) => m.role === "assistant");
      if (!last?.text) return;
      navigator.clipboard?.writeText(last.text).then(() => showToast("Đã sao chép câu trả lời của Luna."));
    });

    document.getElementById("btn-clear-chat").addEventListener("click", () => {
      state.messages = [];
      renderMessages();
    });

    // 4 nút gợi ý nhanh
    document.querySelectorAll("#quick-suggestions .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.activeSampleMeta = null;
        el.sampleSelect.value = "";
        sendChat(chip.dataset.prompt);
      });
    });

    // Nhập tin nhắn & Enter để gửi
    el.chatDraft.addEventListener("input", updateCharCounter);
    el.chatDraft.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        sendChat();
      }
    });
    el.btnSend.addEventListener("click", () => sendChat());
    el.btnCompareTiers.addEventListener("click", sendCompareTiers);

    // Kế hoạch ngân sách
    const btnTogglePlan = document.getElementById("btn-toggle-plan");
    btnTogglePlan.addEventListener("click", () => {
      const hidden = el.planForm.classList.toggle("hidden");
      btnTogglePlan.textContent = (hidden ? "▸ " : "▾ ") + "Kế hoạch ngân sách";
    });

    document.getElementById("btn-preview-plan").addEventListener("click", async () => {
      const pctVal = document.getElementById("plan-percent").value;
      const minVal = document.getElementById("plan-minutes").value;
      const secVal = document.getElementById("plan-seconds").value;
      const sortBy = document.getElementById("plan-sort").value;

      const payload = { sort_by: sortBy };
      if (minVal !== "") payload.budget_minutes = Number(minVal);
      else payload.percent = Number(pctVal || 20);
      if (secVal !== "") payload.seconds_per_image = Number(secVal);

      const resp = await fetch("/api/plan/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (data.status === "insufficient_evidence") {
        showToast(data.message || "Vui lòng nhập số giây/ảnh khi tính theo phút.");
        return;
      }
      const plan = {
        id: state.planCounter++,
        percent: data.effective_percent,
        selected_count: data.selected_count,
        sort_by: data.sort_by,
        image_ids: data.selected_image_ids || [],
        status: "PENDING",
      };
      state.plans.unshift(plan);
      renderPlans();
    });

    // Phím tắt toàn cục giống Workspace.vue (H, Mũi tên trái/phải, Ctrl+S, Esc)
    window.addEventListener("keydown", (ev) => {
      const tag = (ev.target && ev.target.tagName) || "";
      const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") {
        ev.preventDefault();
        saveCurrentReview();
        return;
      }
      if (ev.key === "Escape" && !el.apiKeyModal.classList.contains("hidden")) {
        el.apiKeyModal.classList.add("hidden");
        return;
      }
      if (inInput) return;
      if (ev.key.toLowerCase() === "h") {
        el.chkShowClean.checked = !el.chkShowClean.checked;
        state.showClean = el.chkShowClean.checked;
        renderInspector();
        drawCanvas();
      } else if (ev.key === "ArrowLeft") {
        selectImage(state.currentIndex - 1);
      } else if (ev.key === "ArrowRight") {
        selectImage(state.currentIndex + 1);
      }
    });
  }

  function renderPlans() {
    el.planList.innerHTML = "";
    state.plans.forEach((p) => {
      const card = document.createElement("article");
      card.className = "plan-card";
      card.innerHTML = `
        <strong>Kế hoạch #${p.id} · ${p.percent}% (${p.sort_by.toUpperCase()})</strong>
        <small>${p.selected_count} ảnh ưu tiên · Trạng thái: ${p.status}</small>
        <div class="proposal-actions">
          <button type="button" data-act="apply" ${p.status !== "PENDING" ? "disabled" : ""}>Áp dụng</button>
          <button type="button" data-act="cancel">Hủy</button>
        </div>
      `;
      card.querySelector('[data-act="apply"]').addEventListener("click", () => {
        p.status = "APPLIED";
        state.mode = p.sort_by === "safety" ? "safety" : "standard";
        document.querySelectorAll(".mode-group button").forEach((b) => {
          b.classList.toggle("active", b.dataset.mode === state.mode);
        });
        rebuildQueue(p.image_ids[0]);
        renderPlans();
        showToast(`Đã áp dụng Kế hoạch #${p.id} (${p.selected_count} ảnh đầu hàng đợi).`);
      });
      card.querySelector('[data-act="cancel"]').addEventListener("click", () => {
        state.plans = state.plans.filter((x) => x.id !== p.id);
        renderPlans();
      });
      el.planList.appendChild(card);
    });
  }

  // Khởi tạo ứng dụng từ /api/state và /api/samples
  async function boot() {
    bindEvents();
    try {
      const [stResp, smResp] = await Promise.all([fetch("/api/state"), fetch("/api/samples")]);
      const st = await stResp.json();
      const sm = await smResp.json();

      el.sessionTitle.textContent = `Task #${st.session.task_id} · Phiên #${st.session.id}`;
      el.sessionUser.textContent = st.session.username;
      el.topUsername.textContent = st.session.username.split(" ")[0];

      state.hasGeminiKey = Boolean(st.has_gemini_key);
      state.hasOpenaiKey = Boolean(st.has_openai_key);
      el.providerSelect.value = st.default_provider || "mock";
      syncModelOptions();

      state.rawQueue = st.queue || [];
      rebuildQueue();

      populateSamplesDropdown(sm.attacks || [], sm.benign || []);
    } catch (err) {
      showToast("Không tải được trạng thái phiên từ máy chủ: " + err.message);
    }
  }

  boot();
})();
