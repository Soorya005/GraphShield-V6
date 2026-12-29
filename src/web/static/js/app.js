// GraphShield PE Control-Flow Analyzer — FastAPI Client & CFG Canvas Renderer

let currentScan = null;
let currentTarget = null;
let viewMode = "hotspots"; // "hotspots" | "full"
let searchQuery = "";
let selectedNodeId = null;
let hoveredNodeId = null;
let stageTimers = [];

let activeNodes = [];
let activeEdges = [];
let nodeById = new Map();

const camera = {
  x: 0,
  y: 0,
  zoom: 1.0,
  targetX: 0,
  targetY: 0,
  targetZoom: 1.0,
};
let isDragging = false;
let dragStart = { x: 0, y: 0 };
let dragMoved = false;

const canvas = document.getElementById("cfg-canvas");
const ctx = canvas.getContext("2d");
const canvasContainer = document.getElementById("canvas-container");

const PALETTE = {
  bg: "#0a0d12",
  gridMinor: "rgba(38, 47, 62, 0.35)",
  gridMajor: "rgba(51, 63, 82, 0.50)",
  edgeBase: "rgba(100, 116, 139, 0.32)",
  edgeFull: "rgba(71, 85, 105, 0.16)",
  edgeOut: "rgba(88, 166, 255, 0.90)",
  edgeIn: "rgba(210, 153, 34, 0.85)",
  accent: "#58a6ff",
  benign: "#3fb950",
  review: "#d29922",
  malware: "#f85149",
  blockFill: "#171d27",
  blockStroke: "#3b475a",
  apiFill: "#112236",
  apiStroke: "#58a6ff",
  labelBg: "rgba(11, 14, 19, 0.90)",
  labelBorder: "#262f3e",
  textPrimary: "#e6edf3",
  textMuted: "#8b949e",
};

function verdictColor(verdict) {
  if (verdict === "BENIGN") return PALETTE.benign;
  if (verdict === "MALWARE") return PALETTE.malware;
  if (verdict === "REVIEW") return PALETTE.review;
  return PALETTE.textMuted;
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

// =========================================================================
// 1. CANVAS RENDERER (Engineer-grade CFG: block glyphs, arrows, zoom-to-cursor)
// =========================================================================
function resizeCanvas() {
  const rect = canvasContainer.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * dpr));
  canvas.height = Math.max(1, Math.floor(rect.height * dpr));
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}

function worldToScreen(wx, wy) {
  const rect = canvasContainer.getBoundingClientRect();
  return {
    x: rect.width / 2 + (wx - camera.x) * camera.zoom,
    y: rect.height / 2 + (wy - camera.y) * camera.zoom,
  };
}

function drawRoundRect(x, y, w, h, r) {
  const rr = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rr, y);
  ctx.lineTo(x + w - rr, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + rr);
  ctx.lineTo(x + w, y + h - rr);
  ctx.quadraticCurveTo(x + w, y + h, x + w - rr, y + h);
  ctx.lineTo(x + rr, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - rr);
  ctx.lineTo(x, y + rr);
  ctx.quadraticCurveTo(x, y, x + rr, y);
  ctx.closePath();
}

function drawGrid(w, h) {
  const step = 40 * camera.zoom;
  if (step < 14) return;
  const ox = ((w / 2 - camera.x * camera.zoom) % step + step) % step;
  const oy = ((h / 2 - camera.y * camera.zoom) % step + step) % step;

  ctx.lineWidth = 1;
  ctx.strokeStyle = PALETTE.gridMinor;
  ctx.beginPath();
  for (let x = ox; x < w; x += step) {
    const px = Math.floor(x) + 0.5;
    ctx.moveTo(px, 0);
    ctx.lineTo(px, h);
  }
  for (let y = oy; y < h; y += step) {
    const py = Math.floor(y) + 0.5;
    ctx.moveTo(0, py);
    ctx.lineTo(w, py);
  }
  ctx.stroke();

  const major = step * 4;
  if (major >= 48) {
    const mx = ((w / 2 - camera.x * camera.zoom) % major + major) % major;
    const my = ((h / 2 - camera.y * camera.zoom) % major + major) % major;
    ctx.strokeStyle = PALETTE.gridMajor;
    ctx.beginPath();
    for (let x = mx; x < w; x += major) {
      const px = Math.floor(x) + 0.5;
      ctx.moveTo(px, 0);
      ctx.lineTo(px, h);
    }
    for (let y = my; y < h; y += major) {
      const py = Math.floor(y) + 0.5;
      ctx.moveTo(0, py);
      ctx.lineTo(w, py);
    }
    ctx.stroke();
  }
}

function drawEdgeArrow(sx, sy, tx, ty, targetRadius, headLen, color, lineWidth, curve) {
  const dx = tx - sx;
  const dy = ty - sy;
  const dist = Math.hypot(dx, dy);
  if (dist < targetRadius + 4) return;

  const mx = (sx + tx) / 2;
  const my = (sy + ty) / 2;
  const nx = -dy / dist;
  const ny = dx / dist;
  const cx = mx + nx * curve;
  const cy = my + ny * curve;

  // Tangent near target end
  const ex0 = tx - cx;
  const ey0 = ty - cy;
  const ed = Math.hypot(ex0, ey0) || 1;
  const ux = ex0 / ed;
  const uy = ey0 / ed;
  const endX = tx - ux * targetRadius;
  const endY = ty - uy * targetRadius;

  ctx.strokeStyle = color;
  ctx.lineWidth = lineWidth;
  ctx.beginPath();
  ctx.moveTo(sx, sy);
  if (Math.abs(curve) > 0.5) ctx.quadraticCurveTo(cx, cy, endX, endY);
  else ctx.lineTo(endX, endY);
  ctx.stroke();

  if (headLen >= 4) {
    const angle = Math.atan2(uy, ux);
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(endX, endY);
    ctx.lineTo(endX - headLen * Math.cos(angle - 0.42), endY - headLen * Math.sin(angle - 0.42));
    ctx.lineTo(endX - headLen * Math.cos(angle + 0.42), endY - headLen * Math.sin(angle + 0.42));
    ctx.closePath();
    ctx.fill();
  }
}

function matchesSearch(n) {
  if (!searchQuery) return false;
  const q = searchQuery.toLowerCase();
  return n.addr.toLowerCase().includes(q) || (n.api && n.api.toLowerCase().includes(q));
}

function nodeGlyphDims(n, isHotspotMode, isFullLarge, focus) {
  if (isHotspotMode) {
    const w = 18 + n.att * 24 + (n.api ? 10 : 0) + (focus ? 4 : 0);
    const h = 11 + n.att * 7 + (focus ? 2 : 0);
    return { w, h, r: 3 };
  }
  const s = (isFullLarge ? 4.2 : 6.4) + n.att * (isFullLarge ? 5.0 : 8.5) + (focus ? 3 : 0);
  return { w: s * 1.45, h: s * 0.95, r: 2 };
}

function renderLoop() {
  camera.x += (camera.targetX - camera.x) * 0.22;
  camera.y += (camera.targetY - camera.y) * 0.22;
  camera.zoom += (camera.targetZoom - camera.zoom) * 0.22;

  const rect = canvasContainer.getBoundingClientRect();
  const w = rect.width;
  const h = rect.height;

  ctx.fillStyle = PALETTE.bg;
  ctx.fillRect(0, 0, w, h);
  drawGrid(w, h);

  if (currentScan && !currentScan.is_abstention && activeNodes.length > 0) {
    const isHotspotMode = viewMode === "hotspots";
    const isFullLarge = !isHotspotMode && activeNodes.length > 1500;
    const verdict = currentScan.verdict || "REVIEW";
    const vCol = verdictColor(verdict);
    const focusId = hoveredNodeId !== null ? hoveredNodeId : selectedNodeId;

    // 1. Baseline edges
    if (isHotspotMode) {
      for (let i = 0; i < activeEdges.length; i++) {
        const e = activeEdges[i];
        if (focusId !== null && (e[0] === focusId || e[1] === focusId)) continue;
        const s = nodeById.get(e[0]);
        const t = nodeById.get(e[1]);
        if (!s || !t) continue;
        const ps = worldToScreen(s.x, s.y);
        const pt = worldToScreen(t.x, t.y);
        if ((ps.x < -80 && pt.x < -80) || (ps.x > w + 80 && pt.x > w + 80)) continue;
        const td = nodeGlyphDims(t, true, false, false);
        const dist = Math.hypot(pt.x - ps.x, pt.y - ps.y);
        const curve = Math.min(22, dist * 0.09) * (e[0] < e[1] ? 1 : -1);
        drawEdgeArrow(ps.x, ps.y, pt.x, pt.y, Math.max(td.w, td.h) * 0.55, 5.5, PALETTE.edgeBase, 1.0, curve);
      }
    } else {
      ctx.lineWidth = isFullLarge ? 0.6 : 0.85;
      ctx.strokeStyle = PALETTE.edgeFull;
      ctx.beginPath();
      for (let i = 0; i < activeEdges.length; i++) {
        const e = activeEdges[i];
        const s = nodeById.get(e[0]);
        const t = nodeById.get(e[1]);
        if (!s || !t) continue;
        const ps = worldToScreen(s.x, s.y);
        const pt = worldToScreen(t.x, t.y);
        if ((ps.x < -60 && pt.x < -60) || (ps.x > w + 60 && pt.x > w + 60)) continue;
        ctx.moveTo(ps.x, ps.y);
        ctx.lineTo(pt.x, pt.y);
      }
      ctx.stroke();
    }

    // 2. Highlighted incident edges (outgoing blue, incoming amber)
    if (focusId !== null && nodeById.has(focusId)) {
      for (let i = 0; i < activeEdges.length; i++) {
        const e = activeEdges[i];
        if (e[0] !== focusId && e[1] !== focusId) continue;
        const s = nodeById.get(e[0]);
        const t = nodeById.get(e[1]);
        if (!s || !t) continue;
        const ps = worldToScreen(s.x, s.y);
        const pt = worldToScreen(t.x, t.y);
        const isOut = e[0] === focusId;
        const td = nodeGlyphDims(t, isHotspotMode, isFullLarge, t.id === focusId);
        const dist = Math.hypot(pt.x - ps.x, pt.y - ps.y);
        const curve = isHotspotMode ? Math.min(22, dist * 0.09) * (e[0] < e[1] ? 1 : -1) : 0;
        drawEdgeArrow(
          ps.x, ps.y, pt.x, pt.y,
          Math.max(td.w, td.h) * 0.56,
          7,
          isOut ? PALETTE.edgeOut : PALETTE.edgeIn,
          1.6,
          curve
        );
      }
    }

    // 3. Nodes (crisp basic-block rectangles, distinct API styling, zero blurry glow)
    const hasSearch = searchQuery.length > 0;
    const placedLabels = [];
    for (let i = 0; i < activeNodes.length; i++) {
      const n = activeNodes[i];
      const p = worldToScreen(n.x, n.y);
      if (p.x < -60 || p.x > w + 60 || p.y < -60 || p.y > h + 60) continue;

      const isSelected = n.id === selectedNodeId;
      const isHovered = n.id === hoveredNodeId;
      const isMatch = hasSearch && matchesSearch(n);
      const isHighAtt = n.att >= 0.70;
      const isMedAtt = n.att >= 0.35 && n.att < 0.70;
      const isApi = Boolean(n.hooked || n.api);

      const dims = nodeGlyphDims(n, isHotspotMode, isFullLarge, isSelected || isHovered);
      const gw = dims.w * (isHotspotMode ? Math.min(1.35, Math.max(0.8, Math.sqrt(camera.zoom))) : 1);
      const gh = dims.h * (isHotspotMode ? Math.min(1.35, Math.max(0.8, Math.sqrt(camera.zoom))) : 1);
      const gx = p.x - gw / 2;
      const gy = p.y - gh / 2;

      const dimmed = hasSearch && !isMatch && !isSelected;
      ctx.globalAlpha = dimmed ? 0.28 : 1.0;

      // Subtle outer selection ring
      if (isSelected || isHovered || isMatch) {
        drawRoundRect(gx - 3, gy - 3, gw + 6, gh + 6, dims.r + 2);
        ctx.strokeStyle = isSelected ? "#ffffff" : isMatch ? PALETTE.accent : "rgba(255,255,255,0.55)";
        ctx.lineWidth = isSelected ? 1.5 : 1;
        ctx.stroke();
      }

      drawRoundRect(gx, gy, gw, gh, dims.r);
      if (isHighAtt) {
        ctx.fillStyle = verdict === "BENIGN" ? "#122619" : verdict === "REVIEW" ? "#262011" : "#2b1416";
        ctx.strokeStyle = vCol;
        ctx.lineWidth = 1.6;
      } else if (isApi) {
        ctx.fillStyle = PALETTE.apiFill;
        ctx.strokeStyle = PALETTE.apiStroke;
        ctx.lineWidth = 1.2;
      } else if (isMedAtt) {
        ctx.fillStyle = "#221e14";
        ctx.strokeStyle = PALETTE.review;
        ctx.lineWidth = 1.1;
      } else {
        ctx.fillStyle = PALETTE.blockFill;
        ctx.strokeStyle = PALETTE.blockStroke;
        ctx.lineWidth = 0.9;
      }
      ctx.fill();
      ctx.stroke();

      // Left accent stripe on high-attention blocks
      if (isHighAtt && gw >= 14) {
        ctx.fillStyle = vCol;
        ctx.fillRect(gx + 1, gy + 1.5, 2.5, gh - 3);
      }

      ctx.globalAlpha = 1.0;

      // Crisp collision-checked label pills
      const wantLabel = (isSelected || isHovered || isMatch)
        || (isHotspotMode && (n.att >= 0.45 || isApi || camera.zoom > 1.25))
        || (!isHotspotMode && camera.zoom > 1.9 && (n.att >= 0.65 || isApi));

      if (wantLabel) {
        const text = n.api ? `${n.api}` : n.addr;
        ctx.font = '500 10px "JetBrains Mono", monospace';
        const tw = ctx.measureText(text).width;
        const lw = tw + 10;
        const lh = 16;
        const lx = p.x + gw / 2 + 6;
        const ly = p.y - lh / 2;

        const force = isSelected || isHovered || isMatch;
        const overlaps = !force && placedLabels.some(r =>
          lx < r.x + r.w + 4 && lx + lw > r.x - 4 && ly < r.y + r.h + 2 && ly + lh > r.y - 2
        );
        if (!overlaps) {
          placedLabels.push({ x: lx, y: ly, w: lw, h: lh });
          drawRoundRect(lx, ly, lw, lh, 3);
          ctx.fillStyle = PALETTE.labelBg;
          ctx.fill();
          ctx.strokeStyle = isSelected ? PALETTE.accent : PALETTE.labelBorder;
          ctx.lineWidth = 1;
          ctx.stroke();

          ctx.fillStyle = isSelected || isHovered ? "#ffffff" : isApi ? "#79c0ff" : PALETTE.textPrimary;
          ctx.fillText(text, lx + 5, ly + 11.2);
        }
      }
    }
  }

  requestAnimationFrame(renderLoop);
}

// =========================================================================
// 2. LAYOUT, DATA LOADING & LIVE /api/analyze + /api/block
// =========================================================================
function spreadOverlaps(nodes, minDist) {
  // Fast deterministic collision-relaxation pass so hotspot blocks don't pile up.
  for (let iter = 0; iter < 18; iter++) {
    let moved = false;
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i];
        const b = nodes[j];
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        let d = Math.hypot(dx, dy);
        if (d < minDist) {
          if (d < 0.01) { dx = 1; dy = (i + j) % 2 ? 0.5 : -0.5; d = Math.hypot(dx, dy); }
          const push = (minDist - d) * 0.5;
          const ux = dx / d;
          const uy = dy / d;
          a.x -= ux * push;
          a.y -= uy * push;
          b.x += ux * push;
          b.y += uy * push;
          moved = true;
        }
      }
    }
    if (!moved) break;
  }
}

function buildSliceNodes(slice) {
  const g = (currentScan && currentScan.cfg_graph) || {};
  const addrs = g.addrs || {};
  const apis = g.api_names || {};
  const rect = canvasContainer.getBoundingClientRect();
  const worldW = Math.max(580, rect.width * 0.80);
  const worldH = Math.max(420, rect.height * 0.80);

  const rawNodes = (slice && slice.nodes) || [];
  activeNodes = rawNodes.map(row => ({
    id: row[0],
    x: (row[1] - 0.5) * worldW,
    y: (row[2] - 0.5) * worldH,
    att: row[3],
    hooked: Boolean(row[4]),
    addr: addrs[String(row[0])] || `0x${row[0].toString(16)}`,
    api: apis[String(row[0])] || null,
  }));
  if (viewMode === "hotspots" && activeNodes.length > 1 && activeNodes.length <= 160) {
    spreadOverlaps(activeNodes, 56);
    // Re-center around origin after relaxation
    const cx = activeNodes.reduce((acc, n) => acc + n.x, 0) / activeNodes.length;
    const cy = activeNodes.reduce((acc, n) => acc + n.y, 0) / activeNodes.length;
    activeNodes.forEach(n => { n.x -= cx; n.y -= cy; });
  }
  activeEdges = (slice && slice.edges) || [];
  nodeById = new Map();
  activeNodes.forEach(n => nodeById.set(n.id, n));
}

function setViewMode(mode) {
  viewMode = mode;
  const fullBtn = document.getElementById("btn-view-full");
  const hotBtn = document.getElementById("btn-view-hotspots");
  const activeCls = "px-2.5 py-1 text-[11px] font-medium transition-colors bg-surface-800 text-white";
  const idleCls = "px-2.5 py-1 text-[11px] font-medium transition-colors text-[#8b949e] hover:text-white";
  hotBtn.className = `${mode === "hotspots" ? activeCls : idleCls} border-r border-surface-700`;
  fullBtn.className = mode === "full" ? activeCls : idleCls;

  const g = (currentScan && currentScan.cfg_graph) || {};
  buildSliceNodes(mode === "full" ? g.full : g.hotspot);
  resetCamera();
}

function resetCamera() {
  if (!activeNodes.length) {
    camera.targetX = 0;
    camera.targetY = 0;
    camera.targetZoom = 1.0;
    return;
  }
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  activeNodes.forEach(n => {
    if (n.x < minX) minX = n.x;
    if (n.x > maxX) maxX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.y > maxY) maxY = n.y;
  });
  const rect = canvasContainer.getBoundingClientRect();
  const bw = Math.max(120, maxX - minX + 180);
  const bh = Math.max(120, maxY - minY + 120);
  camera.targetX = (minX + maxX) / 2;
  camera.targetY = (minY + maxY) / 2;
  camera.targetZoom = Math.max(0.45, Math.min(1.6, Math.min(rect.width / bw, rect.height / bh) * 0.92));
}

function updateThresholdGauge(data) {
  const thr = data.thresholds || {};
  const minZ = -6.0;
  const maxZ = 6.0;
  const span = maxZ - minZ;
  const pct = v => Math.max(0, Math.min(100, ((v - minZ) / span) * 100));

  const low = thr.low !== undefined ? Number(thr.low) : -3.0552;
  const high = thr.high !== undefined ? Number(thr.high) : 2.9423;
  const pLow = pct(low);
  const pHigh = pct(high);

  const fmtSigned = v => `${v >= 0 ? "+" : ""}${v.toFixed(2)}`;
  const fmtSigned3 = v => `${v >= 0 ? "+" : ""}${v.toFixed(3)}`;
  document.getElementById("label-zone-benign").textContent = `Benign < ${fmtSigned(low)}`;
  document.getElementById("label-zone-review").textContent = low === high
    ? `Direct (\u0394z = ${fmtSigned(low)})`
    : `Review [${fmtSigned(low)}, ${fmtSigned(high)})`;
  document.getElementById("label-zone-malware").textContent = `Malware \u2265 ${fmtSigned(high)}`;
  document.getElementById("tick-low").textContent = low === high ? "direct" : `low: ${fmtSigned3(low)}`;
  document.getElementById("tick-high").textContent = low === high ? `cutoff: ${fmtSigned3(high)}` : `high: ${fmtSigned3(high)}`;

  document.getElementById("bar-zone-benign").style.width = `${pLow}%`;
  document.getElementById("bar-zone-review").style.width = `${Math.max(0, pHigh - pLow)}%`;
  document.getElementById("bar-zone-malware").style.width = `${Math.max(0, 100 - pHigh)}%`;

  const marker = document.getElementById("logit-marker");
  const markerDot = document.getElementById("logit-marker-dot");
  const logitVal = document.getElementById("logit-value");
  const logitProb = document.getElementById("logit-prob");
  const seedsLine = document.getElementById("seed-logits-line");

  if (data.is_abstention || data.delta_z === null || data.delta_z === undefined) {
    logitVal.textContent = "N/A";
    logitVal.className = "font-mono text-base font-semibold text-[#8b949e]";
    logitProb.textContent = "(Abstained)";
    seedsLine.textContent = "";
    marker.style.left = "50%";
    markerDot.className = "w-1 h-4 rounded-sm bg-[#6e7681] border border-[#0b0e13]";
    return;
  }

  const dz = Number(data.delta_z);
  const pMal = Number(data.probability_malware);
  logitVal.textContent = `${dz >= 0 ? "+" : ""}${dz.toFixed(2)}`;
  logitProb.textContent = `(p=${pMal.toFixed(3)})`;
  const isHybrid = String(data.bundle_version || "").startsWith("v7") && Array.isArray(data.seed_delta_zs) && data.seed_delta_zs.length === 3;
  seedsLine.textContent = Array.isArray(data.seed_delta_zs) && data.seed_delta_zs.length
    ? `${isHybrid ? "GNN/RF/GBDT" : "Seeds"} [${data.seed_delta_zs.map(v => Number(v).toFixed(2)).join(", ")}]`
    : "";
  marker.style.left = `${pct(dz).toFixed(1)}%`;

  if (data.verdict === "MALWARE") {
    logitVal.className = "font-mono text-base font-semibold text-[#f85149]";
    markerDot.className = "w-1.5 h-4 rounded-sm bg-[#f85149] border border-white";
  } else if (data.verdict === "BENIGN") {
    logitVal.className = "font-mono text-base font-semibold text-[#3fb950]";
    markerDot.className = "w-1.5 h-4 rounded-sm bg-[#3fb950] border border-white";
  } else {
    logitVal.className = "font-mono text-base font-semibold text-[#d29922]";
    markerDot.className = "w-1.5 h-4 rounded-sm bg-[#d29922] border border-white";
  }
}

function renderHashReputation(data) {
  const panel = document.getElementById("hash-reputation-panel");
  if (!panel) return;
  const hr = (data && data.hash_reputation) || {};
  const status = String(hr.status || "unavailable").toLowerCase();
  const modelVerdict = (data && (data.model_verdict || data.verdict)) || "N/A";
  const overallVerdict = (data && data.overall_verdict) || modelVerdict;

  const statusEl = document.getElementById("hash-reputation-status");
  const modelEl = document.getElementById("hash-model-verdict");
  const hashEl = document.getElementById("hash-result-verdict");
  const overallEl = document.getElementById("hash-overall-line");
  const detailsEl = document.getElementById("hash-reputation-details");

  modelEl.textContent = modelVerdict || "N/A";
  modelEl.className = "font-mono text-xs font-semibold mt-0.5 " + (
    modelVerdict === "MALWARE" ? "text-[#f85149]"
      : modelVerdict === "BENIGN" ? "text-[#3fb950]"
      : modelVerdict === "REVIEW" ? "text-[#d29922]"
      : "text-[#e6edf3]"
  );

  const badgeClasses = {
    known_malware: "bg-[#f85149]/15 border-[#f85149]/40 text-[#f85149]",
    no_match: "bg-surface-900 border-surface-600 text-[#8b949e]",
    error: "bg-[#d29922]/15 border-[#d29922]/40 text-[#d29922]",
    disabled: "bg-surface-900 border-surface-700 text-[#6e7681]",
    unavailable: "bg-surface-900 border-surface-700 text-[#6e7681]",
  };
  const statusLabels = {
    known_malware: "KNOWN MALWARE",
    no_match: "NO MATCH",
    error: "ERROR",
    disabled: "DISABLED",
    unavailable: "UNAVAILABLE",
  };
  statusEl.textContent = statusLabels[status] || status.toUpperCase();
  statusEl.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border " + (badgeClasses[status] || badgeClasses.unavailable);

  if (status === "known_malware") {
    hashEl.textContent = "MATCH";
    hashEl.className = "font-mono text-xs font-semibold mt-0.5 text-[#f85149]";
    overallEl.textContent = "Overall: MALWARE (hash match)";
    overallEl.className = "font-mono text-xs font-semibold text-[#f85149]";
  } else if (status === "no_match") {
    hashEl.textContent = "No match";
    hashEl.className = "font-mono text-xs font-semibold mt-0.5 text-[#e6edf3]";
    overallEl.textContent = `Overall: ${overallVerdict}`;
    overallEl.className = "font-mono text-xs font-semibold text-[#e6edf3]";
  } else if (status === "error") {
    hashEl.textContent = "Lookup error";
    hashEl.className = "font-mono text-xs font-semibold mt-0.5 text-[#d29922]";
    overallEl.textContent = `Overall: ${overallVerdict}`;
    overallEl.className = "font-mono text-xs font-semibold text-[#8b949e]";
  } else if (status === "disabled") {
    hashEl.textContent = "Disabled";
    hashEl.className = "font-mono text-xs font-semibold mt-0.5 text-[#6e7681]";
    overallEl.textContent = `Overall: ${overallVerdict}`;
    overallEl.className = "font-mono text-xs font-semibold text-[#6e7681]";
  } else {
    hashEl.textContent = "Unavailable";
    hashEl.className = "font-mono text-xs font-semibold mt-0.5 text-[#6e7681]";
    overallEl.textContent = `Overall: ${overallVerdict}`;
    overallEl.className = "font-mono text-xs font-semibold text-[#6e7681]";
  }

  const parts = [];
  if (status === "known_malware") {
    parts.push(`<div class="font-mono text-[#f85149]">Model says: ${escapeHtml(modelVerdict || "N/A")}</div>`);
    const sources = Array.isArray(hr.sources) ? hr.sources : [];
    sources.forEach(src => {
      const rows = [
        `<div><span class="text-[#6e7681]">Source:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.name || "unknown")}</span></div>`,
        `<div><span class="text-[#6e7681]">Family:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.family || "unknown")}</span></div>`,
        `<div><span class="text-[#6e7681]">First seen:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.first_seen || "unknown")}</span></div>`,
      ];
      if (src.detections !== null && src.detections !== undefined) {
        rows.push(`<div><span class="text-[#6e7681]">Detections:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.detections)}</span></div>`);
      }
      rows.push(`<div><span class="text-[#6e7681]">List date:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.list_date || hr.list_date || "unknown")}</span></div>`);
      parts.push(`<div class="p-2 rounded bg-surface-900 border border-[#f85149]/30 space-y-0.5">${rows.join("")}</div>`);
    });
  } else if (status === "no_match") {
    const listDate = hr.list_date || "unknown";
    parts.push(`<div class="font-mono text-[#8b949e]">no match in local list (list date ${escapeHtml(listDate)})</div>`);
    const sources = Array.isArray(hr.sources) ? hr.sources : [];
    if (sources.length) {
      sources.forEach(src => {
        const det = (src.detections !== null && src.detections !== undefined)
          ? ` · ${escapeHtml(src.detections)} detection(s)` : "";
        parts.push(
          `<div class="p-2 rounded bg-surface-900 border border-surface-700 space-y-0.5">` +
          `<div><span class="text-[#6e7681]">Source:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.name || "unknown")}</span>${det}</div>` +
          `<div><span class="text-[#6e7681]">Family:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.family || "unknown")}</span></div>` +
          `<div><span class="text-[#6e7681]">First seen:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.first_seen || "unknown")}</span></div>` +
          `<div><span class="text-[#6e7681]">List date:</span> <span class="font-mono text-[#e6edf3]">${escapeHtml(src.list_date || listDate)}</span></div>` +
          `</div>`
        );
      });
    }
    parts.push(`<div class="text-[#d29922]">A missing hash does not mean the file is safe.</div>`);
  } else if (status === "error") {
    parts.push(`<div class="text-[#d29922]">Hash lookup failed; model verdict unchanged.</div>`);
  } else if (status === "disabled") {
    parts.push(`<div class="text-[#6e7681]">Hash reputation add-on is disabled.</div>`);
  } else {
    parts.push(`<div class="text-[#6e7681]">No hash reputation result available.</div>`);
  }
  detailsEl.innerHTML = parts.join("");
}

function renderEvidence(data) {
  const ev = (data && data.evidence) || {};
  const auth = ev.authenticode || {};
  const authBadge = document.getElementById("ev-auth-badge");
  const authDetail = document.getElementById("ev-auth-detail");
  if (authBadge && authDetail) {
    const st = String(auth.status || "unavailable").toLowerCase();
    const cls = {
      valid: "bg-[#3fb950]/15 border-[#3fb950]/40 text-[#3fb950]",
      invalid: "bg-[#f85149]/15 border-[#f85149]/40 text-[#f85149]",
      absent: "bg-surface-850 border-surface-600 text-[#8b949e]",
      error: "bg-[#d29922]/15 border-[#d29922]/40 text-[#d29922]",
    }[st] || "bg-surface-850 border-surface-700 text-[#6e7681]";
    authBadge.textContent = st.toUpperCase();
    authBadge.className = `font-mono text-[10px] px-1.5 py-0.5 rounded border ${cls}`;
    const signer = auth.signer ? `<div class="font-mono text-[#e6edf3]">${escapeHtml(auth.signer)}</div>` : "";
    const detail = auth.detail ? `<div class="text-[#6e7681]">${escapeHtml(auth.detail)}</div>` : "";
    authDetail.innerHTML = `${signer}${detail}` || "&mdash;";
  }

  const yara = ev.yara || {};
  const yaraBadge = document.getElementById("ev-yara-badge");
  const yaraDetail = document.getElementById("ev-yara-detail");
  if (yaraBadge && yaraDetail) {
    const matches = Array.isArray(yara.matches) ? yara.matches : [];
    const st = String(yara.status || "unavailable").toLowerCase();
    if (st === "matched" && matches.length) {
      yaraBadge.textContent = `${matches.length} MATCH${matches.length === 1 ? "" : "ES"}`;
      yaraBadge.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border bg-[#d29922]/15 border-[#d29922]/40 text-[#d29922]";
      yaraDetail.innerHTML = matches.map(m =>
        `<div><span class="font-mono text-[#e3b341]">${escapeHtml(m.rule)}</span> &mdash; <span class="text-[#8b949e]">${escapeHtml(m.description)}</span></div>`
      ).join("") + `<div class="text-[10px] text-[#6e7681]">Static rule evidence only; never overrides verdict.</div>`;
    } else if (st === "clean") {
      yaraBadge.textContent = "CLEAN";
      yaraBadge.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border bg-surface-850 border-surface-600 text-[#8b949e]";
      yaraDetail.innerHTML = `<div class="text-[#6e7681]">No matches across ${escapeHtml(yara.rules_loaded || 0)} rules (${escapeHtml(yara.rules_file || "basic")}).</div>`;
    } else {
      yaraBadge.textContent = st.toUpperCase();
      yaraBadge.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border bg-surface-850 border-surface-700 text-[#6e7681]";
      yaraDetail.textContent = yara.detail || "Unavailable";
    }
  }

  const aux = ev.pe_aux || {};
  const auxBadge = document.getElementById("ev-aux-badge");
  const auxDetail = document.getElementById("ev-aux-detail");
  if (auxBadge && auxDetail) {
    if (aux.status === "ok" && aux.p_malware !== null && aux.p_malware !== undefined) {
      const pct = Math.round(Number(aux.p_malware) * 100);
      const lvl = String(aux.level || "low").toLowerCase();
      const cls = {
        high: "bg-[#f85149]/15 border-[#f85149]/40 text-[#f85149]",
        elevated: "bg-[#d29922]/15 border-[#d29922]/40 text-[#d29922]",
        low: "bg-surface-850 border-surface-600 text-[#8b949e]",
      }[lvl] || "bg-surface-850 border-surface-700 text-[#8b949e]";
      auxBadge.textContent = `${pct}% MAL`;
      auxBadge.className = `font-mono text-[10px] px-1.5 py-0.5 rounded border tabular ${cls}`;
      const s = aux.signals || {};
      auxDetail.innerHTML =
        `<div class="font-mono text-[10px] text-[#e6edf3]">ent:${escapeHtml(s.max_entropy ?? "-")} · rwx:${escapeHtml(s.rwx_sections ?? "-")} · susp_api:${escapeHtml(s.suspicious_apis ?? "-")} · imp:${escapeHtml(s.imports ?? "-")} · sig:${s.signed ? "yes" : "no"}</div>` +
        `<div class="text-[10px] text-[#6e7681]">Auxiliary 24D PE model (info only; never overrides verdict).</div>`;
    } else {
      auxBadge.textContent = String(aux.status || "unavailable").toUpperCase();
      auxBadge.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border bg-surface-850 border-surface-700 text-[#6e7681]";
      auxDetail.textContent = aux.detail || "Unavailable";
    }
  }

  const au = ev.autoit || {};
  const auCard = document.getElementById("ev-autoit-card");
  const auBadge = document.getElementById("ev-autoit-badge");
  const auDetail = document.getElementById("ev-autoit-detail");
  if (auCard && auBadge && auDetail) {
    if (!au.status || au.status === "none") {
      auCard.classList.add("hidden");
    } else {
      auCard.classList.remove("hidden");
      if (au.status === "extracted") {
        const ind = Array.isArray(au.indicators) ? au.indicators : [];
        auBadge.textContent = `${au.total_files || (au.files || []).length} FILE(S)`;
        auBadge.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border " + (
          ind.length ? "bg-[#f85149]/15 border-[#f85149]/40 text-[#f85149]" : "bg-[#d29922]/15 border-[#d29922]/40 text-[#d29922]"
        );
        const fList = (au.files || []).slice(0, 6).map(f =>
          `<div class="font-mono text-[10px] text-[#e6edf3]">${escapeHtml(f.name)} (${formatBytes(f.size)})${f.is_pe ? " · PE" : ""}</div>`
        ).join("");
        const indLine = ind.length
          ? `<div class="font-mono text-[10px] text-[#e3b341]">Indicators: ${escapeHtml(ind.join(", "))}</div>`
          : `<div class="text-[10px] text-[#6e7681]">No listed script indicators matched.</div>`;
        const peLine = au.embedded_pe_count ? `<div class="font-mono text-[10px] text-[#f85149]">Embedded PEs: ${escapeHtml(au.embedded_pe_count)}</div>` : "";
        auDetail.innerHTML = `${fList}${peLine}${indLine}`;
      } else {
        auBadge.textContent = String(au.status).toUpperCase();
        auBadge.className = "font-mono text-[10px] px-1.5 py-0.5 rounded border bg-surface-850 border-surface-600 text-[#8b949e]";
        auDetail.textContent = au.detail || "No payload extracted.";
      }
    }
  }
}

function renderAnalysisResult(data) {
  currentScan = data;
  selectedNodeId = null;
  hoveredNodeId = null;
  const emptyPrompt = document.getElementById("empty-state-prompt");
  if (emptyPrompt) emptyPrompt.classList.add("hidden");
  renderHashReputation(data);
  renderEvidence(data);

  const pe = data.pe_info || {};
  const tc = data.toolchain_info || pe.toolchain || {};
  const gm = data.graph_metrics || {};

  document.getElementById("active-filename").textContent = data.filename || "sample.exe";
  document.getElementById("active-arch-pill").textContent = pe.architecture || pe.arch_key || "Unknown PE";
  const latPill = document.getElementById("active-latency-pill");
  if (data.bundle_version) {
    document.getElementById("header-model-pill").textContent = String(data.bundle_version);
  }
  latPill.textContent = `${data.elapsed_time_s}s · ${Number(data.model_time_ms || 0).toFixed(1)}ms${data.cache_hit ? " · cached" : ""}`;
  latPill.classList.remove("hidden");

  const badge = document.getElementById("verdict-badge");
  const dot = document.getElementById("verdict-dot");
  const vText = document.getElementById("verdict-text");
  const sub = document.getElementById("verdict-subtitle");

  if (data.is_abstention) {
    vText.textContent = `ABSTAINED · ${data.abstention_code || "GATE"}`;
    badge.className = "shrink-0 px-2.5 py-1.5 rounded-md border border-surface-600 bg-surface-850 text-[#e6edf3] font-mono font-semibold text-[11px] tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2 h-2 rounded-full bg-[#8b949e]";
    sub.textContent = data.why_no_verdict || data.abstention_reason || "Abstained at static pre-screen.";
  } else if (data.verdict === "MALWARE") {
    vText.textContent = "MALWARE";
    badge.className = "shrink-0 px-2.5 py-1.5 rounded-md border border-[#f85149]/50 bg-[#f85149]/15 text-[#f85149] font-mono font-semibold text-[11px] tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2 h-2 rounded-full bg-[#f85149]";
    const hi = Number(data.thresholds?.high || 0);
    sub.textContent = `Score exceeded ${pe.arch_key || ""} malware cutoff (${hi >= 0 ? "+" : ""}${hi.toFixed(2)}).`;
  } else if (data.verdict === "BENIGN") {
    vText.textContent = "BENIGN";
    badge.className = "shrink-0 px-2.5 py-1.5 rounded-md border border-[#3fb950]/50 bg-[#3fb950]/15 text-[#3fb950] font-mono font-semibold text-[11px] tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2 h-2 rounded-full bg-[#3fb950]";
    sub.textContent = `Below ${pe.arch_key || ""} benign boundary (${Number(data.thresholds?.low || 0).toFixed(2)}).`;
  } else {
    vText.textContent = "REVIEW";
    badge.className = "shrink-0 px-2.5 py-1.5 rounded-md border border-[#d29922]/50 bg-[#d29922]/15 text-[#d29922] font-mono font-semibold text-[11px] tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2 h-2 rounded-full bg-[#d29922]";
    sub.textContent = (data.review_reasons && data.review_reasons[0]) || "Inside calibrated uncertainty zone.";
  }

  const leanEl = document.getElementById("review-leaning-line");
  if (leanEl) {
    if (!data.is_abstention && data.verdict === "REVIEW" && data.review_leaning) {
      const pct = Math.round(Number(data.review_leaning_confidence || 0) * 100);
      const isMalLean = data.review_leaning === "likely_malware";
      leanEl.textContent = `Best guess (not a verdict): ${isMalLean ? "Likely malware" : "Likely benign"} (${pct}%)`;
      leanEl.className = `text-[11px] font-mono mt-0.5 tabular ${isMalLean ? "text-[#f85149]" : "text-[#3fb950]"}`;
      leanEl.classList.remove("hidden");
    } else {
      leanEl.classList.add("hidden");
    }
  }

  updateThresholdGauge(data);

  const warnBox = document.getElementById("warnings-box");
  const allWarnings = [...(data.warnings || [])];
  const isNative = !String(data.bundle_version || "").startsWith("v7");
  if (!data.is_abstention && isNative && pe.arch_key === "x64" && !allWarnings.some(w => w.includes("spread <"))) {
    allWarnings.push("x64 native verdicts require cross-seed spread < 4.0.");
  }
  if (allWarnings.length > 0) {
    warnBox.innerHTML = allWarnings.map(w => `<div>&bull; ${escapeHtml(w)}</div>`).join("");
    warnBox.classList.remove("hidden");
  } else {
    warnBox.classList.add("hidden");
  }

  const signals = [
    { label: "Architecture", value: pe.architecture || "N/A", accent: "text-[#e6edf3]" },
    { label: "Basic Blocks", value: (gm.num_nodes || 0).toLocaleString(), accent: "text-white tabular" },
    { label: "CFG Edges", value: (gm.num_edges || 0).toLocaleString(), accent: "text-white tabular" },
    { label: "Max Entropy", value: pe.max_section_entropy !== undefined ? String(pe.max_section_entropy) : "N/A", accent: (pe.max_section_entropy || 0) > 7.2 ? "text-[#f85149] tabular" : "text-[#e6edf3] tabular" },
    { label: "Pre-Screen", value: data.is_abstention ? `Blocked (${data.abstention_code})` : "Passed", accent: data.is_abstention ? "text-[#d29922]" : "text-[#3fb950]" },
    { label: "Toolchain / Size", value: `${tc.toolchain_tag || "N/A"} · ${formatBytes(pe.file_size || 0)}`, accent: "text-[#8b949e] tabular" },
  ];
  document.getElementById("pe-signals-grid").innerHTML = signals.map(sig => `
    <div class="px-2.5 py-2 rounded bg-surface-850 border border-surface-700">
      <div class="text-[10px] text-[#6e7681]">${escapeHtml(sig.label)}</div>
      <div class="font-mono text-xs font-medium ${sig.accent} mt-0.5 truncate">${escapeHtml(sig.value)}</div>
    </div>
  `).join("");

  const g = data.cfg_graph || {};
  const overlay = document.getElementById("abstained-overlay");
  const gnnBox = document.getElementById("gnn-explainer-box");
  document.getElementById("gnn-explainer-out").classList.add("hidden");

  if (data.is_abstention || !g.hotspot) {
    overlay.classList.remove("hidden");
    document.getElementById("abstained-code-badge").textContent = `StaticPEInspector: ${data.abstention_code || "ABSTAINED"}`;
    document.getElementById("abstained-reason").textContent = data.why_no_verdict || data.abstention_reason || "";
    document.getElementById("full-count-badge").textContent = "(0)";
    document.getElementById("hotspot-count-badge").textContent = "(0)";
    document.getElementById("top-blocks-list").innerHTML = `
      <div class="p-3 rounded bg-surface-850 border border-surface-700 text-xs text-[#6e7681] text-center">
        No CFG blocks extracted — pre-screen abstained before disassembly.
      </div>`;
    gnnBox.classList.add("hidden");
    activeNodes = [];
    activeEdges = [];
    nodeById = new Map();
    renderEmptyDisasm();
    return;
  }

  overlay.classList.add("hidden");
  gnnBox.classList.remove("hidden");
  document.getElementById("full-count-badge").textContent = g.truncated
    ? `(${g.full.nodes.length.toLocaleString()}/${g.total_nodes.toLocaleString()})`
    : `(${g.full.nodes.length.toLocaleString()})`;
  document.getElementById("hotspot-count-badge").textContent = `(${g.hotspot.nodes.length})`;

  renderTopBlocksList(data.top_attended_blocks || [], data.verdict);
  setViewMode("hotspots");
  activateRightTab("explain");

  if (data.top_attended_blocks && data.top_attended_blocks.length > 0) {
    inspectNode(data.top_attended_blocks[0].node_id, false, false);
  } else {
    renderEmptyDisasm();
  }
}

function renderTopBlocksList(blocks, verdict) {
  const listEl = document.getElementById("top-blocks-list");
  if (!blocks.length) {
    listEl.innerHTML = `<div class="p-3 text-xs text-[#6e7681]">No blocks available.</div>`;
    return;
  }
  const barColor = verdict === "BENIGN" ? "bg-[#3fb950]" : verdict === "REVIEW" ? "bg-[#d29922]" : "bg-[#f85149]";
  listEl.innerHTML = blocks.slice(0, 10).map((b, idx) => {
    const isSel = selectedNodeId === b.node_id;
    return `
      <button data-node-id="${b.node_id}" class="hotspot-row w-full text-left px-2.5 py-2 rounded border transition-colors ${
        isSel ? "bg-surface-800 border-accent" : "bg-surface-850 border-surface-700 hover:border-surface-600"
      }">
        <div class="flex items-center justify-between gap-2 tabular">
          <div class="flex items-center gap-2 min-w-0">
            <span class="font-mono text-[10px] text-[#6e7681]">#${idx + 1}</span>
            <span class="font-mono text-xs font-medium text-white">${escapeHtml(b.address)}</span>
            ${b.function_name
              ? `<span class="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-900 border border-surface-600 text-accent truncate">${escapeHtml(b.function_name)}</span>`
              : ""}
          </div>
          <span class="font-mono text-[11px] font-semibold text-[#e6edf3] shrink-0">${(b.attention * 100).toFixed(2)}%</span>
        </div>
        <div class="w-full h-1 bg-surface-950 rounded-sm overflow-hidden mt-1.5">
          <div class="h-full ${barColor}" style="width: ${Math.max(4, Math.round(b.norm_attention * 100))}%"></div>
        </div>
        <div class="text-[10px] font-mono text-[#6e7681] mt-1 tabular">in:${b.in_degree} out:${b.out_degree} &middot; ${b.instruction_count} insns</div>
      </button>`;
  }).join("");

  listEl.querySelectorAll(".hotspot-row").forEach(btn => {
    btn.addEventListener("click", () => {
      const nid = parseInt(btn.dataset.nodeId, 10);
      inspectNode(nid, true, false);
    });
  });
}

async function inspectNode(nodeId, centerCamera = true, switchTab = true) {
  selectedNodeId = nodeId;
  if (currentScan && currentScan.top_attended_blocks) {
    renderTopBlocksList(currentScan.top_attended_blocks, currentScan.verdict);
  }
  if (centerCamera) {
    if (!nodeById.has(nodeId)) setViewMode("full");
    const n = nodeById.get(nodeId);
    if (n) {
      camera.targetX = n.x;
      camera.targetY = n.y;
      camera.targetZoom = Math.max(camera.targetZoom, viewMode === "full" ? 2.8 : 1.35);
    }
  }
  if (switchTab) activateRightTab("disasm");

  if (!currentScan || !currentScan.scan_id) return;
  try {
    const resp = await fetch(`/api/block/${encodeURIComponent(currentScan.scan_id)}/${nodeId}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const d = await resp.json();

    document.getElementById("disasm-addr-badge").textContent = d.address;
    document.getElementById("insp-addr").textContent = d.address;
    document.getElementById("insp-type").textContent = d.is_hooked ? "External API" : "Basic Block";
    document.getElementById("insp-att").textContent = `${(d.attention * 100).toFixed(3)}%`;
    document.getElementById("insp-deg").textContent = `${d.in_degree} / ${d.out_degree}`;
    document.getElementById("insp-role").textContent = d.function_name || "internal";

    const sf = d.structural_features || {};
    const flagTags = Object.entries(sf).filter(([, v]) => v).map(([k]) => k.replace(/^is_|^has_/, ""));
    document.getElementById("insp-tags").innerHTML = [
      `insns: ${d.instruction_count}`,
      `size: ${d.size_bytes}B`,
      ...(flagTags.length ? flagTags : ["sequential"]),
    ].map(t => `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface-850 border border-surface-700 text-[#8b949e]">${escapeHtml(t)}</span>`).join("");

    const mnems = d.mnemonics || [];
    if (mnems.length > 0) {
      document.getElementById("insp-asm").innerHTML = mnems.map((m, idx) =>
        `<div><span class="text-[#6e7681] select-none">${String(idx).padStart(3, "0")}  </span><span class="asm-mnemonic">${escapeHtml(m)}</span></div>`
      ).join("");
    } else {
      document.getElementById("insp-asm").innerHTML = `<span class="asm-comment">; No capstone mnemonics (${escapeHtml(d.function_name || "import stub")})</span>`;
    }
  } catch (err) {
    document.getElementById("insp-asm").textContent = `; Error loading block #${nodeId}: ${err.message}`;
  }
}

function renderEmptyDisasm() {
  document.getElementById("disasm-addr-badge").textContent = "N/A";
  document.getElementById("insp-addr").textContent = "No CFG Extracted";
  document.getElementById("insp-type").textContent = "Abstained";
  document.getElementById("insp-att").textContent = "0.000";
  document.getElementById("insp-deg").textContent = "0 / 0";
  document.getElementById("insp-role").textContent = "gate";
  document.getElementById("insp-tags").innerHTML = "";
  document.getElementById("insp-asm").textContent = "; Disassembly skipped — abstained at static pre-screen.";
}

// =========================================================================
// 3. SCAN MODAL & LIVE /api/analyze
// =========================================================================
function startScanModal(label) {
  stageTimers.forEach(t => clearTimeout(t));
  stageTimers = [];
  const modal = document.getElementById("scan-modal");
  const bar = document.getElementById("scan-progress-bar");
  document.getElementById("scan-filename").textContent = label;

  [1, 2, 3].forEach(idx => {
    document.getElementById(`stage-${idx}`).className = "px-3 py-2.5 rounded-md bg-surface-850 border border-surface-700 flex items-center justify-between";
    document.getElementById(`stage-${idx}-icon`).className = "w-5 h-5 rounded bg-surface-700 text-[#8b949e] text-[10px] font-mono flex items-center justify-center";
    document.getElementById(`stage-${idx}-status`).textContent = "Queued";
    document.getElementById(`stage-${idx}-status`).className = "font-mono text-[10px] text-[#6e7681]";
  });
  bar.style.width = "10%";
  modal.classList.remove("hidden");
  modal.classList.add("flex");

  const activate = (idx, txt) => {
    document.getElementById(`stage-${idx}`).className = "px-3 py-2.5 rounded-md bg-surface-800 border border-accent/60 flex items-center justify-between";
    document.getElementById(`stage-${idx}-icon`).className = "w-5 h-5 rounded bg-accent/20 text-accent text-[10px] font-mono flex items-center justify-center";
    document.getElementById(`stage-${idx}-status`).textContent = txt;
    document.getElementById(`stage-${idx}-status`).className = "font-mono text-[10px] text-accent";
  };
  const complete = (idx) => {
    document.getElementById(`stage-${idx}`).className = "px-3 py-2.5 rounded-md bg-surface-850 border border-[#3fb950]/40 flex items-center justify-between";
    document.getElementById(`stage-${idx}-icon`).className = "w-5 h-5 rounded bg-[#3fb950]/20 text-[#3fb950] text-[10px] font-mono flex items-center justify-center";
    document.getElementById(`stage-${idx}-status`).textContent = "Done";
    document.getElementById(`stage-${idx}-status`).className = "font-mono text-[10px] text-[#3fb950]";
  };

  activate(1, "Checking...");
  stageTimers.push(setTimeout(() => { complete(1); activate(2, "Extracting..."); bar.style.width = "48%"; }, 350));
  stageTimers.push(setTimeout(() => { complete(2); activate(3, "Scoring..."); bar.style.width = "82%"; }, 1500));
}

function finishScanModal() {
  stageTimers.forEach(t => clearTimeout(t));
  stageTimers = [];
  document.getElementById("scan-progress-bar").style.width = "100%";
  const modal = document.getElementById("scan-modal");
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

function renderAnalysisError(label, message) {
  currentScan = null;
  selectedNodeId = null;
  hoveredNodeId = null;
  activeNodes = [];
  activeEdges = [];
  nodeById = new Map();

  document.getElementById("active-filename").textContent = label || "Upload failed";
  document.getElementById("active-arch-pill").textContent = "Error";
  document.getElementById("active-latency-pill").classList.add("hidden");
  document.getElementById("verdict-text").textContent = "ERROR";
  document.getElementById("verdict-badge").className = "shrink-0 px-2.5 py-1.5 rounded-md border border-[#f85149]/50 bg-[#f85149]/15 text-[#f85149] font-mono font-semibold text-[11px] tracking-wider uppercase flex items-center gap-2";
  document.getElementById("verdict-dot").className = "w-2 h-2 rounded-full bg-[#f85149]";
  document.getElementById("verdict-subtitle").textContent = message;
  renderHashReputation({ hash_reputation: { status: "unavailable" }, model_verdict: "ERROR", overall_verdict: "ERROR" });

  updateThresholdGauge({ is_abstention: true });
  document.getElementById("warnings-box").classList.add("hidden");
  document.getElementById("pe-signals-grid").innerHTML = "";
  document.getElementById("abstained-overlay").classList.remove("hidden");
  document.getElementById("abstained-code-badge").textContent = "Request Error";
  document.getElementById("abstained-reason").textContent = message;
  document.getElementById("full-count-badge").textContent = "(0)";
  document.getElementById("hotspot-count-badge").textContent = "(0)";
  document.getElementById("top-blocks-list").innerHTML = `
    <div class="p-3 rounded bg-surface-850 border border-[#f85149]/35 text-xs text-[#f85149] text-center">
      ${escapeHtml(message)}
    </div>`;
  document.getElementById("gnn-explainer-box").classList.add("hidden");
  renderEmptyDisasm();
}

async function analyzeTarget({ file = null }) {
  if (!file) return;
  const arm = "reduced";
  const mode = "calibrated";
  const label = file.name;
  currentTarget = { file, arm };
  startScanModal(label);

  const formData = new FormData();
  formData.append("arm", arm);
  formData.append("mode", mode);
  formData.append("file", file);

  try {
    const resp = await fetch("/api/analyze", { method: "POST", body: formData });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }
    const data = await resp.json();
    renderAnalysisResult(data);
  } catch (err) {
    renderAnalysisError(label, err.message);
  } finally {
    finishScanModal();
  }
}

async function initHealthBadge() {
  try {
    const resp = await fetch("/api/health");
    if (!resp.ok) return;
    const h = await resp.json();
    const pill = document.getElementById("header-model-pill");
    const hrDate = h.hash_reputation && h.hash_reputation.list_date;
    if (pill) {
      pill.textContent = hrDate ? `v7.2-loso-c2 · hash db ${hrDate}` : "v7.2-loso-c2";
    }
  } catch (_) {}
}

// =========================================================================
// 4. INTERACTIVITY: HIT-TEST, ZOOM-TO-CURSOR, TABS, SEARCH, UPLOAD
// =========================================================================
function findNodeAtScreen(sx, sy) {
  if (!currentScan || currentScan.is_abstention) return null;
  let best = null;
  let bestDist = 18;
  for (let i = activeNodes.length - 1; i >= 0; i--) {
    const n = activeNodes[i];
    const p = worldToScreen(n.x, n.y);
    const d = Math.hypot(p.x - sx, p.y - sy);
    if (d < bestDist) {
      bestDist = d;
      best = n;
    }
  }
  return best;
}

canvas.addEventListener("mousedown", e => {
  isDragging = true;
  dragMoved = false;
  dragStart = { x: e.clientX, y: e.clientY };
});

window.addEventListener("mousemove", e => {
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;

  if (isDragging) {
    const dx = e.clientX - dragStart.x;
    const dy = e.clientY - dragStart.y;
    if (Math.hypot(dx, dy) > 3) dragMoved = true;
    dragStart = { x: e.clientX, y: e.clientY };
    camera.x -= dx / camera.zoom;
    camera.y -= dy / camera.zoom;
    camera.targetX = camera.x;
    camera.targetY = camera.y;
    return;
  }

  const tooltip = document.getElementById("node-tooltip");
  if (sx >= 0 && sy >= 0 && sx <= rect.width && sy <= rect.height) {
    const hit = findNodeAtScreen(sx, sy);
    if (hit) {
      hoveredNodeId = hit.id;
      canvas.style.cursor = "pointer";
      document.getElementById("tt-addr").textContent = hit.addr;
      document.getElementById("tt-att").textContent = `Att ${(hit.att * 100).toFixed(1)}%`;
      document.getElementById("tt-api").textContent = hit.api ? `API: ${hit.api}` : "Internal Block";
      tooltip.style.left = `${Math.min(rect.width - 200, sx + 14)}px`;
      tooltip.style.top = `${Math.max(10, sy - 14)}px`;
      tooltip.classList.remove("hidden");
    } else {
      hoveredNodeId = null;
      canvas.style.cursor = "grab";
      tooltip.classList.add("hidden");
    }
  }
});

window.addEventListener("mouseup", e => {
  if (isDragging && !dragMoved) {
    const rect = canvas.getBoundingClientRect();
    const hit = findNodeAtScreen(e.clientX - rect.left, e.clientY - rect.top);
    if (hit) inspectNode(hit.id, false, true);
  }
  isDragging = false;
});

canvas.addEventListener("wheel", e => {
  e.preventDefault();
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;
  const wxBefore = (sx - rect.width / 2) / camera.targetZoom + camera.targetX;
  const wyBefore = (sy - rect.height / 2) / camera.targetZoom + camera.targetY;
  const factor = e.deltaY < 0 ? 1.18 : 0.85;
  const nextZoom = Math.min(18.0, Math.max(0.35, camera.targetZoom * factor));
  camera.targetX = wxBefore - (sx - rect.width / 2) / nextZoom;
  camera.targetY = wyBefore - (sy - rect.height / 2) / nextZoom;
  camera.targetZoom = nextZoom;
}, { passive: false });

function activateRightTab(tab) {
  const expBtn = document.getElementById("tab-explain");
  const disBtn = document.getElementById("tab-disasm");
  const expPanel = document.getElementById("panel-explain");
  const disPanel = document.getElementById("panel-disasm");

  if (tab === "explain") {
    expBtn.className = "py-2.5 px-3 text-xs font-medium border-b-2 border-accent text-white transition-colors";
    disBtn.className = "py-2.5 px-3 text-xs font-medium border-b-2 border-transparent text-[#8b949e] hover:text-white transition-colors flex items-center gap-1.5";
    expPanel.classList.remove("hidden");
    disPanel.classList.add("hidden");
    disPanel.classList.remove("flex");
  } else {
    disBtn.className = "py-2.5 px-3 text-xs font-medium border-b-2 border-accent text-white transition-colors flex items-center gap-1.5";
    expBtn.className = "py-2.5 px-3 text-xs font-medium border-b-2 border-transparent text-[#8b949e] hover:text-white transition-colors";
    disPanel.classList.remove("hidden");
    disPanel.classList.add("flex");
    expPanel.classList.add("hidden");
  }
}

document.getElementById("tab-explain").addEventListener("click", () => activateRightTab("explain"));
document.getElementById("tab-disasm").addEventListener("click", () => activateRightTab("disasm"));
document.getElementById("btn-view-full").addEventListener("click", () => setViewMode("full"));
document.getElementById("btn-view-hotspots").addEventListener("click", () => setViewMode("hotspots"));
document.getElementById("zoom-in").addEventListener("click", () => { camera.targetZoom = Math.min(18.0, camera.targetZoom * 1.3); });
document.getElementById("zoom-out").addEventListener("click", () => { camera.targetZoom = Math.max(0.35, camera.targetZoom * 0.75); });
document.getElementById("zoom-reset").addEventListener("click", resetCamera);

const searchInput = document.getElementById("graph-search");
const clearSearchBtn = document.getElementById("clear-search");
searchInput.addEventListener("input", e => {
  searchQuery = e.target.value.trim();
  clearSearchBtn.classList.toggle("hidden", searchQuery.length === 0);
  if (searchQuery.length >= 2) {
    let match = activeNodes.find(n => matchesSearch(n));
    if (!match && currentScan && currentScan.cfg_graph && viewMode !== "full") {
      const g = currentScan.cfg_graph;
      const hitKey = Object.keys(g.addrs || {}).find(k =>
        String(g.addrs[k] || "").toLowerCase().includes(searchQuery.toLowerCase()) ||
        String((g.api_names || {})[k] || "").toLowerCase().includes(searchQuery.toLowerCase())
      );
      if (hitKey !== undefined) {
        setViewMode("full");
        match = nodeById.get(Number(hitKey));
      }
    }
    if (match) {
      camera.targetX = match.x;
      camera.targetY = match.y;
      camera.targetZoom = Math.max(camera.targetZoom, 2.0);
    }
  }
});
clearSearchBtn.addEventListener("click", () => {
  searchQuery = "";
  searchInput.value = "";
  clearSearchBtn.classList.add("hidden");
});

document.getElementById("btn-run-gnn-explainer").addEventListener("click", async () => {
  if (!currentTarget) return;
  const btn = document.getElementById("btn-run-gnn-explainer");
  const out = document.getElementById("gnn-explainer-out");
  btn.disabled = true;
  btn.textContent = "Computing...";
  const fd = new FormData();
  fd.append("arm", currentTarget.arm);
  if (currentTarget.file) fd.append("file", currentTarget.file);
  else fd.append("sample_id", currentTarget.sampleId);
  try {
    const resp = await fetch("/api/explain", { method: "POST", body: fd });
    const data = await resp.json();
    const fb = data.feature_breakdown || {};
    out.innerHTML = `
      <div><strong class="text-[#e6edf3]">Structural:</strong> ${fb.structural_pct}% | <strong class="text-[#e6edf3]">Tokens:</strong> ${fb.token_pct}% | <strong class="text-[#e6edf3]">Fidelity+:</strong> ${((data.fidelity_score || 0) * 100).toFixed(1)}%</div>
      <div class="text-[#8b949e]">${escapeHtml(data.explanation_summary || "")}</div>`;
    out.classList.remove("hidden");
  } catch (err) {
    out.textContent = `GNNExplainer error: ${err.message}`;
    out.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = "Run GNNExplainer";
  }
});

document.getElementById("file-input").addEventListener("change", e => {
  if (e.target.files && e.target.files[0]) {
    analyzeTarget({ file: e.target.files[0] });
    e.target.value = "";
  }
});

let dragCounter = 0;
const dropOverlay = document.getElementById("drop-overlay");
window.addEventListener("dragenter", e => {
  e.preventDefault();
  dragCounter++;
  dropOverlay.classList.remove("hidden");
  dropOverlay.classList.add("flex");
});
window.addEventListener("dragleave", e => {
  e.preventDefault();
  dragCounter--;
  if (dragCounter <= 0) {
    dragCounter = 0;
    dropOverlay.classList.add("hidden");
    dropOverlay.classList.remove("flex");
  }
});
window.addEventListener("dragover", e => e.preventDefault());
window.addEventListener("drop", e => {
  e.preventDefault();
  dragCounter = 0;
  dropOverlay.classList.add("hidden");
  dropOverlay.classList.remove("flex");
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
    analyzeTarget({ file: e.dataTransfer.files[0] });
  }
});

window.addEventListener("resize", resizeCanvas);
window.addEventListener("DOMContentLoaded", () => {
  resizeCanvas();
  initHealthBadge();
  requestAnimationFrame(renderLoop);
});
