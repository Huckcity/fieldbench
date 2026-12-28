/**
 * Signature Fieldbench Interactive 8x8 / 64-Byte CAN Bit-Occupancy Matrix renderer.
 * Supports full Schema Studio inspection and compact inline previews (Overview / Trace).
 */

import { esc, fmtCanId } from "./wasm_bridge.js";

const SIGNAL_FILLS = [
  { bg: "rgba(34, 211, 238, 0.16)", border: "#22D3EE" },
  { bg: "rgba(245, 158, 11, 0.18)", border: "#F59E0B" },
  { bg: "rgba(52, 211, 153, 0.16)", border: "#34D399" },
  { bg: "rgba(167, 139, 250, 0.18)", border: "#A78BFA" },
  { bg: "rgba(56, 189, 248, 0.16)", border: "#38BDF8" },
  { bg: "rgba(251, 191, 36, 0.16)", border: "#FBBF24" },
  { bg: "rgba(45, 212, 191, 0.16)", border: "#2DD4BF" },
  { bg: "rgba(192, 132, 252, 0.16)", border: "#C084FC" },
];

function shortSigLabel(name) {
  if (!name) return "";
  if (name.length <= 7) return name;
  // Compact camelCase or snake_case initials for tight bit cells
  const parts = name.split(/[_\s]+|(?=[A-Z])/).filter(Boolean);
  if (parts.length >= 2) {
    const compact = parts.map((p) => p.slice(0, 2)).join("");
    if (compact.length <= 7) return compact;
  }
  return name.slice(0, 6) + "…";
}

function formatMux(mux) {
  if (!mux || mux.kind === "plain") return "Plain";
  if (mux.kind === "multiplexor") return "Multiplexor (M)";
  if (mux.kind === "multiplexed") {
    const ranges = (mux.mux_values || [])
      .map(([lo, hi]) => (lo === hi ? `m${lo}` : `m${lo}..${hi}`))
      .join(",");
    return `Mux ${ranges}${mux.parent_mux ? ` (${mux.parent_mux})` : ""}`;
  }
  return String(mux.kind || "Plain");
}

function formatByteOrder(bo) {
  return bo === "big_endian" ? "Motorola (BE @0)" : "Intel (LE @1)";
}

function formatSpanLabel(name, spanBits, sigObj, compact) {
  if (!name) return "";
  if (spanBits >= 4) {
    const meta = !compact && sigObj
      ? ` · ${sigObj.bit_length}b ${sigObj.byte_order === "big_endian" ? "BE" : "LE"}`
      : "";
    return `${name}${meta}`;
  }
  if (spanBits >= 2) {
    return name.length <= 12 ? name : shortSigLabel(name);
  }
  return shortSigLabel(name);
}

/**
 * Render an interactive Bit-Occupancy Matrix into `container`.
 * Contiguous bits belonging to the same non-overlapping signal within a byte
 * are merged via `<td colspan="N">` (CANdb++ / Saleae style) so full signal
 * names read clearly instead of repeating 4-char abbreviations.
 */
export function renderBitMatrix(container, opts) {
  const { layout, message, compact = false, onSelectSignal } = opts;
  if (!container) return;

  if (!layout) {
    container.innerHTML = `<div class="muted mono" style="padding:10px;">Pick a message that your DBC defines to see its bit layout.</div>`;
    return;
  }

  const sigMap = new Map();
  const sigColors = new Map();
  let colorIdx = 0;

  if (message && Array.isArray(message.signals)) {
    for (const s of message.signals) {
      sigMap.set(s.name, s);
      sigColors.set(s.name, SIGNAL_FILLS[colorIdx % SIGNAL_FILLS.length]);
      colorIdx += 1;
    }
  }

  // Ensure any signal present in layout cells also has a color
  for (const cell of layout.cells || []) {
    for (const sigName of cell.signals || []) {
      if (!sigColors.has(sigName)) {
        sigColors.set(sigName, SIGNAL_FILLS[colorIdx % SIGNAL_FILLS.length]);
        colorIdx += 1;
      }
    }
  }

  // Build (byte, bit) lookup table
  const cellMap = new Map();
  for (const cell of layout.cells || []) {
    cellMap.set(`${cell.byte}:${cell.bit}`, cell);
  }

  const dlc = Math.max(1, Number(layout.dlc || 8));
  const idHex = message?.id_hex || fmtCanId(layout.message_id, layout.message_id > 0x7ff);
  const overlapCount = (layout.overlaps || []).length;
  let activeSigName = opts.selectedSignal || (message?.signals?.[0]?.name ?? null);

  const renderInner = () => {
    let rowsHtml = "";
    for (let byte = 0; byte < dlc; byte += 1) {
      let colsHtml = `<td class="byte-label">B${byte}</td>`;
      let bit = 7;
      while (bit >= 0) {
        const cell = cellMap.get(`${byte}:${bit}`);
        const sigs = cell?.signals || [];
        const isOverlap = sigs.length > 1;
        const primary = sigs[0] || "";

        // Merge contiguous bits of the same single non-overlapping signal in this byte
        let span = 1;
        let hasMsb = (cell?.msb_of || []).length > 0;
        let hasLsb = (cell?.lsb_of || []).length > 0;

        if (primary && !isOverlap) {
          while (bit - span >= 0) {
            const nextCell = cellMap.get(`${byte}:${bit - span}`);
            const nextSigs = nextCell?.signals || [];
            if (nextSigs.length === 1 && nextSigs[0] === primary) {
              if ((nextCell?.msb_of || []).length > 0) hasMsb = true;
              if ((nextCell?.lsb_of || []).length > 0) hasLsb = true;
              span += 1;
            } else {
              break;
            }
          }
        }

        const color = primary ? sigColors.get(primary) : null;
        const sigObj = primary ? sigMap.get(primary) : null;
        const isSelected = Boolean(activeSigName && sigs.includes(activeSigName));
        const highBit = bit;
        const lowBit = bit - span + 1;
        const bitPos = byte * 8 + highBit;
        const styleAttr = color && !isOverlap
          ? `style="background:${color.bg};border-color:${color.border};"`
          : "";
        const cls = [
          isOverlap ? "bit-cell-overlap" : "",
          isSelected ? "bit-cell-selected" : "",
          span > 1 ? "bit-cell-span" : "",
        ].filter(Boolean).join(" ");
        const bitRangeLabel = span > 1 ? `b${highBit}..b${lowBit}` : `b${highBit}`;
        const titleText = sigs.length > 0
          ? `Byte ${byte} ${bitRangeLabel} (${span}b): ${sigs.join(" / ")}${hasMsb ? " [MSB]" : ""}${hasLsb ? " [LSB]" : ""}`
          : `Byte ${byte} Bit ${highBit} (pos ${bitPos}): unused`;
        const colspanAttr = span > 1 ? `colspan="${span}"` : "";

        colsHtml += `<td ${colspanAttr} class="${cls}" ${styleAttr} data-byte="${byte}" data-bit="${highBit}" data-sig="${esc(primary)}" title="${esc(titleText)}">
          ${hasMsb ? `<span class="bit-tag bit-tag-msb">M</span>` : ""}
          ${hasLsb ? `<span class="bit-tag bit-tag-lsb">L</span>` : ""}
          ${primary
            ? `<span class="bit-cell-sig">${esc(formatSpanLabel(primary, span, sigObj, compact))}</span>`
            : `<span class="bit-cell-idx">${bitPos}</span>`}
        </td>`;

        bit -= span;
      }
      rowsHtml += `<tr>${colsHtml}</tr>`;
    }

    const activeSig = activeSigName ? sigMap.get(activeSigName) : null;
    const inspectorHtml = activeSig
      ? `<div class="bit-inspector">
          <span><strong>${esc(activeSig.name)}</strong></span>
          <span>start=<strong>${activeSig.start_bit}</strong> len=<strong>${activeSig.bit_length}b</strong></span>
          <span>order=<strong>${esc(formatByteOrder(activeSig.byte_order))}</strong></span>
          <span>type=<strong>${esc(activeSig.value_type)}</strong></span>
          <span>scale=<strong>${activeSig.factor}x + ${activeSig.offset}</strong></span>
          <span>range=<strong>${activeSig.min ?? "—"}..${activeSig.max ?? "—"} ${esc(activeSig.unit || "")}</strong></span>
          <span>mux=<strong>${esc(formatMux(activeSig.mux))}</strong></span>
          ${activeSig.value_table && Object.keys(activeSig.value_table).length > 0
            ? `<span>enum=<strong>${esc(Object.entries(activeSig.value_table).slice(0, 4).map(([k, v]) => `${k}:${v}`).join(" | "))}</strong></span>`
            : ""}
        </div>`
      : `<div class="bit-inspector muted">Click any occupied bit cell to inspect start bit, Intel/Motorola byte order, scale, offset, and value table.</div>`;

    container.innerHTML = `
      <div class="bit-matrix-wrap">
        <div class="bit-matrix-meta">
          <span><strong>${esc(layout.message_name)}</strong> (${esc(idHex)}) · ${dlc} B (${dlc * 8} bits) · ${Number(layout.utilization_pct || 0).toFixed(1)}% packed</span>
          <span class="toolbar" style="gap:6px;">
            <span class="pill" style="font-size:10px;"><span class="bit-tag-msb" style="padding:0 3px;">M</span> MSB &nbsp;<span class="bit-tag-lsb" style="padding:0 3px;">L</span> LSB</span>
            ${overlapCount > 0
              ? `<span class="pill pill-fail">${overlapCount} BIT OVERLAP${overlapCount > 1 ? "S" : ""}</span>`
              : `<span class="pill pill-pass">0 OVERLAPS</span>`}
          </span>
        </div>
        <div class="bit-grid-scroll">
          <table class="bit-grid ${compact ? "compact" : ""}" aria-label="CAN Bit-Occupancy Matrix for ${esc(layout.message_name)}">
            <thead>
              <tr>
                <th class="byte-col">BYTE</th>
                <th>b7</th><th>b6</th><th>b5</th><th>b4</th><th>b3</th><th>b2</th><th>b1</th><th>b0</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
        ${inspectorHtml}
      </div>
    `;

    container.querySelectorAll("td[data-sig]").forEach((td) => {
      td.addEventListener("click", () => {
        const sig = td.dataset.sig;
        if (!sig) return;
        activeSigName = sig;
        renderInner();
        if (typeof onSelectSignal === "function") onSelectSignal(sig);
      });
    });
  };

  renderInner();
}
