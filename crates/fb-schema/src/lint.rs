use fb_core::{
    BitCell, BusDatabase, BusProtocol, ByteOrder, LintFinding, LintSeverity, MessageBitLayout,
    MessageDef, MuxRole, SchedulabilityRow, SchemaDiffFinding, SignalDef, ValueType,
};
use std::collections::{BTreeMap, BTreeSet};

const VALID_CAN_FD_DLCS: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64];

fn mux_ranges_overlap(a: &[(u64, u64)], b: &[(u64, u64)]) -> bool {
    for &(la, ha) in a {
        for &(lb, hb) in b {
            if la <= hb && lb <= ha {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if two signals in the same message can be simultaneously active on the wire.
/// Mutually exclusive branches under the same multiplexor return `false`.
pub(crate) fn signals_can_cooccur(
    a: &SignalDef,
    b: &SignalDef,
    default_mux_name: Option<&str>,
) -> bool {
    match (&a.mux, &b.mux) {
        (
            MuxRole::Multiplexed {
                mux_values: va,
                parent_mux: pa,
            },
            MuxRole::Multiplexed {
                mux_values: vb,
                parent_mux: pb,
            },
        ) => {
            let eff_a = pa.as_deref().or(default_mux_name);
            let eff_b = pb.as_deref().or(default_mux_name);
            if eff_a == eff_b {
                mux_ranges_overlap(va, vb)
            } else {
                // Different parent multiplexors (hierarchical/independent mux): conservatively assume co-occurrence
                true
            }
        }
        _ => true,
    }
}

/// Computes the exact `(byte, bit)` layout grid, MSB/LSB markers, mux-aware bit overlaps,
/// and bit utilization percentage for a single `MessageDef`.
pub fn message_bit_layout_for_def(msg: &MessageDef) -> MessageBitLayout {
    let dlc_usize = msg.dlc as usize;
    let total_cells = dlc_usize * 8;
    let mut cells: Vec<BitCell> = Vec::with_capacity(total_cells);
    for byte in 0..msg.dlc {
        for bit in 0..8u8 {
            cells.push(BitCell {
                byte,
                bit,
                signals: Vec::new(),
                msb_of: Vec::new(),
                lsb_of: Vec::new(),
            });
        }
    }

    // Track signal indices per cell for mux-aware overlap analysis
    let mut cell_sig_indices: Vec<Vec<usize>> = vec![Vec::new(); total_cells];
    let mut overflow_msgs: Vec<String> = Vec::new();

    for (sig_idx, sig) in msg.signals.iter().enumerate() {
        let positions = sig.bit_positions();
        if positions.is_empty() {
            continue;
        }
        let (lsb_pos, msb_pos) = match sig.byte_order {
            ByteOrder::LittleEndian => (positions[0], positions[positions.len() - 1]),
            ByteOrder::BigEndian => (positions[positions.len() - 1], positions[0]),
        };

        let mut had_overflow = false;
        for &(byte, bit) in &positions {
            if (byte as usize) < dlc_usize && bit < 8 {
                let idx = (byte as usize) * 8 + (bit as usize);
                if !cells[idx].signals.contains(&sig.name) {
                    cells[idx].signals.push(sig.name.clone());
                }
                if !cell_sig_indices[idx].contains(&sig_idx) {
                    cell_sig_indices[idx].push(sig_idx);
                }
                if (byte, bit) == msb_pos && !cells[idx].msb_of.contains(&sig.name) {
                    cells[idx].msb_of.push(sig.name.clone());
                }
                if (byte, bit) == lsb_pos && !cells[idx].lsb_of.contains(&sig.name) {
                    cells[idx].lsb_of.push(sig.name.clone());
                }
            } else {
                had_overflow = true;
            }
        }
        if had_overflow {
            overflow_msgs.push(format!(
                "signal '{}' overflows DLC {} bytes (start_bit={}, bit_length={})",
                sig.name, msg.dlc, sig.start_bit, sig.bit_length
            ));
        }
    }

    let default_mux = msg.multiplexor().map(|s| s.name.as_str());
    let mut pair_bits: BTreeMap<(usize, usize), Vec<(u8, u8)>> = BTreeMap::new();
    let mut occupied_cells = 0usize;

    for (idx, sig_indices) in cell_sig_indices.iter().enumerate() {
        if !sig_indices.is_empty() {
            occupied_cells += 1;
        }
        if sig_indices.len() >= 2 {
            let byte = (idx / 8) as u8;
            let bit = (idx % 8) as u8;
            for i in 0..sig_indices.len() {
                for j in (i + 1)..sig_indices.len() {
                    let a_idx = sig_indices[i];
                    let b_idx = sig_indices[j];
                    if signals_can_cooccur(&msg.signals[a_idx], &msg.signals[b_idx], default_mux) {
                        let key = (a_idx.min(b_idx), a_idx.max(b_idx));
                        pair_bits.entry(key).or_default().push((byte, bit));
                    }
                }
            }
        }
    }

    let mut overlaps: Vec<String> = Vec::new();
    for ((a_idx, b_idx), bits) in pair_bits {
        let a_name = &msg.signals[a_idx].name;
        let b_name = &msg.signals[b_idx].name;
        let bit_list = bits
            .iter()
            .take(6)
            .map(|(by, bi)| format!("B{by}.b{bi}"))
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if bits.len() > 6 {
            format!(" (+{} more)", bits.len() - 6)
        } else {
            String::new()
        };
        overlaps.push(format!(
            "overlap between '{a_name}' and '{b_name}' at {bit_list}{suffix}"
        ));
    }
    overlaps.extend(overflow_msgs);

    let utilization_pct = if total_cells == 0 {
        0.0
    } else {
        (occupied_cells as f64 / total_cells as f64) * 100.0
    };

    MessageBitLayout {
        message_id: msg.id,
        message_name: msg.name.clone(),
        dlc: msg.dlc,
        cells,
        overlaps,
        utilization_pct,
    }
}

/// Computes the exact bit layout grid for a message in `db` looked up by CAN ID.
pub fn message_bit_layout(db: &BusDatabase, msg_id: u32) -> Option<MessageBitLayout> {
    let msg = db.find_message_by_id_any(msg_id)?;
    Some(message_bit_layout_for_def(msg))
}

/// Computes the worst-case frame air time in microseconds (including worst-case bit stuffing)
/// for CAN 2.0 (11-bit / 29-bit), CAN-FD (ISO 11898-1:2015 with BRS), and LIN 2.x frames.
pub fn frame_air_time_us(
    msg: &MessageDef,
    protocol: BusProtocol,
    nominal_bitrate: u32,
    data_bitrate: Option<u32>,
) -> f64 {
    let nom = nominal_bitrate.max(1) as f64;
    let dlc = msg.dlc as usize;

    if protocol == BusProtocol::Lin {
        // LIN 2.x worst-case frame time (TFrame_Max = 1.4 * (34 + 10 * (DLC + 1)) bit times)
        let bits = 1.4 * (44.0 + 10.0 * dlc as f64);
        return (bits / nom) * 1_000_000.0;
    }

    if msg.is_fd || protocol == BusProtocol::CanFd && dlc > 8 {
        let data_rate = data_bitrate.unwrap_or(nominal_bitrate).max(1) as f64;
        // Arbitration phase at nominal bitrate:
        // Standard FD: SOF(1)+ID(11)+RRS(1)+IDE(1)+FDF(1)+res(1)+BRS(1) = 17 stuffable bits
        // Extended FD: SOF(1)+ID(29)+SRR(1)+IDE(1)+RRS(1)+FDF(1)+res(1)+BRS(1) = 36 stuffable bits
        // Plus non-stuffed tail at nominal rate: CRCdel(1)+ACK(1)+ACKdel(1)+EOF(7)+IFS(3) = 13 bits
        let arb_stuffable: usize = if msg.extended { 36 } else { 17 };
        let arb_stuff = arb_stuffable.saturating_sub(1) / 4;
        let arb_bits = (arb_stuffable + arb_stuff + 13) as f64;

        // Data phase at data bitrate:
        // ESI(1) + DLC(4) + 8*DLC payload (dynamic bit stuffing)
        // + StuffCount(4) + CRC(17 if DLC<=16 else 21) + fixed stuff bits every 4 CRC/stuff-count bits
        let data_stuffable = 5 + 8 * dlc;
        let data_dyn_stuff = data_stuffable.saturating_sub(1) / 4;
        let crc_bits: usize = if dlc <= 16 { 17 } else { 21 };
        let fixed_stuff = (4 + crc_bits).div_ceil(4) + 1;
        let data_bits = (data_stuffable + data_dyn_stuff + 4 + crc_bits + fixed_stuff) as f64;

        ((arb_bits / nom) + (data_bits / data_rate)) * 1_000_000.0
    } else {
        // Classical CAN 2.0 (Tindell-Davis 1994 exact formula):
        // Standard 11-bit: 47 + 8*DLC + floor((34 + 8*DLC - 1)/4)
        // Extended 29-bit: 67 + 8*DLC + floor((54 + 8*DLC - 1)/4)
        let (overhead, stuff_base) = if msg.extended {
            (67usize, 54usize)
        } else {
            (47usize, 34usize)
        };
        let stuff_bits = (stuff_base + 8 * dlc).saturating_sub(1) / 4;
        let total_bits = (overhead + 8 * dlc + stuff_bits) as f64;
        (total_bits / nom) * 1_000_000.0
    }
}

/// CAN bus arbitration priority ordering key (lower tuple = higher arbitration priority).
fn can_priority_key(msg: &MessageDef) -> (u32, u8, u32) {
    let base_11 = if msg.extended {
        (msg.id >> 18) & 0x7FF
    } else {
        msg.id & 0x7FF
    };
    // IDE bit: 0 (dominant) for standard 11-bit beats 1 (recessive) for extended 29-bit
    let ide = u8::from(msg.extended);
    (base_11, ide, msg.id)
}

/// Runs **Tindell-Davis (1994) / Davis et al. (2007)** fixed-priority non-preemptive CAN
/// worst-case response time (WCRT) schedulability analysis on all cyclic messages in `db`.
///
/// Accounts for:
/// - Exact bit-stuffed frame transmission time $C_m$ (CAN 2.0 11/29-bit, CAN-FD BRS, LIN)
/// - Non-preemptive blocking $B_m = \max_{j \in lp(m)} C_j$ from lower-priority frames
/// - Higher-priority interference $\sum_{k \in hp(m)} \lceil (w + \tau_{bit}) / T_k \rceil C_k$
/// - Busy-period multi-instance push-through check ($q = 0, 1, \dots$)
pub fn analyze_schedulability(db: &BusDatabase) -> Vec<SchedulabilityRow> {
    let nom = db.nominal_bitrate.max(1) as f64;
    let tau_bit_us = 1_000_000.0 / nom;

    // Precompute air time & priority key for every message (including non-cyclic for blocking B_m)
    struct MsgTiming<'a> {
        msg: &'a MessageDef,
        prio: (u32, u8, u32),
        air_us: f64,
        period_ms: Option<u32>,
    }

    let mut all: Vec<MsgTiming<'_>> = db
        .messages
        .iter()
        .map(|msg| MsgTiming {
            msg,
            prio: can_priority_key(msg),
            air_us: frame_air_time_us(msg, db.protocol, db.nominal_bitrate, db.data_bitrate),
            period_ms: msg.cycle_time_ms.filter(|&ms| ms > 0),
        })
        .collect();

    // Sort by CAN arbitration priority (highest priority = smallest key first)
    all.sort_by(|a, b| {
        a.prio
            .cmp(&b.prio)
            .then_with(|| a.msg.name.cmp(&b.msg.name))
    });

    let cyclic_indices: Vec<usize> = all
        .iter()
        .enumerate()
        .filter_map(|(i, m)| m.period_ms.map(|_| i))
        .collect();

    let total_util_frac: f64 = cyclic_indices
        .iter()
        .map(|&i| {
            let t_us = all[i].period_ms.unwrap() as f64 * 1000.0;
            all[i].air_us / t_us
        })
        .sum();

    let mut rows = Vec::with_capacity(cyclic_indices.len());

    for &idx in &cyclic_indices {
        let cur = &all[idx];
        let period_ms = cur.period_ms.unwrap();
        let t_m = period_ms as f64 * 1000.0;
        let c_m = cur.air_us;

        // Blocking B_m: max C_j over all strictly lower-priority messages (or after idx)
        let b_m = all[idx + 1..]
            .iter()
            .map(|m| m.air_us)
            .fold(0.0f64, f64::max);

        // Higher-priority cyclic interferers hp(m)
        let hp: Vec<(f64, f64)> = all[..idx]
            .iter()
            .filter_map(|m| m.period_ms.map(|p| (p as f64 * 1000.0, m.air_us)))
            .collect();

        // Compute level-m busy period t_busy (Davis et al. 2007)
        let mut t_busy = c_m;
        let busy_cap = t_m * 16.0;
        let mut busy_converged = false;
        if total_util_frac < 1.0 {
            for _ in 0..500 {
                let mut next = b_m + (t_busy / t_m).ceil() * c_m;
                for &(t_k, c_k) in &hp {
                    next += (t_busy / t_k).ceil() * c_k;
                }
                if (next - t_busy).abs() < 1e-9 {
                    t_busy = next;
                    busy_converged = true;
                    break;
                }
                t_busy = next;
                if t_busy > busy_cap {
                    break;
                }
            }
        }

        let max_q = if busy_converged && t_m > 0.0 {
            ((t_busy / t_m).ceil() as usize).clamp(1, 64)
        } else {
            1
        };

        let mut worst_r = 0.0f64;
        let mut schedulable = total_util_frac <= 1.0;

        for q in 0..max_q {
            let q_f = q as f64;
            let mut w = b_m + q_f * c_m;
            let mut q_converged = false;
            for _ in 0..500 {
                let mut next = b_m + q_f * c_m;
                for &(t_k, c_k) in &hp {
                    next += ((w + tau_bit_us) / t_k).ceil() * c_k;
                }
                if (next - w).abs() < 1e-9 {
                    w = next;
                    q_converged = true;
                    break;
                }
                w = next;
                let r_cur = w - q_f * t_m + c_m;
                if r_cur > t_m * 4.0 {
                    // Clearly unschedulable; stop early with diverged WCRT > deadline
                    worst_r = worst_r.max(r_cur);
                    schedulable = false;
                    break;
                }
            }
            let r_q = w - q_f * t_m + c_m;
            worst_r = worst_r.max(r_q);
            if !q_converged || r_q > t_m + 1e-9 {
                schedulable = false;
            }
        }

        let utilization_pct = (c_m / t_m) * 100.0;
        rows.push(SchedulabilityRow {
            message_id: cur.msg.id,
            message_name: cur.msg.name.clone(),
            period_ms,
            air_time_us: c_m,
            wcrt_us: worst_r,
            schedulable,
            utilization_pct,
        });
    }

    rows
}

/// Runs all 15 static analysis rules (`FB001`–`FB015`) against a `BusDatabase`.
pub fn lint_database(db: &BusDatabase) -> Vec<LintFinding> {
    let mut findings: Vec<LintFinding> = Vec::new();

    // FB003: Duplicate message IDs (keyed by (id, extended))
    let mut seen_ids: BTreeMap<(u32, bool), String> = BTreeMap::new();
    for msg in &db.messages {
        let key = (msg.id, msg.extended);
        if let Some(prev_name) = seen_ids.get(&key) {
            findings.push(LintFinding {
                code: "FB003".to_string(),
                severity: LintSeverity::Error,
                message_id: Some(msg.id),
                message_name: Some(msg.name.clone()),
                signal_name: None,
                summary: format!("Duplicate CAN ID 0x{:X}", msg.id),
                detail: format!(
                    "Message '{}' reuses {} ID 0x{:X} already assigned to '{}'.",
                    msg.name,
                    if msg.extended { "extended" } else { "standard" },
                    msg.id,
                    prev_name
                ),
            });
        } else {
            seen_ids.insert(key, msg.name.clone());
        }
    }

    // Track nodes actually referenced by messages/signals for FB012
    let mut referenced_nodes: BTreeSet<String> = BTreeSet::new();
    let mut undeclared_reported: BTreeSet<String> = BTreeSet::new();

    for msg in &db.messages {
        // FB005: Invalid CAN ID bounds
        if !msg.extended && msg.id > 0x7FF {
            findings.push(LintFinding {
                code: "FB005".to_string(),
                severity: LintSeverity::Error,
                message_id: Some(msg.id),
                message_name: Some(msg.name.clone()),
                signal_name: None,
                summary: format!(
                    "Standard CAN ID 0x{:X} exceeds 11-bit limit (0x7FF)",
                    msg.id
                ),
                detail: format!(
                    "Message '{}' is marked standard (11-bit) but has ID 0x{:X} > 0x7FF.",
                    msg.name, msg.id
                ),
            });
        } else if msg.extended && msg.id > 0x1FFF_FFFF {
            findings.push(LintFinding {
                code: "FB005".to_string(),
                severity: LintSeverity::Error,
                message_id: Some(msg.id),
                message_name: Some(msg.name.clone()),
                signal_name: None,
                summary: format!("Extended CAN ID 0x{:X} exceeds 29-bit limit", msg.id),
                detail: format!(
                    "Message '{}' has extended ID 0x{:X} > 0x1FFFFFFF.",
                    msg.name, msg.id
                ),
            });
        }

        // FB006: Invalid DLC for CAN 2.0 or CAN-FD
        if msg.is_fd {
            if !VALID_CAN_FD_DLCS.contains(&msg.dlc) {
                findings.push(LintFinding {
                    code: "FB006".to_string(),
                    severity: LintSeverity::Error,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: None,
                    summary: format!("Invalid CAN-FD DLC {}", msg.dlc),
                    detail: format!(
                        "CAN-FD message '{}' has DLC {}; valid CAN-FD lengths are 0..8, 12, 16, 20, 24, 32, 48, 64.",
                        msg.name, msg.dlc
                    ),
                });
            }
        } else if msg.dlc > 8 {
            findings.push(LintFinding {
                code: "FB006".to_string(),
                severity: LintSeverity::Error,
                message_id: Some(msg.id),
                message_name: Some(msg.name.clone()),
                signal_name: None,
                summary: format!("Classical CAN DLC {} exceeds 8 bytes", msg.dlc),
                detail: format!(
                    "Non-FD message '{}' has DLC {} > 8; mark as CAN-FD or reduce DLC.",
                    msg.name, msg.dlc
                ),
            });
        }

        // Track transmitters for FB012
        for tx in msg
            .transmitter
            .iter()
            .chain(msg.additional_transmitters.iter())
        {
            if tx == "Vector__XXX" || tx.is_empty() {
                continue;
            }
            referenced_nodes.insert(tx.clone());
            if !db.nodes.contains_key(tx) && undeclared_reported.insert(tx.clone()) {
                findings.push(LintFinding {
                    code: "FB012".to_string(),
                    severity: LintSeverity::Warning,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: None,
                    summary: format!("Undeclared transmitter node '{tx}'"),
                    detail: format!(
                        "Transmitter '{tx}' on message '{}' is not declared in database nodes (BU_).",
                        msg.name
                    ),
                });
            }
        }

        // Per-message signal checks
        let mut seen_sig_names: BTreeSet<&str> = BTreeSet::new();
        let has_multiplexor = msg
            .signals
            .iter()
            .any(|s| matches!(s.mux, MuxRole::Multiplexor));
        let all_sig_names: BTreeSet<&str> = msg.signals.iter().map(|s| s.name.as_str()).collect();

        for sig in &msg.signals {
            // FB004: Duplicate signal name in message
            if !seen_sig_names.insert(sig.name.as_str()) {
                findings.push(LintFinding {
                    code: "FB004".to_string(),
                    severity: LintSeverity::Error,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: Some(sig.name.clone()),
                    summary: format!("Duplicate signal name '{}'", sig.name),
                    detail: format!(
                        "Signal '{}' is defined more than once in message '{}'.",
                        sig.name, msg.name
                    ),
                });
            }

            // FB002: Signal bit length invalid or overflows message DLC
            let positions = sig.bit_positions();
            if sig.bit_length == 0 || sig.bit_length > 64 {
                findings.push(LintFinding {
                    code: "FB002".to_string(),
                    severity: LintSeverity::Error,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: Some(sig.name.clone()),
                    summary: format!("Invalid signal bit length {}", sig.bit_length),
                    detail: format!(
                        "Signal '{}' in '{}' has bit_length={} (must be 1..=64).",
                        sig.name, msg.name, sig.bit_length
                    ),
                });
            } else if let Some(&(bad_byte, bad_bit)) =
                positions.iter().find(|&&(by, _)| by >= msg.dlc)
            {
                findings.push(LintFinding {
                    code: "FB002".to_string(),
                    severity: LintSeverity::Error,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: Some(sig.name.clone()),
                    summary: format!("Signal '{}' overflows DLC {}", sig.name, msg.dlc),
                    detail: format!(
                        "Signal '{}' (start_bit={}, len={}) reaches byte {} bit {}, exceeding DLC {} bytes.",
                        sig.name, sig.start_bit, sig.bit_length, bad_byte, bad_bit, msg.dlc
                    ),
                });
            }

            // FB007: Zero or non-finite factor/offset
            if sig.factor == 0.0 || !sig.factor.is_finite() || !sig.offset.is_finite() {
                findings.push(LintFinding {
                    code: "FB007".to_string(),
                    severity: LintSeverity::Error,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: Some(sig.name.clone()),
                    summary: format!("Zero or non-finite scaling factor ({})", sig.factor),
                    detail: format!(
                        "Signal '{}' in '{}' has factor={} offset={}; scaling factor must be non-zero finite.",
                        sig.name, msg.name, sig.factor, sig.offset
                    ),
                });
            }

            // FB008: Inverted range min > max
            if let (Some(lo), Some(hi)) = (sig.min, sig.max) {
                if lo > hi {
                    findings.push(LintFinding {
                        code: "FB008".to_string(),
                        severity: LintSeverity::Error,
                        message_id: Some(msg.id),
                        message_name: Some(msg.name.clone()),
                        signal_name: Some(sig.name.clone()),
                        summary: format!("Inverted range [{lo} | {hi}]"),
                        detail: format!(
                            "Signal '{}' in '{}' has min ({lo}) > max ({hi}).",
                            sig.name, msg.name
                        ),
                    });
                } else if matches!(sig.value_type, ValueType::Unsigned | ValueType::Signed)
                    && sig.factor != 0.0
                    && sig.factor.is_finite()
                    && sig.bit_length > 0
                    && sig.bit_length <= 53
                {
                    // FB009: Physical range narrower than raw bounds
                    let (raw_lo, raw_hi) = sig.raw_bounds();
                    let p1 = raw_lo as f64 * sig.factor + sig.offset;
                    let p2 = raw_hi as f64 * sig.factor + sig.offset;
                    let phys_lo = p1.min(p2);
                    let phys_hi = p1.max(p2);
                    let eps = sig.factor.abs() * 1e-5 + 1e-9;
                    if lo > phys_lo + eps || hi < phys_hi - eps {
                        findings.push(LintFinding {
                            code: "FB009".to_string(),
                            severity: LintSeverity::Warning,
                            message_id: Some(msg.id),
                            message_name: Some(msg.name.clone()),
                            signal_name: Some(sig.name.clone()),
                            summary: format!(
                                "Physical range [{lo}, {hi}] is narrower than raw bounds [{phys_lo:.4}, {phys_hi:.4}]"
                            ),
                            detail: format!(
                                "Signal '{}' in '{}' clamps valid physical values to [{lo}, {hi}] within representable raw range [{phys_lo:.4}, {phys_hi:.4}].",
                                sig.name, msg.name
                            ),
                        });
                    }
                }
            }

            // FB010: Missing multiplexor for multiplexed signal
            if let MuxRole::Multiplexed { parent_mux, .. } = &sig.mux {
                let missing = match parent_mux {
                    Some(pname) => !all_sig_names.contains(pname.as_str()),
                    None => !has_multiplexor,
                };
                if missing {
                    findings.push(LintFinding {
                        code: "FB010".to_string(),
                        severity: LintSeverity::Error,
                        message_id: Some(msg.id),
                        message_name: Some(msg.name.clone()),
                        signal_name: Some(sig.name.clone()),
                        summary: format!("Missing multiplexor for signal '{}'", sig.name),
                        detail: format!(
                            "Multiplexed signal '{}' in '{}' has no matching multiplexor signal.",
                            sig.name, msg.name
                        ),
                    });
                }
            }

            // FB011: Float32 != 32 bits or Float64 != 64 bits
            match sig.value_type {
                ValueType::Float32 if sig.bit_length != 32 => {
                    findings.push(LintFinding {
                        code: "FB011".to_string(),
                        severity: LintSeverity::Error,
                        message_id: Some(msg.id),
                        message_name: Some(msg.name.clone()),
                        signal_name: Some(sig.name.clone()),
                        summary: format!(
                            "IEEE Float32 signal '{}' has bit_length {}",
                            sig.name, sig.bit_length
                        ),
                        detail: format!(
                            "Signal '{}' in '{}' is Float32 and must have bit_length == 32.",
                            sig.name, msg.name
                        ),
                    });
                }
                ValueType::Float64 if sig.bit_length != 64 => {
                    findings.push(LintFinding {
                        code: "FB011".to_string(),
                        severity: LintSeverity::Error,
                        message_id: Some(msg.id),
                        message_name: Some(msg.name.clone()),
                        signal_name: Some(sig.name.clone()),
                        summary: format!(
                            "IEEE Float64 signal '{}' has bit_length {}",
                            sig.name, sig.bit_length
                        ),
                        detail: format!(
                            "Signal '{}' in '{}' is Float64 and must have bit_length == 64.",
                            sig.name, msg.name
                        ),
                    });
                }
                _ => {}
            }

            // FB012: Receiver node references
            for rx in &sig.receivers {
                if rx == "Vector__XXX" || rx.is_empty() {
                    continue;
                }
                referenced_nodes.insert(rx.clone());
                if !db.nodes.contains_key(rx) && undeclared_reported.insert(rx.clone()) {
                    findings.push(LintFinding {
                        code: "FB012".to_string(),
                        severity: LintSeverity::Warning,
                        message_id: Some(msg.id),
                        message_name: Some(msg.name.clone()),
                        signal_name: Some(sig.name.clone()),
                        summary: format!("Undeclared receiver node '{rx}'"),
                        detail: format!(
                            "Receiver '{rx}' on '{}.{}' is not declared in database nodes (BU_).",
                            msg.name, sig.name
                        ),
                    });
                }
            }

            // FB015: Value table entry outside representable raw bounds
            if matches!(sig.value_type, ValueType::Unsigned | ValueType::Signed)
                && !sig.value_table.is_empty()
                && sig.bit_length > 0
            {
                let (raw_lo, raw_hi) = sig.raw_bounds();
                for (&val_key, label) in &sig.value_table {
                    if val_key < raw_lo || val_key > raw_hi {
                        findings.push(LintFinding {
                            code: "FB015".to_string(),
                            severity: LintSeverity::Warning,
                            message_id: Some(msg.id),
                            message_name: Some(msg.name.clone()),
                            signal_name: Some(sig.name.clone()),
                            summary: format!(
                                "Value table entry {val_key} ('{label}') outside raw bounds [{raw_lo}, {raw_hi}]"
                            ),
                            detail: format!(
                                "Signal '{}' in '{}' has VAL_ entry {val_key}=\"{label}\", unreachable with {} bits.",
                                sig.name, msg.name, sig.bit_length
                            ),
                        });
                    }
                }
            }
        }

        // FB001: Mux-aware bit overlap check via message_bit_layout_for_def
        let layout = message_bit_layout_for_def(msg);
        for overlap in &layout.overlaps {
            if overlap.starts_with("overlap between") {
                findings.push(LintFinding {
                    code: "FB001".to_string(),
                    severity: LintSeverity::Error,
                    message_id: Some(msg.id),
                    message_name: Some(msg.name.clone()),
                    signal_name: None,
                    summary: overlap.clone(),
                    detail: format!("Bit layout collision in message '{}': {overlap}.", msg.name),
                });
            }
        }
    }

    // FB012 (part 2): Declared ECU nodes that are completely unreferenced by any message/signal
    if !db.messages.is_empty() {
        for node_name in db.nodes.keys() {
            if !referenced_nodes.contains(node_name) {
                findings.push(LintFinding {
                    code: "FB012".to_string(),
                    severity: LintSeverity::Warning,
                    message_id: None,
                    message_name: None,
                    signal_name: None,
                    summary: format!("Unreferenced ECU node '{node_name}'"),
                    detail: format!(
                        "Node '{node_name}' is declared in BU_ but neither transmits nor receives any message."
                    ),
                });
            }
        }
    }

    // FB013 & FB014: Bus load > 70% and Tindell-Davis WCRT schedulability
    let sched_rows = analyze_schedulability(db);
    let total_load_pct: f64 = sched_rows.iter().map(|r| r.utilization_pct).sum();
    if total_load_pct > 70.0 {
        findings.push(LintFinding {
            code: "FB013".to_string(),
            severity: LintSeverity::Warning,
            message_id: None,
            message_name: None,
            signal_name: None,
            summary: format!("High cyclic bus load: {total_load_pct:.1}% (> 70%)"),
            detail: format!(
                "Total worst-case cyclic bus utilization is {total_load_pct:.2}% at {} bps, exceeding the 70% automotive headroom threshold.",
                db.nominal_bitrate
            ),
        });
    }
    for row in &sched_rows {
        if !row.schedulable {
            findings.push(LintFinding {
                code: "FB014".to_string(),
                severity: LintSeverity::Error,
                message_id: Some(row.message_id),
                message_name: Some(row.message_name.clone()),
                signal_name: None,
                summary: format!(
                    "Message '{}' misses deadline (WCRT {:.1} us > period {} ms)",
                    row.message_name, row.wcrt_us, row.period_ms
                ),
                detail: format!(
                    "Tindell-Davis fixed-priority WCRT for '{}' (0x{:X}) is {:.2} us, exceeding its deadline of {} us.",
                    row.message_name,
                    row.message_id,
                    row.wcrt_us,
                    row.period_ms as u64 * 1000
                ),
            });
        }
    }

    findings
}

fn f64_changed(a: f64, b: f64) -> bool {
    (a - b).abs() > 1e-12 * (1.0 + a.abs().max(b.abs()))
}

fn opt_f64_str(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x}"),
        None => "none".to_string(),
    }
}

/// Computes a semantic CI schema diff between `old` and `new` bus databases, distinguishing
/// wire-breaking changes (`breaking = true`) from additive/documentation changes (`breaking = false`).
pub fn diff_databases(old: &BusDatabase, new: &BusDatabase) -> Vec<SchemaDiffFinding> {
    let mut diffs: Vec<SchemaDiffFinding> = Vec::new();

    // Index messages by CAN ID (and handle standard<->extended flips on same ID)
    let mut old_by_key: BTreeMap<(u32, bool), &MessageDef> = BTreeMap::new();
    for m in &old.messages {
        old_by_key.insert((m.id, m.extended), m);
    }
    let mut new_by_key: BTreeMap<(u32, bool), &MessageDef> = BTreeMap::new();
    for m in &new.messages {
        new_by_key.insert((m.id, m.extended), m);
    }

    // Track IDs matched via extended-flag change (same numeric ID, different extended flag)
    let mut matched_new_keys: BTreeSet<(u32, bool)> = BTreeSet::new();

    for (&(id, ext), &old_msg) in &old_by_key {
        let matched_new = if let Some(&nm) = new_by_key.get(&(id, ext)) {
            matched_new_keys.insert((id, ext));
            Some(nm)
        } else if let Some(&nm) = new_by_key.get(&(id, !ext))
            && !old_by_key.contains_key(&(id, !ext))
        {
            matched_new_keys.insert((id, !ext));
            diffs.push(SchemaDiffFinding {
                breaking: true,
                kind: "message_extended_changed".to_string(),
                target: format!("0x{:X} ({})", id, old_msg.name),
                before: if ext { "extended" } else { "standard" }.to_string(),
                after: if nm.extended { "extended" } else { "standard" }.to_string(),
            });
            Some(nm)
        } else {
            None
        };

        let Some(new_msg) = matched_new else {
            diffs.push(SchemaDiffFinding {
                breaking: true,
                kind: "message_removed".to_string(),
                target: format!("0x{:X} ({})", old_msg.id, old_msg.name),
                before: format!("dlc={}", old_msg.dlc),
                after: "<removed>".to_string(),
            });
            continue;
        };

        let msg_target = format!("0x{:X} ({})", new_msg.id, new_msg.name);

        if old_msg.name != new_msg.name {
            diffs.push(SchemaDiffFinding {
                breaking: false,
                kind: "message_renamed".to_string(),
                target: format!("0x{:X}", new_msg.id),
                before: old_msg.name.clone(),
                after: new_msg.name.clone(),
            });
        }
        if old_msg.dlc != new_msg.dlc {
            diffs.push(SchemaDiffFinding {
                breaking: true,
                kind: "message_dlc_changed".to_string(),
                target: msg_target.clone(),
                before: old_msg.dlc.to_string(),
                after: new_msg.dlc.to_string(),
            });
        }
        if old_msg.is_fd != new_msg.is_fd {
            diffs.push(SchemaDiffFinding {
                breaking: true,
                kind: "message_fd_changed".to_string(),
                target: msg_target.clone(),
                before: if old_msg.is_fd { "CAN-FD" } else { "CAN 2.0" }.to_string(),
                after: if new_msg.is_fd { "CAN-FD" } else { "CAN 2.0" }.to_string(),
            });
        }
        if old_msg.cycle_time_ms != new_msg.cycle_time_ms {
            diffs.push(SchemaDiffFinding {
                breaking: false,
                kind: "message_cycle_time_changed".to_string(),
                target: msg_target.clone(),
                before: format!("{:?}", old_msg.cycle_time_ms),
                after: format!("{:?}", new_msg.cycle_time_ms),
            });
        }
        if old_msg.comment != new_msg.comment {
            diffs.push(SchemaDiffFinding {
                breaking: false,
                kind: "message_comment_changed".to_string(),
                target: msg_target.clone(),
                before: old_msg.comment.clone().unwrap_or_default(),
                after: new_msg.comment.clone().unwrap_or_default(),
            });
        }

        // Diff signals inside matched message
        let old_sigs: BTreeMap<&str, &SignalDef> = old_msg
            .signals
            .iter()
            .map(|s| (s.name.as_str(), s))
            .collect();
        let new_sigs: BTreeMap<&str, &SignalDef> = new_msg
            .signals
            .iter()
            .map(|s| (s.name.as_str(), s))
            .collect();

        for (&sname, &os) in &old_sigs {
            let sig_target = format!("{}.{sname}", new_msg.name);
            let Some(&ns) = new_sigs.get(sname) else {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_removed".to_string(),
                    target: sig_target,
                    before: format!("{}|{}", os.start_bit, os.bit_length),
                    after: "<removed>".to_string(),
                });
                continue;
            };

            if os.start_bit != ns.start_bit {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_start_bit_changed".to_string(),
                    target: sig_target.clone(),
                    before: os.start_bit.to_string(),
                    after: ns.start_bit.to_string(),
                });
            }
            if os.bit_length != ns.bit_length {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_bit_length_changed".to_string(),
                    target: sig_target.clone(),
                    before: os.bit_length.to_string(),
                    after: ns.bit_length.to_string(),
                });
            }
            if os.byte_order != ns.byte_order {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_byte_order_changed".to_string(),
                    target: sig_target.clone(),
                    before: format!("{:?}", os.byte_order),
                    after: format!("{:?}", ns.byte_order),
                });
            }
            if os.value_type != ns.value_type {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_value_type_changed".to_string(),
                    target: sig_target.clone(),
                    before: format!("{:?}", os.value_type),
                    after: format!("{:?}", ns.value_type),
                });
            }
            if f64_changed(os.factor, ns.factor) {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_factor_changed".to_string(),
                    target: sig_target.clone(),
                    before: format!("{}", os.factor),
                    after: format!("{}", ns.factor),
                });
            }
            if f64_changed(os.offset, ns.offset) {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_offset_changed".to_string(),
                    target: sig_target.clone(),
                    before: format!("{}", os.offset),
                    after: format!("{}", ns.offset),
                });
            }
            if os.mux != ns.mux {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_mux_changed".to_string(),
                    target: sig_target.clone(),
                    before: format!("{:?}", os.mux),
                    after: format!("{:?}", ns.mux),
                });
            }

            // Min / Max range comparison: narrowing is breaking, widening is non-breaking
            let min_narrowed = match (os.min, ns.min) {
                (Some(o), Some(n)) => n > o + 1e-12,
                (None, Some(_)) => true,
                _ => false,
            };
            let max_narrowed = match (os.max, ns.max) {
                (Some(o), Some(n)) => n < o - 1e-12,
                (None, Some(_)) => true,
                _ => false,
            };
            let min_widened = match (os.min, ns.min) {
                (Some(o), Some(n)) => n < o - 1e-12,
                (Some(_), None) => true,
                _ => false,
            };
            let max_widened = match (os.max, ns.max) {
                (Some(o), Some(n)) => n > o + 1e-12,
                (Some(_), None) => true,
                _ => false,
            };

            if min_narrowed || max_narrowed {
                diffs.push(SchemaDiffFinding {
                    breaking: true,
                    kind: "signal_range_narrowed".to_string(),
                    target: sig_target.clone(),
                    before: format!("[{}, {}]", opt_f64_str(os.min), opt_f64_str(os.max)),
                    after: format!("[{}, {}]", opt_f64_str(ns.min), opt_f64_str(ns.max)),
                });
            } else if min_widened || max_widened {
                diffs.push(SchemaDiffFinding {
                    breaking: false,
                    kind: "signal_range_widened".to_string(),
                    target: sig_target.clone(),
                    before: format!("[{}, {}]", opt_f64_str(os.min), opt_f64_str(os.max)),
                    after: format!("[{}, {}]", opt_f64_str(ns.min), opt_f64_str(ns.max)),
                });
            }

            if os.unit != ns.unit {
                diffs.push(SchemaDiffFinding {
                    breaking: false,
                    kind: "signal_unit_changed".to_string(),
                    target: sig_target.clone(),
                    before: os.unit.clone(),
                    after: ns.unit.clone(),
                });
            }
            if os.comment != ns.comment {
                diffs.push(SchemaDiffFinding {
                    breaking: false,
                    kind: "signal_comment_changed".to_string(),
                    target: sig_target.clone(),
                    before: os.comment.clone().unwrap_or_default(),
                    after: ns.comment.clone().unwrap_or_default(),
                });
            }

            // Value table diff
            for (k, old_label) in &os.value_table {
                match ns.value_table.get(k) {
                    None => diffs.push(SchemaDiffFinding {
                        breaking: true,
                        kind: "signal_value_table_changed".to_string(),
                        target: format!("{sig_target}[{k}]"),
                        before: old_label.clone(),
                        after: "<removed>".to_string(),
                    }),
                    Some(new_label) if new_label != old_label => diffs.push(SchemaDiffFinding {
                        breaking: true,
                        kind: "signal_value_table_changed".to_string(),
                        target: format!("{sig_target}[{k}]"),
                        before: old_label.clone(),
                        after: new_label.clone(),
                    }),
                    _ => {}
                }
            }
            for (k, new_label) in &ns.value_table {
                if !os.value_table.contains_key(k) {
                    diffs.push(SchemaDiffFinding {
                        breaking: false,
                        kind: "signal_value_table_added".to_string(),
                        target: format!("{sig_target}[{k}]"),
                        before: "<none>".to_string(),
                        after: new_label.clone(),
                    });
                }
            }
        }

        // Newly added signals
        for (&sname, &ns) in &new_sigs {
            if !old_sigs.contains_key(sname) {
                diffs.push(SchemaDiffFinding {
                    breaking: false,
                    kind: "signal_added".to_string(),
                    target: format!("{}.{sname}", new_msg.name),
                    before: "<none>".to_string(),
                    after: format!("{}|{}", ns.start_bit, ns.bit_length),
                });
            }
        }
    }

    // Newly added messages
    for (&key, &new_msg) in &new_by_key {
        if !matched_new_keys.contains(&key) {
            diffs.push(SchemaDiffFinding {
                breaking: false,
                kind: "message_added".to_string(),
                target: format!("0x{:X} ({})", new_msg.id, new_msg.name),
                before: "<none>".to_string(),
                after: format!("dlc={}", new_msg.dlc),
            });
        }
    }

    diffs
}
