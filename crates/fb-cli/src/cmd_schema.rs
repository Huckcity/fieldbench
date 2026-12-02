use crate::output::{
    CliOutcome, CliResult, Table, format_can_id, parse_u32_auto, print_json,
    render_bit_layout_grid, resolve_schema_format, write_text_file,
};
use clap::{Args, Subcommand};
use fb_core::{BusDatabase, FbError, FbResult, LintSeverity, MessageBitLayout, MessageDef};
use fb_schema::{
    J1939_PGN_REGISTRY, SchemaFormat, analyze_schedulability, diff_databases, export_format,
    j1939_standard_database, lint_database, message_bit_layout_for_def, parse_auto_bytes,
};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct SchemaArgs {
    #[command(subcommand)]
    pub command: SchemaCommand,
}

#[derive(Subcommand, Debug)]
pub enum SchemaCommand {
    /// Lint a bus database (DBC/KCD/SYM/ARXML/LDF/ODX/JSON) and run Tindell-Davis schedulability
    Lint {
        /// Input database file
        file: PathBuf,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
        /// Treat warnings as fatal errors
        #[arg(long)]
        strict: bool,
    },
    /// Inspect messages, signals, ECU routing matrix, and wire bit-occupancy grids
    #[command(visible_alias = "info")]
    Inspect {
        /// Input database file
        file: PathBuf,
        /// Filter to a single message by CAN ID (e.g. 0x100) or exact/case-insensitive name
        #[arg(long)]
        msg: Option<String>,
        /// Render ASCII 8x8 / 64-byte wire bit-occupancy grids
        #[arg(long)]
        bit_layout: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run Tindell-Davis fixed-priority WCRT schedulability analysis
    Schedulability {
        /// Input database file
        file: PathBuf,
        /// Optional nominal bitrate override in bits/sec
        #[arg(long)]
        bitrate: Option<u32>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Render the wire bit-occupancy grid for a single message
    Layout {
        /// Input database file
        file: PathBuf,
        /// Message CAN ID (e.g. 0x100) or name
        msg: String,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Losslessly convert between DBC, KCD, SYM, ARXML, LDF, ODX, CDD-JSON, and JSON
    Convert {
        /// Input database file
        input: PathBuf,
        /// Target format (dbc|kcd|sym|arxml|ldf|odx|cdd|json); inferred from -o if omitted
        #[arg(long)]
        to: Option<String>,
        /// Output file path
        #[arg(short = 'o', long = "out")]
        output: PathBuf,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Diff two bus databases and classify breaking wire-level changes (CI gate)
    Diff {
        /// Baseline (old) database file
        old: PathBuf,
        /// Candidate (new) database file
        new: PathBuf,
        /// Exit with code 2 if any breaking change is detected
        #[arg(long)]
        fail_on_breaking: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect or export the built-in SAE J1939 standard PGN/SPN registry database
    J1939 {
        /// Export the J1939 standard database to a file (DBC by default or inferred from extension)
        #[arg(short = 'o', long = "out")]
        out: Option<PathBuf>,
        /// Filter inspection to a specific PGN number (decimal or 0x hex)
        #[arg(long)]
        pgn: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

fn load_schema_file(path: &Path) -> FbResult<BusDatabase> {
    let bytes = std::fs::read(path)?;
    let hint = path.to_string_lossy();
    let mut db = parse_auto_bytes(&hint, &bytes)?;
    db.rebuild_node_links();
    Ok(db)
}

fn resolve_message<'a>(db: &'a BusDatabase, selector: &str) -> FbResult<&'a MessageDef> {
    if let Ok(id) = parse_u32_auto(selector)
        && let Some(msg) = db.find_message_by_id_any(id)
    {
        return Ok(msg);
    }
    if let Some(msg) = db.find_message_by_name(selector) {
        return Ok(msg);
    }
    if let Some(msg) = db
        .messages
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(selector))
    {
        return Ok(msg);
    }
    Err(FbError::NotFound(format!(
        "message '{selector}' not found in database '{}'",
        db.name
    )))
}

struct EcuRoutingRow {
    ecu: String,
    tx_messages: Vec<String>,
    rx_messages: Vec<String>,
}

pub fn run(args: SchemaArgs) -> CliResult {
    match args.command {
        SchemaCommand::Lint { file, json, strict } => cmd_lint(&file, json, strict),
        SchemaCommand::Inspect {
            file,
            msg,
            bit_layout,
            json,
        } => cmd_inspect(&file, msg.as_deref(), bit_layout, json),
        SchemaCommand::Schedulability {
            file,
            bitrate,
            json,
        } => cmd_schedulability(&file, bitrate, json),
        SchemaCommand::Layout { file, msg, json } => cmd_layout(&file, &msg, json),
        SchemaCommand::Convert {
            input,
            to,
            output,
            json,
        } => cmd_convert(&input, to.as_deref(), &output, json),
        SchemaCommand::Diff {
            old,
            new,
            fail_on_breaking,
            json,
        } => cmd_diff(&old, &new, fail_on_breaking, json),
        SchemaCommand::J1939 { out, pgn, json } => cmd_j1939(out.as_deref(), pgn.as_deref(), json),
    }
}

fn cmd_lint(file: &Path, json: bool, strict: bool) -> CliResult {
    let db = load_schema_file(file)?;
    let findings = lint_database(&db);
    let sched = analyze_schedulability(&db);

    let error_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Info)
        .count();
    let signal_count: usize = db.messages.iter().map(|m| m.signals.len()).sum();
    let total_util: f64 = sched.iter().map(|r| r.utilization_pct).sum();
    let all_sched = sched.iter().all(|r| r.schedulable);

    if json {
        let rep = json!({
            "database": db.name,
            "file": file.display().to_string(),
            "message_count": db.messages.len(),
            "signal_count": signal_count,
            "error_count": error_count,
            "warning_count": warning_count,
            "info_count": info_count,
            "all_schedulable": all_sched,
            "total_utilization_pct": total_util,
            "findings": findings,
            "schedulability": sched,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Schema Lint: {} ({} messages, {} signals, {} bps)",
            db.name,
            db.messages.len(),
            signal_count,
            db.nominal_bitrate
        );
        if findings.is_empty() {
            println!("  [PASS] 0 errors, 0 warnings — all FB001..FB015 static checks passed.");
        } else {
            let mut tbl = Table::new(&["CODE", "SEV", "TARGET", "SUMMARY", "DETAIL"]);
            for f in &findings {
                let sev = match f.severity {
                    LintSeverity::Error => "ERR",
                    LintSeverity::Warning => "WARN",
                    LintSeverity::Info => "INFO",
                };
                let target = match (&f.message_name, &f.signal_name, f.message_id) {
                    (Some(m), Some(s), _) => format!("{m}.{s}"),
                    (Some(m), None, Some(id)) => format!("{m} (0x{id:X})"),
                    (Some(m), None, None) => m.clone(),
                    (None, None, Some(id)) => format!("0x{id:X}"),
                    _ => "-".to_string(),
                };
                tbl.push(vec![
                    f.code.clone(),
                    sev.to_string(),
                    target,
                    f.summary.clone(),
                    f.detail.clone(),
                ]);
            }
            print!("{}", tbl.render());
            println!(
                "Summary: {error_count} error(s), {warning_count} warning(s), {info_count} info(s)"
            );
        }

        if !sched.is_empty() {
            println!(
                "\nTindell-Davis WCRT Schedulability (cyclic frames={}, total bus load={:.2}%, schedulable={}):",
                sched.len(),
                total_util,
                if all_sched { "YES" } else { "NO" }
            );
            let mut stbl = Table::new(&[
                "ID",
                "MESSAGE",
                "PERIOD_MS",
                "AIR_US",
                "WCRT_US",
                "UTIL%",
                "STATUS",
            ])
            .with_right_align(&[2, 3, 4, 5]);
            for r in &sched {
                stbl.push(vec![
                    format!("0x{:X}", r.message_id),
                    r.message_name.clone(),
                    r.period_ms.to_string(),
                    format!("{:.1}", r.air_time_us),
                    format!("{:.1}", r.wcrt_us),
                    format!("{:.2}%", r.utilization_pct),
                    if r.schedulable { "PASS" } else { "MISS" }.to_string(),
                ]);
            }
            print!("{}", stbl.render());
        }
    }

    if error_count > 0 || (strict && warning_count > 0) {
        Ok(CliOutcome::Exit(1))
    } else {
        Ok(CliOutcome::Ok)
    }
}

fn cmd_inspect(file: &Path, msg_filter: Option<&str>, bit_layout: bool, json: bool) -> CliResult {
    let db = load_schema_file(file)?;
    let selected: Vec<&MessageDef> = if let Some(sel) = msg_filter {
        vec![resolve_message(&db, sel)?]
    } else {
        db.messages.iter().collect()
    };

    let signal_count: usize = db.messages.iter().map(|m| m.signals.len()).sum();
    let e2e_count = db.messages.iter().filter(|m| m.e2e.is_some()).count();
    let nodes: Vec<String> = db.nodes.keys().cloned().collect();

    let mut ecu_matrix = Vec::with_capacity(db.nodes.len());
    for node in db.nodes.values() {
        let tx_messages: Vec<String> = node
            .tx_messages
            .iter()
            .map(|id| {
                db.find_message_by_id_any(*id)
                    .map(|m| format!("{} (0x{:X})", m.name, m.id))
                    .unwrap_or_else(|| format!("0x{id:X}"))
            })
            .collect();
        let rx_messages: Vec<String> = node
            .rx_messages
            .iter()
            .map(|id| {
                db.find_message_by_id_any(*id)
                    .map(|m| format!("{} (0x{:X})", m.name, m.id))
                    .unwrap_or_else(|| format!("0x{id:X}"))
            })
            .collect();
        ecu_matrix.push(EcuRoutingRow {
            ecu: node.name.clone(),
            tx_messages,
            rx_messages,
        });
    }

    let layouts: Vec<MessageBitLayout> = if bit_layout {
        selected
            .iter()
            .map(|m| message_bit_layout_for_def(m))
            .collect()
    } else {
        Vec::new()
    };

    if json {
        let matrix_json: Vec<_> = ecu_matrix
            .iter()
            .map(|r| {
                json!({
                    "ecu": r.ecu,
                    "tx_messages": r.tx_messages,
                    "rx_messages": r.rx_messages,
                })
            })
            .collect();
        let mut obj = json!({
            "name": db.name,
            "version": db.version,
            "protocol": db.protocol,
            "nominal_bitrate": db.nominal_bitrate,
            "data_bitrate": db.data_bitrate,
            "node_count": nodes.len(),
            "message_count": db.messages.len(),
            "signal_count": signal_count,
            "e2e_protected_messages": e2e_count,
            "nodes": nodes,
            "ecu_matrix": matrix_json,
            "messages": selected,
        });
        if !layouts.is_empty() {
            obj["bit_layouts"] = json!(layouts);
        }
        print_json(&obj)?;
        return Ok(CliOutcome::Ok);
    }

    println!(
        "Database: {} (v{}) | Protocol: {:?} | Nominal: {} bps | Data: {} | ECUs: {} | Messages: {} | Signals: {} | E2E: {}",
        db.name,
        if db.version.is_empty() {
            "0.0"
        } else {
            &db.version
        },
        db.protocol,
        db.nominal_bitrate,
        db.data_bitrate
            .map(|b| format!("{b} bps"))
            .unwrap_or_else(|| "-".to_string()),
        nodes.len(),
        db.messages.len(),
        signal_count,
        e2e_count
    );

    if msg_filter.is_none() && !ecu_matrix.is_empty() {
        println!("\nECU Routing Matrix:");
        let mut etbl = Table::new(&["ECU", "TX MESSAGES", "RX MESSAGES"]);
        for row in &ecu_matrix {
            etbl.push(vec![
                row.ecu.clone(),
                if row.tx_messages.is_empty() {
                    "-".to_string()
                } else {
                    row.tx_messages.join(", ")
                },
                if row.rx_messages.is_empty() {
                    "-".to_string()
                } else {
                    row.rx_messages.join(", ")
                },
            ]);
        }
        print!("{}", etbl.render());
    }

    println!("\nMessages:");
    let mut mtbl = Table::new(&[
        "ID", "FRAME", "NAME", "DLC", "CYCLE_MS", "TX_ECU", "SIGNALS", "E2E",
    ])
    .with_right_align(&[3, 4, 6]);
    for m in &selected {
        let frame_kind = match (m.is_fd, m.extended) {
            (true, true) => "FD-29b",
            (true, false) => "FD-11b",
            (false, true) => "CAN-29b",
            (false, false) => "CAN-11b",
        };
        let e2e = m
            .e2e
            .as_ref()
            .map(|e| format!("{:?} (0x{:04X})", e.profile, e.data_id))
            .unwrap_or_else(|| "-".to_string());
        mtbl.push(vec![
            format_can_id(m.id, m.extended),
            frame_kind.to_string(),
            m.name.clone(),
            m.dlc.to_string(),
            m.cycle_time_ms
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string()),
            m.transmitter.clone().unwrap_or_else(|| "-".to_string()),
            m.signals.len().to_string(),
            e2e,
        ]);
    }
    print!("{}", mtbl.render());

    if msg_filter.is_some() {
        for m in &selected {
            println!(
                "\nSignals in {} ({}):",
                m.name,
                format_can_id(m.id, m.extended)
            );
            let mut stbl = Table::new(&[
                "SIGNAL", "START", "LEN", "ORDER", "TYPE", "FACTOR", "OFFSET", "RANGE", "UNIT",
            ])
            .with_right_align(&[1, 2, 5, 6]);
            for s in &m.signals {
                let range = match (s.min, s.max) {
                    (Some(lo), Some(hi)) => format!("[{lo}, {hi}]"),
                    _ => "-".to_string(),
                };
                stbl.push(vec![
                    s.name.clone(),
                    s.start_bit.to_string(),
                    s.bit_length.to_string(),
                    format!("{:?}", s.byte_order),
                    format!("{:?}", s.value_type),
                    format!("{}", s.factor),
                    format!("{}", s.offset),
                    range,
                    s.unit.clone(),
                ]);
            }
            print!("{}", stbl.render());
        }
    }

    if bit_layout {
        for (m, layout) in selected.iter().zip(layouts.iter()) {
            println!("\n{}", render_bit_layout_grid(layout, m));
        }
    }

    Ok(CliOutcome::Ok)
}

fn cmd_schedulability(file: &Path, bitrate: Option<u32>, json: bool) -> CliResult {
    let mut db = load_schema_file(file)?;
    if let Some(bps) = bitrate {
        db.nominal_bitrate = bps;
    }
    let rows = analyze_schedulability(&db);
    let total_util: f64 = rows.iter().map(|r| r.utilization_pct).sum();
    let all_sched = rows.iter().all(|r| r.schedulable);

    if json {
        let rep = json!({
            "database": db.name,
            "nominal_bitrate": db.nominal_bitrate,
            "data_bitrate": db.data_bitrate,
            "total_utilization_pct": total_util,
            "all_schedulable": all_sched,
            "rows": rows,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Tindell-Davis Schedulability: {} @ {} bps | Total Load: {:.2}% | All Schedulable: {}",
            db.name,
            db.nominal_bitrate,
            total_util,
            if all_sched { "YES" } else { "NO" }
        );
        let mut tbl = Table::new(&[
            "ID",
            "MESSAGE",
            "PERIOD_MS",
            "AIR_US",
            "WCRT_US",
            "UTIL%",
            "STATUS",
        ])
        .with_right_align(&[2, 3, 4, 5]);
        for r in &rows {
            tbl.push(vec![
                format!("0x{:X}", r.message_id),
                r.message_name.clone(),
                r.period_ms.to_string(),
                format!("{:.1}", r.air_time_us),
                format!("{:.1}", r.wcrt_us),
                format!("{:.2}%", r.utilization_pct),
                if r.schedulable { "PASS" } else { "MISS" }.to_string(),
            ]);
        }
        print!("{}", tbl.render());
    }

    if all_sched {
        Ok(CliOutcome::Ok)
    } else {
        Ok(CliOutcome::Exit(1))
    }
}

fn cmd_layout(file: &Path, msg_sel: &str, json: bool) -> CliResult {
    let db = load_schema_file(file)?;
    let msg = resolve_message(&db, msg_sel)?;
    let layout = message_bit_layout_for_def(msg);
    if json {
        print_json(&json!(layout))?;
    } else {
        print!("{}", render_bit_layout_grid(&layout, msg));
    }
    Ok(CliOutcome::Ok)
}

fn cmd_convert(input: &Path, to: Option<&str>, output: &Path, json: bool) -> CliResult {
    let db = load_schema_file(input)?;
    let target_fmt = resolve_schema_format(to, output)?;
    let exported = export_format(&db, target_fmt)?;
    write_text_file(output, &exported)?;
    let signal_count: usize = db.messages.iter().map(|m| m.signals.len()).sum();

    if json {
        let rep = json!({
            "input": input.display().to_string(),
            "output": output.display().to_string(),
            "target_format": target_fmt,
            "database": db.name,
            "messages": db.messages.len(),
            "signals": signal_count,
            "bytes_written": exported.len(),
        });
        print_json(&rep)?;
    } else {
        println!(
            "Converted {} -> {} ({:?}, {} messages, {} signals, {} bytes)",
            input.display(),
            output.display(),
            target_fmt,
            db.messages.len(),
            signal_count,
            exported.len()
        );
    }
    Ok(CliOutcome::Ok)
}

fn cmd_diff(old: &Path, new: &Path, fail_on_breaking: bool, json: bool) -> CliResult {
    let old_db = load_schema_file(old)?;
    let new_db = load_schema_file(new)?;
    let findings = diff_databases(&old_db, &new_db);
    let breaking_count = findings.iter().filter(|f| f.breaking).count();
    let non_breaking_count = findings.len() - breaking_count;

    if json {
        let rep = json!({
            "baseline": old.display().to_string(),
            "candidate": new.display().to_string(),
            "total_changes": findings.len(),
            "breaking_count": breaking_count,
            "non_breaking_count": non_breaking_count,
            "findings": findings,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Schema Diff: {} -> {} ({} total, {} breaking, {} non-breaking)",
            old.display(),
            new.display(),
            findings.len(),
            breaking_count,
            non_breaking_count
        );
        if findings.is_empty() {
            println!("  [OK] No wire-level schema differences detected.");
        } else {
            let mut tbl = Table::new(&["IMPACT", "KIND", "TARGET", "BEFORE", "AFTER"]);
            for f in &findings {
                tbl.push(vec![
                    if f.breaking { "BREAKING" } else { "COMPAT" }.to_string(),
                    f.kind.clone(),
                    f.target.clone(),
                    f.before.clone(),
                    f.after.clone(),
                ]);
            }
            print!("{}", tbl.render());
        }
    }

    if fail_on_breaking && breaking_count > 0 {
        Ok(CliOutcome::Exit(2))
    } else {
        Ok(CliOutcome::Ok)
    }
}

fn cmd_j1939(out: Option<&Path>, pgn_filter: Option<&str>, json: bool) -> CliResult {
    let db = j1939_standard_database();
    let filter_pgn = match pgn_filter {
        Some(s) => Some(parse_u32_auto(s)?),
        None => None,
    };

    let mut written_to = None;
    if let Some(out_path) = out {
        let fmt = resolve_schema_format(None, out_path).unwrap_or(SchemaFormat::Dbc);
        let text = export_format(&db, fmt)?;
        write_text_file(out_path, &text)?;
        written_to = Some(out_path.display().to_string());
    }

    let pgns: Vec<_> = J1939_PGN_REGISTRY
        .iter()
        .filter(|p| filter_pgn.is_none_or(|target| p.pgn == target))
        .collect();

    let total_spns: usize = pgns.iter().map(|p| p.spns.len()).sum();

    if json {
        let pgns_json: Vec<_> = pgns
            .iter()
            .map(|p| {
                let spns_json: Vec<_> = p
                    .spns
                    .iter()
                    .map(|s| {
                        json!({
                            "spn": s.spn,
                            "name": s.name,
                            "start_bit": s.start_bit,
                            "bit_length": s.bit_length,
                            "factor": s.factor,
                            "offset": s.offset,
                            "unit": s.unit,
                            "description": s.description,
                        })
                    })
                    .collect();
                json!({
                    "pgn": p.pgn,
                    "pgn_hex": format!("0x{:05X}", p.pgn),
                    "acronym": p.acronym,
                    "name": p.name,
                    "priority": p.priority,
                    "default_sa": p.default_sa,
                    "dlc": p.dlc,
                    "cycle_time_ms": p.cycle_time_ms,
                    "spns": spns_json,
                })
            })
            .collect();
        let mut rep = json!({
            "database_name": db.name,
            "pgn_count": pgns.len(),
            "spn_count": total_spns,
            "pgns": pgns_json,
        });
        if let Some(ref w) = written_to {
            rep["written_to"] = json!(w);
        }
        print_json(&rep)?;
    } else {
        println!(
            "SAE J1939 Standard Registry: {} PGNs, {} SPNs ({} bps)",
            pgns.len(),
            total_spns,
            db.nominal_bitrate
        );
        if let Some(ref dest) = written_to {
            println!("Exported J1939 database to: {dest}");
        }
        let mut tbl = Table::new(&[
            "PGN", "HEX", "ACRONYM", "NAME", "PRIO", "DLC", "CYCLE", "SPNS",
        ])
        .with_right_align(&[0, 4, 5, 6, 7]);
        for p in &pgns {
            tbl.push(vec![
                p.pgn.to_string(),
                format!("0x{:05X}", p.pgn),
                p.acronym.to_string(),
                p.name.to_string(),
                p.priority.to_string(),
                p.dlc.to_string(),
                p.cycle_time_ms
                    .map(|c| format!("{c}ms"))
                    .unwrap_or_else(|| "evt".to_string()),
                p.spns.len().to_string(),
            ]);
        }
        print!("{}", tbl.render());
    }

    Ok(CliOutcome::Ok)
}
