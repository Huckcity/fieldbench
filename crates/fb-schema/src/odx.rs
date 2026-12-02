use crate::dbc::format_num;
use fb_core::{
    DiagnosticDatabase, DidDataType, DidDef, DtcDef, FbError, FbResult, RoutineDef, UdsSession,
};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
struct OdxElem {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<OdxElem>,
}

impl OdxElem {
    fn child(&self, tag: &str) -> Option<&OdxElem> {
        self.children.iter().find(|c| c.tag == tag)
    }

    fn child_text(&self, tag: &str) -> Option<&str> {
        self.child(tag)
            .map(|c| c.text.trim())
            .filter(|s| !s.is_empty())
    }

    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.get(key).map(String::as_str)
    }

    fn find_all<'a>(&'a self, tag: &str, out: &mut Vec<&'a OdxElem>) {
        if self.tag == tag {
            out.push(self);
        }
        for c in &self.children {
            c.find_all(tag, out);
        }
    }
}

fn parse_odx_dom(input: &str) -> FbResult<OdxElem> {
    let mut reader = Reader::from_str(input);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<OdxElem> = Vec::new();
    let mut root: Option<OdxElem> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let mut attrs = BTreeMap::new();
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.local_name().as_ref()).into_owned();
                    if let Ok(v) = a.unescape_value() {
                        attrs.insert(k, v.into_owned());
                    }
                }
                stack.push(OdxElem {
                    tag,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let mut attrs = BTreeMap::new();
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.local_name().as_ref()).into_owned();
                    if let Ok(v) = a.unescape_value() {
                        attrs.insert(k, v.into_owned());
                    }
                }
                let node = OdxElem {
                    tag,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            }
            Ok(Event::Text(t)) => {
                if let Some(top) = stack.last_mut()
                    && let Ok(s) = t.unescape()
                {
                    top.text.push_str(&s);
                }
            }
            Ok(Event::CData(c)) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&String::from_utf8_lossy(&c));
                }
            }
            Ok(Event::End(_)) => {
                if let Some(node) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        root = Some(node);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(FbError::Parse {
                    format: "odx".to_string(),
                    line: 0,
                    message: format!("XML parse error: {e}"),
                });
            }
            _ => {}
        }
    }

    root.ok_or_else(|| FbError::Parse {
        format: "odx".to_string(),
        line: 1,
        message: "empty ODX document".to_string(),
    })
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(hex) = t.strip_suffix('h').or_else(|| t.strip_suffix('H')) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_u16_auto(s: &str) -> Option<u16> {
    parse_u32_auto(s).and_then(|v| u16::try_from(v).ok())
}

fn parse_session_str(s: &str) -> Option<UdsSession> {
    match s.trim().to_ascii_lowercase().as_str() {
        "default" | "0x01" | "1" | "default_session" => Some(UdsSession::Default),
        "programming" | "0x02" | "2" | "programming_session" => Some(UdsSession::Programming),
        "extended" | "0x03" | "3" | "extended_session" => Some(UdsSession::Extended),
        "safety" | "safety_system" | "0x04" | "4" => Some(UdsSession::SafetySystem),
        _ => None,
    }
}

fn parse_sessions_csv(s: &str) -> Vec<UdsSession> {
    let mut out = Vec::new();
    for part in s.split([',', ' ', ';']) {
        if let Some(sess) = parse_session_str(part)
            && !out.contains(&sess)
        {
            out.push(sess);
        }
    }
    out
}

fn session_name(s: UdsSession) -> &'static str {
    match s {
        UdsSession::Default => "default",
        UdsSession::Programming => "programming",
        UdsSession::Extended => "extended",
        UdsSession::SafetySystem => "safety_system",
    }
}

#[derive(Debug, Clone)]
struct OdxDopInfo {
    data_type: DidDataType,
    unit: String,
}

/// Parses an ODX-D XML diagnostic database into a `DiagnosticDatabase`.
pub fn parse_odx(input: &str) -> FbResult<DiagnosticDatabase> {
    let root = parse_odx_dom(input)?;
    if !matches!(
        root.tag.as_str(),
        "ODX" | "DIAG-LAYER-CONTAINER" | "BASE-VARIANT" | "ECU-VARIANT"
    ) {
        return Err(FbError::Parse {
            format: "odx".to_string(),
            line: 1,
            message: format!("unexpected ODX root element <{}>", root.tag),
        });
    }

    let mut diag = DiagnosticDatabase {
        ecu_name: "ECU".to_string(),
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        extended_id: false,
        dids: BTreeMap::new(),
        dtcs: BTreeMap::new(),
        routines: BTreeMap::new(),
    };

    // ECU name from ECU-VARIANT, BASE-VARIANT, or DIAG-LAYER
    for layer_tag in [
        "ECU-VARIANT",
        "BASE-VARIANT",
        "DIAG-LAYER",
        "ECU-SHARED-DATA",
    ] {
        let mut layers = Vec::new();
        root.find_all(layer_tag, &mut layers);
        if let Some(layer) = layers.first()
            && let Some(sn) = layer.child_text("SHORT-NAME")
        {
            diag.ecu_name = sn.to_string();
            break;
        }
    }

    // COMPARAM-REF for CAN diagnostic addressing
    let mut comparams = Vec::new();
    root.find_all("COMPARAM-REF", &mut comparams);
    for cp in comparams {
        let id_ref = cp.attr("ID-REF").unwrap_or("");
        let simple_val = cp.child_text("SIMPLE-VALUE").unwrap_or(cp.text.trim());
        if id_ref.contains("CanPhysReqId") || id_ref.eq_ignore_ascii_case("TX_ID") {
            if let Some(v) = parse_u32_auto(simple_val) {
                diag.tx_id = v;
                if v > 0x7FF {
                    diag.extended_id = true;
                }
            }
        } else if id_ref.contains("CanRespUSDTId") || id_ref.eq_ignore_ascii_case("RX_ID") {
            if let Some(v) = parse_u32_auto(simple_val) {
                diag.rx_id = v;
                if v > 0x7FF {
                    diag.extended_id = true;
                }
            }
        } else if id_ref.contains("ExtendedId")
            && (simple_val.eq_ignore_ascii_case("true") || simple_val == "1")
        {
            diag.extended_id = true;
        }
    }

    // Index <UNIT ID="..."> -> DISPLAY-NAME
    let mut unit_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut unit_elems = Vec::new();
    root.find_all("UNIT", &mut unit_elems);
    for u in unit_elems {
        if let Some(id) = u.attr("ID") {
            let disp = u
                .child_text("DISPLAY-NAME")
                .or_else(|| u.child_text("SHORT-NAME"))
                .unwrap_or("")
                .to_string();
            unit_by_id.insert(id.to_string(), disp);
        }
    }

    // Index <DATA-OBJECT-PROP ID="...">
    let mut dops: BTreeMap<String, OdxDopInfo> = BTreeMap::new();
    let mut dop_elems = Vec::new();
    root.find_all("DATA-OBJECT-PROP", &mut dop_elems);
    for dop in dop_elems {
        let Some(id) = dop.attr("ID") else {
            continue;
        };
        let unit = dop
            .child("UNIT-REF")
            .and_then(|u| u.attr("ID-REF"))
            .and_then(|uid| unit_by_id.get(uid))
            .cloned()
            .unwrap_or_default();

        let dct = dop.child("DIAG-CODED-TYPE");
        let base_type = dct
            .and_then(|d| d.attr("BASE-DATA-TYPE"))
            .unwrap_or("A_UINT32");
        let bit_len = dct
            .and_then(|d| d.child_text("BIT-LENGTH"))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(16);

        let mut factor = 1.0f64;
        let mut offset = 0.0f64;
        let mut has_linear = false;
        if let Some(cm) = dop.child("COMPU-METHOD") {
            let mut scales = Vec::new();
            cm.find_all("COMPU-SCALE", &mut scales);
            if let Some(sc) = scales.first()
                && let Some(coeffs) = sc.child("COMPU-RATIONAL-COEFFS")
            {
                let nums: Vec<f64> = coeffs
                    .child("COMPU-NUMERATOR")
                    .map(|n| {
                        n.children
                            .iter()
                            .filter(|c| c.tag == "V")
                            .filter_map(|v| v.text.trim().parse::<f64>().ok())
                            .collect()
                    })
                    .unwrap_or_default();
                let den = coeffs
                    .child("COMPU-DENOMINATOR")
                    .and_then(|d| d.child_text("V"))
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(1.0);
                if nums.len() >= 2 && den != 0.0 {
                    offset = nums[0] / den;
                    factor = nums[1] / den;
                    if (factor - 1.0).abs() > f64::EPSILON || offset.abs() > f64::EPSILON {
                        has_linear = true;
                    }
                }
            }
        }

        let data_type = if base_type == "A_ASCIISTRING" || base_type == "A_UTF8STRING" {
            DidDataType::Ascii
        } else if base_type == "A_BYTEFIELD" {
            DidDataType::Bytes
        } else if base_type == "A_FLOAT32" {
            DidDataType::Float32
        } else if has_linear {
            DidDataType::Scaled {
                byte_len: (bit_len.div_ceil(8) as u8).max(1),
                signed: base_type == "A_INT32",
                factor,
                offset,
            }
        } else if base_type == "A_INT32" {
            DidDataType::Int16
        } else {
            match bit_len {
                0..=8 => DidDataType::Uint8,
                9..=16 => DidDataType::Uint16,
                _ => DidDataType::Uint32,
            }
        };

        dops.insert(id.to_string(), OdxDopInfo { data_type, unit });
    }

    // Index REQUEST and POS-RESPONSE by ID for DIAG-SERVICE lookup
    let mut req_by_id: BTreeMap<String, &OdxElem> = BTreeMap::new();
    let mut reqs = Vec::new();
    root.find_all("REQUEST", &mut reqs);
    for r in reqs {
        if let Some(id) = r.attr("ID") {
            req_by_id.insert(id.to_string(), r);
        }
    }
    let mut resp_by_id: BTreeMap<String, &OdxElem> = BTreeMap::new();
    let mut resps = Vec::new();
    root.find_all("POS-RESPONSE", &mut resps);
    for r in resps {
        if let Some(id) = r.attr("ID") {
            resp_by_id.insert(id.to_string(), r);
        }
    }

    // Parse <DIAG-SERVICE> elements (ASAM ODX 2.2 UDS 0x22 / 0x2E / 0x31)
    let mut services = Vec::new();
    root.find_all("DIAG-SERVICE", &mut services);
    for svc in services {
        let name = svc
            .child_text("SHORT-NAME")
            .unwrap_or("Service")
            .to_string();
        let desc = svc
            .child_text("LONG-NAME")
            .or_else(|| svc.child_text("DESC"))
            .unwrap_or("")
            .to_string();

        let sessions = svc
            .attr("SESSIONS")
            .or_else(|| svc.child_text("SESSIONS"))
            .map(parse_sessions_csv)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![UdsSession::Default, UdsSession::Extended]);
        let sec_level = svc
            .attr("SECURITY-LEVEL")
            .or_else(|| svc.child_text("SECURITY-LEVEL"))
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0);

        let req = svc
            .child("REQUEST-REF")
            .and_then(|r| r.attr("ID-REF"))
            .and_then(|id| req_by_id.get(id).copied());

        if let Some(req_el) = req {
            let mut params = Vec::new();
            req_el.find_all("PARAM", &mut params);
            let mut sid: Option<u8> = None;
            let mut did_or_rid: Option<u16> = None;
            for p in &params {
                let semantic = p.attr("SEMANTIC").unwrap_or("");
                if let Some(cv) = p.child_text("CODED-VALUE").and_then(parse_u32_auto) {
                    if semantic.eq_ignore_ascii_case("SERVICE-ID") || sid.is_none() {
                        sid = Some(cv as u8);
                    } else if semantic.eq_ignore_ascii_case("ID")
                        || semantic.eq_ignore_ascii_case("DATA-ID")
                        || semantic.eq_ignore_ascii_case("ROUTINE-ID")
                        || did_or_rid.is_none()
                    {
                        if sid == Some(0x31) && cv <= 3 && did_or_rid.is_none() {
                            // Subfunction of 0x31 (start=1, stop=2, result=3), keep looking for 16-bit RID
                            continue;
                        }
                        did_or_rid = Some(cv as u16);
                    }
                }
            }

            // Look up DOP from first POS-RESPONSE param if available
            let pos_resp = svc
                .child("POS-RESPONSE-REFS")
                .and_then(|prs| prs.child("POS-RESPONSE-REF"))
                .and_then(|r| r.attr("ID-REF"))
                .and_then(|id| resp_by_id.get(id).copied());
            let mut dop_info: Option<&OdxDopInfo> = None;
            if let Some(pr) = pos_resp {
                let mut pr_params = Vec::new();
                pr.find_all("PARAM", &mut pr_params);
                for p in pr_params {
                    if let Some(dop_ref) = p.child("DOP-REF").and_then(|d| d.attr("ID-REF"))
                        && let Some(info) = dops.get(dop_ref)
                    {
                        dop_info = Some(info);
                        break;
                    }
                }
            }

            if let (Some(0x22), Some(did)) = (sid, did_or_rid) {
                let entry = diag.dids.entry(did).or_insert_with(|| DidDef {
                    id: did,
                    name: name.clone(),
                    data_type: dop_info
                        .map(|d| d.data_type.clone())
                        .unwrap_or(DidDataType::Bytes),
                    unit: dop_info.map(|d| d.unit.clone()).unwrap_or_default(),
                    read_sessions: sessions.clone(),
                    write_sessions: Vec::new(),
                    write_security_level: 0,
                    description: desc.clone(),
                });
                entry.read_sessions = sessions;
            } else if let (Some(0x2E), Some(did)) = (sid, did_or_rid) {
                let entry = diag.dids.entry(did).or_insert_with(|| DidDef {
                    id: did,
                    name: name.clone(),
                    data_type: dop_info
                        .map(|d| d.data_type.clone())
                        .unwrap_or(DidDataType::Bytes),
                    unit: dop_info.map(|d| d.unit.clone()).unwrap_or_default(),
                    read_sessions: vec![UdsSession::Default],
                    write_sessions: Vec::new(),
                    write_security_level: sec_level,
                    description: desc.clone(),
                });
                entry.write_sessions = sessions;
                entry.write_security_level = sec_level;
            } else if let (Some(0x31), Some(rid)) = (sid, did_or_rid) {
                diag.routines.entry(rid).or_insert_with(|| RoutineDef {
                    id: rid,
                    name,
                    allowed_sessions: sessions,
                    required_security_level: sec_level,
                    description: desc,
                });
            }
        }
    }

    // Also parse concise <DATA-IDENTIFIER> / <DID> elements (used by ODX extensions & write_odx)
    let mut did_elems = Vec::new();
    root.find_all("DATA-IDENTIFIER", &mut did_elems);
    root.find_all("DID", &mut did_elems);
    for el in did_elems {
        let Some(id) = el
            .attr("ID")
            .or_else(|| el.child_text("ID"))
            .and_then(parse_u16_auto)
        else {
            continue;
        };
        let name = el
            .attr("NAME")
            .or_else(|| el.child_text("SHORT-NAME"))
            .unwrap_or("DID")
            .to_string();
        let unit = el
            .attr("UNIT")
            .or_else(|| el.child_text("UNIT"))
            .unwrap_or("")
            .to_string();
        let description = el
            .child_text("DESC")
            .or_else(|| el.child_text("DESCRIPTION"))
            .unwrap_or("")
            .to_string();
        let read_sessions = el
            .attr("READ-SESSIONS")
            .or_else(|| el.child_text("READ-SESSIONS"))
            .map(parse_sessions_csv)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![UdsSession::Default, UdsSession::Extended]);
        let write_sessions = el
            .attr("WRITE-SESSIONS")
            .or_else(|| el.child_text("WRITE-SESSIONS"))
            .map(parse_sessions_csv)
            .unwrap_or_default();
        let write_security_level = el
            .attr("WRITE-SECURITY-LEVEL")
            .or_else(|| el.child_text("WRITE-SECURITY-LEVEL"))
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0);

        let data_type = if let Some(dop_ref) = el.child("DOP-REF").and_then(|d| d.attr("ID-REF"))
            && let Some(info) = dops.get(dop_ref)
        {
            info.data_type.clone()
        } else {
            parse_odx_did_type(el)
        };

        diag.dids.insert(
            id,
            DidDef {
                id,
                name,
                data_type,
                unit,
                read_sessions,
                write_sessions,
                write_security_level,
                description,
            },
        );
    }

    // Parse <DTC> elements
    let mut dtc_elems = Vec::new();
    root.find_all("DTC", &mut dtc_elems);
    for el in dtc_elems {
        let Some(code) = el
            .child_text("TROUBLE-CODE")
            .or_else(|| el.attr("CODE"))
            .and_then(parse_u32_auto)
        else {
            continue;
        };
        let display_code = el
            .child_text("DISPLAY-TROUBLE-CODE")
            .or_else(|| el.attr("DISPLAY"))
            .map(str::to_string)
            .unwrap_or_else(|| DtcDef::format_j2012(code));
        let description = el
            .child_text("TEXT")
            .or_else(|| el.child_text("DESC"))
            .or_else(|| el.child_text("SHORT-NAME"))
            .unwrap_or("")
            .to_string();
        let severity = el
            .child_text("LEVEL")
            .or_else(|| el.attr("SEVERITY"))
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(1);
        diag.dtcs.insert(
            code,
            DtcDef {
                code,
                display_code,
                description,
                severity,
            },
        );
    }

    // Parse <ROUTINE> elements
    let mut routine_elems = Vec::new();
    root.find_all("ROUTINE", &mut routine_elems);
    for el in routine_elems {
        let Some(id) = el
            .attr("ID")
            .or_else(|| el.child_text("ID"))
            .and_then(parse_u16_auto)
        else {
            continue;
        };
        let name = el
            .attr("NAME")
            .or_else(|| el.child_text("SHORT-NAME"))
            .unwrap_or("Routine")
            .to_string();
        let allowed_sessions = el
            .attr("SESSIONS")
            .or_else(|| el.child_text("SESSIONS"))
            .map(parse_sessions_csv)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![UdsSession::Extended]);
        let required_security_level = el
            .attr("SECURITY-LEVEL")
            .or_else(|| el.child_text("SECURITY-LEVEL"))
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0);
        let description = el
            .child_text("DESC")
            .or_else(|| el.child_text("DESCRIPTION"))
            .unwrap_or("")
            .to_string();
        diag.routines.insert(
            id,
            RoutineDef {
                id,
                name,
                allowed_sessions,
                required_security_level,
                description,
            },
        );
    }

    Ok(diag)
}

fn parse_odx_did_type(el: &OdxElem) -> DidDataType {
    let kind = el
        .attr("TYPE")
        .or_else(|| el.child_text("TYPE"))
        .unwrap_or("bytes")
        .to_ascii_lowercase();
    match kind.as_str() {
        "uint8" => DidDataType::Uint8,
        "uint16" => DidDataType::Uint16,
        "uint32" => DidDataType::Uint32,
        "int16" => DidDataType::Int16,
        "float32" => DidDataType::Float32,
        "ascii" => DidDataType::Ascii,
        "scaled" => DidDataType::Scaled {
            byte_len: el
                .attr("BYTE-LEN")
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(2),
            signed: el
                .attr("SIGNED")
                .is_some_and(|s| s.eq_ignore_ascii_case("true") || s == "1"),
            factor: el
                .attr("FACTOR")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(1.0),
            offset: el
                .attr("OFFSET")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0),
        },
        _ => DidDataType::Bytes,
    }
}

fn write_text_elem(w: &mut Writer<Vec<u8>>, tag: &str, text: &str) {
    let _ = w.write_event(Event::Start(BytesStart::new(tag)));
    let _ = w.write_event(Event::Text(BytesText::new(text)));
    let _ = w.write_event(Event::End(BytesEnd::new(tag)));
}

/// Emits an ASAM ODX 2.2 XML document from a `DiagnosticDatabase`.
pub fn write_odx(diag: &DiagnosticDatabase) -> String {
    let mut w = Writer::new_with_indent(Vec::new(), b' ', 2);
    let _ = w.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)));

    let mut root = BytesStart::new("ODX");
    root.push_attribute(("MODEL-VERSION", "2.2.0"));
    let _ = w.write_event(Event::Start(root));

    let _ = w.write_event(Event::Start(BytesStart::new("DIAG-LAYER-CONTAINER")));
    write_text_elem(
        &mut w,
        "SHORT-NAME",
        &format!("{}_Container", diag.ecu_name),
    );

    let _ = w.write_event(Event::Start(BytesStart::new("ECU-VARIANTS")));
    let _ = w.write_event(Event::Start(BytesStart::new("ECU-VARIANT")));
    write_text_elem(&mut w, "SHORT-NAME", &diag.ecu_name);

    // Addressing COMPARAM-REFS
    let _ = w.write_event(Event::Start(BytesStart::new("COMPARAM-REFS")));
    for (id_ref, val) in [
        ("CP_CanPhysReqId", format!("0x{:X}", diag.tx_id)),
        ("CP_CanRespUSDTId", format!("0x{:X}", diag.rx_id)),
        (
            "CP_CanExtendedId",
            if diag.extended_id { "1" } else { "0" }.to_string(),
        ),
    ] {
        let mut cp = BytesStart::new("COMPARAM-REF");
        cp.push_attribute(("ID-REF", id_ref));
        let _ = w.write_event(Event::Start(cp));
        write_text_elem(&mut w, "SIMPLE-VALUE", &val);
        let _ = w.write_event(Event::End(BytesEnd::new("COMPARAM-REF")));
    }
    let _ = w.write_event(Event::End(BytesEnd::new("COMPARAM-REFS")));

    // DIAG-DATA-DICTIONARY-SPEC (DTCS + DATA-IDENTIFIERS + ROUTINES)
    let _ = w.write_event(Event::Start(BytesStart::new("DIAG-DATA-DICTIONARY-SPEC")));

    if !diag.dtcs.is_empty() {
        let _ = w.write_event(Event::Start(BytesStart::new("DTC-DOPS")));
        let _ = w.write_event(Event::Start(BytesStart::new("DTC-DOP")));
        write_text_elem(&mut w, "SHORT-NAME", "DtcTable");
        let _ = w.write_event(Event::Start(BytesStart::new("DTCS")));
        for dtc in diag.dtcs.values() {
            let _ = w.write_event(Event::Start(BytesStart::new("DTC")));
            write_text_elem(&mut w, "SHORT-NAME", &format!("DTC_{:06X}", dtc.code));
            write_text_elem(&mut w, "TROUBLE-CODE", &format!("0x{:06X}", dtc.code));
            write_text_elem(&mut w, "DISPLAY-TROUBLE-CODE", &dtc.display_code);
            write_text_elem(&mut w, "TEXT", &dtc.description);
            write_text_elem(&mut w, "LEVEL", &dtc.severity.to_string());
            let _ = w.write_event(Event::End(BytesEnd::new("DTC")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("DTCS")));
        let _ = w.write_event(Event::End(BytesEnd::new("DTC-DOP")));
        let _ = w.write_event(Event::End(BytesEnd::new("DTC-DOPS")));
    }

    if !diag.dids.is_empty() {
        let _ = w.write_event(Event::Start(BytesStart::new("DATA-IDENTIFIERS")));
        for did in diag.dids.values() {
            let mut el = BytesStart::new("DATA-IDENTIFIER");
            let id_s = format!("0x{:04X}", did.id);
            el.push_attribute(("ID", id_s.as_str()));
            el.push_attribute(("NAME", did.name.as_str()));
            if !did.unit.is_empty() {
                el.push_attribute(("UNIT", did.unit.as_str()));
            }
            let r_sess = did
                .read_sessions
                .iter()
                .map(|s| session_name(*s))
                .collect::<Vec<_>>()
                .join(",");
            if !r_sess.is_empty() {
                el.push_attribute(("READ-SESSIONS", r_sess.as_str()));
            }
            let w_sess = did
                .write_sessions
                .iter()
                .map(|s| session_name(*s))
                .collect::<Vec<_>>()
                .join(",");
            if !w_sess.is_empty() {
                el.push_attribute(("WRITE-SESSIONS", w_sess.as_str()));
            }
            let w_sec = did.write_security_level.to_string();
            if did.write_security_level > 0 {
                el.push_attribute(("WRITE-SECURITY-LEVEL", w_sec.as_str()));
            }
            let (bl_s, f_s, o_s);
            match &did.data_type {
                DidDataType::Uint8 => el.push_attribute(("TYPE", "uint8")),
                DidDataType::Uint16 => el.push_attribute(("TYPE", "uint16")),
                DidDataType::Uint32 => el.push_attribute(("TYPE", "uint32")),
                DidDataType::Int16 => el.push_attribute(("TYPE", "int16")),
                DidDataType::Float32 => el.push_attribute(("TYPE", "float32")),
                DidDataType::Ascii => el.push_attribute(("TYPE", "ascii")),
                DidDataType::Bytes => el.push_attribute(("TYPE", "bytes")),
                DidDataType::Scaled {
                    byte_len,
                    signed,
                    factor,
                    offset,
                } => {
                    el.push_attribute(("TYPE", "scaled"));
                    bl_s = byte_len.to_string();
                    f_s = format_num(*factor);
                    o_s = format_num(*offset);
                    el.push_attribute(("BYTE-LEN", bl_s.as_str()));
                    el.push_attribute(("SIGNED", if *signed { "true" } else { "false" }));
                    el.push_attribute(("FACTOR", f_s.as_str()));
                    el.push_attribute(("OFFSET", o_s.as_str()));
                }
            }
            let _ = w.write_event(Event::Start(el));
            if !did.description.is_empty() {
                write_text_elem(&mut w, "DESC", &did.description);
            }
            let _ = w.write_event(Event::End(BytesEnd::new("DATA-IDENTIFIER")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("DATA-IDENTIFIERS")));
    }

    if !diag.routines.is_empty() {
        let _ = w.write_event(Event::Start(BytesStart::new("ROUTINES")));
        for r in diag.routines.values() {
            let mut el = BytesStart::new("ROUTINE");
            let id_s = format!("0x{:04X}", r.id);
            el.push_attribute(("ID", id_s.as_str()));
            el.push_attribute(("NAME", r.name.as_str()));
            let sess = r
                .allowed_sessions
                .iter()
                .map(|s| session_name(*s))
                .collect::<Vec<_>>()
                .join(",");
            if !sess.is_empty() {
                el.push_attribute(("SESSIONS", sess.as_str()));
            }
            let sec_s = r.required_security_level.to_string();
            if r.required_security_level > 0 {
                el.push_attribute(("SECURITY-LEVEL", sec_s.as_str()));
            }
            let _ = w.write_event(Event::Start(el));
            if !r.description.is_empty() {
                write_text_elem(&mut w, "DESC", &r.description);
            }
            let _ = w.write_event(Event::End(BytesEnd::new("ROUTINE")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("ROUTINES")));
    }

    let _ = w.write_event(Event::End(BytesEnd::new("DIAG-DATA-DICTIONARY-SPEC")));
    let _ = w.write_event(Event::End(BytesEnd::new("ECU-VARIANT")));
    let _ = w.write_event(Event::End(BytesEnd::new("ECU-VARIANTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("DIAG-LAYER-CONTAINER")));
    let _ = w.write_event(Event::End(BytesEnd::new("ODX")));

    let mut s = String::from_utf8(w.into_inner()).unwrap_or_default();
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// Parses a CDD-JSON diagnostic specification into a `DiagnosticDatabase`.
/// Accepts both native `fb_core::DiagnosticDatabase` JSON and flexible CDD JSON (with hex IDs,
/// array-formatted DIDs/DTCs/Routines, and string session/data-type shorthands).
pub fn parse_cdd_json(input: &str) -> FbResult<DiagnosticDatabase> {
    if let Ok(direct) = serde_json::from_str::<DiagnosticDatabase>(input) {
        return Ok(direct);
    }
    let val: Value = serde_json::from_str(input).map_err(|e| FbError::Parse {
        format: "cdd-json".to_string(),
        line: 0,
        message: format!("invalid JSON: {e}"),
    })?;
    let obj = val.as_object().ok_or_else(|| FbError::Parse {
        format: "cdd-json".to_string(),
        line: 1,
        message: "expected JSON object at root".to_string(),
    })?;

    let mut diag = DiagnosticDatabase {
        ecu_name: obj
            .get("ecu_name")
            .or_else(|| obj.get("ecu"))
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("ECU")
            .to_string(),
        tx_id: obj
            .get("tx_id")
            .or_else(|| obj.get("request_id"))
            .and_then(json_as_u32)
            .unwrap_or(0x7E0),
        rx_id: obj
            .get("rx_id")
            .or_else(|| obj.get("response_id"))
            .and_then(json_as_u32)
            .unwrap_or(0x7E8),
        extended_id: obj
            .get("extended_id")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        dids: BTreeMap::new(),
        dtcs: BTreeMap::new(),
        routines: BTreeMap::new(),
    };
    if diag.tx_id > 0x7FF || diag.rx_id > 0x7FF {
        diag.extended_id = true;
    }

    // DIDs (array or object map)
    if let Some(dids_val) = obj.get("dids") {
        let items: Vec<&Value> = match dids_val {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(map) => map.values().collect(),
            _ => Vec::new(),
        };
        for item in items {
            if let Some(id) = item
                .get("id")
                .and_then(json_as_u32)
                .and_then(|v| u16::try_from(v).ok())
            {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("DID")
                    .to_string();
                let data_type =
                    parse_json_did_type(item.get("data_type").or_else(|| item.get("type")));
                let unit = item
                    .get("unit")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let read_sessions = parse_json_sessions(item.get("read_sessions"));
                let write_sessions = parse_json_sessions(item.get("write_sessions"));
                let write_security_level = item
                    .get("write_security_level")
                    .and_then(json_as_u32)
                    .unwrap_or(0) as u8;
                let description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                diag.dids.insert(
                    id,
                    DidDef {
                        id,
                        name,
                        data_type,
                        unit,
                        read_sessions,
                        write_sessions,
                        write_security_level,
                        description,
                    },
                );
            }
        }
    }

    // DTCs
    if let Some(dtcs_val) = obj.get("dtcs") {
        let items: Vec<&Value> = match dtcs_val {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(map) => map.values().collect(),
            _ => Vec::new(),
        };
        for item in items {
            if let Some(code) = item.get("code").and_then(json_as_u32) {
                let display_code = item
                    .get("display_code")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| DtcDef::format_j2012(code));
                let description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let severity = item.get("severity").and_then(json_as_u32).unwrap_or(1) as u8;
                diag.dtcs.insert(
                    code,
                    DtcDef {
                        code,
                        display_code,
                        description,
                        severity,
                    },
                );
            }
        }
    }

    // Routines
    if let Some(r_val) = obj.get("routines") {
        let items: Vec<&Value> = match r_val {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(map) => map.values().collect(),
            _ => Vec::new(),
        };
        for item in items {
            if let Some(id) = item
                .get("id")
                .and_then(json_as_u32)
                .and_then(|v| u16::try_from(v).ok())
            {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Routine")
                    .to_string();
                let allowed_sessions = parse_json_sessions(
                    item.get("allowed_sessions")
                        .or_else(|| item.get("sessions")),
                );
                let required_security_level = item
                    .get("required_security_level")
                    .or_else(|| item.get("security_level"))
                    .and_then(json_as_u32)
                    .unwrap_or(0) as u8;
                let description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                diag.routines.insert(
                    id,
                    RoutineDef {
                        id,
                        name,
                        allowed_sessions,
                        required_security_level,
                        description,
                    },
                );
            }
        }
    }

    Ok(diag)
}

/// Serializes a `DiagnosticDatabase` to pretty CDD-JSON.
pub fn write_cdd_json(diag: &DiagnosticDatabase) -> FbResult<String> {
    serde_json::to_string_pretty(diag).map_err(|e| FbError::Serde(e.to_string()))
}

fn json_as_u32(v: &Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        u32::try_from(n).ok()
    } else if let Some(s) = v.as_str() {
        parse_u32_auto(s)
    } else {
        None
    }
}

fn parse_json_sessions(v: Option<&Value>) -> Vec<UdsSession> {
    let mut out = Vec::new();
    let Some(Value::Array(arr)) = v else {
        return out;
    };
    for item in arr {
        let sess = if let Some(s) = item.as_str() {
            parse_session_str(s)
        } else if let Some(n) = item.as_u64() {
            UdsSession::from_u8(n as u8)
        } else {
            None
        };
        if let Some(s) = sess
            && !out.contains(&s)
        {
            out.push(s);
        }
    }
    out
}

fn parse_json_did_type(v: Option<&Value>) -> DidDataType {
    let Some(val) = v else {
        return DidDataType::Bytes;
    };
    if let Ok(dt) = serde_json::from_value::<DidDataType>(val.clone()) {
        return dt;
    }
    if let Some(s) = val.as_str() {
        return match s.to_ascii_lowercase().as_str() {
            "uint8" | "u8" => DidDataType::Uint8,
            "uint16" | "u16" => DidDataType::Uint16,
            "uint32" | "u32" => DidDataType::Uint32,
            "int16" | "i16" => DidDataType::Int16,
            "float32" | "f32" => DidDataType::Float32,
            "ascii" | "string" => DidDataType::Ascii,
            _ => DidDataType::Bytes,
        };
    }
    if let Some(obj) = val.as_object() {
        let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("scaled");
        if kind == "scaled" {
            return DidDataType::Scaled {
                byte_len: obj.get("byte_len").and_then(Value::as_u64).unwrap_or(2) as u8,
                signed: obj.get("signed").and_then(Value::as_bool).unwrap_or(false),
                factor: obj.get("factor").and_then(Value::as_f64).unwrap_or(1.0),
                offset: obj.get("offset").and_then(Value::as_f64).unwrap_or(0.0),
            };
        }
    }
    DidDataType::Bytes
}
