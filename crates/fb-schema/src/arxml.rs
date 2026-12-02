use crate::dbc::format_num;
use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, EcuNode, FbError, FbResult, MessageDef, MuxRole,
    SignalDef, ValueType,
};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use std::collections::{BTreeMap, BTreeSet};

/// Lightweight XML DOM element built with `quick-xml` for random-access ARXML reference resolution.
#[derive(Debug, Clone)]
struct XmlElem {
    tag: String,
    text: String,
    children: Vec<XmlElem>,
}

impl XmlElem {
    fn child(&self, tag: &str) -> Option<&XmlElem> {
        self.children.iter().find(|c| c.tag == tag)
    }

    fn children_by_tag<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = &'a XmlElem> {
        self.children.iter().filter(move |c| c.tag == tag)
    }

    fn child_text(&self, tag: &str) -> Option<&str> {
        self.child(tag)
            .map(|c| c.text.trim())
            .filter(|s| !s.is_empty())
    }

    fn find_path<'a>(&'a self, path: &[&str]) -> Option<&'a XmlElem> {
        let mut cur = self;
        for &seg in path {
            cur = cur.child(seg)?;
        }
        Some(cur)
    }

    fn find_all<'a>(&'a self, tag: &str, out: &mut Vec<&'a XmlElem>) {
        if self.tag == tag {
            out.push(self);
        }
        for c in &self.children {
            c.find_all(tag, out);
        }
    }

    fn short_name(&self) -> Option<&str> {
        self.child_text("SHORT-NAME")
    }

    fn desc_text(&self) -> Option<String> {
        let desc = self.child("DESC")?;
        if let Some(l2) = desc.child("L-2") {
            let t = l2.text.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
        let t = desc.text.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    }
}

fn parse_xml_dom(input: &str) -> FbResult<XmlElem> {
    let mut reader = Reader::from_str(input);
    reader.config_mut().trim_text(false);

    let mut stack: Vec<XmlElem> = Vec::new();
    let mut root: Option<XmlElem> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                stack.push(XmlElem {
                    tag,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let node = XmlElem {
                    tag,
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
                    format: "arxml".to_string(),
                    line: 0,
                    message: format!("XML parse error: {e}"),
                });
            }
            _ => {}
        }
    }

    root.ok_or_else(|| FbError::Parse {
        format: "arxml".to_string(),
        line: 1,
        message: "empty ARXML document".to_string(),
    })
}

fn index_arxml_paths<'a>(
    elem: &'a XmlElem,
    prefix: &str,
    index: &mut BTreeMap<String, &'a XmlElem>,
) {
    let cur_path = if let Some(sn) = elem.short_name() {
        let p = format!("{prefix}/{sn}");
        index.insert(p.clone(), elem);
        p
    } else {
        prefix.to_string()
    };
    for child in &elem.children {
        index_arxml_paths(child, &cur_path, index);
    }
}

fn resolve_ref<'a>(ref_text: &str, index: &BTreeMap<String, &'a XmlElem>) -> Option<&'a XmlElem> {
    let trimmed = ref_text.trim();
    if let Some(&e) = index.get(trimmed) {
        return Some(e);
    }
    if !trimmed.starts_with('/') {
        let with_slash = format!("/{trimmed}");
        if let Some(&e) = index.get(&with_slash) {
            return Some(e);
        }
    }
    // Fallback: match by suffix `/SHORT-NAME`
    let needle = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    index
        .iter()
        .find(|(k, _)| k.ends_with(&needle))
        .map(|(_, &v)| v)
}

fn parse_number_i64(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>()
            .ok()
            .or_else(|| t.parse::<f64>().ok().map(|f| f.round() as i64))
    }
}

fn parse_number_u32(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_number_f64(s: &str) -> Option<f64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok().map(|v| v as f64)
    } else {
        t.parse::<f64>().ok()
    }
}

/// Parses an AUTOSAR 4.x SystemExtract ARXML document into a `BusDatabase`.
pub fn parse_arxml(input: &str) -> FbResult<BusDatabase> {
    let root = parse_xml_dom(input)?;
    if root.tag != "AUTOSAR" {
        return Err(FbError::Parse {
            format: "arxml".to_string(),
            line: 1,
            message: format!("expected <AUTOSAR> root element, found <{}>", root.tag),
        });
    }

    let mut path_index: BTreeMap<String, &XmlElem> = BTreeMap::new();
    index_arxml_paths(&root, "", &mut path_index);

    let mut db = BusDatabase {
        name: "arxml".to_string(),
        version: "4.3.0".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };

    // Nodes (<ECU-INSTANCE>)
    let mut ecus = Vec::new();
    root.find_all("ECU-INSTANCE", &mut ecus);
    for ecu in ecus {
        if let Some(name) = ecu.short_name() {
            db.nodes.entry(name.to_string()).or_insert_with(|| EcuNode {
                name: name.to_string(),
                comment: ecu.desc_text(),
                ..Default::default()
            });
        }
    }

    // Clusters (<CAN-CLUSTER>)
    let mut clusters = Vec::new();
    root.find_all("CAN-CLUSTER", &mut clusters);
    for cluster in &clusters {
        if let Some(cname) = cluster.short_name()
            && db.name == "arxml"
        {
            db.name = cname.to_string();
        }
        let mut baudrates = Vec::new();
        cluster.find_all("BAUDRATE", &mut baudrates);
        if let Some(b) = baudrates
            .first()
            .and_then(|e| parse_number_u32(e.text.trim()))
            && b > 0
        {
            db.nominal_bitrate = b;
        }
        let mut fd_bauds = Vec::new();
        cluster.find_all("CAN-FD-BAUDRATE", &mut fd_bauds);
        if let Some(b) = fd_bauds
            .first()
            .and_then(|e| parse_number_u32(e.text.trim()))
            && b > 0
        {
            db.data_bitrate = Some(b);
            db.protocol = BusProtocol::CanFd;
        }
    }

    // Collect <CAN-FRAME-TRIGGERING>
    let mut triggerings = Vec::new();
    root.find_all("CAN-FRAME-TRIGGERING", &mut triggerings);

    for trig in triggerings {
        let Some(id_str) = trig.child_text("IDENTIFIER") else {
            continue;
        };
        let Some(id) = parse_number_u32(id_str) else {
            continue;
        };
        let extended = trig
            .child_text("CAN-ADDRESSING-MODE")
            .map(|m| m.eq_ignore_ascii_case("EXTENDED"))
            .unwrap_or(id > 0x7FF);

        let rx_fd = trig
            .child_text("CAN-FRAME-RX-BEHAVIOR")
            .is_some_and(|v| v.eq_ignore_ascii_case("CAN-FD"));
        let tx_fd = trig
            .child_text("CAN-FRAME-TX-BEHAVIOR")
            .is_some_and(|v| v.eq_ignore_ascii_case("CAN-FD"));
        let support_fd = trig
            .child_text("CAN-FD-FRAME-SUPPORT")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");

        let frame_elem = trig
            .child_text("FRAME-REF")
            .and_then(|r| resolve_ref(r, &path_index));

        let name = frame_elem
            .and_then(XmlElem::short_name)
            .or_else(|| trig.short_name())
            .unwrap_or("CanFrame")
            .to_string();

        let dlc = frame_elem
            .and_then(|f| f.child_text("FRAME-LENGTH"))
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(8);

        let is_fd = rx_fd || tx_fd || support_fd || dlc > 8;
        let comment = frame_elem.and_then(XmlElem::desc_text);

        let mut msg = MessageDef {
            id,
            extended,
            is_fd,
            name,
            dlc,
            transmitter: None,
            additional_transmitters: Vec::new(),
            cycle_time_ms: None,
            signals: Vec::new(),
            signal_groups: BTreeMap::new(),
            e2e: None,
            comment,
            attributes: BTreeMap::new(),
        };

        if let Some(frame) = frame_elem {
            let mut pdu_refs = Vec::new();
            frame.find_all("PDU-REF", &mut pdu_refs);
            for pdu_ref in pdu_refs {
                if let Some(pdu) = resolve_ref(pdu_ref.text.trim(), &path_index) {
                    load_arxml_pdu(pdu, &path_index, &mut msg);
                }
            }
        }

        db.messages.push(msg);
    }

    if db.protocol == BusProtocol::Can20 && db.messages.iter().any(|m| m.is_fd) {
        db.protocol = BusProtocol::CanFd;
    }

    db.rebuild_node_links();
    Ok(db)
}

fn load_arxml_pdu(pdu: &XmlElem, index: &BTreeMap<String, &XmlElem>, msg: &mut MessageDef) {
    // Timing (cycle time in seconds -> ms)
    if msg.cycle_time_ms.is_none()
        && let Some(val_elem) = pdu.find_path(&[
            "I-PDU-TIMING-SPECIFICATIONS",
            "I-PDU-TIMING",
            "TRANSMISSION-MODE-DECLARATION",
            "TRANSMISSION-MODE-TRUE-TIMING",
            "CYCLIC-TIMING",
            "TIME-PERIOD",
            "VALUE",
        ])
        && let Some(secs) = parse_number_f64(val_elem.text.trim())
        && secs > 0.0
    {
        msg.cycle_time_ms = Some((secs * 1000.0).round() as u32);
    }

    if pdu.tag == "MULTIPLEXED-I-PDU" {
        let sel_pos = pdu
            .child_text("SELECTOR-FIELD-START-POSITION")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let sel_len = pdu
            .child_text("SELECTOR-FIELD-LENGTH")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8);
        let sel_bo = match pdu.child_text("SELECTOR-FIELD-BYTE-ORDER") {
            Some("MOST-SIGNIFICANT-BYTE-FIRST") => ByteOrder::BigEndian,
            _ => ByteOrder::LittleEndian,
        };

        let mut mux_name = format!("{}_selector1", msg.name);
        let mut alt_signals: Vec<SignalDef> = Vec::new();
        let mut alt_groups = Vec::new();
        pdu.find_all("DYNAMIC-PART-ALTERNATIVE", &mut alt_groups);

        for alt in alt_groups {
            let code = alt
                .child_text("SELECTOR-FIELD-CODE")
                .and_then(parse_number_i64)
                .unwrap_or(0) as u64;
            if let Some(child_pdu) = alt
                .child_text("I-PDU-REF")
                .and_then(|r| resolve_ref(r, index))
            {
                let mut tmp = MessageDef::new(msg.id, msg.name.clone(), msg.dlc);
                load_arxml_pdu(child_pdu, index, &mut tmp);
                if msg.cycle_time_ms.is_none() {
                    msg.cycle_time_ms = tmp.cycle_time_ms;
                }
                for mut sig in tmp.signals {
                    if sig.start_bit == sel_pos && sig.bit_length == sel_len {
                        mux_name = sig.name.clone();
                        continue;
                    }
                    sig.mux = MuxRole::Multiplexed {
                        mux_values: vec![(code, code)],
                        parent_mux: Some(mux_name.clone()),
                    };
                    alt_signals.push(sig);
                }
            }
        }

        // Fix up parent_mux name if discovered on a later alternative
        for sig in &mut alt_signals {
            if let MuxRole::Multiplexed { parent_mux, .. } = &mut sig.mux {
                *parent_mux = Some(mux_name.clone());
            }
        }

        let mut mux_sig = SignalDef::new(mux_name, sel_pos, sel_len);
        mux_sig.byte_order = sel_bo;
        mux_sig.mux = MuxRole::Multiplexor;
        msg.signals.push(mux_sig);
        msg.signals.extend(alt_signals);

        // Static parts
        let mut static_parts = Vec::new();
        pdu.find_all("STATIC-PART", &mut static_parts);
        for sp in static_parts {
            if let Some(spdu) = sp
                .child_text("I-PDU-REF")
                .and_then(|r| resolve_ref(r, index))
            {
                let mut tmp = MessageDef::new(msg.id, msg.name.clone(), msg.dlc);
                load_arxml_pdu(spdu, index, &mut tmp);
                msg.signals.extend(tmp.signals);
            }
        }
        return;
    }

    // Standard <I-SIGNAL-I-PDU> mappings
    let mut mappings = Vec::new();
    pdu.find_all("I-SIGNAL-TO-I-PDU-MAPPING", &mut mappings);
    for mapping in mappings {
        if let Some(sig) = load_arxml_signal(mapping, index) {
            msg.signals.push(sig);
        }
    }
}

fn load_arxml_signal(mapping: &XmlElem, index: &BTreeMap<String, &XmlElem>) -> Option<SignalDef> {
    let i_sig_ref = mapping.child_text("I-SIGNAL-REF")?;
    let i_sig = resolve_ref(i_sig_ref, index)?;

    let name = i_sig
        .short_name()
        .or_else(|| mapping.short_name())
        .unwrap_or("Signal")
        .to_string();
    let start_bit = mapping
        .child_text("START-POSITION")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let byte_order = match mapping.child_text("PACKING-BYTE-ORDER") {
        Some("MOST-SIGNIFICANT-BYTE-FIRST") => ByteOrder::BigEndian,
        _ => ByteOrder::LittleEndian,
    };

    let sys_sig = i_sig
        .child_text("SYSTEM-SIGNAL-REF")
        .and_then(|r| resolve_ref(r, index));

    let bit_length = i_sig
        .child_text("LENGTH")
        .or_else(|| sys_sig.and_then(|ss| ss.child_text("LENGTH")))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(8);

    // Base type encoding (unsigned / signed / IEEE754 float)
    let mut value_type = ValueType::Unsigned;
    let base_type_ref = i_sig
        .find_path(&[
            "NETWORK-REPRESENTATION-PROPS",
            "SW-DATA-DEF-PROPS-VARIANTS",
            "SW-DATA-DEF-PROPS-CONDITIONAL",
            "BASE-TYPE-REF",
        ])
        .map(|e| e.text.trim());
    if let Some(bt_ref) = base_type_ref
        && let Some(bt) = resolve_ref(bt_ref, index)
        && let Some(enc) = bt.child_text("BASE-TYPE-ENCODING")
    {
        match enc {
            "2C" | "1C" | "SM" => value_type = ValueType::Signed,
            "IEEE754" => {
                value_type = if bit_length == 64 {
                    ValueType::Float64
                } else {
                    ValueType::Float32
                };
            }
            _ => {}
        }
    }

    let mut factor = 1.0;
    let mut offset = 0.0;
    let mut min = None;
    let mut max = None;
    let mut unit = String::new();
    let mut value_table = BTreeMap::new();
    let mut comment = i_sig.desc_text();

    // Initial value
    let initial_raw = i_sig
        .find_path(&["INIT-VALUE", "NUMERICAL-VALUE-SPECIFICATION", "VALUE"])
        .and_then(|e| parse_number_i64(e.text.trim()))
        .unwrap_or(0);

    if let Some(ss) = sys_sig {
        if comment.is_none() {
            comment = ss.desc_text();
        }
        let cond = ss.find_path(&[
            "PHYSICAL-PROPS",
            "SW-DATA-DEF-PROPS-VARIANTS",
            "SW-DATA-DEF-PROPS-CONDITIONAL",
        ]);
        let cm = cond
            .and_then(|c| c.child_text("COMPU-METHOD-REF"))
            .and_then(|r| resolve_ref(r, index));

        // Unit from physical props or compu method
        let unit_elem = cond
            .and_then(|c| c.child_text("UNIT-REF"))
            .and_then(|r| resolve_ref(r, index))
            .or_else(|| {
                cm.and_then(|m| m.child_text("UNIT-REF"))
                    .and_then(|r| resolve_ref(r, index))
            });
        if let Some(u) = unit_elem
            && let Some(dn) = u.child_text("DISPLAY-NAME").or_else(|| u.short_name())
            && dn != "NoUnit"
        {
            unit = dn.to_string();
        }

        // CompuMethod
        if let Some(compu) = cm {
            let cat = compu.child_text("CATEGORY").unwrap_or("");
            let mut scales = Vec::new();
            if let Some(i2p) = compu.child("COMPU-INTERNAL-TO-PHYS") {
                i2p.find_all("COMPU-SCALE", &mut scales);
            }
            for sc in scales {
                let vt = sc
                    .find_path(&["COMPU-CONST", "VT"])
                    .map(|e| e.text.trim())
                    .filter(|s| !s.is_empty());
                if let Some(label) = vt {
                    if let Some(lo) = sc.child_text("LOWER-LIMIT").and_then(parse_number_i64) {
                        value_table.insert(lo, label.to_string());
                    }
                } else if matches!(cat, "LINEAR" | "SCALE_LINEAR_AND_TEXTTABLE" | "") {
                    if let Some(coeffs) = sc.child("COMPU-RATIONAL-COEFFS") {
                        let nums: Vec<f64> = coeffs
                            .child("COMPU-NUMERATOR")
                            .map(|n| {
                                n.children_by_tag("V")
                                    .filter_map(|v| parse_number_f64(v.text.trim()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let den = coeffs
                            .child("COMPU-DENOMINATOR")
                            .and_then(|d| d.child_text("V"))
                            .and_then(parse_number_f64)
                            .unwrap_or(1.0);
                        if nums.len() >= 2 && den != 0.0 {
                            offset = nums[0] / den;
                            factor = nums[1] / den;
                        }
                    }
                    if let Some(lo) = sc.child_text("LOWER-LIMIT").and_then(parse_number_f64) {
                        min = Some(lo * factor + offset);
                    }
                    if let Some(hi) = sc.child_text("UPPER-LIMIT").and_then(parse_number_f64) {
                        max = Some(hi * factor + offset);
                    }
                }
            }
        }
    }

    let mut sig = SignalDef::new(name, start_bit, bit_length);
    sig.byte_order = byte_order;
    sig.value_type = value_type;
    sig.factor = factor;
    sig.offset = offset;
    sig.min = min;
    sig.max = max;
    sig.unit = unit;
    sig.initial_raw = initial_raw;
    sig.value_table = value_table;
    sig.comment = comment;
    Some(sig)
}

fn sanitize_short_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "Unnamed".to_string()
    } else {
        out
    }
}

fn write_text_elem(w: &mut Writer<Vec<u8>>, tag: &str, text: &str) {
    let _ = w.write_event(Event::Start(BytesStart::new(tag)));
    let _ = w.write_event(Event::Text(BytesText::new(text)));
    let _ = w.write_event(Event::End(BytesEnd::new(tag)));
}

fn write_ref_elem(w: &mut Writer<Vec<u8>>, tag: &str, dest: &str, path: &str) {
    let mut el = BytesStart::new(tag);
    el.push_attribute(("DEST", dest));
    let _ = w.write_event(Event::Start(el));
    let _ = w.write_event(Event::Text(BytesText::new(path)));
    let _ = w.write_event(Event::End(BytesEnd::new(tag)));
}

fn write_desc(w: &mut Writer<Vec<u8>>, text: &str) {
    let _ = w.write_event(Event::Start(BytesStart::new("DESC")));
    let mut l2 = BytesStart::new("L-2");
    l2.push_attribute(("L", "FOR-ALL"));
    let _ = w.write_event(Event::Start(l2));
    let _ = w.write_event(Event::Text(BytesText::new(text)));
    let _ = w.write_event(Event::End(BytesEnd::new("L-2")));
    let _ = w.write_event(Event::End(BytesEnd::new("DESC")));
}

/// Emits a clean AUTOSAR 4.3.0 SystemExtract ARXML document that loads cleanly in both
/// `fb-schema::parse_arxml` and `cantools.database.load_string(..., database_format="arxml")`.
pub fn write_arxml(db: &BusDatabase) -> String {
    let mut w = Writer::new_with_indent(Vec::new(), b' ', 2);
    let _ = w.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)));

    let mut root = BytesStart::new("AUTOSAR");
    root.push_attribute(("xmlns", "http://autosar.org/schema/r4.0"));
    root.push_attribute(("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance"));
    root.push_attribute((
        "xsi:schemaLocation",
        "http://autosar.org/schema/r4.0 AUTOSAR_4-3-0.xsd",
    ));
    let _ = w.write_event(Event::Start(root));
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGES")));

    let cluster_name = sanitize_short_name(if db.name.is_empty() {
        "CanCluster"
    } else {
        db.name.as_str()
    });

    // Collect distinct units
    let mut units: BTreeMap<String, String> = BTreeMap::new(); // unit display -> short_name
    for msg in &db.messages {
        for sig in &msg.signals {
            if !sig.unit.is_empty() && !units.contains_key(&sig.unit) {
                let idx = units.len() + 1;
                units.insert(sig.unit.clone(), format!("Unit_{idx}"));
            }
        }
    }

    // 1. /Clusters package
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "Clusters");
    let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
    let _ = w.write_event(Event::Start(BytesStart::new("CAN-CLUSTER")));
    write_text_elem(&mut w, "SHORT-NAME", &cluster_name);
    let _ = w.write_event(Event::Start(BytesStart::new("CAN-CLUSTER-VARIANTS")));
    let _ = w.write_event(Event::Start(BytesStart::new("CAN-CLUSTER-CONDITIONAL")));
    write_text_elem(&mut w, "BAUDRATE", &db.nominal_bitrate.to_string());
    if let Some(fd_baud) = db.data_bitrate {
        write_text_elem(&mut w, "CAN-FD-BAUDRATE", &fd_baud.to_string());
    }
    let _ = w.write_event(Event::Start(BytesStart::new("PHYSICAL-CHANNELS")));
    let _ = w.write_event(Event::Start(BytesStart::new("CAN-PHYSICAL-CHANNEL")));
    write_text_elem(&mut w, "SHORT-NAME", "CanChannel0");
    let _ = w.write_event(Event::Start(BytesStart::new("FRAME-TRIGGERINGS")));

    for msg in &db.messages {
        let mname = sanitize_short_name(&msg.name);
        let _ = w.write_event(Event::Start(BytesStart::new("CAN-FRAME-TRIGGERING")));
        write_text_elem(&mut w, "SHORT-NAME", &format!("FT_{mname}"));
        write_ref_elem(
            &mut w,
            "FRAME-REF",
            "CAN-FRAME",
            &format!("/Frames/{mname}"),
        );
        write_text_elem(
            &mut w,
            "CAN-ADDRESSING-MODE",
            if msg.extended { "EXTENDED" } else { "STANDARD" },
        );
        let behavior = if msg.is_fd { "CAN-FD" } else { "CAN-20" };
        write_text_elem(&mut w, "CAN-FRAME-RX-BEHAVIOR", behavior);
        write_text_elem(&mut w, "CAN-FRAME-TX-BEHAVIOR", behavior);
        write_text_elem(
            &mut w,
            "CAN-FD-FRAME-SUPPORT",
            if msg.is_fd { "true" } else { "false" },
        );
        write_text_elem(&mut w, "IDENTIFIER", &msg.id.to_string());
        let _ = w.write_event(Event::End(BytesEnd::new("CAN-FRAME-TRIGGERING")));
    }

    let _ = w.write_event(Event::End(BytesEnd::new("FRAME-TRIGGERINGS")));
    let _ = w.write_event(Event::End(BytesEnd::new("CAN-PHYSICAL-CHANNEL")));
    let _ = w.write_event(Event::End(BytesEnd::new("PHYSICAL-CHANNELS")));
    let _ = w.write_event(Event::End(BytesEnd::new("CAN-CLUSTER-CONDITIONAL")));
    let _ = w.write_event(Event::End(BytesEnd::new("CAN-CLUSTER-VARIANTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("CAN-CLUSTER")));
    let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    // 2. /Ecus package
    let mut all_nodes: BTreeSet<String> = db.nodes.keys().cloned().collect();
    for msg in &db.messages {
        if let Some(tx) = &msg.transmitter
            && tx != "Vector__XXX"
        {
            all_nodes.insert(tx.clone());
        }
        for sig in &msg.signals {
            for rx in &sig.receivers {
                if rx != "Vector__XXX" {
                    all_nodes.insert(rx.clone());
                }
            }
        }
    }
    if !all_nodes.is_empty() {
        let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
        write_text_elem(&mut w, "SHORT-NAME", "Ecus");
        let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
        for name in &all_nodes {
            let _ = w.write_event(Event::Start(BytesStart::new("ECU-INSTANCE")));
            write_text_elem(&mut w, "SHORT-NAME", &sanitize_short_name(name));
            if let Some(node) = db.nodes.get(name)
                && let Some(c) = &node.comment
            {
                write_desc(&mut w, c);
            }
            let _ = w.write_event(Event::End(BytesEnd::new("ECU-INSTANCE")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
        let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));
    }

    // 3. /BaseTypes package
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "BaseTypes");
    let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
    for (bt_name, enc) in [
        ("UnsignedBaseType", "NONE"),
        ("SignedBaseType", "2C"),
        ("FloatBaseType", "IEEE754"),
    ] {
        let _ = w.write_event(Event::Start(BytesStart::new("SW-BASE-TYPE")));
        write_text_elem(&mut w, "SHORT-NAME", bt_name);
        write_text_elem(&mut w, "BASE-TYPE-ENCODING", enc);
        let _ = w.write_event(Event::End(BytesEnd::new("SW-BASE-TYPE")));
    }
    let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    // 4. /Units package
    if !units.is_empty() {
        let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
        write_text_elem(&mut w, "SHORT-NAME", "Units");
        let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
        for (disp, uname) in &units {
            let _ = w.write_event(Event::Start(BytesStart::new("UNIT")));
            write_text_elem(&mut w, "SHORT-NAME", uname);
            write_text_elem(&mut w, "DISPLAY-NAME", disp);
            let _ = w.write_event(Event::End(BytesEnd::new("UNIT")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
        let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));
    }

    // 5. /Frames package
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "Frames");
    let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
    for msg in &db.messages {
        let mname = sanitize_short_name(&msg.name);
        let is_mux = msg.multiplexor().is_some();
        let pdu_dest = if is_mux {
            "MULTIPLEXED-I-PDU"
        } else {
            "I-SIGNAL-I-PDU"
        };
        let _ = w.write_event(Event::Start(BytesStart::new("CAN-FRAME")));
        write_text_elem(&mut w, "SHORT-NAME", &mname);
        if let Some(c) = &msg.comment {
            write_desc(&mut w, c);
        }
        write_text_elem(&mut w, "FRAME-LENGTH", &msg.dlc.to_string());
        let _ = w.write_event(Event::Start(BytesStart::new("PDU-TO-FRAME-MAPPINGS")));
        let _ = w.write_event(Event::Start(BytesStart::new("PDU-TO-FRAME-MAPPING")));
        write_text_elem(&mut w, "SHORT-NAME", &format!("Map_{mname}"));
        write_text_elem(&mut w, "PACKING-BYTE-ORDER", "MOST-SIGNIFICANT-BYTE-LAST");
        write_ref_elem(&mut w, "PDU-REF", pdu_dest, &format!("/Pdus/Pdu_{mname}"));
        write_text_elem(&mut w, "START-POSITION", "0");
        let _ = w.write_event(Event::End(BytesEnd::new("PDU-TO-FRAME-MAPPING")));
        let _ = w.write_event(Event::End(BytesEnd::new("PDU-TO-FRAME-MAPPINGS")));
        let _ = w.write_event(Event::End(BytesEnd::new("CAN-FRAME")));
    }
    let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    // 6. /Pdus package
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "Pdus");
    let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
    for msg in &db.messages {
        let mname = sanitize_short_name(&msg.name);
        if let Some(mux_sig) = msg.multiplexor() {
            write_arxml_mux_pdu(&mut w, msg, &mname, mux_sig);
        } else {
            write_arxml_plain_pdu(
                &mut w,
                &format!("Pdu_{mname}"),
                msg.dlc,
                msg.cycle_time_ms,
                &mname,
                &msg.signals,
            );
        }
    }
    let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    // 7. /CompuMethods package
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "CompuMethods");
    let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
    for msg in &db.messages {
        let mname = sanitize_short_name(&msg.name);
        for sig in &msg.signals {
            let sname = sanitize_short_name(&sig.name);
            let cm_name = format!("CM_{mname}_{sname}");
            write_arxml_compu_method(&mut w, &cm_name, sig, &units);
        }
    }
    let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    // 8. /SystemSignals package (sub-packaged per message so SHORT-NAME == exact signal name)
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "SystemSignals");
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGES")));
    for msg in &db.messages {
        let mname = sanitize_short_name(&msg.name);
        let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
        write_text_elem(&mut w, "SHORT-NAME", &mname);
        let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
        for sig in &msg.signals {
            let sname = sanitize_short_name(&sig.name);
            let _ = w.write_event(Event::Start(BytesStart::new("SYSTEM-SIGNAL")));
            write_text_elem(&mut w, "SHORT-NAME", &sig.name);
            if let Some(c) = &sig.comment {
                write_desc(&mut w, c);
            }
            let _ = w.write_event(Event::Start(BytesStart::new("PHYSICAL-PROPS")));
            let _ = w.write_event(Event::Start(BytesStart::new("SW-DATA-DEF-PROPS-VARIANTS")));
            let _ = w.write_event(Event::Start(BytesStart::new(
                "SW-DATA-DEF-PROPS-CONDITIONAL",
            )));
            write_ref_elem(
                &mut w,
                "COMPU-METHOD-REF",
                "COMPU-METHOD",
                &format!("/CompuMethods/CM_{mname}_{sname}"),
            );
            if let Some(uname) = units.get(&sig.unit) {
                write_ref_elem(&mut w, "UNIT-REF", "UNIT", &format!("/Units/{uname}"));
            }
            let _ = w.write_event(Event::End(BytesEnd::new("SW-DATA-DEF-PROPS-CONDITIONAL")));
            let _ = w.write_event(Event::End(BytesEnd::new("SW-DATA-DEF-PROPS-VARIANTS")));
            let _ = w.write_event(Event::End(BytesEnd::new("PHYSICAL-PROPS")));
            let _ = w.write_event(Event::End(BytesEnd::new("SYSTEM-SIGNAL")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
        let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));
    }
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGES")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    // 9. /ISignals package (sub-packaged per message so SHORT-NAME == exact signal name)
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
    write_text_elem(&mut w, "SHORT-NAME", "ISignals");
    let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGES")));
    for msg in &db.messages {
        let mname = sanitize_short_name(&msg.name);
        let _ = w.write_event(Event::Start(BytesStart::new("AR-PACKAGE")));
        write_text_elem(&mut w, "SHORT-NAME", &mname);
        let _ = w.write_event(Event::Start(BytesStart::new("ELEMENTS")));
        for sig in &msg.signals {
            let _ = w.write_event(Event::Start(BytesStart::new("I-SIGNAL")));
            write_text_elem(&mut w, "SHORT-NAME", &sig.name);
            write_text_elem(&mut w, "LENGTH", &sig.bit_length.to_string());
            let bt = match sig.value_type {
                ValueType::Unsigned => "/BaseTypes/UnsignedBaseType",
                ValueType::Signed => "/BaseTypes/SignedBaseType",
                ValueType::Float32 | ValueType::Float64 => "/BaseTypes/FloatBaseType",
            };
            let _ = w.write_event(Event::Start(BytesStart::new(
                "NETWORK-REPRESENTATION-PROPS",
            )));
            let _ = w.write_event(Event::Start(BytesStart::new("SW-DATA-DEF-PROPS-VARIANTS")));
            let _ = w.write_event(Event::Start(BytesStart::new(
                "SW-DATA-DEF-PROPS-CONDITIONAL",
            )));
            write_ref_elem(&mut w, "BASE-TYPE-REF", "SW-BASE-TYPE", bt);
            let _ = w.write_event(Event::End(BytesEnd::new("SW-DATA-DEF-PROPS-CONDITIONAL")));
            let _ = w.write_event(Event::End(BytesEnd::new("SW-DATA-DEF-PROPS-VARIANTS")));
            let _ = w.write_event(Event::End(BytesEnd::new("NETWORK-REPRESENTATION-PROPS")));
            if sig.initial_raw != 0 {
                let _ = w.write_event(Event::Start(BytesStart::new("INIT-VALUE")));
                let _ = w.write_event(Event::Start(BytesStart::new(
                    "NUMERICAL-VALUE-SPECIFICATION",
                )));
                write_text_elem(&mut w, "VALUE", &sig.initial_raw.to_string());
                let _ = w.write_event(Event::End(BytesEnd::new("NUMERICAL-VALUE-SPECIFICATION")));
                let _ = w.write_event(Event::End(BytesEnd::new("INIT-VALUE")));
            }
            write_ref_elem(
                &mut w,
                "SYSTEM-SIGNAL-REF",
                "SYSTEM-SIGNAL",
                &format!("/SystemSignals/{mname}/{}", sig.name),
            );
            let _ = w.write_event(Event::End(BytesEnd::new("I-SIGNAL")));
        }
        let _ = w.write_event(Event::End(BytesEnd::new("ELEMENTS")));
        let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));
    }
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGES")));
    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGE")));

    let _ = w.write_event(Event::End(BytesEnd::new("AR-PACKAGES")));
    let _ = w.write_event(Event::End(BytesEnd::new("AUTOSAR")));

    let mut s = String::from_utf8(w.into_inner()).unwrap_or_default();
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

fn write_arxml_plain_pdu(
    w: &mut Writer<Vec<u8>>,
    pdu_name: &str,
    dlc: u8,
    cycle_time_ms: Option<u32>,
    mname: &str,
    signals: &[SignalDef],
) {
    let _ = w.write_event(Event::Start(BytesStart::new("I-SIGNAL-I-PDU")));
    write_text_elem(w, "SHORT-NAME", pdu_name);
    write_text_elem(w, "LENGTH", &dlc.to_string());
    if let Some(ms) = cycle_time_ms {
        let secs = format_num(ms as f64 / 1000.0);
        let _ = w.write_event(Event::Start(BytesStart::new("I-PDU-TIMING-SPECIFICATIONS")));
        let _ = w.write_event(Event::Start(BytesStart::new("I-PDU-TIMING")));
        let _ = w.write_event(Event::Start(BytesStart::new(
            "TRANSMISSION-MODE-DECLARATION",
        )));
        let _ = w.write_event(Event::Start(BytesStart::new(
            "TRANSMISSION-MODE-TRUE-TIMING",
        )));
        let _ = w.write_event(Event::Start(BytesStart::new("CYCLIC-TIMING")));
        let _ = w.write_event(Event::Start(BytesStart::new("TIME-PERIOD")));
        write_text_elem(w, "VALUE", &secs);
        let _ = w.write_event(Event::End(BytesEnd::new("TIME-PERIOD")));
        let _ = w.write_event(Event::End(BytesEnd::new("CYCLIC-TIMING")));
        let _ = w.write_event(Event::End(BytesEnd::new("TRANSMISSION-MODE-TRUE-TIMING")));
        let _ = w.write_event(Event::End(BytesEnd::new("TRANSMISSION-MODE-DECLARATION")));
        let _ = w.write_event(Event::End(BytesEnd::new("I-PDU-TIMING")));
        let _ = w.write_event(Event::End(BytesEnd::new("I-PDU-TIMING-SPECIFICATIONS")));
    }
    let _ = w.write_event(Event::Start(BytesStart::new("I-SIGNAL-TO-PDU-MAPPINGS")));
    for sig in signals {
        write_arxml_signal_mapping(w, mname, sig);
    }
    let _ = w.write_event(Event::End(BytesEnd::new("I-SIGNAL-TO-PDU-MAPPINGS")));
    let _ = w.write_event(Event::End(BytesEnd::new("I-SIGNAL-I-PDU")));
}

fn write_arxml_signal_mapping(w: &mut Writer<Vec<u8>>, mname: &str, sig: &SignalDef) {
    let _ = w.write_event(Event::Start(BytesStart::new("I-SIGNAL-TO-I-PDU-MAPPING")));
    write_text_elem(
        w,
        "SHORT-NAME",
        &format!("Map_{}", sanitize_short_name(&sig.name)),
    );
    write_ref_elem(
        w,
        "I-SIGNAL-REF",
        "I-SIGNAL",
        &format!("/ISignals/{mname}/{}", sig.name),
    );
    let bo = match sig.byte_order {
        ByteOrder::BigEndian => "MOST-SIGNIFICANT-BYTE-FIRST",
        ByteOrder::LittleEndian => "MOST-SIGNIFICANT-BYTE-LAST",
    };
    write_text_elem(w, "PACKING-BYTE-ORDER", bo);
    write_text_elem(w, "START-POSITION", &sig.start_bit.to_string());
    let _ = w.write_event(Event::End(BytesEnd::new("I-SIGNAL-TO-I-PDU-MAPPING")));
}

fn write_arxml_mux_pdu(
    w: &mut Writer<Vec<u8>>,
    msg: &MessageDef,
    mname: &str,
    mux_sig: &SignalDef,
) {
    // Group dynamic signals by mux value
    let mut groups: BTreeMap<u64, Vec<SignalDef>> = BTreeMap::new();
    let mut static_sigs: Vec<SignalDef> = Vec::new();
    for sig in &msg.signals {
        match &sig.mux {
            MuxRole::Multiplexor => {}
            MuxRole::Plain => static_sigs.push(sig.clone()),
            MuxRole::Multiplexed { mux_values, .. } => {
                for &(lo, hi) in mux_values {
                    let span = hi.saturating_sub(lo).min(63);
                    for v in lo..=(lo + span) {
                        groups.entry(v).or_default().push(sig.clone());
                    }
                }
            }
        }
    }
    if groups.is_empty() {
        groups.insert(0, Vec::new());
    }

    // Emit child dynamic I-SIGNAL-I-PDUs (each includes selector signal as AUTOSAR requires)
    for (code, sigs) in &groups {
        let mut combined = Vec::with_capacity(sigs.len() + 1);
        combined.push(mux_sig.clone());
        combined.extend(sigs.iter().cloned());
        write_arxml_plain_pdu(
            w,
            &format!("Pdu_{mname}_Dyn_{code}"),
            msg.dlc,
            msg.cycle_time_ms,
            mname,
            &combined,
        );
    }

    // Emit optional static child I-SIGNAL-I-PDU
    if !static_sigs.is_empty() {
        write_arxml_plain_pdu(
            w,
            &format!("Pdu_{mname}_Static"),
            msg.dlc,
            None,
            mname,
            &static_sigs,
        );
    }

    // Emit the <MULTIPLEXED-I-PDU>
    let _ = w.write_event(Event::Start(BytesStart::new("MULTIPLEXED-I-PDU")));
    write_text_elem(w, "SHORT-NAME", &format!("Pdu_{mname}"));
    write_text_elem(w, "LENGTH", &msg.dlc.to_string());
    let bo = match mux_sig.byte_order {
        ByteOrder::BigEndian => "MOST-SIGNIFICANT-BYTE-FIRST",
        ByteOrder::LittleEndian => "MOST-SIGNIFICANT-BYTE-LAST",
    };
    write_text_elem(w, "SELECTOR-FIELD-BYTE-ORDER", bo);
    write_text_elem(w, "SELECTOR-FIELD-LENGTH", &mux_sig.bit_length.to_string());
    write_text_elem(
        w,
        "SELECTOR-FIELD-START-POSITION",
        &mux_sig.start_bit.to_string(),
    );

    let _ = w.write_event(Event::Start(BytesStart::new("DYNAMIC-PARTS")));
    let _ = w.write_event(Event::Start(BytesStart::new("DYNAMIC-PART")));
    let _ = w.write_event(Event::Start(BytesStart::new("DYNAMIC-PART-ALTERNATIVES")));
    for (idx, code) in groups.keys().enumerate() {
        let _ = w.write_event(Event::Start(BytesStart::new("DYNAMIC-PART-ALTERNATIVE")));
        if idx == 0 {
            write_text_elem(w, "INITIAL-DYNAMIC-PART", "true");
        }
        write_ref_elem(
            w,
            "I-PDU-REF",
            "I-SIGNAL-I-PDU",
            &format!("/Pdus/Pdu_{mname}_Dyn_{code}"),
        );
        write_text_elem(w, "SELECTOR-FIELD-CODE", &code.to_string());
        let _ = w.write_event(Event::End(BytesEnd::new("DYNAMIC-PART-ALTERNATIVE")));
    }
    let _ = w.write_event(Event::End(BytesEnd::new("DYNAMIC-PART-ALTERNATIVES")));
    let _ = w.write_event(Event::End(BytesEnd::new("DYNAMIC-PART")));
    let _ = w.write_event(Event::End(BytesEnd::new("DYNAMIC-PARTS")));

    if !static_sigs.is_empty() {
        let _ = w.write_event(Event::Start(BytesStart::new("STATIC-PARTS")));
        let _ = w.write_event(Event::Start(BytesStart::new("STATIC-PART")));
        write_ref_elem(
            w,
            "I-PDU-REF",
            "I-SIGNAL-I-PDU",
            &format!("/Pdus/Pdu_{mname}_Static"),
        );
        let _ = w.write_event(Event::End(BytesEnd::new("STATIC-PART")));
        let _ = w.write_event(Event::End(BytesEnd::new("STATIC-PARTS")));
    }

    let _ = w.write_event(Event::End(BytesEnd::new("MULTIPLEXED-I-PDU")));
}

fn write_arxml_compu_method(
    w: &mut Writer<Vec<u8>>,
    cm_name: &str,
    sig: &SignalDef,
    units: &BTreeMap<String, String>,
) {
    let has_linear = (sig.factor - 1.0).abs() > f64::EPSILON
        || sig.offset.abs() > f64::EPSILON
        || sig.min.is_some()
        || sig.max.is_some();
    let has_text = !sig.value_table.is_empty();

    let category = match (has_linear, has_text) {
        (true, true) => "SCALE_LINEAR_AND_TEXTTABLE",
        (false, true) => "TEXTTABLE",
        (true, false) => "LINEAR",
        (false, false) => "IDENTICAL",
    };

    let _ = w.write_event(Event::Start(BytesStart::new("COMPU-METHOD")));
    write_text_elem(w, "SHORT-NAME", cm_name);
    write_text_elem(w, "CATEGORY", category);
    if let Some(uname) = units.get(&sig.unit) {
        write_ref_elem(w, "UNIT-REF", "UNIT", &format!("/Units/{uname}"));
    }

    if has_linear || has_text {
        let _ = w.write_event(Event::Start(BytesStart::new("COMPU-INTERNAL-TO-PHYS")));
        let _ = w.write_event(Event::Start(BytesStart::new("COMPU-SCALES")));

        if has_linear {
            let _ = w.write_event(Event::Start(BytesStart::new("COMPU-SCALE")));
            if sig.factor != 0.0 {
                if let Some(min) = sig.min {
                    let dom_lo = (min - sig.offset) / sig.factor;
                    let mut ll = BytesStart::new("LOWER-LIMIT");
                    ll.push_attribute(("INTERVAL-TYPE", "CLOSED"));
                    let _ = w.write_event(Event::Start(ll));
                    let _ = w.write_event(Event::Text(BytesText::new(&format_num(dom_lo))));
                    let _ = w.write_event(Event::End(BytesEnd::new("LOWER-LIMIT")));
                }
                if let Some(max) = sig.max {
                    let dom_hi = (max - sig.offset) / sig.factor;
                    let mut ul = BytesStart::new("UPPER-LIMIT");
                    ul.push_attribute(("INTERVAL-TYPE", "CLOSED"));
                    let _ = w.write_event(Event::Start(ul));
                    let _ = w.write_event(Event::Text(BytesText::new(&format_num(dom_hi))));
                    let _ = w.write_event(Event::End(BytesEnd::new("UPPER-LIMIT")));
                }
            }
            let _ = w.write_event(Event::Start(BytesStart::new("COMPU-RATIONAL-COEFFS")));
            let _ = w.write_event(Event::Start(BytesStart::new("COMPU-NUMERATOR")));
            write_text_elem(w, "V", &format_num(sig.offset));
            write_text_elem(w, "V", &format_num(sig.factor));
            let _ = w.write_event(Event::End(BytesEnd::new("COMPU-NUMERATOR")));
            let _ = w.write_event(Event::Start(BytesStart::new("COMPU-DENOMINATOR")));
            write_text_elem(w, "V", "1");
            let _ = w.write_event(Event::End(BytesEnd::new("COMPU-DENOMINATOR")));
            let _ = w.write_event(Event::End(BytesEnd::new("COMPU-RATIONAL-COEFFS")));
            let _ = w.write_event(Event::End(BytesEnd::new("COMPU-SCALE")));
        }

        if has_text {
            for (k, v) in &sig.value_table {
                let _ = w.write_event(Event::Start(BytesStart::new("COMPU-SCALE")));
                let k_str = k.to_string();
                let mut ll = BytesStart::new("LOWER-LIMIT");
                ll.push_attribute(("INTERVAL-TYPE", "CLOSED"));
                let _ = w.write_event(Event::Start(ll));
                let _ = w.write_event(Event::Text(BytesText::new(&k_str)));
                let _ = w.write_event(Event::End(BytesEnd::new("LOWER-LIMIT")));

                let mut ul = BytesStart::new("UPPER-LIMIT");
                ul.push_attribute(("INTERVAL-TYPE", "CLOSED"));
                let _ = w.write_event(Event::Start(ul));
                let _ = w.write_event(Event::Text(BytesText::new(&k_str)));
                let _ = w.write_event(Event::End(BytesEnd::new("UPPER-LIMIT")));

                let _ = w.write_event(Event::Start(BytesStart::new("COMPU-CONST")));
                write_text_elem(w, "VT", v);
                let _ = w.write_event(Event::End(BytesEnd::new("COMPU-CONST")));
                let _ = w.write_event(Event::End(BytesEnd::new("COMPU-SCALE")));
            }
        }

        let _ = w.write_event(Event::End(BytesEnd::new("COMPU-SCALES")));
        let _ = w.write_event(Event::End(BytesEnd::new("COMPU-INTERNAL-TO-PHYS")));
    }

    let _ = w.write_event(Event::End(BytesEnd::new("COMPU-METHOD")));
}
