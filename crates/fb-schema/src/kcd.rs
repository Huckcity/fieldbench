use crate::dbc::format_num;
use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, EcuNode, FbError, FbResult, MessageDef, MuxRole,
    SignalDef, ValueType,
};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use std::collections::{BTreeMap, BTreeSet};

/// Converts between DBC MSB-indexed big-endian start bit and KCD byte-flipped big-endian offset.
/// This transform is an involution (`f(f(x)) == x`) and matches Kayak / `cantools` bit conventions.
#[inline]
pub(crate) fn kcd_convert_start_bit(bit: u16, byte_order: ByteOrder) -> u16 {
    match byte_order {
        ByteOrder::BigEndian => 8 * (bit / 8) + (7 - (bit % 8)),
        ByteOrder::LittleEndian => bit,
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn parse_i64_auto(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

fn collect_attrs(e: &BytesStart<'_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for attr in e.attributes().flatten() {
        let key = String::from_utf8_lossy(attr.key.local_name().as_ref()).into_owned();
        if let Ok(val) = attr.unescape_value() {
            map.insert(key, val.into_owned());
        }
    }
    map
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Context {
    Root,
    Document,
    Bus,
    Message,
    Producer,
    Multiplex,
    MuxGroup,
    Signal,
    Consumer,
    LabelSet,
    Notes,
}

/// Parses a Kayak XML (`.kcd`) bus database into a `BusDatabase`.
pub fn parse_kcd(input: &str) -> FbResult<BusDatabase> {
    let mut reader = Reader::from_str(input);
    reader.config_mut().trim_text(false);

    let mut db = BusDatabase {
        name: "kcd".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };

    let mut node_id_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut stack: Vec<Context> = Vec::new();
    let mut current_msg: Option<MessageDef> = None;
    let mut current_sig: Option<SignalDef> = None;
    let mut current_mux_name: Option<String> = None;
    let mut current_mux_count: Option<u64> = None;
    let mut notes_buf = String::new();
    let mut saw_network_def = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let attrs = collect_attrs(&e);
                handle_open_tag(
                    &tag,
                    &attrs,
                    false,
                    &mut db,
                    &mut node_id_to_name,
                    &mut stack,
                    &mut current_msg,
                    &mut current_sig,
                    &mut current_mux_name,
                    &mut current_mux_count,
                    &mut notes_buf,
                    &mut saw_network_def,
                    reader.buffer_position() as usize,
                )?;
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let attrs = collect_attrs(&e);
                handle_open_tag(
                    &tag,
                    &attrs,
                    true,
                    &mut db,
                    &mut node_id_to_name,
                    &mut stack,
                    &mut current_msg,
                    &mut current_sig,
                    &mut current_mux_name,
                    &mut current_mux_count,
                    &mut notes_buf,
                    &mut saw_network_def,
                    reader.buffer_position() as usize,
                )?;
            }
            Ok(Event::Text(t)) => {
                if stack.last() == Some(&Context::Notes)
                    && let Ok(text) = t.unescape()
                {
                    notes_buf.push_str(&text);
                }
            }
            Ok(Event::CData(c)) => {
                if stack.last() == Some(&Context::Notes) {
                    notes_buf.push_str(&String::from_utf8_lossy(&c));
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match tag.as_str() {
                    "Notes" => {
                        let text = notes_buf.trim().to_string();
                        notes_buf.clear();
                        if stack.last() == Some(&Context::Notes) {
                            stack.pop();
                        }
                        if !text.is_empty() {
                            if let Some(sig) = current_sig.as_mut() {
                                sig.comment = Some(text);
                            } else if let Some(msg) = current_msg.as_mut() {
                                msg.comment = Some(text);
                            } else if db.comment.is_none() {
                                db.comment = Some(text);
                            }
                        }
                    }
                    "Signal" => {
                        if let Some(sig) = current_sig.take()
                            && let Some(msg) = current_msg.as_mut()
                        {
                            msg.signals.push(sig);
                        }
                        pop_if(&mut stack, Context::Signal);
                    }
                    "MuxGroup" => {
                        current_mux_count = None;
                        pop_if(&mut stack, Context::MuxGroup);
                    }
                    "Multiplex" => {
                        current_mux_name = None;
                        current_mux_count = None;
                        pop_if(&mut stack, Context::Multiplex);
                    }
                    "Message" => {
                        if let Some(msg) = current_msg.take() {
                            db.messages.push(msg);
                        }
                        pop_if(&mut stack, Context::Message);
                    }
                    "Producer" => pop_if(&mut stack, Context::Producer),
                    "Consumer" => pop_if(&mut stack, Context::Consumer),
                    "LabelSet" => pop_if(&mut stack, Context::LabelSet),
                    "Bus" => pop_if(&mut stack, Context::Bus),
                    "Document" => pop_if(&mut stack, Context::Document),
                    "NetworkDefinition" => pop_if(&mut stack, Context::Root),
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(FbError::Parse {
                    format: "kcd".to_string(),
                    line: 0,
                    message: format!("XML parse error: {e}"),
                });
            }
            _ => {}
        }
    }

    if !saw_network_def {
        return Err(FbError::Parse {
            format: "kcd".to_string(),
            line: 1,
            message: "missing <NetworkDefinition> root element".to_string(),
        });
    }

    // Resolve any NodeRef IDs that appeared before <Node> declarations (rare but legal)
    for msg in &mut db.messages {
        if let Some(tx) = &msg.transmitter
            && let Some(resolved) = node_id_to_name.get(tx)
        {
            msg.transmitter = Some(resolved.clone());
        }
        for tx in &mut msg.additional_transmitters {
            if let Some(resolved) = node_id_to_name.get(tx) {
                *tx = resolved.clone();
            }
        }
        for sig in &mut msg.signals {
            for rx in &mut sig.receivers {
                if let Some(resolved) = node_id_to_name.get(rx) {
                    *rx = resolved.clone();
                }
            }
        }
    }

    if db.protocol == BusProtocol::Can20 && db.messages.iter().any(|m| m.is_fd) {
        db.protocol = BusProtocol::CanFd;
    }
    db.rebuild_node_links();
    Ok(db)
}

fn pop_if(stack: &mut Vec<Context>, expected: Context) {
    if stack.last() == Some(&expected) {
        stack.pop();
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_open_tag(
    tag: &str,
    attrs: &BTreeMap<String, String>,
    is_empty: bool,
    db: &mut BusDatabase,
    node_id_to_name: &mut BTreeMap<String, String>,
    stack: &mut Vec<Context>,
    current_msg: &mut Option<MessageDef>,
    current_sig: &mut Option<SignalDef>,
    current_mux_name: &mut Option<String>,
    current_mux_count: &mut Option<u64>,
    notes_buf: &mut String,
    saw_network_def: &mut bool,
    offset: usize,
) -> FbResult<()> {
    match tag {
        "NetworkDefinition" => {
            *saw_network_def = true;
            if !is_empty {
                stack.push(Context::Root);
            }
        }
        "Document" => {
            if let Some(name) = attrs.get("name")
                && !name.is_empty()
            {
                db.name = name.clone();
            }
            if let Some(version) = attrs.get("version") {
                db.version = version.clone();
            }
            if !is_empty {
                stack.push(Context::Document);
            }
        }
        "Node" => {
            if let Some(id) = attrs.get("id") {
                let name = attrs.get("name").cloned().unwrap_or_else(|| id.clone());
                node_id_to_name.insert(id.clone(), name.clone());
                db.nodes.entry(name.clone()).or_insert_with(|| EcuNode {
                    name,
                    ..Default::default()
                });
            }
        }
        "Bus" => {
            if let Some(name) = attrs.get("name")
                && db.name == "kcd"
                && !name.is_empty()
            {
                db.name = name.clone();
            }
            if let Some(baud) = attrs.get("baudrate").and_then(|v| v.parse::<u32>().ok())
                && baud > 0
            {
                db.nominal_bitrate = baud;
            }
            if !is_empty {
                stack.push(Context::Bus);
            }
        }
        "Message" => {
            let id_str = attrs.get("id").ok_or_else(|| FbError::Parse {
                format: "kcd".to_string(),
                line: offset,
                message: "<Message> missing 'id' attribute".to_string(),
            })?;
            let id = parse_u32_auto(id_str).ok_or_else(|| FbError::Parse {
                format: "kcd".to_string(),
                line: offset,
                message: format!("invalid <Message> id '{id_str}'"),
            })?;
            let name = attrs
                .get("name")
                .cloned()
                .unwrap_or_else(|| format!("Msg_{id:X}"));
            let dlc = attrs
                .get("length")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(8);
            let extended = attrs
                .get("format")
                .map(|f| f.eq_ignore_ascii_case("extended"))
                .unwrap_or(id > 0x7FF);
            let is_fd = attrs
                .get("fd")
                .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
                .unwrap_or(false)
                || dlc > 8;
            let cycle_time_ms = attrs
                .get("interval")
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&ms| ms > 0);

            let msg = MessageDef {
                id,
                extended,
                is_fd,
                name,
                dlc,
                transmitter: None,
                additional_transmitters: Vec::new(),
                cycle_time_ms,
                signals: Vec::new(),
                signal_groups: BTreeMap::new(),
                e2e: None,
                comment: None,
                attributes: BTreeMap::new(),
            };
            if is_empty {
                db.messages.push(msg);
            } else {
                *current_msg = Some(msg);
                stack.push(Context::Message);
            }
        }
        "Producer" => {
            if !is_empty {
                stack.push(Context::Producer);
            }
        }
        "Consumer" => {
            if !is_empty {
                stack.push(Context::Consumer);
            }
        }
        "NodeRef" => {
            if let Some(id) = attrs.get("id") {
                let resolved = node_id_to_name
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| id.clone());
                match stack.last() {
                    Some(Context::Producer) => {
                        if let Some(msg) = current_msg.as_mut() {
                            if msg.transmitter.is_none() {
                                msg.transmitter = Some(resolved);
                            } else if msg.transmitter.as_deref() != Some(resolved.as_str())
                                && !msg.additional_transmitters.contains(&resolved)
                            {
                                msg.additional_transmitters.push(resolved);
                            }
                        }
                    }
                    Some(Context::Consumer) => {
                        if let Some(sig) = current_sig.as_mut()
                            && !sig.receivers.contains(&resolved)
                        {
                            sig.receivers.push(resolved);
                        }
                    }
                    _ => {}
                }
            }
        }
        "Multiplex" => {
            let name = attrs
                .get("name")
                .cloned()
                .unwrap_or_else(|| "Mux".to_string());
            let offset_val = attrs
                .get("offset")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(0);
            let length = attrs
                .get("length")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(1);
            let byte_order = parse_kcd_endianess(attrs.get("endianess").map(String::as_str));
            let start_bit = kcd_convert_start_bit(offset_val, byte_order);

            let mut mux_sig = SignalDef::new(name.clone(), start_bit, length);
            mux_sig.byte_order = byte_order;
            mux_sig.mux = MuxRole::Multiplexor;
            if let Some(msg) = current_msg.as_mut() {
                msg.signals.push(mux_sig);
            }
            if !is_empty {
                *current_mux_name = Some(name);
                stack.push(Context::Multiplex);
            }
        }
        "MuxGroup" => {
            let count = attrs
                .get("count")
                .and_then(|v| parse_u64_auto(v))
                .unwrap_or(0);
            if !is_empty {
                *current_mux_count = Some(count);
                stack.push(Context::MuxGroup);
            }
        }
        "Signal" => {
            let name = attrs
                .get("name")
                .cloned()
                .unwrap_or_else(|| "Signal".to_string());
            let offset_val = attrs
                .get("offset")
                .and_then(|v| v.parse::<u16>().ok())
                .ok_or_else(|| FbError::Parse {
                    format: "kcd".to_string(),
                    line: offset,
                    message: format!("<Signal name=\"{name}\"> missing valid 'offset'"),
                })?;
            let length = attrs
                .get("length")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(1);
            let byte_order = parse_kcd_endianess(attrs.get("endianess").map(String::as_str));
            let start_bit = kcd_convert_start_bit(offset_val, byte_order);

            let mut sig = SignalDef::new(name, start_bit, length);
            sig.byte_order = byte_order;
            if let Some(count) = *current_mux_count {
                sig.mux = MuxRole::Multiplexed {
                    mux_values: vec![(count, count)],
                    parent_mux: current_mux_name.clone(),
                };
            }

            if is_empty {
                if let Some(msg) = current_msg.as_mut() {
                    msg.signals.push(sig);
                }
            } else {
                *current_sig = Some(sig);
                stack.push(Context::Signal);
            }
        }
        "Value" => {
            if let Some(sig) = current_sig.as_mut() {
                if let Some(ty) = attrs.get("type") {
                    match ty.as_str() {
                        "signed" => sig.value_type = ValueType::Signed,
                        "unsigned" => sig.value_type = ValueType::Unsigned,
                        "single" => sig.value_type = ValueType::Float32,
                        "double" => sig.value_type = ValueType::Float64,
                        _ => {}
                    }
                }
                if let Some(slope) = attrs.get("slope").and_then(|v| v.parse::<f64>().ok()) {
                    sig.factor = slope;
                }
                if let Some(intercept) = attrs.get("intercept").and_then(|v| v.parse::<f64>().ok())
                {
                    sig.offset = intercept;
                }
                if let Some(min) = attrs.get("min").and_then(|v| v.parse::<f64>().ok()) {
                    sig.min = Some(min);
                }
                if let Some(max) = attrs.get("max").and_then(|v| v.parse::<f64>().ok()) {
                    sig.max = Some(max);
                }
                if let Some(unit) = attrs.get("unit") {
                    sig.unit = unit.clone();
                }
            }
        }
        "LabelSet" => {
            if !is_empty {
                stack.push(Context::LabelSet);
            }
        }
        "Label" => {
            if let Some(sig) = current_sig.as_mut()
                && let (Some(val_s), Some(name)) = (attrs.get("value"), attrs.get("name"))
                && let Some(val) = parse_i64_auto(val_s)
            {
                sig.value_table.insert(val, name.clone());
            }
        }
        "Notes" if !is_empty => {
            notes_buf.clear();
            stack.push(Context::Notes);
        }
        _ => {}
    }
    Ok(())
}

fn parse_kcd_endianess(attr: Option<&str>) -> ByteOrder {
    match attr {
        Some(s) if s.eq_ignore_ascii_case("big") || s.eq_ignore_ascii_case("big_endian") => {
            ByteOrder::BigEndian
        }
        _ => ByteOrder::LittleEndian,
    }
}

/// Emits a Kayak 1.0 XML (`.kcd`) document compatible with `cantools`.
pub fn write_kcd(db: &BusDatabase) -> String {
    let mut writer = Writer::new_with_indent(Vec::new(), b' ', 2);
    let _ = writer.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)));

    let mut root = BytesStart::new("NetworkDefinition");
    root.push_attribute(("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance"));
    root.push_attribute(("xmlns", "http://kayak.2codeornot2code.org/1.0"));
    root.push_attribute(("xsi:noNamespaceSchemaLocation", "Definition.xsd"));
    let _ = writer.write_event(Event::Start(root));

    // <Document>
    let mut doc = BytesStart::new("Document");
    if !db.name.is_empty() {
        doc.push_attribute(("name", db.name.as_str()));
    }
    if !db.version.is_empty() {
        doc.push_attribute(("version", db.version.as_str()));
    }
    let _ = writer.write_event(Event::Empty(doc));

    // Collect deterministic node list -> numeric string IDs
    let mut all_nodes: BTreeSet<String> = db.nodes.keys().cloned().collect();
    for msg in &db.messages {
        if let Some(tx) = &msg.transmitter
            && !tx.is_empty()
            && tx != "Vector__XXX"
        {
            all_nodes.insert(tx.clone());
        }
        for tx in &msg.additional_transmitters {
            if !tx.is_empty() && tx != "Vector__XXX" {
                all_nodes.insert(tx.clone());
            }
        }
        for sig in &msg.signals {
            for rx in &sig.receivers {
                if !rx.is_empty() && rx != "Vector__XXX" {
                    all_nodes.insert(rx.clone());
                }
            }
        }
    }

    let mut node_name_to_id: BTreeMap<String, String> = BTreeMap::new();
    for (idx, name) in all_nodes.iter().enumerate() {
        let id = (idx + 1).to_string();
        let mut node_el = BytesStart::new("Node");
        node_el.push_attribute(("id", id.as_str()));
        node_el.push_attribute(("name", name.as_str()));
        let _ = writer.write_event(Event::Empty(node_el));
        node_name_to_id.insert(name.clone(), id);
    }

    // <Bus>
    let mut bus_el = BytesStart::new("Bus");
    let bus_name = if db.name.is_empty() {
        "Bus"
    } else {
        db.name.as_str()
    };
    bus_el.push_attribute(("name", bus_name));
    let baud_str = db.nominal_bitrate.to_string();
    bus_el.push_attribute(("baudrate", baud_str.as_str()));
    let _ = writer.write_event(Event::Start(bus_el));

    for msg in &db.messages {
        let mut msg_el = BytesStart::new("Message");
        let id_hex = format!("0x{:X}", msg.id);
        let len_str = msg.dlc.to_string();
        msg_el.push_attribute(("id", id_hex.as_str()));
        msg_el.push_attribute(("name", msg.name.as_str()));
        msg_el.push_attribute(("length", len_str.as_str()));
        if msg.extended {
            msg_el.push_attribute(("format", "extended"));
        }
        let interval_str = msg.cycle_time_ms.map(|ms| ms.to_string());
        if let Some(ref iv) = interval_str {
            msg_el.push_attribute(("interval", iv.as_str()));
        }
        let _ = writer.write_event(Event::Start(msg_el));

        if let Some(c) = &msg.comment {
            write_notes(&mut writer, c);
        }

        // <Producer>
        let mut producers: Vec<&str> = Vec::new();
        if let Some(tx) = &msg.transmitter
            && node_name_to_id.contains_key(tx)
        {
            producers.push(tx.as_str());
        }
        for tx in &msg.additional_transmitters {
            if node_name_to_id.contains_key(tx) && !producers.contains(&tx.as_str()) {
                producers.push(tx.as_str());
            }
        }
        if !producers.is_empty() {
            let _ = writer.write_event(Event::Start(BytesStart::new("Producer")));
            for tx in producers {
                if let Some(id) = node_name_to_id.get(tx) {
                    let mut nref = BytesStart::new("NodeRef");
                    nref.push_attribute(("id", id.as_str()));
                    let _ = writer.write_event(Event::Empty(nref));
                }
            }
            let _ = writer.write_event(Event::End(BytesEnd::new("Producer")));
        }

        // Multiplexor + MuxGroups
        for mux_sig in msg
            .signals
            .iter()
            .filter(|s| matches!(s.mux, MuxRole::Multiplexor))
        {
            let mut mux_el = BytesStart::new("Multiplex");
            let off_s = kcd_convert_start_bit(mux_sig.start_bit, mux_sig.byte_order).to_string();
            let len_s = mux_sig.bit_length.to_string();
            mux_el.push_attribute(("name", mux_sig.name.as_str()));
            mux_el.push_attribute(("offset", off_s.as_str()));
            if mux_sig.bit_length != 1 {
                mux_el.push_attribute(("length", len_s.as_str()));
            }
            if mux_sig.byte_order == ByteOrder::BigEndian {
                mux_el.push_attribute(("endianess", "big"));
            }
            let _ = writer.write_event(Event::Start(mux_el));

            // Group multiplexed signals belonging to this multiplexor by count
            let mut groups: BTreeMap<u64, Vec<&SignalDef>> = BTreeMap::new();
            for sig in &msg.signals {
                if let MuxRole::Multiplexed {
                    mux_values,
                    parent_mux,
                } = &sig.mux
                {
                    let matches_parent = parent_mux.is_none()
                        || parent_mux.as_deref() == Some(mux_sig.name.as_str());
                    if matches_parent {
                        // Emit into the first value of each range (or expand small ranges up to 64)
                        for &(lo, hi) in mux_values {
                            let span = hi.saturating_sub(lo).min(63);
                            for val in lo..=(lo + span) {
                                groups.entry(val).or_default().push(sig);
                            }
                        }
                    }
                }
            }

            for (count, sigs) in groups {
                let mut mg_el = BytesStart::new("MuxGroup");
                let c_str = count.to_string();
                mg_el.push_attribute(("count", c_str.as_str()));
                let _ = writer.write_event(Event::Start(mg_el));
                for sig in sigs {
                    write_kcd_signal(&mut writer, sig, &node_name_to_id);
                }
                let _ = writer.write_event(Event::End(BytesEnd::new("MuxGroup")));
            }

            let _ = writer.write_event(Event::End(BytesEnd::new("Multiplex")));
        }

        // Plain signals
        for sig in &msg.signals {
            if matches!(sig.mux, MuxRole::Plain) {
                write_kcd_signal(&mut writer, sig, &node_name_to_id);
            }
        }

        let _ = writer.write_event(Event::End(BytesEnd::new("Message")));
    }

    let _ = writer.write_event(Event::End(BytesEnd::new("Bus")));
    let _ = writer.write_event(Event::End(BytesEnd::new("NetworkDefinition")));

    let mut s = String::from_utf8(writer.into_inner()).unwrap_or_default();
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

fn write_notes(writer: &mut Writer<Vec<u8>>, text: &str) {
    let _ = writer.write_event(Event::Start(BytesStart::new("Notes")));
    let _ = writer.write_event(Event::Text(BytesText::new(text)));
    let _ = writer.write_event(Event::End(BytesEnd::new("Notes")));
}

fn write_kcd_signal(
    writer: &mut Writer<Vec<u8>>,
    sig: &SignalDef,
    node_name_to_id: &BTreeMap<String, String>,
) {
    let mut sig_el = BytesStart::new("Signal");
    let off_s = kcd_convert_start_bit(sig.start_bit, sig.byte_order).to_string();
    let len_s = sig.bit_length.to_string();
    sig_el.push_attribute(("name", sig.name.as_str()));
    sig_el.push_attribute(("offset", off_s.as_str()));
    if sig.bit_length != 1 {
        sig_el.push_attribute(("length", len_s.as_str()));
    }
    if sig.byte_order == ByteOrder::BigEndian {
        sig_el.push_attribute(("endianess", "big"));
    }

    let has_value = sig.min.is_some()
        || sig.max.is_some()
        || (sig.factor - 1.0).abs() > f64::EPSILON
        || sig.offset.abs() > f64::EPSILON
        || !sig.unit.is_empty()
        || sig.value_type != ValueType::Unsigned;
    let has_receivers = sig
        .receivers
        .iter()
        .any(|r| node_name_to_id.contains_key(r));
    let has_children =
        sig.comment.is_some() || has_receivers || has_value || !sig.value_table.is_empty();

    if !has_children {
        let _ = writer.write_event(Event::Empty(sig_el));
        return;
    }

    let _ = writer.write_event(Event::Start(sig_el));

    if let Some(c) = &sig.comment {
        write_notes(writer, c);
    }

    if has_receivers {
        let _ = writer.write_event(Event::Start(BytesStart::new("Consumer")));
        for rx in &sig.receivers {
            if let Some(id) = node_name_to_id.get(rx) {
                let mut nref = BytesStart::new("NodeRef");
                nref.push_attribute(("id", id.as_str()));
                let _ = writer.write_event(Event::Empty(nref));
            }
        }
        let _ = writer.write_event(Event::End(BytesEnd::new("Consumer")));
    }

    if has_value {
        let mut val_el = BytesStart::new("Value");
        let min_s = sig.min.map(format_num);
        let max_s = sig.max.map(format_num);
        let slope_s = if (sig.factor - 1.0).abs() > f64::EPSILON {
            Some(format_num(sig.factor))
        } else {
            None
        };
        let intercept_s = if sig.offset.abs() > f64::EPSILON {
            Some(format_num(sig.offset))
        } else {
            None
        };
        if let Some(ref v) = min_s {
            val_el.push_attribute(("min", v.as_str()));
        }
        if let Some(ref v) = max_s {
            val_el.push_attribute(("max", v.as_str()));
        }
        if let Some(ref v) = slope_s {
            val_el.push_attribute(("slope", v.as_str()));
        }
        if let Some(ref v) = intercept_s {
            val_el.push_attribute(("intercept", v.as_str()));
        }
        if !sig.unit.is_empty() {
            val_el.push_attribute(("unit", sig.unit.as_str()));
        }
        match sig.value_type {
            ValueType::Signed => val_el.push_attribute(("type", "signed")),
            ValueType::Float32 => val_el.push_attribute(("type", "single")),
            ValueType::Float64 => val_el.push_attribute(("type", "double")),
            ValueType::Unsigned => {}
        }
        let _ = writer.write_event(Event::Empty(val_el));
    }

    if !sig.value_table.is_empty() {
        let _ = writer.write_event(Event::Start(BytesStart::new("LabelSet")));
        for (k, v) in &sig.value_table {
            let mut lbl = BytesStart::new("Label");
            let k_s = k.to_string();
            lbl.push_attribute(("name", v.as_str()));
            lbl.push_attribute(("value", k_s.as_str()));
            let _ = writer.write_event(Event::Empty(lbl));
        }
        let _ = writer.write_event(Event::End(BytesEnd::new("LabelSet")));
    }

    let _ = writer.write_event(Event::End(BytesEnd::new("Signal")));
}
