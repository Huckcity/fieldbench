//! Live 20 Hz WebSocket telemetry bridge backed by the deterministic 6-ECU `Ev600Twin`.
//!
//! Endpoint: `GET /api/v1/ws/live`
//! - Emits `{ "type": "tick", "sim_time_ms", "frames", "signals", "bus_load_pct", "state" }` at 20 Hz.
//! - Accepts live JSON commands: `controls`, `pause`, `resume`, `reset`, `ping`.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use fb_core::SimConfig;
use fb_live::RollingBusLoad;
use fb_sim::{Ev600Scenario, Ev600Twin};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::MissedTickBehavior;

/// Tick period for the live 20 Hz telemetry stream (50 ms).
pub const LIVE_TICK_MS: u64 = 50;

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum WsClientCommand {
    Controls {
        #[serde(default)]
        accel_pedal: Option<f64>,
        #[serde(default)]
        brake_pedal: Option<f64>,
        #[serde(default)]
        ambient_temp_c: Option<f64>,
        #[serde(default)]
        gear: Option<u8>,
        #[serde(default)]
        charge_mode: Option<bool>,
        #[serde(default)]
        inject_overheat: Option<bool>,
        #[serde(default)]
        inject_crc_fault: Option<bool>,
        #[serde(default)]
        inject_inverter_drop: Option<bool>,
        #[serde(default)]
        inject_bus_off: Option<bool>,
    },
    Pause,
    Resume,
    Reset,
    Ping,
}

/// `GET /api/v1/ws/live`
pub async fn live_ws_handler(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(handle_live_socket)
}

async fn handle_live_socket(mut socket: WebSocket) {
    let mut twin = Ev600Twin::new(Ev600Scenario::Interactive, SimConfig::default());
    let mut bus_load = RollingBusLoad::new(
        twin.database().nominal_bitrate,
        twin.database().data_bitrate,
        250_000_000,
    );
    let mut paused = false;

    let mut ticker = tokio::time::interval(Duration::from_millis(LIVE_TICK_MS));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick(), if !paused => {
                match twin.step_ms(LIVE_TICK_MS) {
                    Ok(frames) => {
                        let sim_time_ms = twin.state().time_ms;
                        let mut signals: BTreeMap<String, f64> = BTreeMap::new();
                        for frame in &frames {
                            bus_load.push_frame(frame);
                            if let Ok(Some(decoded)) = fb_codec::decode_frame(twin.database(), frame) {
                                for sig in decoded.signals {
                                    signals.insert(
                                        format!("{}.{}", decoded.message_name, sig.name),
                                        sig.physical,
                                    );
                                }
                            }
                        }

                        let bus_load_pct = bus_load.bus_load_percent();

                        let payload = json!({
                            "type": "tick",
                            "sim_time_ms": sim_time_ms,
                            "frames": frames,
                            "signals": signals,
                            "bus_load_pct": bus_load_pct,
                            "state": twin.state()
                        });

                        if socket.send(Message::Text(payload.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let err_msg = json!({
                            "type": "error",
                            "message": format!("simulation step failed: {e}")
                        });
                        let _ = socket.send(Message::Text(err_msg.to_string().into())).await;
                        break;
                    }
                }
            }
            maybe_msg = socket.recv() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        if let Some(reply) = handle_client_command(&text, &mut twin, &mut bus_load, &mut paused)
                            && socket.send(Message::Text(reply.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

fn handle_client_command(
    text: &str,
    twin: &mut Ev600Twin,
    bus_load: &mut RollingBusLoad,
    paused: &mut bool,
) -> Option<String> {
    match serde_json::from_str::<WsClientCommand>(text) {
        Ok(WsClientCommand::Controls {
            accel_pedal,
            brake_pedal,
            ambient_temp_c,
            gear,
            charge_mode,
            inject_overheat,
            inject_crc_fault,
            inject_inverter_drop,
            inject_bus_off,
        }) => {
            let c = twin.controls_mut();
            if let Some(v) = accel_pedal {
                c.accel_pedal = v.clamp(0.0, 100.0);
            }
            if let Some(v) = brake_pedal {
                c.brake_pedal = v.clamp(0.0, 100.0);
            }
            if let Some(v) = ambient_temp_c {
                c.ambient_temp_c = v.clamp(-30.0, 60.0);
            }
            if let Some(v) = gear {
                c.gear = v.min(3);
            }
            if let Some(v) = charge_mode {
                c.charge_mode = v;
            }
            if let Some(v) = inject_overheat {
                c.inject_overheat = v;
            }
            if let Some(v) = inject_crc_fault {
                c.inject_crc_fault = v;
            }
            if let Some(v) = inject_inverter_drop {
                c.inject_inverter_drop = v;
            }
            if let Some(v) = inject_bus_off {
                c.inject_bus_off = v;
            }
            Some(
                json!({
                    "type": "ack",
                    "cmd": "controls",
                    "controls": twin.controls()
                })
                .to_string(),
            )
        }
        Ok(WsClientCommand::Pause) => {
            *paused = true;
            Some(
                json!({
                    "type": "status",
                    "paused": true,
                    "sim_time_ms": twin.state().time_ms
                })
                .to_string(),
            )
        }
        Ok(WsClientCommand::Resume) => {
            *paused = false;
            Some(
                json!({
                    "type": "status",
                    "paused": false,
                    "sim_time_ms": twin.state().time_ms
                })
                .to_string(),
            )
        }
        Ok(WsClientCommand::Reset) => {
            *twin = Ev600Twin::new(Ev600Scenario::Interactive, SimConfig::default());
            bus_load.clear();
            *paused = false;
            Some(
                json!({
                    "type": "status",
                    "reset": true,
                    "paused": false,
                    "sim_time_ms": 0
                })
                .to_string(),
            )
        }
        Ok(WsClientCommand::Ping) => Some(
            json!({
                "type": "pong",
                "sim_time_ms": twin.state().time_ms
            })
            .to_string(),
        ),
        Err(e) => Some(
            json!({
                "type": "error",
                "message": format!("invalid command JSON: {e}")
            })
            .to_string(),
        ),
    }
}
