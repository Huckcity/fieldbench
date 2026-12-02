// Prevents an extra console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::{AppHandle, Manager, RunEvent, State};
use tauri_plugin_dialog::{DialogExt, FilePath};

/// Linux `ARPHRD_CAN` hardware type code exposed in `/sys/class/net/<iface>/type`.
#[cfg(target_os = "linux")]
const ARPHRD_CAN: u32 = 280;

/// Maximum single file payload returned inline across the Tauri IPC bridge (64 MiB).
const MAX_INLINE_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Default)]
struct HubSidecarState {
    child: Option<Child>,
    bind_addr: Option<String>,
    binary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OpenedBusFile {
    path: String,
    filename: String,
    size_bytes: u64,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedFileResult {
    path: String,
    bytes_written: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SocketCanInterface {
    name: String,
    operstate: String,
    mtu: u32,
    can_fd_capable: bool,
    is_virtual: bool,
    platform_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalHubStatus {
    running: bool,
    pid: Option<u32>,
    bind_addr: Option<String>,
    url: Option<String>,
    binary: Option<String>,
}

fn file_path_to_pathbuf(fp: FilePath) -> Result<PathBuf, String> {
    fp.into_path()
        .map_err(|e| format!("selected file does not resolve to a local filesystem path: {e}"))
}

/// Open a native OS file dialog filtered for Fieldbench schemas, traces, STL suites, or scripts.
#[tauri::command]
fn open_bus_file_dialog(app: AppHandle, category: Option<String>) -> Result<Option<OpenedBusFile>, String> {
    let mut builder = app.dialog().file().set_title("Open Bus File — Fieldbench Workbench");
    match category.as_deref() {
        Some("schema") => {
            builder = builder.add_filter(
                "Bus Schemas",
                &["dbc", "kcd", "sym", "arxml", "ldf", "odx", "cdd", "json"],
            );
        }
        Some("trace") => {
            builder = builder.add_filter(
                "Bus Traces",
                &["blf", "asc", "mf4", "mdf", "trc", "log", "pcapng", "csv", "jsonl"],
            );
        }
        Some("suite") => {
            builder = builder.add_filter("STL Assertion Suites", &["fbt", "json"]);
        }
        Some("script") => {
            builder = builder.add_filter("Bus Scripts", &["fbs", "can", "cin"]);
        }
        _ => {
            builder = builder
                .add_filter(
                    "All Fieldbench Files",
                    &[
                        "dbc", "kcd", "sym", "arxml", "ldf", "odx", "blf", "asc", "mf4", "trc",
                        "log", "pcapng", "csv", "jsonl", "fbt", "fbs", "can",
                    ],
                )
                .add_filter("Bus Schemas", &["dbc", "kcd", "sym", "arxml", "ldf", "odx"])
                .add_filter("Bus Traces", &["blf", "asc", "mf4", "trc", "log", "pcapng"]);
        }
    }

    let Some(picked) = builder.blocking_pick_file() else {
        return Ok(None);
    };
    let path = file_path_to_pathbuf(picked)?;
    let meta = fs::metadata(&path).map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if meta.len() > MAX_INLINE_FILE_BYTES {
        return Err(format!(
            "file '{}' is {} bytes (exceeds {} MiB inline bridge limit; open via local Hub stream instead)",
            path.display(),
            meta.len(),
            MAX_INLINE_FILE_BYTES / (1024 * 1024)
        ));
    }
    let bytes = fs::read(&path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unnamed".to_string());

    Ok(Some(OpenedBusFile {
        path: path.to_string_lossy().into_owned(),
        filename,
        size_bytes: meta.len(),
        bytes,
    }))
}

/// Save an exported schema, trace (MF4/BLF/ASC/CSV), or compliance report (JUnit/SARIF/HTML) via native dialog.
#[tauri::command]
fn save_export_file_dialog(
    app: AppHandle,
    default_name: String,
    contents: Vec<u8>,
) -> Result<Option<SavedFileResult>, String> {
    let mut builder = app
        .dialog()
        .file()
        .set_title("Export From Fieldbench Workbench")
        .set_file_name(&default_name);

    if let Some(ext) = Path::new(&default_name).extension().and_then(|e| e.to_str()) {
        builder = builder.add_filter(&format!("{} file", ext.to_ascii_uppercase()), &[ext]);
    }

    let Some(picked) = builder.blocking_save_file() else {
        return Ok(None);
    };
    let path = file_path_to_pathbuf(picked)?;

    // Write via sibling temporary file and rename to avoid half-written artifacts on disk.
    let tmp_path = path.with_extension("fb-tmp");
    fs::write(&tmp_path, &contents)
        .map_err(|e| format!("failed writing temp file '{}': {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed committing '{}': {e}", path.display())
    })?;

    Ok(Some(SavedFileResult {
        path: path.to_string_lossy().into_owned(),
        bytes_written: contents.len(),
    }))
}

/// Enumerate active Linux SocketCAN (`can*`, `vcan*`, `slcan*`) network interfaces.
#[tauri::command]
fn list_socketcan_interfaces() -> Result<Vec<SocketCanInterface>, String> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        let net_dir = Path::new("/sys/class/net");
        let entries = fs::read_dir(net_dir)
            .map_err(|e| format!("failed to scan /sys/class/net: {e}"))?;

        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let iface_dir = entry.path();

            let type_str = fs::read_to_string(iface_dir.join("type")).unwrap_or_default();
            let arphrd: u32 = type_str.trim().parse().unwrap_or(0);
            if arphrd != ARPHRD_CAN {
                continue;
            }

            let operstate = fs::read_to_string(iface_dir.join("operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let mtu: u32 = fs::read_to_string(iface_dir.join("mtu"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(16);
            let is_virtual = name.starts_with("vcan") || !iface_dir.join("device").exists();

            out.push(SocketCanInterface {
                name,
                operstate,
                mtu,
                can_fd_capable: mtu >= 72,
                is_virtual,
                platform_note: None,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(vec![SocketCanInterface {
            name: "slcan0".to_string(),
            operstate: "unavailable".to_string(),
            mtu: 16,
            can_fd_capable: false,
            is_virtual: false,
            platform_note: Some(
                "SocketCAN is Linux-only; use SLCAN serial, UDP-CAN bridge, or built-in EV-600 virtual bus on macOS/Windows."
                    .to_string(),
            ),
        }])
    }
}

fn hub_status_from_state(state: &mut HubSidecarState) -> LocalHubStatus {
    if let Some(child) = state.child.as_mut() {
        match child.try_wait() {
            Ok(Some(_)) => {
                state.child = None;
            }
            Ok(None) => {
                let addr = state.bind_addr.clone();
                let url = addr.as_ref().map(|a| format!("http://{a}"));
                return LocalHubStatus {
                    running: true,
                    pid: Some(child.id()),
                    bind_addr: addr,
                    url,
                    binary: state.binary.clone(),
                };
            }
            Err(_) => {
                state.child = None;
            }
        }
    }

    LocalHubStatus {
        running: false,
        pid: None,
        bind_addr: None,
        url: None,
        binary: state.binary.clone(),
    }
}

/// Start a local loopback `fieldbench serve` (`fb-hub`) sidecar for live SocketCAN streaming and SQLite trace storage.
#[tauri::command]
fn start_local_hub(
    state: State<'_, Mutex<HubSidecarState>>,
    port: Option<u16>,
    cli_path: Option<String>,
    data_dir: Option<String>,
) -> Result<LocalHubStatus, String> {
    let mut guard = state
        .lock()
        .map_err(|_| "hub sidecar mutex poisoned".to_string())?;

    let current = hub_status_from_state(&mut guard);
    if current.running {
        return Ok(current);
    }

    let bind_port = port.unwrap_or(8787);
    let bind_addr = format!("127.0.0.1:{bind_port}");
    let binary = cli_path
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "fieldbench".to_string());

    let mut cmd = Command::new(&binary);
    cmd.arg("serve").arg("--bind").arg(&bind_addr);
    if let Some(dir) = data_dir.filter(|s| !s.trim().is_empty()) {
        cmd.arg("--data-dir").arg(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let child = cmd.spawn().map_err(|e| {
        format!("failed to start local fb-hub sidecar ('{binary} serve --bind {bind_addr}'): {e}")
    })?;

    guard.child = Some(child);
    guard.bind_addr = Some(bind_addr);
    guard.binary = Some(binary);

    Ok(hub_status_from_state(&mut guard))
}

/// Stop the managed local `fb-hub` sidecar process.
#[tauri::command]
fn stop_local_hub(state: State<'_, Mutex<HubSidecarState>>) -> Result<LocalHubStatus, String> {
    let mut guard = state
        .lock()
        .map_err(|_| "hub sidecar mutex poisoned".to_string())?;

    if let Some(mut child) = guard.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    guard.bind_addr = None;
    Ok(hub_status_from_state(&mut guard))
}

/// Query whether the managed local `fb-hub` sidecar is running.
#[tauri::command]
fn local_hub_status(state: State<'_, Mutex<HubSidecarState>>) -> Result<LocalHubStatus, String> {
    let mut guard = state
        .lock()
        .map_err(|_| "hub sidecar mutex poisoned".to_string())?;
    Ok(hub_status_from_state(&mut guard))
}

fn shutdown_sidecar(app: &AppHandle) {
    if let Some(state) = app.try_state::<Mutex<HubSidecarState>>() {
        if let Ok(mut guard) = state.lock() {
            if let Some(mut child) = guard.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(HubSidecarState::default()))
        .invoke_handler(tauri::generate_handler![
            open_bus_file_dialog,
            save_export_file_dialog,
            list_socketcan_interfaces,
            start_local_hub,
            stop_local_hub,
            local_hub_status,
        ])
        .build(tauri::generate_context!())
        .expect("error building Fieldbench Workbench desktop application");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::Exit) {
            shutdown_sidecar(app_handle);
        }
    });
}
