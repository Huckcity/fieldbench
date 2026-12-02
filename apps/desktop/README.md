# Fieldbench Workbench Desktop App (Tauri v2)

Native Linux, macOS, and Windows desktop wrapper around the Fieldbench Workbench frontend (`web/dist`) with native file open/save dialogs, Linux SocketCAN interface discovery, and managed local `fb-hub` sidecar lifecycle.

> **Workspace isolation:** `apps/desktop/src-tauri/Cargo.toml` defines its own standalone `[workspace]` table so the root Rust workspace (`cargo test --workspace`) builds and passes on headless CI servers without installing WebKitGTK or GTK headers.

## IPC Commands Exposed to the Workbench UI

| Command | Purpose |
|---|---|
| `open_bus_file_dialog(category?)` | Native OS file picker filtered for schemas (`.dbc/.arxml/.kcd/.sym/.ldf/.odx`), traces (`.blf/.asc/.mf4/.trc/.log/.pcapng`), STL suites (`.fbt`), or scripts (`.fbs/.can`). |
| `save_export_file_dialog(default_name, contents)` | Atomic temp+rename save dialog for exported schemas, traces, and compliance reports (JUnit/SARIF/HTML). |
| `list_socketcan_interfaces()` | Scans `/sys/class/net` for Linux `ARPHRD_CAN` (`type == 280`) devices, classifying CAN 2.0 (`MTU 16`) vs CAN-FD (`MTU >= 72`) and virtual `vcan*` links. |
| `start_local_hub(port?, cli_path?, data_dir?)` | Spawns `fieldbench serve --bind 127.0.0.1:<port>` as a managed loopback sidecar for live SocketCAN WebSocket streaming. |
| `stop_local_hub()` / `local_hub_status()` | Stops or inspects the managed local sidecar; sidecar is automatically terminated on application exit. |

## Build Prerequisites

### Linux (Debian / Ubuntu / Fedora)

```bash
# Debian / Ubuntu
sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf

# Fedora
sudo dnf install -y webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel librsvg2-devel patchelf
```

### macOS

```bash
xcode-select --install
```

### Windows

- MSVC Build Tools + WebView2 Runtime (pre-installed on Windows 10/11).

### Tauri CLI

```bash
cargo install tauri-cli --version "^2"
```

## Build & Packaging

1. Build the Workbench WASM + static bundle into `web/dist` first.
2. Build the native desktop bundle:

```bash
cd apps/desktop/src-tauri
cargo tauri build
```

Bundle targets configured in `tauri.conf.json`:
- Linux: `.deb`, `.AppImage`
- macOS: `.dmg`
- Windows: `.msi`

## Linux SocketCAN Quick Setup (Virtual Bus)

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0
# For CAN-FD virtual testing (MTU 72):
sudo ip link set vcan0 mtu 72
```
