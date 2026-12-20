# Idle Guardian

> **A ~886 KB zero-dependency Windows ghost touch & `SendInput` phantom click detector, idle CPU / disk / network spike monitor, and reversible Windows telemetry & marketing debloat utility built in pure Rust + Win32 FFI.**

[![Release](https://img.shields.io/badge/Release-v0.5.0-3FB950?style=flat-square)](https://github.com/iokime/idle-guardian/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0078D6?style=flat-square)](#quickstart--download)
[![Language](https://img.shields.io/badge/Rust-Pure%20std%20%2B%20Win32%20FFI-orange?style=flat-square)](#building-from-source-offline)
[![Dependencies](https://img.shields.io/badge/Dependencies-0%20External%20Crates-brightgreen?style=flat-square)](#ultra-lightweight--privacy-guarantees)
[![Privacy](https://img.shields.io/badge/Privacy-Zero%20Keyboard%20Hooks-success?style=flat-square)](#ultra-lightweight--privacy-guarantees)
[![Debloat](https://img.shields.io/badge/Debloat-19%20Reversible%20Toggles-A371F7?style=flat-square)](#windows-debloat-telemetry--marketing-opt-out)
[![UI Language](https://img.shields.io/badge/UI-EN%20%7C%20PL%20Live%20Switch-58A6FF?style=flat-square)](#polish-overview--wersja-polska)

**[Download Latest Release (`idle-guardian.exe` v0.5.0)](https://github.com/iokime/idle-guardian/releases/latest)** · **[Diagnostic Guide](#diagnostic-interpretation-guide)** · **[Windows Debloat](#windows-debloat-telemetry--marketing-opt-out)** · **[CLI & Offline Build](#cli-flags--offline-build)** · **[Wersja polska (PL)](#polish-overview--wersja-polska)**

---

## Why Idle Guardian? (Problem & Solution)

When a Windows laptop or desktop starts clicking on its own while idle—especially along the taskbar or bottom screen edge—or suddenly spins up fans, disk activity, or network traffic minutes after you step away, standard Task Manager views rarely catch the culprit in the act.

**Idle Guardian** solves idle Windows forensics and background noise elimination in a single portable executable:

1. **Phantom Click & Cursor Movement Forensics (Ghost Touch vs `SendInput` vs Physical HID Mouse)**
   - Distinguishes hardware **touchscreen digitizer events** (`MI_WP_SIGNATURE` + RawInput `UsagePage 0x0D` — classic *Ghost Touch* symptoms near the bottom bezel/taskbar) from **programmatic software injections** (`LLMHF_INJECTED` / `LLMHF_LOWER_IL_INJECTED` via `SendInput` / `mouse_event` or zero-handle `WM_INPUT`, correlated with active CPU processes) and **physical HID mouse / touchpad input** (`UsagePage 0x01 / Usage 0x02`).
   - Highlights bottom-edge screen activity (`BOTTOM (NN%)`) so you can immediately tell whether your touchscreen panel is failing or a background app is hijacking your cursor.
2. **Idle CPU, Disk & Network EMA Spike Monitor**
   - Continuously tracks per-process exponential moving averages (EMA) and flags sudden idle resource surges: **CPU** (`>= +6%` above baseline), **Disk I/O** (`>= 512 KB/s` and `>= 2x` baseline), and **Network traffic** (`>= 64 KB/s`) automatically attributed to processes holding active external TCP/UDP `IP:Port` connections.
3. **Reversible Windows Debloat, Telemetry & Marketing Opt-Out (`v0.5.0`)**
   - Inspect, disable, or restore **8 background Windows services** (via native `advapi32` SCM FFI) and **11 Microsoft telemetry, analytics & marketing Registry toggles**—including a **1-click opt-out** for all Microsoft telemetry & marketing consents, with transparent explanations of each item's purpose and exact impact if disabled.
4. **Interactive Forensic UX**
   - **Right-Click Copy Menu**: Right-click any row on any tab to copy the **full row** or **any individual field** (`.exe` path, PID, remote `IP:Port`, suspect process, origin, service/registry ID) straight to the Windows clipboard (UTF-16).
   - **Clicked Row Pinning Under Cursor**: Left- or right-clicking any row automatically pins it stationary under your cursor across all 4 tabs—incoming events keep recording in memory and live process metrics update *in-place* without shifting rows away from your mouse.
   - **Persistent Process Whitelist (`Whitelist (N)`)**: Right-click any trusted process to mute its CPU/Disk/Network spike alerts and exclude it from `SendInput` suspect attribution (`idle-guardian-whitelist.txt`, written only on explicit user edits).

---

## Visual Tour (`PL | EN` Live Bilingual UI)

### Clicks & Mouse Forensics (`TOUCH` vs `PROGRAM (SendInput)` vs `MOUSE (HID)`)

![Idle Guardian Clicks and Mouse Forensics in English](docs/screenshots/inputs_en.png)

### Idle Resource Spikes (`CPU` / `DISK` / `NETWORK` + Live Sparklines)

![Idle Guardian Resource Spikes in English](docs/screenshots/spikes_en.png)

### Reversible Windows Debloat, Telemetry & Marketing Opt-Out

![Idle Guardian Windows Debloat and Telemetry Opt-Out in English](docs/screenshots/debloat_en.png)

---

## Windows Debloat, Telemetry & Marketing Opt-Out

The **Debloat** tab operates directly through native Win32 `advapi32.dll` Service Control Manager (`OpenSCManagerW` / `ChangeServiceConfigW` / `ControlService`) and Registry APIs (`RegCreateKeyExW` / `RegSetValueExW` / `RegDeleteValueW`)—**never spawning external PowerShell, `sc.exe`, or `reg.exe` processes**. Every single item is **100% reversible** via double-click or right-click.

### 8 Background Windows Services (`Service` — `[Admin]`)
| Service ID | Display Name | Idle Impact & What Disabling Does |
| :--- | :--- | :--- |
| **`DiagTrack`** | Connected User Experiences and Telemetry | Primary Windows diagnostic & usage telemetry uploader (frequent idle disk/network spikes). Disabling stops Microsoft telemetry uploads, Windows Insider enrollment, and Feedback Hub telemetry. |
| **`dmwappushservice`** | WAP Push Message Routing Service | Companion telemetry/MDM push routing service paired with `DiagTrack`. |
| **`WerSvc`** | Windows Error Reporting Service | Uploads crash dumps and error reports to Microsoft in the background. |
| **`SysMain`** | SysMain (Superfetch) | Preloads apps into RAM and reorganizes disk layout while idle (can cause heavy idle disk thrashing). |
| **`WSearch`** | Windows Search | Runs `SearchIndexer.exe` background content indexing (a top cause of idle CPU & disk spikes). File searches still work without content index, just slower. |
| **`MapsBroker`** | Downloaded Maps Manager | Background checking/updating of offline Windows Maps data. |
| **`RetailDemo`** | Retail Demo Service | Storefront retail demonstration service (safe to disable on all personal/work PCs). |
| **`WSAIFabricSvc`** | Windows AI Fabric Service | Windows 11 24H2+ background AI service (gracefully shown as *Not installed* on earlier Windows builds). |

### 11 Reversible Telemetry, Analytics & Marketing Registry Toggles (`Registry`)
- **Non-Admin Per-User Consents (`HKCU` — work immediately without UAC elevation)**:
  1. **Advertising ID & Tailored Marketing Experiences** (`reg_advertising_marketing`) — Disables app Advertising ID profiling, diagnostic-based tailored ads, and SIUF feedback prompts.
  2. **Start Menu, Lock Screen & Settings Tips / Ads** (`reg_tips_ads`) — Stops `ContentDeliveryManager` promoted tiles, lock-screen tips, and account marketing notifications.
  3. **Silent Promoted Store App Installs** (`reg_silent_apps`) — Prevents Windows from silently downloading and installing sponsored consumer Store apps while idle.
  4. **Inking, Typing & App-Launch Tracking** (`reg_inking_activity`) — Stops implicit ink/typing personalization harvesting and Start app-launch tracking.
  5. **Bing Web Search & Suggestions in Start Menu** (`reg_bing_search`) — Keeps Start Menu search strictly local with zero background Bing web queries.
  6. **Windows Copilot** (`reg_copilot`) — Disables the Windows 11 Copilot sidebar integration via user policy.
  7. **Widgets & News / Interests Feed** (`reg_widgets_news`) — Disables background taskbar Widgets / MSN news feed processes (`Widgets.exe` / WebView2).
  8. **Background Store (UWP) Apps** (`reg_bg_uwp`) — Blocks UWP Store apps from waking and running background tasks while idle.
- **System-Wide Policies (`HKLM` — `[Admin]`)**:
  9. **Microsoft Telemetry & Diagnostic Data (`AllowTelemetry`)** (`reg_telemetry`) — Enforces minimum `AllowTelemetry = 0` policy and blocks feedback notifications.
  10. **Activity History Upload & Cloud Consumer Features** (`reg_activity_upload`) — Disables `UploadUserActivities` and `DisableWindowsConsumerFeatures` cloud promotions.
  11. **Delivery Optimization P2P Uploads** (`reg_delivery_opt`) — Disables peer-to-peer background Windows Update uploads (`DODownloadMode = 0`, direct HTTP updates only).

> **1-Click Privacy & Marketing Opt-Out:** Right-click anywhere in the **Debloat** tab and select **"Disable all Microsoft telemetry & marketing consents"**. Idle Guardian immediately applies all per-user `HKCU` privacy/marketing opt-outs (even without UAC) and, when run as Administrator, also disables all `HKLM` telemetry policies and telemetry services (`DiagTrack`, `dmwappushservice`, `WerSvc`, `WSAIFabricSvc`).

---

## Ultra-Lightweight & Privacy Guarantees

Idle Guardian is engineered specifically to remain invisible during idle diagnostics without polluting measurements:

- **~886 KB Single Native `.exe`** — Zero runtime frameworks, zero Electron/WebView2, zero installers, embedded high-DPI multi-size icon and `AlphaBlend` toolbar icons.
- **Zero External Cargo Dependencies** — `[dependencies]` in `Cargo.toml` is completely empty; compiles purely with Rust `std` and direct Win32 `extern "system"` FFI (`kernel32`, `user32`, `gdi32`, `msimg32`, `comctl32`, `dwmapi`, `uxtheme`, `comdlg32`, `advapi32`, `ntdll`, `iphlpapi`).
- **Near-Zero Runtime Footprint** — **0% GPU** (pure GDI + native Win32 owner-drawn controls), **<0.05% CPU**, and **0 B/s idle disk I/O** (all telemetry stays in memory until you explicitly save a report or edit the whitelist).
- **Strict Zero-Keylogging Privacy** — Never registers keyboard hooks, keystroke window messages, key-state polling APIs, or keyboard HID RawInput devices. Only pointer/digitizer events and OS process/network/service counters are inspected.

---

## Diagnostic Interpretation Guide

### 1. Clicks & Mouse Tab — Identifying What Clicked During Idle

| Origin / Badge | Technical Detection Signal | Root Cause & Recommended Fix |
| :--- | :--- | :--- |
| **`TOUCH (Screen)`** / `PEN (Digitizer)` | Hardware digitizer signature (`MI_WP_SIGNATURE = 0xFF5157xx`) paired with HID Touch Digitizer RawInput (`UsagePage 0x0D`). | **Failing or noisy touchscreen panel (Ghost Touch)**—often triggered near the bottom bezel or by power-adapter interference. Open *Device Manager → Human Interface Devices → HID-compliant touch screen* and choose **Disable device** to confirm and stop phantom clicks. |
| **`BOTTOM (NN%)`** | Pointer coordinates fall within the lower **18%** of the screen (taskbar / bottom bezel zone). | Counted and highlighted separately in the header banner (`Bottom screen: N`) to isolate edge digitizer faults or taskbar auto-clickers immediately. |
| **`PROGRAM (SendInput)`** | Low-level mouse hook flags `LLMHF_INJECTED` or `LLMHF_LOWER_IL_INJECTED`, or `WM_INPUT` with `hDevice == 0`. | **Background software automation, overlay, updater, remote desktop, or adware** programmatically calling `SendInput` / `mouse_event`. Check the **Details / Suspect** column and Inspector pane for processes consuming CPU at the exact injection millisecond. |
| **`MOUSE (HID)`** | Genuine hardware HID mouse or touchpad controller packet (`UsagePage 0x01, Usage 0x02`). | **Physical mouse or touchpad input** (e.g., optical sensor jitter on a glossy desk, failing microswitch, or noisy trackpad). Temporarily unplug an external mouse during a test run to isolate. |

### 2. Resource Spikes Tab — Catching Idle Background Surges

| Spike Type | Detection Threshold (vs Process EMA Baseline) | Captured Forensic Context |
| :--- | :--- | :--- |
| **`CPU`** | Sudden surge `>= +6.0%` CPU above the process's idle EMA baseline. | Process name, PID, exact `%` jump, system CPU %, active remote IPs (if any), and full `.exe` path. |
| **`DISK`** | Read + write throughput `>= 512 KB/s` and `>= 2.0x` process baseline. | Read MB/s, Write MB/s, baseline comparison, PID, and full `.exe` path. |
| **`NETWORK`** | Total network spike `>= 64 KB/s` (DL + UL) attributed to active TCP/UDP sockets. | Download/Upload rates, remote `IP:Port` endpoints, new connection count, PID, and `.exe` path. |

---

## Quickstart & Download

1. Download **`idle-guardian.exe`** from **[GitHub Releases (`v0.5.0`)](https://github.com/iokime/idle-guardian/releases/latest)** (Windows 10 / 11 64-bit `x86_64`).
2. Launch `idle-guardian.exe` (run **as Administrator** for full system executable paths and `[Admin]` service/`HKLM` debloat controls).
3. Click **`Arm / Clear`** (`Uzbrój / Wyczyść`), step away without touching the mouse or screen, and let the system sit idle for several minutes.
4. When you return, click **`Pause / Resume`** (or simply click any row to pin it under your cursor), right-click to copy paths/IPs or whitelist trusted processes, or click **`Save .txt Report`** to export a full diagnostic report.
5. Toggle **`Idle only (>= 15s)`** to filter out your own cursor movements from before you stepped away, or switch languages anytime using the top-right **`PL | EN`** toggle.

---

## CLI Flags & Offline Build

### Diagnostic CLI Flags

```powershell
# Launch live GUI (default Polish or specify --lang en)
.\idle-guardian.exe --lang en

# Open directly on the Debloat tab
.\idle-guardian.exe --tab debloat

# Run a 2.5-second automated telemetry & hook verification self-test
.\idle-guardian.exe --self-test self-test-report.txt | Out-Default

# Launch GUI populated with deterministic sample scenarios (for evaluation / screenshots)
.\idle-guardian.exe --preview --lang en --tab debloat --select-row 0
```

Supported flags:
- `--self-test [output_file]` — Starts telemetry and mouse/RawInput subsystems briefly, verifies health, writes a diagnostic report, and exits with `SELF_TEST_RESULT: PASS`.
- `--preview` — Launches the GUI in isolated demonstration mode without starting live hooks or background monitors.
- `--lang pl|en` — Sets initial UI language (`pl` or `en`).
- `--tab inputs|spikes|processes|debloat` — Selects the initial tab.
- `--select-row <index>` — Pre-selects a table row so the Inspector pane displays full details immediately.

### Building from Source (Offline)

Requires the Rust MSVC toolchain (`x86_64-pc-windows-msvc`) and Windows SDK (`rc.exe` for embedding `assets/app.ico`). Because there are zero external crate dependencies, builds and tests run cleanly offline:

```powershell
cargo test --offline
cargo build --release --offline
```

Output binary: `target\release\idle-guardian.exe`.

---

## Polish Overview / Wersja polska

**Idle Guardian (`idle-guardian.exe`, `v0.5.0`)** to ultralekki, natywny program diagnostyczny i optymalizacyjny dla systemu Windows 10 / 11 (czysty Rust + Win32 FFI, **zero zewnętrznych zależności**, ~886 KB, 0% GPU, <0,05% CPU i 0 B/s zapisu na dysk w trakcie czuwania):

1. **Źródło kliknięć i ruchów kursora w bezczynności (`Kliknięcia i Mysz`)** — jednoznacznie odróżnia uszkodzony ekran dotykowy (**`DOTYK (Ekran)` / Ghost Touch**, szczególnie w dolnych 18% ekranu przy pasku zadań `DÓŁ (NN%)`) od programowego wstrzyknięcia (**`PROGRAM (SendInput)`**) oraz fizycznej myszy/touchpada (**`MYSZ (Sprzęt HID)`**).
2. **Nagłe skoki obciążenia CPU, dysku i sieci (`Nagłe Skoki: CPU / Dysk / Sieć`)** — wylicza bazową średnią kroczącą (EMA) procesów i rejestruje wybicia wraz z pełną ścieżką `.exe`, PID oraz zdalnymi adresami `IP:Port`.
3. **Odwracalny Debloat usług Windows, telemetrii i zgód marketingowych (`Debloat` — 19 pozycji)**:
   - **8 usług systemowych Windows (`Usługa` `[Admin]`)**: `DiagTrack`, `dmwappushservice`, `WerSvc`, `SysMain` (Superfetch), `WSearch` (indeksowanie), `MapsBroker`, `RetailDemo`, `WSAIFabricSvc` — bezpośrednie zatrzymywanie i wyłączanie/przywracanie przez natywne Win32 SCM bez uruchamiania PowerShella.
   - **11 odwracalnych przełączników prywatności i marketingu w Rejestrze (`Rejestr`)**: blokada telemetrii `AllowTelemetry`, identyfikatora reklamowego (`Advertising ID`), reklam i sugestii w Menu Start/ekranie blokady, cichych instalacji sponsorowanych gier ze Sklepu, śledzenia pisania, przesyłania historii aktywności, Bing w Menu Start, Windows Copilot, Widżetów/Wiadomości, wysyłania aktualizacji P2P (`Delivery Optimization`) oraz działania aplikacji UWP w tle. Pozycje użytkownika (`HKCU`) działają natychmiast nawet bez uprawnień Administratora!
   - **Wyłączenie całej telemetrii i zgód marketingowych Microsoft jednym kliknięciem**: kliknij PPM w zakładce `Debloat` i wybierz *„Wyłącz całą telemetrię i zgody marketingowe Microsoft”*. Każda zmiana ma dokładny opis działania oraz skutków wyłączenia i może zostać w każdej chwili cofnięta dwuklikiem lub z menu PPM.
4. **Wygodna praca z tabelami i Biała lista procesów**:
   - **Kopiowanie pod PPM** — kopiowanie całego wiersza lub wybranego pojedynczego pola (ścieżka `.exe`, PID, `IP:Port`, podejrzany proces, ID usługi/rejestru) do schowka Windows.
   - **Przypinanie klikniętego wiersza pod kursorem** — kliknięcie LPM/PPM zamraża wiersz dokładnie pod myszą we wszystkich 4 zakładkach (w *Procesach na żywo* liczby aktualizują się w miejscu bez uciekania wiersza spod kursora).
   - **Trwała Biała lista (`Biała lista (N)`)** — wyciszanie skoków dla zaufanych procesów (`idle-guardian-whitelist.txt` zapisywany obok `.exe` tylko przy zmianie).
   - **Przełącznik `PL | EN` na żywo** — natychmiastowa zmiana języka całego interfejsu, opisów Debloat i raportów `.txt`.

> **Gwarancja prywatności:** Program **nie używa żadnych hooków klawiatury**, komunikatów klawiszy, odczytu stanu klawiszy ani urządzeń RawInput klawiatury — i w żaden sposób nie loguje wpisywanych znaków.

### Podgląd interfejsu po polsku (`PL`)

![Idle Guardian — zakładka Kliknięcia i Mysz po polsku](docs/screenshots/inputs_pl.png)

![Idle Guardian — zakładka Nagłe Skoki CPU, Dysk i Sieć po polsku](docs/screenshots/spikes_pl.png)

![Idle Guardian — zakładka Debloat usług i telemetrii Windows po polsku](docs/screenshots/debloat_pl.png)

### Szybki start (PL)

1. Pobierz plik **`idle-guardian.exe`** z sekcji **[Releases (v0.5.0)](https://github.com/iokime/idle-guardian/releases/latest)**.
2. Uruchom program (najlepiej jako Administrator, aby widzieć pełne ścieżki procesów systemowych i przełączać usługi `[Admin]` w zakładce `Debloat`), kliknij **`Uzbrój / Wyczyść`** i odejdź od komputera.
3. Po powrocie kliknij **`Pauza / Wznów`** (lub kliknij dowolny wiersz, aby przypiąć go pod kursorem), sprawdź szczegóły w dolnym panelu Inspektora albo wyeksportuj pełny raport przyciskiem **`Zapisz raport .txt`**.
