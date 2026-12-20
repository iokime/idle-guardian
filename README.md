# Idle Guardian (`Idle Strażnik`)

> **A ~730 KB zero-dependency Windows ghost touch detector, phantom click diagnostics tool, `SendInput` injection detector, and idle CPU / disk / network spike monitor built in pure Rust + Win32 FFI.**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0078D6?style=flat-square)](#quickstart--download)
[![Language](https://img.shields.io/badge/Rust-Pure%20std%20%2B%20Win32%20FFI-orange?style=flat-square)](#building-from-source-offline)
[![Dependencies](https://img.shields.io/badge/Dependencies-0%20External%20Crates-brightgreen?style=flat-square)](#ultra-lightweight--privacy-guarantees)
[![Privacy](https://img.shields.io/badge/Privacy-Zero%20Keyboard%20Hooks-success?style=flat-square)](#ultra-lightweight--privacy-guarantees)
[![UI Language](https://img.shields.io/badge/UI-EN%20%7C%20PL%20Live%20Switch-58A6FF?style=flat-square)](#polish-overview--wersja-polska)

**[Download Latest Release (`idle-guardian.exe` v0.3.0)](https://github.com/iokime/idle-guardian/releases/latest)** · **[Diagnostic Guide](#diagnostic-interpretation-guide)** · **[CLI & Offline Build](#cli-flags--offline-build)** · **[Wersja polska (PL)](#polish-overview--wersja-polska)**

---

## Why Idle Guardian? (Problem & Solution)

When a Windows laptop or desktop starts clicking on its own while idle—especially along the taskbar or bottom screen edge—or suddenly spins up fans, disk activity, or network traffic minutes after you step away, standard Task Manager views rarely catch the culprit in the act.

**Idle Guardian** (`Idle Strażnik`) solves two forensic Windows diagnostics problems in a single portable executable:

1. **Phantom Click & Cursor Movement Forensics (Ghost Touch vs `SendInput` vs Physical HID Mouse)**
   - Distinguishes hardware **touchscreen digitizer events** (`MI_WP_SIGNATURE` + RawInput `UsagePage 0x0D` — classic *Ghost Touch* symptoms near the bottom bezel/taskbar) from **programmatic software injections** (`LLMHF_INJECTED` / `LLMHF_LOWER_IL_INJECTED` via `SendInput` / `mouse_event` or zero-handle `WM_INPUT`, correlated with active CPU processes) and **physical HID mouse / touchpad input** (`UsagePage 0x01 / Usage 0x02`).
   - Highlights bottom-edge screen activity (`BOTTOM (NN%)`) so you can immediately tell whether your touchscreen panel is failing or a background app is hijacking your cursor.
2. **Idle CPU, Disk & Network EMA Spike Monitor**
   - Continuously tracks per-process exponential moving averages (EMA) and flags sudden idle resource surges: **CPU** (`>= +6%` above baseline), **Disk I/O** (`>= 512 KB/s` and `>= 2x` baseline), and **Network traffic** (`>= 64 KB/s`) automatically attributed to processes holding active external TCP/UDP `IP:Port` connections.
3. **Interactive Forensic UX (`v0.3.0`)**
   - **Right-Click Copy Menu**: Right-click any row on any tab to copy the **full row** or **any individual field** (`.exe` path, PID, remote `IP:Port`, suspect process, origin, window title) straight to the Windows clipboard (UTF-16).
   - **Clicked Row Pinning Under Cursor**: Left- or right-clicking any row automatically pins it stationary under your cursor across all 3 tabs—incoming events continue recording in the background, and live process metrics update *in-place* without re-sorting or shifting rows away from your mouse (click empty table space or **`📌 Unpin row`** to resume).
   - **Persistent Process Whitelist**: Right-click any trusted background process to add/remove it from the whitelist (`idle-guardian-whitelist.txt` saved next to the `.exe` only on explicit edits), suppressing its CPU/Disk/Network spike alerts and `SendInput` suspect attribution; manage entries anytime from the **`Whitelist (N)`** toolbar button.

---

## Visual Tour (`PL | EN` Live Bilingual UI)

### Clicks & Mouse Forensics (`TOUCH` vs `PROGRAM (SendInput)` vs `MOUSE (HID)`)

![Idle Guardian Clicks and Mouse Forensics in English](docs/screenshots/inputs_en.png)

### Idle Resource Spikes (`CPU` / `DISK` / `NETWORK` + Live Sparklines)

![Idle Guardian Resource Spikes in English](docs/screenshots/spikes_en.png)

---

## Ultra-Lightweight & Privacy Guarantees

Idle Guardian is engineered specifically to remain invisible during idle diagnostics without polluting measurements:

- **~730 KB Single Native `.exe`** — Zero runtime frameworks, zero Electron/WebView2, zero installers.
- **Zero External Cargo Dependencies** — `[dependencies]` in `Cargo.toml` is completely empty; compiles purely with Rust `std` and direct Win32 `extern "system"` FFI (`kernel32`, `user32`, `gdi32`, `comctl32`, `dwmapi`, `uxtheme`, `comdlg32`, `ntdll`, `iphlpapi`).
- **Near-Zero Runtime Footprint** — **0% GPU** (pure GDI + native Win32 owner-drawn controls), **<0.05% CPU**, and **0 B/s idle disk I/O** (all telemetry stays in memory until you explicitly click **Save .txt Report**).
- **Strict Zero-Keylogging Privacy** — Never registers keyboard hooks, keystroke window messages, key-state polling APIs, or keyboard HID RawInput devices. Only pointer/digitizer events and OS process/network counters are inspected.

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

1. Download **`idle-guardian.exe`** from **[GitHub Releases (`v0.3.0`)](https://github.com/iokime/idle-guardian/releases/latest)** (Windows 10 / 11 64-bit `x86_64`).
2. Launch `idle-guardian.exe` (run **as Administrator** if you want full executable paths and process correlation for elevated services).
3. Click **`Arm / Clear`** (`Uzbrój / Wyczyść`), step away without touching the mouse or screen, and let the system sit idle for several minutes.
4. When you return, click **`Pause / Resume`** to freeze the log, inspect any highlighted row in the bottom Inspector pane, or click **`Save .txt Report`** to export a full bilingual-ready forensic report.
5. Toggle **`Idle only (>= 15s)`** to filter out your own cursor movements from before you stepped away, or switch languages anytime using the top-right **`PL | EN`** toggle.

---

## CLI Flags & Offline Build

### Diagnostic CLI Flags

```powershell
# Launch live GUI (default Polish or specify --lang en)
.\idle-guardian.exe --lang en

# Run a 2.5-second automated telemetry & hook verification self-test
.\idle-guardian.exe --self-test self-test-report.txt | Out-Default

# Launch GUI populated with deterministic sample scenarios (for evaluation / screenshots)
.\idle-guardian.exe --preview --lang en --tab inputs --select-row 0
```

Supported flags:
- `--self-test [output_file]` — Starts telemetry and mouse/RawInput subsystems briefly, verifies health, writes a diagnostic report, and exits with `SELF_TEST_RESULT: PASS`.
- `--preview` — Launches the GUI in isolated demonstration mode without starting live hooks or background monitors.
- `--lang pl|en` — Sets initial UI language (`pl` or `en`).
- `--tab inputs|spikes|processes` — Selects the initial diagnostic tab.
- `--select-row <index>` — Pre-selects a table row so the Inspector pane displays full details immediately.

### Building from Source (Offline)

Requires the Rust MSVC toolchain (`x86_64-pc-windows-msvc`). Because there are zero external crate dependencies, builds and tests run cleanly offline:

```powershell
cargo test --offline
cargo build --release --offline
```

Output binary: `target\release\idle-guardian.exe`.

---

## Polish Overview / Wersja polska

**Idle Strażnik (`idle-guardian.exe`)** to ultralekki, natywny program diagnostyczny dla systemu Windows (czysty Rust + Win32 FFI, **zero zewnętrznych zależności**, ~730 KB, 0% GPU, <0,05% CPU i 0 B/s zapisu na dysk w trakcie czuwania), który w czasie rzeczywistym wykrywa:

1. **Źródło kliknięć i ruchów kursora w bezczynności** — jednoznacznie odróżnia uszkodzony ekran dotykowy (**`DOTYK (Ekran)` / Ghost Touch**, szczególnie w dolnych 18% ekranu przy pasku zadań `DÓŁ (NN%)`) od programowego wstrzyknięcia (**`PROGRAM (SendInput)`**) oraz fizycznej myszy/touchpada (**`MYSZ (Sprzęt HID)`**).
2. **Nagłe skoki obciążenia CPU, dysku i sieci (`Nagłe Skoki: CPU / Dysk / Sieć`)** — wylicza bazową średnią kroczącą (EMA) procesów i rejestruje wybicia wraz z pełną ścieżką `.exe`, PID oraz zdalnymi adresami `IP:Port`.
3. **Menu kontekstowe PPM, przypinanie wierszy i Biała lista procesów (`v0.3.0`)**:
   - **Kopiowanie pod prawym przyciskiem myszy (PPM)** — kliknij PPM na dowolny wiersz w dowolnej zakładce, aby jednym kliknięciem skopiować cały wiersz lub wybrane pojedyncze pole (ścieżkę `.exe`, PID, adres `IP:Port`, podejrzany proces, okno docelowe) do schowka Windows.
   - **Przypinanie klikniętego wiersza pod kursorem** — kliknięcie LPM lub PPM zamraża pozycję wybranego wiersza dokładnie pod kursorem we wszystkich 3 zakładkach (nowe zdarzenia nadal zapisują się w tle, a wartości CPU/dysku/sieci w `Procesach na żywo` odświeżają się w miejscu bez uciekania listy spod myszy; kliknij puste tło tabeli lub przycisk **`📌 Odepnij wiersz`**, aby wznowić przewijanie).
   - **Trwała Biała lista procesów (`Biała lista (N)`)** — kliknij PPM na zaufany proces i wybierz *Dodaj do białej listy (ignoruj)*, aby wyciszyć jego skoki CPU/dysku/sieci oraz wykluczyć go z podejrzanych procesów `SendInput` (lista zapisuje się w pliku `idle-guardian-whitelist.txt` obok `.exe` wyłącznie w momencie edycji).
4. **Przełącznik `PL | EN` na żywo** — w prawym górnym rogu paska zakładek pozwala natychmiast przełączać cały interfejs, tabele, inspektora oraz eksportowany raport `.txt` pomiędzy językiem polskim i angielskim.

> **Gwarancja prywatności:** Program **nie używa żadnych hooków klawiatury**, komunikatów klawiszy, odczytu stanu klawiszy ani urządzeń RawInput klawiatury — i w żaden sposób nie loguje wpisywanych znaków.

### Podgląd interfejsu po polsku (`PL`)

![Idle Strażnik — zakładka Kliknięcia i Mysz po polsku](docs/screenshots/inputs_pl.png)

![Idle Strażnik — zakładka Nagłe Skoki CPU, Dysk i Sieć po polsku](docs/screenshots/spikes_pl.png)

### Szybki start (PL)

1. Pobierz plik **`idle-guardian.exe`** z sekcji **[Releases (v0.3.0)](https://github.com/iokime/idle-guardian/releases/latest)**.
2. Uruchom program (najlepiej jako Administrator, aby widzieć pełne ścieżki procesów systemowych), kliknij **`Uzbrój / Wyczyść`** i odejdź od komputera.
3. Po powrocie kliknij **`Pauza / Wznów`**, sprawdź podświetlone wiersze (oraz panel Inspektora na dole okna) lub wyeksportuj log przyciskiem **`Zapisz raport .txt`**.
