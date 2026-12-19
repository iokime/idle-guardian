use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const MAX_SPIKE_EVENTS: usize = 1500;
pub const MAX_INPUT_EVENTS: usize = 1500;
pub const HISTORY_LEN: usize = 120;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SystemTime {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
    fn GetLocalTime(lp_system_time: *mut SystemTime);
}

pub fn get_tick_ms() -> u64 {
    unsafe { GetTickCount64() }
}

pub fn local_timestamp_hms_ms() -> String {
    let mut st = SystemTime::default();
    unsafe {
        GetLocalTime(&mut st as *mut SystemTime);
    }
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        st.w_hour, st.w_minute, st.w_second, st.w_milliseconds
    )
}

fn local_datetime_full() -> String {
    let mut st = SystemTime::default();
    unsafe {
        GetLocalTime(&mut st as *mut SystemTime);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        st.w_year,
        st.w_month,
        st.w_day,
        st.w_hour,
        st.w_minute,
        st.w_second,
        st.w_milliseconds
    )
}

pub fn format_bytes_per_sec(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bps < 1024 {
        format!("{} B/s", bps)
    } else if (bps as f64) < MB {
        format!("{:.1} KB/s", (bps as f64) / KB)
    } else if (bps as f64) < GB {
        format!("{:.1} MB/s", (bps as f64) / MB)
    } else {
        format!("{:.2} GB/s", (bps as f64) / GB)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpikeKind {
    Cpu,
    Disk,
    Network,
}

impl SpikeKind {
    pub fn label_pl(self) -> &'static str {
        match self {
            SpikeKind::Cpu => "CPU",
            SpikeKind::Disk => "DYSK",
            SpikeKind::Network => "SIEĆ",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SpikeEvent {
    pub id: u64,
    pub timestamp_str: String,
    pub idle_secs: u64,
    pub kind: SpikeKind,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub value_summary: String,
    pub details: String,
    pub magnitude: f64,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessSnap {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub cpu_pct: f32,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_conns: u32,
    pub remote_endpoints: String,
}

#[derive(Clone, Debug, Default)]
pub struct RecentCpuActive {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub last_active_tick_ms: u64,
    pub cpu_pct_instant: f32,
}

#[derive(Clone, Debug, Default)]
pub struct SystemSummary {
    pub total_cpu_pct: f32,
    pub total_disk_read_bps: u64,
    pub total_disk_write_bps: u64,
    pub total_net_rx_bps: u64,
    pub total_net_tx_bps: u64,
    pub cpu_history: VecDeque<f32>,
    pub disk_history: VecDeque<u64>,
    pub net_history: VecDeque<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InputEventKind {
    LeftDown,
    LeftUp,
    RightDown,
    RightUp,
    MiddleDown,
    MouseMove,
    CursorJump,
}

impl InputEventKind {
    pub fn label_pl(self) -> &'static str {
        match self {
            InputEventKind::LeftDown => "Klik LPM",
            InputEventKind::LeftUp => "Puszczenie LPM",
            InputEventKind::RightDown => "Klik PPM",
            InputEventKind::RightUp => "Puszczenie PPM",
            InputEventKind::MiddleDown => "Klik ŚPM",
            InputEventKind::MouseMove => "Ruch myszy",
            InputEventKind::CursorJump => "Skok kursora!",
        }
    }

    pub fn is_click(self) -> bool {
        matches!(
            self,
            InputEventKind::LeftDown | InputEventKind::RightDown | InputEventKind::MiddleDown
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputOrigin {
    TouchScreen {
        contact_id: u8,
        device_name: String,
    },
    Pen {
        device_name: String,
    },
    SoftwareInjected {
        lower_il: bool,
        suspect_processes: String,
    },
    PhysicalMouse {
        device_name: String,
    },
    Unknown {
        raw_extra: usize,
    },
}

impl InputOrigin {
    pub fn short_label_pl(&self) -> &'static str {
        match self {
            InputOrigin::TouchScreen { .. } => "DOTYK (Ekran)",
            InputOrigin::Pen { .. } => "PIÓRO (Digitizer)",
            InputOrigin::SoftwareInjected { .. } => "PROGRAM (SendInput)",
            InputOrigin::PhysicalMouse { .. } => "MYSZ (Sprzęt HID)",
            InputOrigin::Unknown { .. } => "NIEZNANE",
        }
    }

    pub fn detail_pl(&self) -> String {
        match self {
            InputOrigin::TouchScreen {
                contact_id,
                device_name,
            } => {
                if device_name.is_empty() {
                    format!("Digitizer dotykowy (kontakt #{})", contact_id)
                } else {
                    format!(
                        "Digitizer dotykowy (kontakt #{}, HID: {})",
                        contact_id, device_name
                    )
                }
            }
            InputOrigin::Pen { device_name } => {
                if device_name.is_empty() {
                    "Digitizer pióra / rysik".to_string()
                } else {
                    format!("Digitizer pióra (HID: {})", device_name)
                }
            }
            InputOrigin::SoftwareInjected {
                lower_il,
                suspect_processes,
            } => {
                let il_info = if *lower_il {
                    "wstrzyknięcie z niższego IL"
                } else {
                    "wstrzyknięcie SendInput/mouse_event"
                };
                if suspect_processes.is_empty() {
                    format!("{} | brak widocznego procesu user-mode", il_info)
                } else {
                    format!("{} | Aktywne CPU: {}", il_info, suspect_processes)
                }
            }
            InputOrigin::PhysicalMouse { device_name } => {
                if device_name.is_empty() {
                    "Fizyczna mysz / touchpad HID".to_string()
                } else {
                    format!("Urządzenie HID: {}", device_name)
                }
            }
            InputOrigin::Unknown { raw_extra } => {
                format!("Nieznane źródło (dwExtraInfo=0x{:X})", raw_extra)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct MouseInputEvent {
    pub id: u64,
    pub timestamp_str: String,
    pub idle_secs_before: u64,
    pub kind: InputEventKind,
    pub x: i32,
    pub y: i32,
    pub is_bottom_zone: bool,
    pub screen_zone: String,
    pub origin: InputOrigin,
    pub target_process: String,
    pub target_window: String,
    pub foreground_process: String,
}

#[derive(Clone, Debug)]
pub struct MonitorConfig {
    pub only_idle_filter: bool,
    pub idle_threshold_secs: u64,
    pub log_mouse_moves: bool,
    pub cpu_spike_threshold_pct: f32,
    pub disk_spike_threshold_bps: u64,
    pub net_spike_threshold_bps: u64,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            only_idle_filter: false,
            idle_threshold_secs: 15,
            log_mouse_moves: true,
            cpu_spike_threshold_pct: 6.0,
            disk_spike_threshold_bps: 512 * 1024,
            net_spike_threshold_bps: 64 * 1024,
        }
    }
}

#[derive(Debug, Default)]
pub struct AppState {
    pub summary: SystemSummary,
    pub spikes: VecDeque<SpikeEvent>,
    pub inputs: VecDeque<MouseInputEvent>,
    pub top_processes: Vec<ProcessSnap>,
    pub recent_cpu_active: Vec<RecentCpuActive>,
    pub config: MonitorConfig,
    pub touch_clicks_count: u64,
    pub injected_clicks_count: u64,
    pub hardware_mouse_clicks_count: u64,
    pub bottom_screen_events_count: u64,
    pub sysmon_alive: bool,
    pub inputmon_alive: bool,
}

impl AppState {
    pub fn push_spike(&mut self, ev: SpikeEvent) {
        self.spikes.push_front(ev);
        if self.spikes.len() > MAX_SPIKE_EVENTS {
            self.spikes.truncate(MAX_SPIKE_EVENTS);
        }
    }

    pub fn push_input(&mut self, ev: MouseInputEvent) {
        if ev.is_bottom_zone {
            self.bottom_screen_events_count = self.bottom_screen_events_count.saturating_add(1);
        }
        if ev.kind.is_click() {
            match &ev.origin {
                InputOrigin::TouchScreen { .. } | InputOrigin::Pen { .. } => {
                    self.touch_clicks_count = self.touch_clicks_count.saturating_add(1);
                }
                InputOrigin::SoftwareInjected { .. } => {
                    self.injected_clicks_count = self.injected_clicks_count.saturating_add(1);
                }
                InputOrigin::PhysicalMouse { .. } => {
                    self.hardware_mouse_clicks_count =
                        self.hardware_mouse_clicks_count.saturating_add(1);
                }
                InputOrigin::Unknown { .. } => {}
            }
        }
        self.inputs.push_front(ev);
        if self.inputs.len() > MAX_INPUT_EVENTS {
            self.inputs.truncate(MAX_INPUT_EVENTS);
        }
    }
}

pub struct SharedContext {
    pub state: Mutex<AppState>,
    pub paused: AtomicBool,
    pub shutdown: AtomicBool,
    pub last_input_tick_ms: AtomicU64,
    pub armed_since_tick_ms: AtomicU64,
    pub next_id: AtomicU64,
}

impl SharedContext {
    pub fn new() -> Arc<Self> {
        let now = get_tick_ms();
        Arc::new(Self {
            state: Mutex::new(AppState::default()),
            paused: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            last_input_tick_ms: AtomicU64::new(now),
            armed_since_tick_ms: AtomicU64::new(now),
            next_id: AtomicU64::new(1),
        })
    }

    pub fn next_event_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn current_idle_secs(&self, now_tick_ms: u64) -> u64 {
        let last = self.last_input_tick_ms.load(Ordering::Relaxed);
        now_tick_ms.saturating_sub(last) / 1000
    }

    pub fn reset_and_arm(&self, now_tick_ms: u64) {
        self.last_input_tick_ms.store(now_tick_ms, Ordering::Relaxed);
        self.armed_since_tick_ms
            .store(now_tick_ms, Ordering::Relaxed);
        self.paused.store(false, Ordering::Relaxed);

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.spikes.clear();
        st.inputs.clear();
        st.touch_clicks_count = 0;
        st.injected_clicks_count = 0;
        st.hardware_mouse_clicks_count = 0;
        st.bottom_screen_events_count = 0;
    }

    pub fn export_report_pl(&self) -> String {
        let now_ms = get_tick_ms();
        let armed_ms = self.armed_since_tick_ms.load(Ordering::Relaxed);
        let session_secs = now_ms.saturating_sub(armed_ms) / 1000;
        let idle_now = self.current_idle_secs(now_ms);
        let is_paused = self.paused.load(Ordering::Relaxed);

        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let idle_thresh = st.config.idle_threshold_secs;

        let mut idle_touch_events = 0u64;
        let mut idle_touch_bottom = 0u64;
        let mut idle_injected_events = 0u64;
        let mut idle_injected_bottom = 0u64;
        let mut idle_hw_mouse_events = 0u64;

        for ev in &st.inputs {
            if ev.idle_secs_before >= idle_thresh {
                match &ev.origin {
                    InputOrigin::TouchScreen { .. } | InputOrigin::Pen { .. } => {
                        idle_touch_events += 1;
                        if ev.is_bottom_zone {
                            idle_touch_bottom += 1;
                        }
                    }
                    InputOrigin::SoftwareInjected { .. } => {
                        idle_injected_events += 1;
                        if ev.is_bottom_zone {
                            idle_injected_bottom += 1;
                        }
                    }
                    InputOrigin::PhysicalMouse { .. } => {
                        idle_hw_mouse_events += 1;
                    }
                    InputOrigin::Unknown { .. } => {}
                }
            }
        }

        let mut out = String::with_capacity(16 * 1024);
        let _ = writeln!(out, "======================================================================");
        let _ = writeln!(out, "  RAPORT DIAGNOSTYCZNY — IDLE STRAŻNIK (idle-guardian.exe)");
        let _ = writeln!(out, "======================================================================");
        let _ = writeln!(out, "Data wygenerowania : {}", local_datetime_full());
        let _ = writeln!(
            out,
            "Czas sesji od uzbr.: {}m {:02}s (aktualny czas bezczynności: {}m {:02}s)",
            session_secs / 60,
            session_secs % 60,
            idle_now / 60,
            idle_now % 60
        );
        let _ = writeln!(
            out,
            "Status monitorów   : SysMon={}, InputMon={}, Stan={}",
            if st.sysmon_alive { "AKTYWNY" } else { "NIEAKTYWNY" },
            if st.inputmon_alive { "AKTYWNY" } else { "NIEAKTYWNY" },
            if is_paused { "WSTRZYMANO (PAUZA)" } else { "MONITOROWANIE" }
        );
        let _ = writeln!(
            out,
            "Prywatność         : BRAK monitorowania klawiatury (wyłącznie mysz/dotyk i telemetria CPU/Dysk/Sieć)"
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "--- 1. WERDYKT DIAGNOSTYCZNY (DOTYK vs PROGRAM vs MYSZ) --------------");
        let _ = writeln!(
            out,
            "  Kliknięcia z ekranu dotykowego / rysika : {} (w tym zdarzenia po >={}s idle: {}, dół ekranu: {})",
            st.touch_clicks_count, idle_thresh, idle_touch_events, idle_touch_bottom
        );
        let _ = writeln!(
            out,
            "  Kliknięcia wstrzyknięte programowo      : {} (w tym zdarzenia po >={}s idle: {}, dół ekranu: {})",
            st.injected_clicks_count, idle_thresh, idle_injected_events, idle_injected_bottom
        );
        let _ = writeln!(
            out,
            "  Kliknięcia z fizycznej myszy HID        : {} (zdarzenia po >={}s idle: {})",
            st.hardware_mouse_clicks_count, idle_thresh, idle_hw_mouse_events
        );
        let _ = writeln!(
            out,
            "  Wszystkie zdarzenia na dole ekranu      : {}",
            st.bottom_screen_events_count
        );
        let _ = writeln!(out);

        if st.touch_clicks_count > 0 || idle_touch_events > 0 {
            let _ = writeln!(
                out,
                "  [!] WNIOSEK — EKRAN DOTYKOWY (GHOST TOUCH):"
            );
            let _ = writeln!(
                out,
                "      Wykryto sygnały opatrzone sprzętową sygnaturą digitizera dotykowego Windows."
            );
            if idle_touch_bottom > 0 || st.bottom_screen_events_count > 0 {
                let _ = writeln!(
                    out,
                    "      Zdarzenia występują w dolnej strefie ekranu — bardzo typowy objaw uszkodzonego"
                );
                let _ = writeln!(
                    out,
                    "      lub zakłócanego elektrycznie digitizera dotykowego (zwłaszcza przy dolnej ramce)."
                );
            }
            let _ = writeln!(
                out,
                "      Zalecenie: W Menedżerze urządzeń -> 'Urządzenia interfejsu HID' wyłącz pozycję"
            );
            let _ = writeln!(
                out,
                "      'Ekran dotykowy zgodny z HID' (HID-compliant touch screen) i sprawdź czy problem ustąpi."
            );
        }

        if st.injected_clicks_count > 0 || idle_injected_events > 0 {
            let _ = writeln!(
                out,
                "  [!] WNIOSEK — PROGRAMOWE WSTRZYKNIĘCIE (SendInput / mouse_event):"
            );
            let _ = writeln!(
                out,
                "      Wykryto sztuczne kliknięcia lub ruchy kursora wygenerowane przez oprogramowanie"
            );
            let _ = writeln!(
                out,
                "      (flaga systemowa LLMHF_INJECTED). Sprawdź kolumnę 'Aktywne CPU' przy zdarzeniach poniżej."
            );
        }

        if st.touch_clicks_count == 0
            && idle_touch_events == 0
            && st.injected_clicks_count == 0
            && idle_injected_events == 0
        {
            let _ = writeln!(
                out,
                "  [i] WNIOSEK: Dotychczas nie zarejestrowano ani kliknięć z ekranu dotykowego,"
            );
            let _ = writeln!(
                out,
                "      ani programowych wstrzyknięć SendInput. Kliknij 'Uzbrój / Wyczyść' i pozostaw"
            );
            let _ = writeln!(
                out,
                "      komputer bez dotykania myszy na kilka minut, aż wystąpi anomalia."
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "--- 2. BIEŻĄCE ZUŻYCIE ZASOBÓW SYSTEMOWYCH ---------------------------");
        let _ = writeln!(
            out,
            "  CPU ogółem : {:.1}% | Dysk R: {} / W: {} | Sieć DL: {} / UL: {}",
            st.summary.total_cpu_pct,
            format_bytes_per_sec(st.summary.total_disk_read_bps),
            format_bytes_per_sec(st.summary.total_disk_write_bps),
            format_bytes_per_sec(st.summary.total_net_rx_bps),
            format_bytes_per_sec(st.summary.total_net_tx_bps)
        );
        let _ = writeln!(out);

        let _ = writeln!(
            out,
            "--- 3. ZDARZENIA MYSZY I DOTYKU (najnowsze {} z {}) -----------------",
            st.inputs.len().min(200),
            st.inputs.len()
        );
        if st.inputs.is_empty() {
            let _ = writeln!(out, "  (brak zarejestrowanych zdarzeń)");
        } else {
            for ev in st.inputs.iter().take(200) {
                let _ = writeln!(
                    out,
                    "  [{}] #{} | idle={}s | {} | {} | ({}, {}) [{}] | cel: {} ({}) | tło/fg: {} | {}",
                    ev.timestamp_str,
                    ev.id,
                    ev.idle_secs_before,
                    ev.kind.label_pl(),
                    ev.origin.short_label_pl(),
                    ev.x,
                    ev.y,
                    ev.screen_zone,
                    ev.target_process,
                    ev.target_window,
                    ev.foreground_process,
                    ev.origin.detail_pl()
                );
            }
        }
        let _ = writeln!(out);

        let _ = writeln!(
            out,
            "--- 4. NAGŁE SKOKI ZASOBÓW: CPU / DYSK / SIEĆ (najnowsze {} z {}) ---",
            st.spikes.len().min(200),
            st.spikes.len()
        );
        if st.spikes.is_empty() {
            let _ = writeln!(out, "  (brak zarejestrowanych skoków)");
        } else {
            for sp in st.spikes.iter().take(200) {
                let _ = writeln!(
                    out,
                    "  [{}] #{} | idle={}s | [{}] {} (PID {}) | {} | {} | ścieżka: {}",
                    sp.timestamp_str,
                    sp.id,
                    sp.idle_secs,
                    sp.kind.label_pl(),
                    sp.process_name,
                    sp.pid,
                    sp.value_summary,
                    sp.details,
                    sp.exe_path
                );
            }
        }
        let _ = writeln!(out);

        let _ = writeln!(
            out,
            "--- 5. MIGAWKA AKTYWNYCH PROCESÓW (top {}) ---------------------------",
            st.top_processes.len().min(25)
        );
        for p in st.top_processes.iter().take(25) {
            let _ = writeln!(
                out,
                "  PID {:>6} | {:<26} | CPU {:>5.1}% | R {:>10} | W {:>10} | Sieć: {} poł. ({}) | {}",
                p.pid,
                p.name,
                p.cpu_pct,
                format_bytes_per_sec(p.disk_read_bps),
                format_bytes_per_sec(p.disk_write_bps),
                p.net_conns,
                if p.remote_endpoints.is_empty() {
                    "-"
                } else {
                    &p.remote_endpoints
                },
                p.exe_path
            );
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_win32_time_and_formatting() {
        let t1 = get_tick_ms();
        assert!(t1 > 0);
        let ts = local_timestamp_hms_ms();
        assert_eq!(ts.len(), 12, "unexpected timestamp format: {}", ts);
        assert_eq!(&ts[2..3], ":");
        assert_eq!(&ts[5..6], ":");
        assert_eq!(&ts[8..9], ".");

        assert_eq!(format_bytes_per_sec(0), "0 B/s");
        assert_eq!(format_bytes_per_sec(512), "512 B/s");
        assert_eq!(format_bytes_per_sec(2048), "2.0 KB/s");
        assert_eq!(format_bytes_per_sec(5 * 1024 * 1024), "5.0 MB/s");
    }

    #[test]
    fn test_app_state_counters_and_truncation() {
        let mut st = AppState::default();
        assert_eq!(st.config.idle_threshold_secs, 15);
        assert!(st.config.log_mouse_moves);

        st.push_input(MouseInputEvent {
            id: 1,
            timestamp_str: "12:00:00.000".to_string(),
            idle_secs_before: 45,
            kind: InputEventKind::LeftDown,
            x: 500,
            y: 1050,
            is_bottom_zone: true,
            screen_zone: "DÓŁ EKRANU (97%)".to_string(),
            origin: InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#VID_27C6".to_string(),
            },
            target_process: "explorer.exe".to_string(),
            target_window: "Pasek zadań".to_string(),
            foreground_process: "explorer.exe".to_string(),
        });

        st.push_input(MouseInputEvent {
            id: 2,
            timestamp_str: "12:00:01.000".to_string(),
            idle_secs_before: 46,
            kind: InputEventKind::LeftDown,
            x: 400,
            y: 300,
            is_bottom_zone: false,
            screen_zone: "ŚRODEK".to_string(),
            origin: InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes: "4321 updater.exe (8.5%)".to_string(),
            },
            target_process: "explorer.exe".to_string(),
            target_window: "Pulpit".to_string(),
            foreground_process: "explorer.exe".to_string(),
        });

        // LeftUp should NOT increment click counters
        st.push_input(MouseInputEvent {
            id: 3,
            timestamp_str: "12:00:01.050".to_string(),
            idle_secs_before: 0,
            kind: InputEventKind::LeftUp,
            x: 400,
            y: 300,
            is_bottom_zone: false,
            screen_zone: "ŚRODEK".to_string(),
            origin: InputOrigin::PhysicalMouse {
                device_name: "HID#Mouse".to_string(),
            },
            target_process: "explorer.exe".to_string(),
            target_window: "Pulpit".to_string(),
            foreground_process: "explorer.exe".to_string(),
        });

        assert_eq!(st.touch_clicks_count, 1);
        assert_eq!(st.injected_clicks_count, 1);
        assert_eq!(st.hardware_mouse_clicks_count, 0);
        assert_eq!(st.bottom_screen_events_count, 1);
        assert_eq!(st.inputs.front().unwrap().id, 3);
    }

    #[test]
    fn test_shared_context_report_and_reset() {
        let ctx = SharedContext::new();
        let id1 = ctx.next_event_id();
        let id2 = ctx.next_event_id();
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);

        {
            let mut st = ctx.state.lock().unwrap();
            st.sysmon_alive = true;
            st.inputmon_alive = true;
            st.push_input(MouseInputEvent {
                id: id1,
                timestamp_str: "12:10:00.000".to_string(),
                idle_secs_before: 120,
                kind: InputEventKind::LeftDown,
                x: 800,
                y: 1060,
                is_bottom_zone: true,
                screen_zone: "DÓŁ EKRANU".to_string(),
                origin: InputOrigin::TouchScreen {
                    contact_id: 1,
                    device_name: "HID#Touch".to_string(),
                },
                target_process: "explorer.exe".to_string(),
                target_window: "Taskbar".to_string(),
                foreground_process: "explorer.exe".to_string(),
            });
        }

        let report = ctx.export_report_pl();
        assert!(report.contains("GHOST TOUCH"));
        assert!(report.contains("DOTYK (Ekran)"));

        let now = get_tick_ms();
        ctx.paused.store(true, Ordering::Relaxed);
        ctx.reset_and_arm(now + 5000);
        assert!(!ctx.paused.load(Ordering::Relaxed));
        assert_eq!(ctx.current_idle_secs(now + 8500), 3);

        let st = ctx.state.lock().unwrap();
        assert_eq!(st.touch_clicks_count, 0);
        assert!(st.inputs.is_empty());
        assert!(st.sysmon_alive);
    }
}
