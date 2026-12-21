use std::sync::atomic::Ordering;

use crate::types::{
    format_bytes_per_sec, get_tick_ms, AuditEntry, AuditKind, DebloatKind, DebloatServiceEntry,
    InputEventKind, InputOrigin, Lang, MouseInputEvent, NetAlertLevel, NetConnEntry, NetDirection,
    NetZone, ProcessSnap, ServiceRunState, ServiceStartMode, SharedContext, SignatureStatus,
    SpikeEvent, SpikeKind,
};

const MB: u64 = 1024 * 1024;
const KB: u64 = 1024;

pub fn populate_preview_context(ctx: &SharedContext) {
    let now_ms = get_tick_ms();
    ctx.paused.store(false, Ordering::Relaxed);
    ctx.last_input_tick_ms
        .store(now_ms.saturating_sub(184_000), Ordering::Relaxed);
    ctx.armed_since_tick_ms
        .store(now_ms.saturating_sub(620_000), Ordering::Relaxed);

    let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
    st.sysmon_alive = true;
    st.inputmon_alive = true;
    st.inputs.clear();
    st.spikes.clear();
    st.top_processes.clear();
    st.net_connections.clear();
    st.net_alerts_count = 0;
    st.audit_entries.clear();
    st.debloat_services.clear();
    st.touch_clicks_count = 0;
    st.injected_clicks_count = 0;
    st.hardware_mouse_clicks_count = 0;
    st.bottom_screen_events_count = 0;

    // 1. Input events (pushed oldest-first so newest appears at row 0)
    let input_events = [
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:15:10.112".to_string(),
            idle_secs_before: 0,
            kind: InputEventKind::MouseMove,
            x: 412,
            y: 260,
            is_bottom_zone: false,
            screen_zone: "Góra ekranu (24% wys.)".to_string(),
            origin: InputOrigin::PhysicalMouse {
                device_name: "HID#VID_046D&PID_C52B&MI_00".to_string(),
            },
            target_process: r"explorer.exe (PID 2412 | C:\Windows\explorer.exe)".to_string(),
            target_window: r#""Desktop" [Progman]"#.to_string(),
            foreground_process: "explorer.exe (PID 2412)".to_string(),
        },
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:15:11.408".to_string(),
            idle_secs_before: 0,
            kind: InputEventKind::LeftDown,
            x: 412,
            y: 260,
            is_bottom_zone: false,
            screen_zone: "Góra ekranu (24% wys.)".to_string(),
            origin: InputOrigin::PhysicalMouse {
                device_name: "HID#VID_046D&PID_C52B&MI_00".to_string(),
            },
            target_process: r"explorer.exe (PID 2412 | C:\Windows\explorer.exe)".to_string(),
            target_window: r#""Desktop" [Progman]"#.to_string(),
            foreground_process: "explorer.exe (PID 2412)".to_string(),
        },
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:16:12.640".to_string(),
            idle_secs_before: 61,
            kind: InputEventKind::MouseMove,
            x: 640,
            y: 412,
            is_bottom_zone: false,
            screen_zone: "Środek ekranu (38% wys.)".to_string(),
            origin: InputOrigin::SoftwareInjected {
                lower_il: true,
                suspect_processes: "6190 OverlayHelper.exe (8.6%)".to_string(),
            },
            target_process: r"OverlayHelper.exe (PID 6190 | C:\Program Files\DisplayUtility\OverlayHelper.exe)".to_string(),
            target_window: r#""Display Overlay" [OverlayWnd]"#.to_string(),
            foreground_process: "notepad.exe (PID 5104)".to_string(),
        },
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:16:43.825".to_string(),
            idle_secs_before: 92,
            kind: InputEventKind::LeftDown,
            x: 960,
            y: 540,
            is_bottom_zone: false,
            screen_zone: "Środek ekranu (50% wys.)".to_string(),
            origin: InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes: "4812 UpdaterService.exe (14.2%)".to_string(),
            },
            target_process: r"notepad.exe (PID 5104 | C:\Windows\System32\notepad.exe)".to_string(),
            target_window: r#""notes.txt - Notepad" [Notepad]"#.to_string(),
            foreground_process: "notepad.exe (PID 5104)".to_string(),
        },
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:18:15.104".to_string(),
            idle_secs_before: 184,
            kind: InputEventKind::CursorJump,
            x: 1190,
            y: 1048,
            is_bottom_zone: true,
            screen_zone: "DÓŁ EKRANU (97% wys.)".to_string(),
            origin: InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#VID_27C6&PID_0111&Col01".to_string(),
            },
            target_process: r"explorer.exe (PID 2412 | C:\Windows\explorer.exe)".to_string(),
            target_window: r#""Taskbar" [Shell_TrayWnd]"#.to_string(),
            foreground_process: "notepad.exe (PID 5104)".to_string(),
        },
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:18:15.158".to_string(),
            idle_secs_before: 184,
            kind: InputEventKind::LeftUp,
            x: 1184,
            y: 1052,
            is_bottom_zone: true,
            screen_zone: "DÓŁ EKRANU (97% wys.)".to_string(),
            origin: InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#VID_27C6&PID_0111&Col01".to_string(),
            },
            target_process: r"explorer.exe (PID 2412 | C:\Windows\explorer.exe)".to_string(),
            target_window: r#""Taskbar" [Shell_TrayWnd]"#.to_string(),
            foreground_process: "notepad.exe (PID 5104)".to_string(),
        },
        MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:18:15.120".to_string(),
            idle_secs_before: 184,
            kind: InputEventKind::LeftDown,
            x: 1184,
            y: 1052,
            is_bottom_zone: true,
            screen_zone: "DÓŁ EKRANU (97% wys.)".to_string(),
            origin: InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#VID_27C6&PID_0111&Col01".to_string(),
            },
            target_process: r"explorer.exe (PID 2412 | C:\Windows\explorer.exe)".to_string(),
            target_window: r#""Taskbar" [Shell_TrayWnd]"#.to_string(),
            foreground_process: "notepad.exe (PID 5104)".to_string(),
        },
    ];

    for ev in input_events {
        st.push_input(ev);
    }

    // 2. Resource spikes (5 realistic scenarios, pushed oldest-first)
    let ti_r = 9 * MB + 600 * KB;
    let ti_w = 6 * MB + 100 * KB;
    let si_r = 18 * MB + 400 * KB;
    let si_w = 4 * MB + 200 * KB;
    let net_dl = 4 * MB + 800 * KB;
    let net_ul = 1 * MB + 200 * KB;

    let spikes = [
        SpikeEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:16:46.210".to_string(),
            idle_secs: 95,
            kind: SpikeKind::Disk,
            pid: 8296,
            process_name: "TiWorker.exe".to_string(),
            exe_path: r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack\TiWorker.exe"
                .to_string(),
            value_summary: format!(
                "Odczyt: {} | Zapis: {}",
                format_bytes_per_sec(ti_r),
                format_bytes_per_sec(ti_w)
            ),
            details: format!(
                "Łącznie dysk: {} (tło przed skokiem: 48.0 KB/s)",
                format_bytes_per_sec(ti_r + ti_w)
            ),
            value_summary_en: format!(
                "Read: {} | Write: {}",
                format_bytes_per_sec(ti_r),
                format_bytes_per_sec(ti_w)
            ),
            details_en: format!(
                "Total disk: {} (baseline before spike: 48.0 KB/s)",
                format_bytes_per_sec(ti_r + ti_w)
            ),
            magnitude: (ti_r + ti_w) as f64,
        },
        SpikeEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:17:33.490".to_string(),
            idle_secs: 142,
            kind: SpikeKind::Cpu,
            pid: 7104,
            process_name: "TelemetryAgent.exe".to_string(),
            exe_path: r"C:\Windows\System32\TelemetryAgent.exe".to_string(),
            value_summary: "CPU: 13.4% (skok z 0.2%)".to_string(),
            details: "Wzrost o +13.2 pkt proc. (CPU systemu: 15.8%) | Aktywne IP: 203.0.113.19:443"
                .to_string(),
            value_summary_en: "CPU: 13.4% (spike from 0.2%)".to_string(),
            details_en: "+13.2 pp surge (System CPU: 15.8%) | Active IP: 203.0.113.19:443"
                .to_string(),
            magnitude: 13.4,
        },
        SpikeEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:17:55.105".to_string(),
            idle_secs: 164,
            kind: SpikeKind::Network,
            pid: 5540,
            process_name: "CloudSyncAgent.exe".to_string(),
            exe_path: r"C:\Program Files\CloudSync\CloudSyncAgent.exe".to_string(),
            value_summary: format!(
                "DL: {} | UL: {}",
                format_bytes_per_sec(net_dl),
                format_bytes_per_sec(net_ul)
            ),
            details: "Zdalne IP: 198.51.100.75:443 (nowe poł.: 2, aktywne: 3) | Tło sieci: 2.1 KB/s"
                .to_string(),
            value_summary_en: format!(
                "DL: {} | UL: {}",
                format_bytes_per_sec(net_dl),
                format_bytes_per_sec(net_ul)
            ),
            details_en:
                "Remote IP: 198.51.100.75:443 (new conns: 2, active: 3) | Network baseline: 2.1 KB/s"
                    .to_string(),
            magnitude: (net_dl + net_ul) as f64,
        },
        SpikeEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:18:19.340".to_string(),
            idle_secs: 188,
            kind: SpikeKind::Disk,
            pid: 3420,
            process_name: "SearchIndexer.exe".to_string(),
            exe_path: r"C:\Windows\System32\SearchIndexer.exe".to_string(),
            value_summary: format!(
                "Odczyt: {} | Zapis: {}",
                format_bytes_per_sec(si_r),
                format_bytes_per_sec(si_w)
            ),
            details: format!(
                "Łącznie dysk: {} (tło przed skokiem: 12.4 KB/s)",
                format_bytes_per_sec(si_r + si_w)
            ),
            value_summary_en: format!(
                "Read: {} | Write: {}",
                format_bytes_per_sec(si_r),
                format_bytes_per_sec(si_w)
            ),
            details_en: format!(
                "Total disk: {} (baseline before spike: 12.4 KB/s)",
                format_bytes_per_sec(si_r + si_w)
            ),
            magnitude: (si_r + si_w) as f64,
        },
        SpikeEvent {
            id: ctx.next_event_id(),
            timestamp_str: "14:18:46.780".to_string(),
            idle_secs: 215,
            kind: SpikeKind::Cpu,
            pid: 4812,
            process_name: "UpdaterService.exe".to_string(),
            exe_path: r"C:\Program Files\Common Files\Updater\UpdaterService.exe".to_string(),
            value_summary: "CPU: 24.8% (skok z 0.6%)".to_string(),
            details: "Wzrost o +24.2 pkt proc. (CPU systemu: 27.4%) | Aktywne IP: 203.0.113.42:443"
                .to_string(),
            value_summary_en: "CPU: 24.8% (spike from 0.6%)".to_string(),
            details_en: "+24.2 pp surge (System CPU: 27.4%) | Active IP: 203.0.113.42:443"
                .to_string(),
            magnitude: 24.8,
        },
    ];

    for sp in spikes {
        st.push_spike(sp);
    }

    // 3. System summary & 60 sparkline samples
    st.summary.total_cpu_pct = 24.8;
    st.summary.total_disk_read_bps = si_r;
    st.summary.total_disk_write_bps = si_w;
    st.summary.total_net_rx_bps = net_dl;
    st.summary.total_net_tx_bps = net_ul;

    st.summary.cpu_history.clear();
    st.summary.disk_history.clear();
    st.summary.net_history.clear();

    for i in 0..60 {
        let cpu = match i {
            0..=35 => 1.0 + ((i % 5) as f32) * 0.15,
            36..=42 => 2.5 + ((i - 36) as f32) * 1.8,
            43..=47 => 13.4 - ((i - 43) as f32) * 1.9,
            48..=53 => 3.0 + ((i - 48) as f32) * 1.5,
            _ => 12.0 + ((i - 54) as f32) * 2.56,
        };
        let disk = match i {
            0..=30 => 10 * KB + ((i % 4) as u64) * KB,
            31..=38 => 2 * MB + ((i - 31) as u64) * 2 * MB,
            39..=48 => 140 * KB,
            _ => 4 * MB + ((i - 49) as u64) * (1750 * KB),
        };
        let net = match i {
            0..=38 => 2 * KB + ((i % 3) as u64) * 512,
            39..=47 => 800 * KB + ((i - 39) as u64) * 650 * KB,
            48..=54 => 180 * KB,
            _ => 2 * MB + ((i - 55) as u64) * 800 * KB,
        };
        st.summary.cpu_history.push_back(cpu);
        st.summary.disk_history.push_back(disk);
        st.summary.net_history.push_back(net);
    }

    // 4. Top active processes (8 realistic processes)
    st.top_processes = vec![
        ProcessSnap {
            pid: 4812,
            name: "UpdaterService.exe".to_string(),
            exe_path: r"C:\Program Files\Common Files\Updater\UpdaterService.exe".to_string(),
            cpu_pct: 24.8,
            disk_read_bps: 420 * KB,
            disk_write_bps: 185 * KB,
            net_conns: 2,
            remote_endpoints: "203.0.113.42:443".to_string(),
        },
        ProcessSnap {
            pid: 7104,
            name: "TelemetryAgent.exe".to_string(),
            exe_path: r"C:\Windows\System32\TelemetryAgent.exe".to_string(),
            cpu_pct: 13.4,
            disk_read_bps: 96 * KB,
            disk_write_bps: 24 * KB,
            net_conns: 1,
            remote_endpoints: "203.0.113.19:443".to_string(),
        },
        ProcessSnap {
            pid: 3420,
            name: "SearchIndexer.exe".to_string(),
            exe_path: r"C:\Windows\System32\SearchIndexer.exe".to_string(),
            cpu_pct: 4.6,
            disk_read_bps: si_r,
            disk_write_bps: si_w,
            net_conns: 0,
            remote_endpoints: String::new(),
        },
        ProcessSnap {
            pid: 5540,
            name: "CloudSyncAgent.exe".to_string(),
            exe_path: r"C:\Program Files\CloudSync\CloudSyncAgent.exe".to_string(),
            cpu_pct: 3.2,
            disk_read_bps: 640 * KB,
            disk_write_bps: 910 * KB,
            net_conns: 3,
            remote_endpoints: "198.51.100.75:443".to_string(),
        },
        ProcessSnap {
            pid: 8296,
            name: "TiWorker.exe".to_string(),
            exe_path: r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack\TiWorker.exe"
                .to_string(),
            cpu_pct: 2.4,
            disk_read_bps: ti_r,
            disk_write_bps: ti_w,
            net_conns: 0,
            remote_endpoints: String::new(),
        },
        ProcessSnap {
            pid: 6190,
            name: "OverlayHelper.exe".to_string(),
            exe_path: r"C:\Program Files\DisplayUtility\OverlayHelper.exe".to_string(),
            cpu_pct: 8.6,
            disk_read_bps: 16 * KB,
            disk_write_bps: 4 * KB,
            net_conns: 0,
            remote_endpoints: String::new(),
        },
        ProcessSnap {
            pid: 2412,
            name: "explorer.exe".to_string(),
            exe_path: r"C:\Windows\explorer.exe".to_string(),
            cpu_pct: 1.1,
            disk_read_bps: 12 * KB,
            disk_write_bps: 2 * KB,
            net_conns: 0,
            remote_endpoints: String::new(),
        },
        ProcessSnap {
            pid: 1180,
            name: "svchost.exe".to_string(),
            exe_path: r"C:\Windows\System32\svchost.exe".to_string(),
            cpu_pct: 0.6,
            disk_read_bps: 8 * KB,
            disk_write_bps: 4 * KB,
            net_conns: 2,
            remote_endpoints: "198.51.100.12:443".to_string(),
        },
    ];

    let lang = ctx.launch_options().initial_lang;
    let pick = |pl: &str, en: &str| -> String {
        match lang {
            Lang::Pl => pl.to_string(),
            Lang::En => en.to_string(),
        }
    };

    // 4b. Network connections & alerts (generic/synthetic demo scenarios)
    st.net_connections = vec![
        NetConnEntry {
            id: ctx.next_event_id(),
            protocol: "TCP".to_string(),
            direction: NetDirection::Inbound,
            zone: NetZone::Lan,
            alert: NetAlertLevel::High,
            alert_reason_pl: "Przychodzące połączenie na otwarty port!".to_string(),
            alert_reason_en: "Inbound connection to local listening port!".to_string(),
            pid: 6420,
            process_name: "RemoteControlAgent.exe".to_string(),
            exe_path: r"C:\ProgramData\RemoteSupport\RemoteControlAgent.exe".to_string(),
            local_addr: "192.168.1.45:5985".to_string(),
            remote_addr: "192.168.1.112:52418".to_string(),
            state_str: "ESTABLISHED".to_string(),
            first_seen_ms: now_ms.saturating_sub(12_000),
            idle_secs_when_opened: 172,
            is_unsigned: true,
        },
        NetConnEntry {
            id: ctx.next_event_id(),
            protocol: "TCP".to_string(),
            direction: NetDirection::Outbound,
            zone: NetZone::External,
            alert: NetAlertLevel::Warning,
            alert_reason_pl: "Połączenie zewn. otwarte w bezczynności (164s idle) • Niepodpisany .exe".to_string(),
            alert_reason_en: "External connection opened during idle (164s idle) • Unsigned .exe".to_string(),
            pid: 4812,
            process_name: "UpdaterService.exe".to_string(),
            exe_path: r"C:\Program Files\Common Files\Updater\UpdaterService.exe".to_string(),
            local_addr: "192.168.1.45:54190".to_string(),
            remote_addr: "203.0.113.42:443".to_string(),
            state_str: "ESTABLISHED".to_string(),
            first_seen_ms: now_ms.saturating_sub(20_000),
            idle_secs_when_opened: 164,
            is_unsigned: true,
        },
        NetConnEntry {
            id: ctx.next_event_id(),
            protocol: "TCP".to_string(),
            direction: NetDirection::Listening,
            zone: NetZone::AnyInterface,
            alert: NetAlertLevel::Warning,
            alert_reason_pl: "Niepodpisany proces nasłuchuje na wszystkich interfejsach (0.0.0.0)".to_string(),
            alert_reason_en: "Unsigned process listening on all interfaces (0.0.0.0)".to_string(),
            pid: 6420,
            process_name: "RemoteControlAgent.exe".to_string(),
            exe_path: r"C:\ProgramData\RemoteSupport\RemoteControlAgent.exe".to_string(),
            local_addr: "0.0.0.0:5985".to_string(),
            remote_addr: "*:*".to_string(),
            state_str: "LISTEN".to_string(),
            first_seen_ms: now_ms.saturating_sub(600_000),
            idle_secs_when_opened: 0,
            is_unsigned: true,
        },
        NetConnEntry {
            id: ctx.next_event_id(),
            protocol: "UDP".to_string(),
            direction: NetDirection::Listening,
            zone: NetZone::AnyInterface,
            alert: NetAlertLevel::Info,
            alert_reason_pl: "Proces spoza System32 nasłuchuje na 0.0.0.0".to_string(),
            alert_reason_en: "Non-System32 process listening on 0.0.0.0".to_string(),
            pid: 5540,
            process_name: "CloudSyncAgent.exe".to_string(),
            exe_path: r"C:\Program Files\CloudSync\CloudSyncAgent.exe".to_string(),
            local_addr: "0.0.0.0:21027".to_string(),
            remote_addr: "*:*".to_string(),
            state_str: "UDP".to_string(),
            first_seen_ms: now_ms.saturating_sub(600_000),
            idle_secs_when_opened: 0,
            is_unsigned: false,
        },
        NetConnEntry {
            id: ctx.next_event_id(),
            protocol: "TCP".to_string(),
            direction: NetDirection::Outbound,
            zone: NetZone::External,
            alert: NetAlertLevel::None,
            alert_reason_pl: String::new(),
            alert_reason_en: String::new(),
            pid: 5540,
            process_name: "CloudSyncAgent.exe".to_string(),
            exe_path: r"C:\Program Files\CloudSync\CloudSyncAgent.exe".to_string(),
            local_addr: "192.168.1.45:53902".to_string(),
            remote_addr: "198.51.100.75:443".to_string(),
            state_str: "ESTABLISHED".to_string(),
            first_seen_ms: now_ms.saturating_sub(420_000),
            idle_secs_when_opened: 0,
            is_unsigned: false,
        },
        NetConnEntry {
            id: ctx.next_event_id(),
            protocol: "TCP".to_string(),
            direction: NetDirection::Outbound,
            zone: NetZone::External,
            alert: NetAlertLevel::None,
            alert_reason_pl: String::new(),
            alert_reason_en: String::new(),
            pid: 1180,
            process_name: "svchost.exe".to_string(),
            exe_path: r"C:\Windows\System32\svchost.exe".to_string(),
            local_addr: "192.168.1.45:53114".to_string(),
            remote_addr: "198.51.100.12:443".to_string(),
            state_str: "ESTABLISHED".to_string(),
            first_seen_ms: now_ms.saturating_sub(580_000),
            idle_secs_when_opened: 0,
            is_unsigned: false,
        },
    ];
    st.net_alerts_count = st
        .net_connections
        .iter()
        .filter(|c| c.alert >= NetAlertLevel::Warning)
        .count();

    // 4c. Security & Persistence Audit (Unsigned processes, 3rd-party services, Startup entries)
    st.audit_entries = vec![
        AuditEntry {
            kind: AuditKind::UnsignedProcess,
            name: "RemoteControlAgent.exe".to_string(),
            detail: "PID 6420".to_string(),
            exe_path: r"C:\ProgramData\RemoteSupport\RemoteControlAgent.exe".to_string(),
            command_line: r#""C:\ProgramData\RemoteSupport\RemoteControlAgent.exe" --daemon"#.to_string(),
            signature: SignatureStatus::NotSigned,
            signer: String::new(),
        },
        AuditEntry {
            kind: AuditKind::UnsignedProcess,
            name: "OverlayHelper.exe".to_string(),
            detail: "PID 6190".to_string(),
            exe_path: r"C:\Program Files\DisplayUtility\OverlayHelper.exe".to_string(),
            command_line: r#""C:\Program Files\DisplayUtility\OverlayHelper.exe" --tray"#.to_string(),
            signature: SignatureStatus::Untrusted,
            signer: "Self-Signed Test Certificate".to_string(),
        },
        AuditEntry {
            kind: AuditKind::ThirdPartyService,
            name: "UpdaterService".to_string(),
            detail: pick(
                "Usługa: UpdaterSvc (Uruchomiona / Auto)",
                "Service: UpdaterSvc (Running / Auto)",
            ),
            exe_path: r"C:\Program Files\Common Files\Updater\UpdaterService.exe".to_string(),
            command_line: r#""C:\Program Files\Common Files\Updater\UpdaterService.exe" /service"#.to_string(),
            signature: SignatureStatus::NotSigned,
            signer: String::new(),
        },
        AuditEntry {
            kind: AuditKind::ThirdPartyService,
            name: "CloudSyncSvc".to_string(),
            detail: pick(
                "Usługa: CloudSyncSvc (Uruchomiona / Auto)",
                "Service: CloudSyncSvc (Running / Auto)",
            ),
            exe_path: r"C:\Program Files\CloudSync\CloudSyncAgent.exe".to_string(),
            command_line: r#""C:\Program Files\CloudSync\CloudSyncAgent.exe" --service"#.to_string(),
            signature: SignatureStatus::Valid,
            signer: "CloudSync Vendor Authority".to_string(),
        },
        AuditEntry {
            kind: AuditKind::StartupEntry,
            name: "DisplayOverlayHelper".to_string(),
            detail: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            exe_path: r"C:\Program Files\DisplayUtility\OverlayHelper.exe".to_string(),
            command_line: r#""C:\Program Files\DisplayUtility\OverlayHelper.exe" --minimized"#.to_string(),
            signature: SignatureStatus::Untrusted,
            signer: "Self-Signed Test Certificate".to_string(),
        },
        AuditEntry {
            kind: AuditKind::StartupEntry,
            name: "RemoteSupportTray".to_string(),
            detail: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            exe_path: r"C:\ProgramData\RemoteSupport\RemoteControlAgent.exe".to_string(),
            command_line: r#""C:\ProgramData\RemoteSupport\RemoteControlAgent.exe" --autostart"#.to_string(),
            signature: SignatureStatus::NotSigned,
            signer: String::new(),
        },
    ];

    // 5. Debloat Windows services & Registry privacy/marketing sample entries
    st.debloat_services = vec![
        DebloatServiceEntry {
            service_name: "DiagTrack".to_string(),
            display_name: "Connected User Experiences and Telemetry".to_string(),
            kind: DebloatKind::Service,
            requires_admin: true,
            is_privacy_marketing: true,
            registry_disabled: None,
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Usługa telemetrii i diagnostyki Windows (DiagTrack) — zbiera i wysyła do Microsoft dane diagnostyczne, raporty błędów oraz informacje o używaniu systemu i aplikacji (częsta przyczyna aktywności dysku i sieci w bezczynności).".to_string(),
            purpose_en: "Windows telemetry and diagnostics service (DiagTrack) — collects and sends diagnostic, crash, and usage telemetry to Microsoft (a common source of background disk/network activity while idle).".to_string(),
            disable_impact_pl: "Brak wysyłania danych diagnostycznych do Microsoft; nie będzie działać zapis do programu Windows Insider, Centrum opinii (Feedback Hub) oraz spersonalizowane wskazówki i sugestie Windows.".to_string(),
            disable_impact_en: "No diagnostic telemetry sent to Microsoft; Windows Insider preview enrollment, Feedback Hub telemetry, and personalized Windows tips/suggestions will stop working.".to_string(),
        },
        DebloatServiceEntry {
            service_name: "WSearch".to_string(),
            display_name: "Windows Search".to_string(),
            kind: DebloatKind::Service,
            requires_admin: true,
            is_privacy_marketing: false,
            registry_disabled: None,
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Indeksowanie zawartości plików, wiadomości i menu Start w tle (SearchIndexer.exe — jedna z najczęstszych przyczyn skoków CPU i dysku po przejściu komputera w bezczynność).".to_string(),
            purpose_en: "Background file content, mail, and Start Menu indexing (SearchIndexer.exe — one of the most frequent causes of idle CPU and disk spikes).".to_string(),
            disable_impact_pl: "Wyszukiwanie plików w Eksploratorze i Menu Start będzie działać wolniej (bez indeksu treści plików).".to_string(),
            disable_impact_en: "File Explorer and Start Menu file searches will run slower without pre-built content indexes.".to_string(),
        },
        DebloatServiceEntry {
            service_name: "SysMain".to_string(),
            display_name: "SysMain (Superfetch)".to_string(),
            kind: DebloatKind::Service,
            requires_admin: true,
            is_privacy_marketing: false,
            registry_disabled: None,
            start_mode: ServiceStartMode::Disabled,
            run_state: ServiceRunState::Stopped,
            purpose_pl: "Wstępne ładowanie często używanych aplikacji do pamięci RAM i okresowa optymalizacja dostępu do dysku w bezczynności.".to_string(),
            purpose_en: "Preloads frequently used applications into RAM and optimizes disk access patterns during idle periods.".to_string(),
            disable_impact_pl: "Brak wstępnego buforowania aplikacji w RAM (na dyskach SSD/NVMe różnica szybkości startu programów jest minimalna, a znika mielenie dyskiem w idle).".to_string(),
            disable_impact_en: "No background RAM preloading of apps (minimal app-launch impact on modern NVMe/SSD drives while eliminating idle disk thrashing).".to_string(),
        },
        DebloatServiceEntry {
            service_name: "reg_telemetry".to_string(),
            display_name: pick(
                "Telemetria i dane diagnostyczne Microsoft (AllowTelemetry)",
                "Microsoft Telemetry & Diagnostic Data (AllowTelemetry)",
            ),
            kind: DebloatKind::Registry,
            requires_admin: true,
            is_privacy_marketing: true,
            registry_disabled: Some(false),
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Polityki systemowe HKLM ograniczające poziom wysyłanej telemetrii diagnostycznej Windows do minimum oraz blokujące wyskakujące ankiety opinii.".to_string(),
            purpose_en: "HKLM system policies restricting Windows diagnostic telemetry level to minimum and disabling feedback prompt notifications.".to_string(),
            disable_impact_pl: "Zablokowane raporty telemetrii i ankiety Feedback Hub; program Windows Insider wymaga włączonej telemetrii.".to_string(),
            disable_impact_en: "Diagnostic telemetry uploads and Feedback Hub prompts are blocked; Windows Insider builds require telemetry enabled.".to_string(),
        },
        DebloatServiceEntry {
            service_name: "reg_advertising_marketing".to_string(),
            display_name: pick(
                "Identyfikator reklamowy (Advertising ID) i profilowanie marketingowe",
                "Advertising ID & Tailored Marketing Experiences",
            ),
            kind: DebloatKind::Registry,
            requires_admin: false,
            is_privacy_marketing: true,
            registry_disabled: Some(true),
            start_mode: ServiceStartMode::Disabled,
            run_state: ServiceRunState::Stopped,
            purpose_pl: "Zgody marketingowe użytkownika (HKCU): identyfikator reklamowy aplikacji, spersonalizowane oferty na podstawie danych diagnostycznych i częstotliwość ankiet SIUF.".to_string(),
            purpose_en: "Per-user marketing consents (HKCU): app Advertising ID, tailored experiences from diagnostic data, and SIUF feedback prompts.".to_string(),
            disable_impact_pl: "Aplikacje i system nie profilują reklam po identyfikatorze użytkownika (brak wpływu na stabilność systemu; nie wymaga uprawnień Administratora).".to_string(),
            disable_impact_en: "Apps and Windows stop profiling personalized ads via Advertising ID (zero system stability impact; works without Administrator elevation).".to_string(),
        },
        DebloatServiceEntry {
            service_name: "reg_tips_ads".to_string(),
            display_name: pick(
                "Reklamy, wskazówki i sugestie w Menu Start, Ustawieniach i Ekranie blokady",
                "Start Menu, Lock Screen & Settings Tips / Ads",
            ),
            kind: DebloatKind::Registry,
            requires_admin: false,
            is_privacy_marketing: true,
            registry_disabled: None,
            start_mode: ServiceStartMode::Manual,
            run_state: ServiceRunState::Running,
            purpose_pl: "Pobieranie w tle promowanych kafelków, wskazówek i powiadomień marketingowych Microsoft (ContentDeliveryManager).".to_string(),
            purpose_en: "Background fetching of promoted Start tiles, Windows tips, and lock-screen marketing overlays (ContentDeliveryManager).".to_string(),
            disable_impact_pl: "Znikają promowane sugestie i reklamy w Menu Start oraz na ekranie blokady.".to_string(),
            disable_impact_en: "Promoted app suggestions, tips, and lock-screen marketing tips are hidden.".to_string(),
        },
        DebloatServiceEntry {
            service_name: "reg_silent_apps".to_string(),
            display_name: pick(
                "Ciche instalacje promowanych aplikacji ze Sklepu (SilentInstalledApps)",
                "Silent Promoted Store App Installs (SilentInstalledApps)",
            ),
            kind: DebloatKind::Registry,
            requires_admin: false,
            is_privacy_marketing: true,
            registry_disabled: Some(false),
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Automatyczne pobieranie i doinstalowywanie w tle sponsorowanych aplikacji konsumenckich ze Sklepu Microsoft w trakcie bezczynności.".to_string(),
            purpose_en: "Automatic silent background downloading and installation of promoted consumer Store apps while the PC is idle.".to_string(),
            disable_impact_pl: "Windows przestaje samoczynnie doinstalowywać sponsorowane gry i aplikacje (Sklep Microsoft działa normalnie przy ręcznej instalacji).".to_string(),
            disable_impact_en: "Windows stops silently installing sponsored apps/games in the background (manual Microsoft Store installs still work normally).".to_string(),
        },
        DebloatServiceEntry {
            service_name: "reg_delivery_opt".to_string(),
            display_name: pick(
                "Delivery Optimization P2P (wysyłanie aktualizacji innym komputerom)",
                "Delivery Optimization P2P (Background Update Uploads)",
            ),
            kind: DebloatKind::Registry,
            requires_admin: true,
            is_privacy_marketing: false,
            registry_disabled: Some(false),
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Udostępnianie pobranych paczek Windows Update innym komputerom przez P2P w tle (częsta przyczyna nagłych skoków uploadu sieciowego w idle).".to_string(),
            purpose_en: "Peer-to-peer background uploading of cached Windows Update chunks to other PCs (common cause of idle network upload spikes).".to_string(),
            disable_impact_pl: "Aktualizacje Windows pobierają się bezpośrednio z serwerów HTTP Microsoft bez ruchu P2P.".to_string(),
            disable_impact_en: "Windows Updates download directly from Microsoft HTTP servers with zero P2P upload traffic.".to_string(),
        },
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Lang;

    #[test]
    fn test_preview_population_scenarios_and_privacy() {
        let ctx = SharedContext::new();
        populate_preview_context(&ctx);

        let idle = ctx.current_idle_secs(get_tick_ms());
        assert!(
            (183..=186).contains(&idle),
            "expected ~184s preview idle, got {}",
            idle
        );

        let st = ctx.state.lock().unwrap();
        assert!(st.sysmon_alive);
        assert!(st.inputmon_alive);
        assert_eq!(st.inputs.len(), 7);
        assert_eq!(st.spikes.len(), 5);
        assert_eq!(st.top_processes.len(), 8);
        assert_eq!(st.net_connections.len(), 6);
        assert_eq!(st.net_alerts_count, 3);
        assert_eq!(st.audit_entries.len(), 6);
        assert_eq!(st.debloat_services.len(), 8);
        assert_eq!(st.debloat_services[0].service_name, "DiagTrack");
        assert_eq!(st.debloat_services[0].kind, DebloatKind::Service);
        assert!(
            st.debloat_services
                .iter()
                .any(|e| e.kind == DebloatKind::Registry)
        );
        assert_eq!(st.summary.cpu_history.len(), 60);
        assert_eq!(st.summary.disk_history.len(), 60);
        assert_eq!(st.summary.net_history.len(), 60);

        assert_eq!(st.touch_clicks_count, 1);
        assert_eq!(st.injected_clicks_count, 1);
        assert_eq!(st.hardware_mouse_clicks_count, 1);
        assert_eq!(st.bottom_screen_events_count, 3);

        // Row 0 should be the bottom-zone Ghost Touch click
        let first_input = st.inputs.front().unwrap();
        assert!(first_input.is_bottom_zone);
        assert!(matches!(first_input.origin, InputOrigin::TouchScreen { .. }));
        assert_eq!(first_input.screen_zone_short(Lang::En), "BOTTOM (97%)");

        // Row 0 spike should be UpdaterService CPU spike with bilingual strings
        let first_spike = st.spikes.front().unwrap();
        assert_eq!(first_spike.kind, SpikeKind::Cpu);
        assert_eq!(first_spike.process_name, "UpdaterService.exe");
        assert!(!first_spike.value_summary_en.is_empty());
        assert!(!first_spike.details_en.is_empty());

        drop(st);

        // Ensure bilingual reports render cleanly and contain zero personal profile paths
        for report in [ctx.export_report(Lang::Pl), ctx.export_report(Lang::En)] {
            assert!(!report.contains(r"\Users\"));
            assert!(report.contains("UpdaterService.exe"));
            assert!(report.contains("198.51.100.75:443"));
        }
    }
}
