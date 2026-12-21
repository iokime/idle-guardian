#![windows_subsystem = "windows"]

pub mod audit;
pub mod debloat;
pub mod gui;
pub mod inputmon;
pub mod preview;
pub mod sysmon;
pub mod types;

use types::{GuiOptions, Lang, ViewTab};

use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::time::Duration;

const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
const INVALID_HANDLE_VALUE: isize = -1;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_OK: u32 = 0x0000_0000;

#[link(name = "kernel32")]
extern "system" {
    fn AttachConsole(dw_process_id: u32) -> i32;
    fn GetStdHandle(n_std_handle: u32) -> isize;
    fn WriteFile(
        h_file: isize,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(
        h_wnd: *mut core::ffi::c_void,
        lp_text: *const u16,
        lp_caption: *const u16,
        u_type: u32,
    ) -> i32;
}

fn write_to_parent_console(text: &str) {
    let bytes = text.as_bytes();
    unsafe {
        let pre_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        let post_handle = GetStdHandle(STD_OUTPUT_HANDLE);

        if pre_handle != 0 && pre_handle != INVALID_HANDLE_VALUE {
            let mut written = 0u32;
            let _ = WriteFile(
                pre_handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            );
        }
        if post_handle != 0
            && post_handle != INVALID_HANDLE_VALUE
            && post_handle != pre_handle
        {
            let mut written = 0u32;
            let _ = WriteFile(
                post_handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            );
        }
    }
}

fn show_error_box(title: &str, message: &str) {
    let mut title_w: Vec<u16> = title.encode_utf16().collect();
    title_w.push(0);
    let mut msg_w: Vec<u16> = message.encode_utf16().collect();
    msg_w.push(0);
    unsafe {
        let _ = MessageBoxW(
            core::ptr::null_mut(),
            msg_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn run_self_test(out_file: Option<&str>) -> i32 {
    let ctx = types::SharedContext::new();
    let sys_handle = sysmon::spawn_sysmon(ctx.clone());
    let inp_handle = inputmon::spawn_inputmon(ctx.clone());

    std::thread::sleep(Duration::from_millis(2500));
    audit::refresh_audit_entries(&ctx);

    let (
        sysmon_alive,
        inputmon_alive,
        proc_count,
        recent_cpu_count,
        net_conns_count,
        audit_count,
        summary,
        spikes_count,
        inputs_count,
    ) = {
        let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.sysmon_alive,
            st.inputmon_alive,
            st.top_processes.len(),
            st.recent_cpu_active.len(),
            st.net_connections.len(),
            st.audit_entries.len(),
            st.summary.clone(),
            st.spikes.len(),
            st.inputs.len(),
        )
    };

    let full_pl_report = ctx.export_report_pl();

    ctx.shutdown.store(true, Ordering::SeqCst);
    let sys_joined = sys_handle.join().is_ok();
    let inp_joined = inp_handle.join().is_ok();

    let passed = sysmon_alive && inputmon_alive && proc_count > 0 && sys_joined && inp_joined;

    let mut out = String::with_capacity(4096 + full_pl_report.len());
    let _ = writeln!(
        out,
        "SELF_TEST_RESULT: {}",
        if passed { "PASS" } else { "FAIL" }
    );
    let _ = writeln!(out, "sysmon_alive: {}", sysmon_alive);
    let _ = writeln!(out, "inputmon_alive: {}", inputmon_alive);
    let _ = writeln!(out, "sysmon_joined: {}", sys_joined);
    let _ = writeln!(out, "inputmon_joined: {}", inp_joined);
    let _ = writeln!(out, "top_processes_count: {}", proc_count);
    let _ = writeln!(out, "recent_cpu_active_count: {}", recent_cpu_count);
    let _ = writeln!(out, "net_connections_count: {}", net_conns_count);
    let _ = writeln!(out, "audit_entries_count: {}", audit_count);
    let _ = writeln!(out, "total_cpu_pct: {:.2}", summary.total_cpu_pct);
    let _ = writeln!(out, "total_disk_read_bps: {}", summary.total_disk_read_bps);
    let _ = writeln!(out, "total_disk_write_bps: {}", summary.total_disk_write_bps);
    let _ = writeln!(out, "total_net_rx_bps: {}", summary.total_net_rx_bps);
    let _ = writeln!(out, "total_net_tx_bps: {}", summary.total_net_tx_bps);
    let _ = writeln!(
        out,
        "history_samples: cpu={} disk={} net={}",
        summary.cpu_history.len(),
        summary.disk_history.len(),
        summary.net_history.len()
    );
    let _ = writeln!(
        out,
        "events_captured: spikes={} inputs={}",
        spikes_count, inputs_count
    );
    let _ = writeln!(out);
    out.push_str(&full_pl_report);

    if let Some(path) = out_file {
        if let Err(err) = std::fs::write(path, &out) {
            let err_msg = format!("ERROR writing self-test output to {}: {}\n", path, err);
            write_to_parent_console(&err_msg);
            return 1;
        }
    }

    write_to_parent_console(&out);

    if passed {
        0
    } else {
        1
    }
}

fn parse_lang(val: &str) -> Option<Lang> {
    if val.eq_ignore_ascii_case("pl") {
        Some(Lang::Pl)
    } else if val.eq_ignore_ascii_case("en") {
        Some(Lang::En)
    } else {
        None
    }
}

fn parse_tab(val: &str) -> Option<ViewTab> {
    if val.eq_ignore_ascii_case("inputs") {
        Some(ViewTab::Inputs)
    } else if val.eq_ignore_ascii_case("spikes") {
        Some(ViewTab::Spikes)
    } else if val.eq_ignore_ascii_case("processes") || val.eq_ignore_ascii_case("procs") {
        Some(ViewTab::Processes)
    } else if val.eq_ignore_ascii_case("network") || val.eq_ignore_ascii_case("net") {
        Some(ViewTab::Network)
    } else if val.eq_ignore_ascii_case("audit") {
        Some(ViewTab::Audit)
    } else if val.eq_ignore_ascii_case("debloat") || val.eq_ignore_ascii_case("services") {
        Some(ViewTab::Debloat)
    } else {
        None
    }
}

fn parse_gui_options(args: &[String]) -> GuiOptions {
    let mut opts = GuiOptions::default();
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--preview" {
            opts.preview_mode = true;
        } else if arg == "--lang" {
            if let Some(next) = args.get(i + 1) {
                if let Some(lang) = parse_lang(next) {
                    opts.initial_lang = lang;
                    i += 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--lang=") {
            if let Some(lang) = parse_lang(val) {
                opts.initial_lang = lang;
            }
        } else if arg == "--tab" {
            if let Some(next) = args.get(i + 1) {
                if let Some(tab) = parse_tab(next) {
                    opts.initial_tab = tab;
                    i += 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--tab=") {
            if let Some(tab) = parse_tab(val) {
                opts.initial_tab = tab;
            }
        } else if arg == "--select-row" {
            if let Some(next) = args.get(i + 1) {
                if let Ok(idx) = next.trim().parse::<usize>() {
                    opts.initial_select_row = Some(idx);
                    i += 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--select-row=") {
            if let Ok(idx) = val.trim().parse::<usize>() {
                opts.initial_select_row = Some(idx);
            }
        }
        i += 1;
    }
    opts
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if let Some(pos) = args.iter().position(|a| a == "--self-test") {
        let out_file = args
            .get(pos + 1)
            .filter(|s| !s.starts_with("--"))
            .map(|s| s.as_str());
        let code = run_self_test(out_file);
        std::process::exit(code);
    }

    let opts = parse_gui_options(&args);
    let lang = opts.initial_lang;
    let preview_mode = opts.preview_mode;

    let ctx = types::SharedContext::new();
    ctx.set_launch_options(opts);
    if preview_mode {
        preview::populate_preview_context(&ctx);
    } else {
        ctx.load_whitelist_from_disk();
        debloat::refresh_debloat_services(&ctx);
    }

    let (sys_handle, inp_handle) = if preview_mode {
        (None, None)
    } else {
        (
            Some(sysmon::spawn_sysmon(ctx.clone())),
            Some(inputmon::spawn_inputmon(ctx.clone())),
        )
    };

    let gui_result = gui::run_gui(ctx.clone());

    ctx.shutdown.store(true, Ordering::SeqCst);
    if let Some(h) = sys_handle {
        let _ = h.join();
    }
    if let Some(h) = inp_handle {
        let _ = h.join();
    }

    if let Err(err) = gui_result {
        let (title, msg) = match lang {
            Lang::Pl => (
                "Idle Guardian — Błąd interfejsu",
                format!("Nie udało się uruchomić okna programu:\n{}", err),
            ),
            Lang::En => (
                "Idle Guardian — UI Error",
                format!("Failed to launch the application window:\n{}", err),
            ),
        };
        show_error_box(title, &msg);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_gui_options_parsing() {
        let args: Vec<String> = [
            "idle-guardian.exe",
            "--preview",
            "--lang",
            "en",
            "--tab",
            "spikes",
            "--select-row",
            "0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let opts = parse_gui_options(&args);
        assert!(opts.preview_mode);
        assert_eq!(opts.initial_lang, Lang::En);
        assert_eq!(opts.initial_tab, ViewTab::Spikes);
        assert_eq!(opts.initial_select_row, Some(0));

        let args_eq: Vec<String> = [
            "idle-guardian.exe",
            "--lang=pl",
            "--tab=processes",
            "--select-row=3",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let opts_eq = parse_gui_options(&args_eq);
        assert!(!opts_eq.preview_mode);
        assert_eq!(opts_eq.initial_lang, Lang::Pl);
        assert_eq!(opts_eq.initial_tab, ViewTab::Processes);
        assert_eq!(opts_eq.initial_select_row, Some(3));

        let args_debloat: Vec<String> = ["idle-guardian.exe", "--tab=debloat"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_gui_options(&args_debloat).initial_tab, ViewTab::Debloat);

        let args_net: Vec<String> = ["idle-guardian.exe", "--tab", "network"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_gui_options(&args_net).initial_tab, ViewTab::Network);

        let args_audit: Vec<String> = ["idle-guardian.exe", "--tab=audit"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_gui_options(&args_audit).initial_tab, ViewTab::Audit);
    }
}
