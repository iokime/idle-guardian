#![windows_subsystem = "windows"]

pub mod gui;
pub mod inputmon;
pub mod sysmon;
pub mod types;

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

    let (
        sysmon_alive,
        inputmon_alive,
        proc_count,
        recent_cpu_count,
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

    let ctx = types::SharedContext::new();
    let sys_handle = sysmon::spawn_sysmon(ctx.clone());
    let inp_handle = inputmon::spawn_inputmon(ctx.clone());

    let gui_result = gui::run_gui(ctx.clone());

    ctx.shutdown.store(true, Ordering::SeqCst);
    let _ = sys_handle.join();
    let _ = inp_handle.join();

    if let Err(err) = gui_result {
        show_error_box(
            "Idle Strażnik — Błąd interfejsu",
            &format!("Nie udało się uruchomić okna programu:\n{}", err),
        );
        std::process::exit(1);
    }
}
