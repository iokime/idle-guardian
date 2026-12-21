use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::types::{
    format_bytes_per_sec, get_tick_ms, local_timestamp_hms_ms, normalize_process_key,
    MonitorConfig, NetAlertLevel, NetConnEntry, NetDirection, NetZone, ProcessSnap,
    RecentCpuActive, SharedContext, SignatureStatus, SpikeEvent, SpikeKind, HISTORY_LEN,
};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_SYN_SENT: u32 = 3;
const MIB_TCP_STATE_SYN_RCVD: u32 = 4;
const MIB_TCP_STATE_ESTAB: u32 = 5;
const MIB_TCP_STATE_FIN_WAIT1: u32 = 6;
const MIB_TCP_STATE_FIN_WAIT2: u32 = 7;
const MIB_TCP_STATE_CLOSE_WAIT: u32 = 8;
const MIB_TCP_STATE_CLOSING: u32 = 9;
const MIB_TCP_STATE_LAST_ACK: u32 = 10;

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_OPER_STATUS_UP_V2: i32 = 1;
const IF_FLAG_FILTER_INTERFACE: u8 = 0x02;
const MIB_IF_OPER_STATUS_CONNECTED: u32 = 4;
const MIB_IF_OPER_STATUS_OPERATIONAL: u32 = 5;

const RECENT_CPU_WINDOW_MS: u64 = 1500;
const MAX_RECENT_CPU_ENTRIES: usize = 24;
const MAX_RECENT_NET_ACTIVITY: usize = 30;
const TOP_PROCESSES_LIMIT: usize = 40;
const SPIKE_COOLDOWN_MS: u64 = 5000;
const EMA_ALPHA_NORMAL: f64 = 0.25;
const EMA_ALPHA_DURING_SPIKE: f64 = 0.12;

#[repr(C)]
#[derive(Clone, Copy)]
struct UNICODE_STRING {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SYSTEM_PROCESS_INFORMATION {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UNICODE_STRING,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FILETIME {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

impl FILETIME {
    #[inline]
    fn to_u64(self) -> u64 {
        ((self.dw_high_date_time as u64) << 32) | (self.dw_low_date_time as u64)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SYSTEM_INFO {
    dw_oem_id: u32,
    dw_page_size: u32,
    lp_minimum_application_address: usize,
    lp_maximum_application_address: usize,
    dw_active_processor_mask: usize,
    dw_number_of_processors: u32,
    dw_processor_type: u32,
    dw_allocation_granularity: u32,
    w_processor_level: u16,
    w_processor_revision: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_IF_ROW2 {
    interface_luid: u64,
    interface_index: u32,
    interface_guid: GUID,
    alias: [u16; 257],
    description: [u16; 257],
    physical_address_length: u32,
    physical_address: [u8; 32],
    permanent_physical_address: [u8; 32],
    mtu: u32,
    if_type: u32,
    tunnel_type: i32,
    media_type: i32,
    physical_medium_type: i32,
    access_type: i32,
    direction_type: i32,
    interface_and_oper_status_flags: u8,
    oper_status: i32,
    admin_status: i32,
    media_connect_state: i32,
    network_guid: GUID,
    connection_type: i32,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    in_octets: u64,
    in_ucast_pkts: u64,
    in_nucast_pkts: u64,
    in_discards: u64,
    in_errors: u64,
    in_unknown_protos: u64,
    in_ucast_octets: u64,
    in_multicast_octets: u64,
    in_broadcast_octets: u64,
    out_octets: u64,
    out_ucast_pkts: u64,
    out_nucast_pkts: u64,
    out_discards: u64,
    out_errors: u64,
    out_ucast_octets: u64,
    out_multicast_octets: u64,
    out_broadcast_octets: u64,
    out_qlen: u64,
}

#[repr(C)]
struct MIB_IF_TABLE2 {
    num_entries: u32,
    table: [MIB_IF_ROW2; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_IFROW {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_TCPROW_OWNER_PID {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_TCP6ROW_OWNER_PID {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32,
    uc_remote_addr: [u8; 16],
    dw_remote_scope_id: u32,
    dw_remote_port: u32,
    dw_state: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_UDPROW_OWNER_PID {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_UDP6ROW_OWNER_PID {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemTimes(
        lp_idle_time: *mut FILETIME,
        lp_kernel_time: *mut FILETIME,
        lp_user_time: *mut FILETIME,
    ) -> i32;
    fn GetSystemTimeAsFileTime(lp_system_time_as_file_time: *mut FILETIME);
    fn GetSystemInfo(lp_system_info: *mut SYSTEM_INFO);
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        h_process: *mut c_void,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIfTable2(table: *mut *mut MIB_IF_TABLE2) -> u32;
    fn FreeMibTable(memory: *mut c_void);
    fn GetIfTable(p_if_table: *mut c_void, pdw_size: *mut u32, b_order: i32) -> u32;
    fn GetExtendedTcpTable(
        p_tcp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        p_udp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

#[derive(Clone, Debug)]
struct RawProcessRecord {
    pid: u32,
    create_time: i64,
    cpu_ticks: u64,
    working_set_size: usize,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
    raw_name: String,
}

#[derive(Clone, Debug)]
struct CachedProcMeta {
    name: String,
    exe_path: String,
    last_seen_epoch: u64,
}

#[derive(Clone, Copy, Debug)]
struct PrevProc1s {
    cpu_ticks: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}

#[derive(Clone, Debug, Default)]
struct PidNetInfo {
    total_conns: u32,
    ext_primary_conns: u32,
    new_ext_conns: u32,
    primary_endpoints: Vec<String>,
    closing_endpoints: Vec<String>,
}

impl PidNetInfo {
    fn formatted_endpoints(&self) -> String {
        let mut out: Vec<&str> = Vec::with_capacity(4);
        for ep in &self.primary_endpoints {
            if !out.contains(&ep.as_str()) {
                out.push(ep.as_str());
                if out.len() >= 4 {
                    break;
                }
            }
        }
        if out.len() < 3 {
            for ep in &self.closing_endpoints {
                if !out.contains(&ep.as_str()) {
                    out.push(ep.as_str());
                    if out.len() >= 3 {
                        break;
                    }
                }
            }
        }
        out.join(", ")
    }
}

#[derive(Clone, Debug)]
struct RawSocketRow {
    is_tcp: bool,
    tcp_state: u32,
    pid: u32,
    local_port: u16,
    remote_port: u16,
    local_addr: String,
    remote_addr: String,
    local_zone: NetZone,
    remote_zone: NetZone,
}

#[derive(Clone, Copy, Debug)]
struct ConnTrackInfo {
    id: u64,
    first_seen_ms: u64,
    idle_secs_when_opened: u64,
    opened_during_monitoring: bool,
}

#[derive(Clone, Debug)]
struct Proc1sMetric {
    pid: u32,
    key: (u32, i64),
    name: String,
    exe_path: String,
    working_set_size: usize,
    cpu_pct: f32,
    disk_read_bps: u64,
    disk_write_bps: u64,
    other_bps: u64,
    net_conns: u32,
    ext_primary_conns: u32,
    new_ext_conns: u32,
    remote_endpoints: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct CooldownRecord {
    last_emit_ms: u64,
    last_magnitude: f64,
}

impl CooldownRecord {
    fn allows(&self, now_ms: u64, magnitude: f64) -> bool {
        if self.last_emit_ms == 0 {
            return true;
        }
        if now_ms.saturating_sub(self.last_emit_ms) >= SPIKE_COOLDOWN_MS {
            return true;
        }
        magnitude >= self.last_magnitude * 1.5
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct PidBaseline {
    cpu_ema: f32,
    disk_ema: f64,
    cpu_cd: CooldownRecord,
    disk_cd: CooldownRecord,
    initialized: bool,
}

#[derive(Clone, Debug)]
struct PendingSpike {
    kind: SpikeKind,
    pid: u32,
    process_name: String,
    exe_path: String,
    value_summary: String,
    details: String,
    value_summary_en: String,
    details_en: String,
    magnitude: f64,
}

struct SpikeDetector {
    pid_baselines: HashMap<(u32, i64), PidBaseline>,
    net_ema_bps: f64,
    net_initialized: bool,
    net_cd: CooldownRecord,
    last_net_suspect_pid: u32,
    initial_seed_done: bool,
}

impl SpikeDetector {
    fn new() -> Self {
        Self {
            pid_baselines: HashMap::with_capacity(256),
            net_ema_bps: 0.0,
            net_initialized: false,
            net_cd: CooldownRecord::default(),
            last_net_suspect_pid: 0,
            initial_seed_done: false,
        }
    }

    fn clear_cooldowns(&mut self) {
        for b in self.pid_baselines.values_mut() {
            b.cpu_cd = CooldownRecord::default();
            b.disk_cd = CooldownRecord::default();
        }
        self.net_cd = CooldownRecord::default();
        self.last_net_suspect_pid = 0;
    }

    fn evaluate_1s(
        &mut self,
        now_ms: u64,
        total_cpu_pct: f32,
        net_rx_bps: u64,
        net_tx_bps: u64,
        procs: &[Proc1sMetric],
        cfg: &MonitorConfig,
        whitelist: &BTreeSet<String>,
        emit_events: bool,
    ) -> Vec<PendingSpike> {
        let mut out = Vec::new();
        let mut active_keys = HashSet::with_capacity(procs.len());

        let is_first_1s = !self.initial_seed_done;
        self.initial_seed_done = true;

        for p in procs {
            active_keys.insert(p.key);
            let entry = self.pid_baselines.entry(p.key).or_default();
            let disk_total = p.disk_read_bps.saturating_add(p.disk_write_bps);
            let proc_whitelisted = is_proc_whitelisted(whitelist, &p.name, &p.exe_path);

            if !entry.initialized {
                entry.initialized = true;
                if is_first_1s {
                    entry.cpu_ema = p.cpu_pct;
                    entry.disk_ema = disk_total as f64;
                    continue;
                } else {
                    entry.cpu_ema = 0.0;
                    entry.disk_ema = 0.0;
                }
            }

            let base_cpu = entry.cpu_ema;
            let cpu_jump = p.cpu_pct - base_cpu;
            let is_cpu_spike = p.cpu_pct >= cfg.cpu_spike_threshold_pct
                && cpu_jump >= cfg.cpu_spike_threshold_pct;

            if emit_events
                && !proc_whitelisted
                && is_cpu_spike
                && entry.cpu_cd.allows(now_ms, p.cpu_pct as f64)
            {
                entry.cpu_cd = CooldownRecord {
                    last_emit_ms: now_ms,
                    last_magnitude: p.cpu_pct as f64,
                };
                let (details, details_en) = if !p.remote_endpoints.is_empty() {
                    (
                        format!(
                            "Wzrost o +{:.1} pkt proc. (CPU systemu: {:.1}%) | Aktywne IP: {}",
                            cpu_jump, total_cpu_pct, p.remote_endpoints
                        ),
                        format!(
                            "+{:.1} pp surge (System CPU: {:.1}%) | Active IP: {}",
                            cpu_jump, total_cpu_pct, p.remote_endpoints
                        ),
                    )
                } else if disk_total > 0 {
                    let disk_str = format_bytes_per_sec(disk_total);
                    (
                        format!(
                            "Wzrost o +{:.1} pkt proc. (CPU systemu: {:.1}%) | Dysk procesu: {}",
                            cpu_jump, total_cpu_pct, disk_str
                        ),
                        format!(
                            "+{:.1} pp surge (System CPU: {:.1}%) | Process disk: {}",
                            cpu_jump, total_cpu_pct, disk_str
                        ),
                    )
                } else {
                    (
                        format!(
                            "Wzrost o +{:.1} pkt proc. (CPU systemu: {:.1}%)",
                            cpu_jump, total_cpu_pct
                        ),
                        format!(
                            "+{:.1} pp surge (System CPU: {:.1}%)",
                            cpu_jump, total_cpu_pct
                        ),
                    )
                };
                out.push(PendingSpike {
                    kind: SpikeKind::Cpu,
                    pid: p.pid,
                    process_name: p.name.clone(),
                    exe_path: p.exe_path.clone(),
                    value_summary: format!("CPU: {:.1}% (skok z {:.1}%)", p.cpu_pct, base_cpu),
                    details,
                    value_summary_en: format!(
                        "CPU: {:.1}% (spike from {:.1}%)",
                        p.cpu_pct, base_cpu
                    ),
                    details_en,
                    magnitude: p.cpu_pct as f64,
                });
            }

            let base_disk = entry.disk_ema;
            let disk_f = disk_total as f64;
            let is_disk_spike = disk_total >= cfg.disk_spike_threshold_bps
                && (base_disk < 1024.0 || disk_f >= base_disk * 2.0);

            if emit_events
                && !proc_whitelisted
                && is_disk_spike
                && entry.disk_cd.allows(now_ms, disk_f)
            {
                entry.disk_cd = CooldownRecord {
                    last_emit_ms: now_ms,
                    last_magnitude: disk_f,
                };
                let read_str = format_bytes_per_sec(p.disk_read_bps);
                let write_str = format_bytes_per_sec(p.disk_write_bps);
                let total_str = format_bytes_per_sec(disk_total);
                let base_str = format_bytes_per_sec(base_disk.round() as u64);
                out.push(PendingSpike {
                    kind: SpikeKind::Disk,
                    pid: p.pid,
                    process_name: p.name.clone(),
                    exe_path: p.exe_path.clone(),
                    value_summary: format!("Odczyt: {} | Zapis: {}", read_str, write_str),
                    details: format!(
                        "Łącznie dysk: {} (tło przed skokiem: {})",
                        total_str, base_str
                    ),
                    value_summary_en: format!("Read: {} | Write: {}", read_str, write_str),
                    details_en: format!(
                        "Total disk: {} (baseline before spike: {})",
                        total_str, base_str
                    ),
                    magnitude: disk_f,
                });
            }

            let cpu_alpha = if is_cpu_spike {
                EMA_ALPHA_DURING_SPIKE
            } else {
                EMA_ALPHA_NORMAL
            };
            entry.cpu_ema =
                ((1.0 - cpu_alpha) * (entry.cpu_ema as f64) + cpu_alpha * (p.cpu_pct as f64)) as f32;

            let disk_alpha = if is_disk_spike {
                EMA_ALPHA_DURING_SPIKE
            } else {
                EMA_ALPHA_NORMAL
            };
            entry.disk_ema = (1.0 - disk_alpha) * entry.disk_ema + disk_alpha * disk_f;
        }

        self.pid_baselines.retain(|k, _| active_keys.contains(k));

        let net_total = net_rx_bps.saturating_add(net_tx_bps);
        let net_f = net_total as f64;
        if !self.net_initialized {
            self.net_initialized = true;
            if is_first_1s {
                self.net_ema_bps = net_f;
                return out;
            }
            self.net_ema_bps = 0.0;
        }

        let base_net = self.net_ema_bps;
        let near_zero_floor = (cfg.net_spike_threshold_bps as f64 * 0.5).max(8192.0);
        let is_net_spike = net_total >= cfg.net_spike_threshold_bps
            && (base_net < near_zero_floor || net_f >= base_net * 2.0);

        if emit_events && is_net_spike {
            let (ranked, had_any_active_suspect) =
                rank_network_suspects(procs, net_total, whitelist);
            let suppressed_by_whitelist = ranked.is_empty() && had_any_active_suspect;

            if !suppressed_by_whitelist {
                let top_pid = ranked.first().map(|p| p.pid).unwrap_or(4);
                let pid_changed =
                    top_pid != self.last_net_suspect_pid && self.last_net_suspect_pid != 0;

                if pid_changed || self.net_cd.allows(now_ms, net_f) {
                    self.net_cd = CooldownRecord {
                        last_emit_ms: now_ms,
                        last_magnitude: net_f,
                    };
                    self.last_net_suspect_pid = top_pid;

                    let value_summary = format!(
                        "DL: {} | UL: {}",
                        format_bytes_per_sec(net_rx_bps),
                        format_bytes_per_sec(net_tx_bps)
                    );
                    let value_summary_en = value_summary.clone();

                    if let Some(top) = ranked.first() {
                        let (ip_part, ip_part_en) = if !top.remote_endpoints.is_empty() {
                            if top.new_ext_conns > 0 {
                                (
                                    format!(
                                        "Zdalne IP: {} (nowe poł.: {}, aktywne: {})",
                                        top.remote_endpoints, top.new_ext_conns, top.net_conns
                                    ),
                                    format!(
                                        "Remote IP: {} (new conns: {}, active: {})",
                                        top.remote_endpoints, top.new_ext_conns, top.net_conns
                                    ),
                                )
                            } else {
                                (
                                    format!(
                                        "Zdalne IP: {} (aktywne poł.: {})",
                                        top.remote_endpoints, top.net_conns
                                    ),
                                    format!(
                                        "Remote IP: {} (active conns: {})",
                                        top.remote_endpoints, top.net_conns
                                    ),
                                )
                            }
                        } else if top.other_bps > 0 {
                            let other_str = format_bytes_per_sec(top.other_bps);
                            (
                                format!(
                                    "Transfer I/O (Other): {} (gniazda: {})",
                                    other_str, top.net_conns
                                ),
                                format!(
                                    "I/O transfer (Other): {} (sockets: {})",
                                    other_str, top.net_conns
                                ),
                            )
                        } else {
                            (
                                format!("Aktywne gniazda sieciowe: {}", top.net_conns),
                                format!("Active network sockets: {}", top.net_conns),
                            )
                        };

                        let base_str = format_bytes_per_sec(base_net.round() as u64);
                        let mut details = format!("{} | Tło sieci: {}", ip_part, base_str);
                        let mut details_en =
                            format!("{} | Network baseline: {}", ip_part_en, base_str);
                        if let Some(second) = ranked.get(1) {
                            if !second.remote_endpoints.is_empty() {
                                details.push_str(&format!(
                                    " | Także aktywne: {} ({})",
                                    second.name, second.remote_endpoints
                                ));
                                details_en.push_str(&format!(
                                    " | Also active: {} ({})",
                                    second.name, second.remote_endpoints
                                ));
                            }
                        }

                        out.push(PendingSpike {
                            kind: SpikeKind::Network,
                            pid: top.pid,
                            process_name: top.name.clone(),
                            exe_path: top.exe_path.clone(),
                            value_summary,
                            details,
                            value_summary_en,
                            details_en,
                            magnitude: net_f,
                        });
                    } else {
                        let base_str = format_bytes_per_sec(base_net.round() as u64);
                        out.push(PendingSpike {
                            kind: SpikeKind::Network,
                            pid: 4,
                            process_name: "System / Stos sieciowy".to_string(),
                            exe_path: String::new(),
                            value_summary,
                            details: format!(
                                "Skok z tła {} (brak widocznych zewnętrznych połączeń TCP/UDP)",
                                base_str
                            ),
                            value_summary_en,
                            details_en: format!(
                                "Spike from baseline {} (no visible external TCP/UDP connections)",
                                base_str
                            ),
                            magnitude: net_f,
                        });
                    }
                }
            }
        }

        let net_alpha = if is_net_spike {
            EMA_ALPHA_DURING_SPIKE
        } else {
            EMA_ALPHA_NORMAL
        };
        self.net_ema_bps = (1.0 - net_alpha) * self.net_ema_bps + net_alpha * net_f;

        out
    }
}

#[inline]
fn is_proc_whitelisted(whitelist: &BTreeSet<String>, name: &str, exe_path: &str) -> bool {
    if whitelist.is_empty() {
        return false;
    }
    let k_name = normalize_process_key(name);
    if !k_name.is_empty() && whitelist.contains(&k_name) {
        return true;
    }
    if !exe_path.is_empty() {
        let k_path = normalize_process_key(exe_path);
        if !k_path.is_empty() && whitelist.contains(&k_path) {
            return true;
        }
    }
    false
}

#[inline]
fn is_non_system_exe(exe_path: &str) -> bool {
    !exe_path.is_empty() && !exe_path.to_ascii_lowercase().contains(r"\windows\system32\")
}

#[inline]
fn is_exe_unsigned_in_cache(
    sig_cache: &HashMap<String, (SignatureStatus, String)>,
    exe_path: &str,
) -> bool {
    if exe_path.is_empty() {
        return false;
    }
    matches!(
        sig_cache.get(&exe_path.to_ascii_lowercase()),
        Some((SignatureStatus::NotSigned | SignatureStatus::Untrusted, _))
    )
}

fn build_recent_cpu_list(
    recent_active_map: &HashMap<u32, RecentCpuActive>,
    whitelist: &BTreeSet<String>,
    sig_cache: &HashMap<String, (SignatureStatus, String)>,
) -> Vec<RecentCpuActive> {
    let mut recent_list: Vec<RecentCpuActive> = recent_active_map
        .values()
        .filter(|r| !is_proc_whitelisted(whitelist, &r.name, &r.exe_path))
        .map(|r| {
            let mut item = r.clone();
            item.is_non_system = is_non_system_exe(&item.exe_path);
            item.is_unsigned = is_exe_unsigned_in_cache(sig_cache, &item.exe_path);
            item
        })
        .collect();
    recent_list.sort_by(|a, b| {
        b.is_unsigned
            .cmp(&a.is_unsigned)
            .then_with(|| b.is_non_system.cmp(&a.is_non_system))
            .then_with(|| {
                b.cpu_pct_instant
                    .partial_cmp(&a.cpu_pct_instant)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.last_active_tick_ms.cmp(&a.last_active_tick_ms))
    });
    recent_list.truncate(MAX_RECENT_CPU_ENTRIES);
    recent_list
}

#[inline]
fn classify_ipv4_zone(ip: Ipv4Addr) -> NetZone {
    if ip.is_unspecified() {
        NetZone::AnyInterface
    } else if ip.is_loopback() {
        NetZone::Localhost
    } else if ip.is_private() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() {
        NetZone::Lan
    } else {
        NetZone::External
    }
}

#[inline]
fn classify_ipv6_zone(ip6: Ipv6Addr) -> NetZone {
    if let Some(v4) = ip6.to_ipv4_mapped() {
        return classify_ipv4_zone(v4);
    }
    if ip6.is_unspecified() {
        NetZone::AnyInterface
    } else if ip6.is_loopback() {
        NetZone::Localhost
    } else {
        let seg0 = ip6.segments()[0];
        let is_ula = (seg0 & 0xFE00) == 0xFC00;
        let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
        if is_ula || is_link_local || ip6.is_multicast() {
            NetZone::Lan
        } else {
            NetZone::External
        }
    }
}

#[inline]
fn tcp_state_label(state: u32) -> &'static str {
    match state {
        MIB_TCP_STATE_LISTEN => "LISTEN",
        MIB_TCP_STATE_SYN_SENT => "SYN_SENT",
        MIB_TCP_STATE_SYN_RCVD => "SYN_RCVD",
        MIB_TCP_STATE_ESTAB => "ESTABLISHED",
        MIB_TCP_STATE_FIN_WAIT1 => "FIN_WAIT1",
        MIB_TCP_STATE_FIN_WAIT2 => "FIN_WAIT2",
        MIB_TCP_STATE_CLOSE_WAIT => "CLOSE_WAIT",
        MIB_TCP_STATE_CLOSING => "CLOSING",
        MIB_TCP_STATE_LAST_ACK => "LAST_ACK",
        _ => "TCP",
    }
}

#[inline]
fn classify_tcp_direction_and_zone(
    tcp_state: u32,
    pid: u32,
    local_port: u16,
    local_zone: NetZone,
    remote_zone: NetZone,
    listen_ports: &HashSet<(u32, u16)>,
) -> (NetDirection, NetZone) {
    if tcp_state == MIB_TCP_STATE_LISTEN {
        return (NetDirection::Listening, local_zone);
    }
    if matches!(
        tcp_state,
        MIB_TCP_STATE_ESTAB | MIB_TCP_STATE_SYN_RCVD | MIB_TCP_STATE_CLOSE_WAIT
    ) && listen_ports.contains(&(pid, local_port))
        && remote_zone != NetZone::Localhost
    {
        return (NetDirection::Inbound, remote_zone);
    }
    (NetDirection::Outbound, remote_zone)
}

fn evaluate_net_conn_alert(
    direction: NetDirection,
    zone: NetZone,
    pid: u32,
    is_non_system: bool,
    is_unsigned: bool,
    whitelisted: bool,
    opened_during_monitoring: bool,
    idle_secs_when_opened: u64,
    idle_threshold_secs: u64,
) -> (NetAlertLevel, String, String) {
    if whitelisted {
        return (NetAlertLevel::None, String::new(), String::new());
    }

    if direction == NetDirection::Inbound && matches!(zone, NetZone::External | NetZone::Lan) {
        return (
            NetAlertLevel::High,
            "Przychodzące połączenie na otwarty port!".to_string(),
            "Inbound connection to local listening port!".to_string(),
        );
    }

    if direction == NetDirection::Outbound
        && zone == NetZone::External
        && opened_during_monitoring
        && idle_secs_when_opened >= idle_threshold_secs
    {
        if is_unsigned {
            return (
                NetAlertLevel::Warning,
                format!(
                    "Połączenie zewn. otwarte w bezczynności ({}s idle) • Niepodpisany .exe",
                    idle_secs_when_opened
                ),
                format!(
                    "External connection opened during idle ({}s idle) • Unsigned .exe",
                    idle_secs_when_opened
                ),
            );
        }
        return (
            NetAlertLevel::Warning,
            format!(
                "Połączenie zewn. otwarte w bezczynności ({}s idle)",
                idle_secs_when_opened
            ),
            format!(
                "External connection opened during idle ({}s idle)",
                idle_secs_when_opened
            ),
        );
    }

    if is_unsigned && zone == NetZone::External {
        return (
            NetAlertLevel::Warning,
            "Niepodpisany proces utrzymuje połączenie z zewn. IP".to_string(),
            "Unsigned process connected to external IP".to_string(),
        );
    }

    if is_unsigned && direction == NetDirection::Listening && zone == NetZone::AnyInterface {
        return (
            NetAlertLevel::Warning,
            "Niepodpisany proces nasłuchuje na wszystkich interfejsach (0.0.0.0 / ::)".to_string(),
            "Unsigned process listening on all interfaces (0.0.0.0 / ::)".to_string(),
        );
    }

    if direction == NetDirection::Listening
        && zone == NetZone::AnyInterface
        && is_non_system
        && pid != 4
    {
        return (
            NetAlertLevel::Info,
            "Proces spoza System32 nasłuchuje na 0.0.0.0 / ::".to_string(),
            "Non-System32 process listening on 0.0.0.0 / ::".to_string(),
        );
    }

    (NetAlertLevel::None, String::new(), String::new())
}

fn rank_network_suspects<'a>(
    procs: &'a [Proc1sMetric],
    net_total_bps: u64,
    whitelist: &BTreeSet<String>,
) -> (Vec<&'a Proc1sMetric>, bool) {
    let min_unconnected_other = (net_total_bps / 4).max(16 * 1024);
    let mut candidates: Vec<(f64, &'a Proc1sMetric)> = Vec::new();
    let mut had_any_active_suspect = false;

    for p in procs {
        let has_ext = p.ext_primary_conns > 0 || !p.remote_endpoints.is_empty();
        let has_sock = p.net_conns > 0;
        if !has_ext && !has_sock && p.other_bps < min_unconnected_other {
            continue;
        }

        let other_weight = if has_ext {
            (p.other_bps as f64) * 4.0
        } else if has_sock {
            (p.other_bps as f64) * 1.5
        } else {
            (p.other_bps as f64) * 0.15
        };

        let score = (p.new_ext_conns as f64) * 2_000_000.0
            + (p.ext_primary_conns as f64) * 200_000.0
            + if !p.remote_endpoints.is_empty() {
                100_000.0
            } else {
                0.0
            }
            + other_weight
            + (p.net_conns as f64) * 1_500.0
            + (p.cpu_pct as f64) * 2_000.0;

        if score > 0.0 {
            had_any_active_suspect = true;
            if !is_proc_whitelisted(whitelist, &p.name, &p.exe_path) {
                candidates.push((score, p));
            }
        }
    }

    candidates.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let ranked = candidates.into_iter().take(3).map(|(_, p)| p).collect();
    (ranked, had_any_active_suspect)
}

fn logical_cpu_count() -> usize {
    let mut info = SYSTEM_INFO::default();
    unsafe {
        GetSystemInfo(&mut info as *mut SYSTEM_INFO);
    }
    if info.dw_number_of_processors > 0 {
        info.dw_number_of_processors as usize
    } else {
        thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
}

fn query_system_times() -> Option<(u64, u64, u64)> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok != 0 {
        Some((idle.to_u64(), kernel.to_u64(), user.to_u64()))
    } else {
        None
    }
}

fn current_filetime_i64() -> i64 {
    let mut ft = FILETIME::default();
    unsafe {
        GetSystemTimeAsFileTime(&mut ft);
    }
    ft.to_u64() as i64
}

fn query_process_exe_path(pid: u32) -> String {
    if pid == 0 || pid == 4 {
        return String::new();
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return String::new();
        }
        let mut wide_buf = [0u16; 1024];
        let mut size = wide_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, wide_buf.as_mut_ptr(), &mut size);
        let _ = CloseHandle(handle);
        if ok != 0 && size > 0 && (size as usize) <= wide_buf.len() {
            String::from_utf16_lossy(&wide_buf[..size as usize])
        } else {
            String::new()
        }
    }
}

fn query_all_processes(buf: &mut Vec<u8>) -> Vec<RawProcessRecord> {
    if buf.len() < 512 * 1024 {
        buf.resize(512 * 1024, 0);
    }

    let mut ret_len = 0u32;
    let mut ok = false;
    for _ in 0..8 {
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let target = (ret_len as usize).max(buf.len().saturating_mul(2)) + 64 * 1024;
            buf.resize(target, 0);
            continue;
        }
        if status >= 0 {
            ok = true;
        }
        break;
    }

    if !ok {
        return Vec::new();
    }

    let valid_len = if ret_len > 0 && (ret_len as usize) <= buf.len() {
        ret_len as usize
    } else {
        buf.len()
    };
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + valid_len;

    let mut records = Vec::with_capacity(256);
    let mut offset = 0usize;

    while offset + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() <= valid_len {
        let spi = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFORMATION
            )
        };
        let pid = spi.unique_process_id as u32;

        let raw_name = if pid == 0 {
            "System Idle Process".to_string()
        } else if !spi.image_name.buffer.is_null() && spi.image_name.length >= 2 {
            let char_len = (spi.image_name.length as usize) / 2;
            let byte_len = char_len.saturating_mul(2);
            let ptr_addr = spi.image_name.buffer as usize;
            if ptr_addr >= buf_start && ptr_addr.saturating_add(byte_len) <= buf_end {
                let slice = unsafe { std::slice::from_raw_parts(spi.image_name.buffer, char_len) };
                String::from_utf16_lossy(slice)
            } else if pid == 4 {
                "System".to_string()
            } else {
                String::new()
            }
        } else if pid == 4 {
            "System".to_string()
        } else {
            String::new()
        };

        let cpu_ticks = (spi.kernel_time.max(0) as u64).saturating_add(spi.user_time.max(0) as u64);

        records.push(RawProcessRecord {
            pid,
            create_time: spi.create_time,
            cpu_ticks,
            working_set_size: spi.working_set_size,
            read_bytes: spi.read_transfer_count.max(0) as u64,
            write_bytes: spi.write_transfer_count.max(0) as u64,
            other_bytes: spi.other_transfer_count.max(0) as u64,
            raw_name,
        });

        if spi.next_entry_offset == 0 {
            break;
        }
        match offset.checked_add(spi.next_entry_offset as usize) {
            Some(next) if next > offset => offset = next,
            _ => break,
        }
    }

    records
}

fn resolve_proc_meta<'a>(
    cache: &'a mut HashMap<(u32, i64), CachedProcMeta>,
    rec: &RawProcessRecord,
    epoch: u64,
) -> (&'a str, &'a str) {
    let key = (rec.pid, rec.create_time);
    let entry = cache.entry(key).or_insert_with(|| {
        let exe_path = query_process_exe_path(rec.pid);
        let name = if !rec.raw_name.is_empty() {
            rec.raw_name.clone()
        } else if !exe_path.is_empty() {
            exe_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&exe_path)
                .to_string()
        } else if rec.pid == 4 {
            "System".to_string()
        } else {
            format!("PID {}", rec.pid)
        };
        CachedProcMeta {
            name,
            exe_path,
            last_seen_epoch: epoch,
        }
    });
    entry.last_seen_epoch = epoch;
    (&entry.name, &entry.exe_path)
}

fn sample_network_octets(
    prev_if: &mut HashMap<u64, (u64, u64)>,
    fallback_buf: &mut Vec<u8>,
) -> (u64, u64) {
    let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIfTable2(&mut table_ptr) };
    if rc == 0 && !table_ptr.is_null() {
        let mut delta_rx = 0u64;
        let mut delta_tx = 0u64;
        let mut current_if = HashMap::with_capacity(16);

        unsafe {
            let count = (*table_ptr).num_entries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count);
            for row in rows {
                if row.oper_status != IF_OPER_STATUS_UP_V2 {
                    continue;
                }
                if row.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                if (row.interface_and_oper_status_flags & IF_FLAG_FILTER_INTERFACE) != 0 {
                    continue;
                }
                if let Some(&(p_in, p_out)) = prev_if.get(&row.interface_luid) {
                    delta_rx = delta_rx.saturating_add(row.in_octets.saturating_sub(p_in));
                    delta_tx = delta_tx.saturating_add(row.out_octets.saturating_sub(p_out));
                }
                current_if.insert(row.interface_luid, (row.in_octets, row.out_octets));
            }
            FreeMibTable(table_ptr as *mut c_void);
        }

        *prev_if = current_if;
        return (delta_rx, delta_tx);
    }

    if fallback_buf.len() < 32 * 1024 {
        fallback_buf.resize(32 * 1024, 0);
    }
    let mut size = fallback_buf.len() as u32;
    for _ in 0..4 {
        let res = unsafe { GetIfTable(fallback_buf.as_mut_ptr() as *mut c_void, &mut size, 0) };
        if res == ERROR_INSUFFICIENT_BUFFER {
            fallback_buf.resize((size as usize) + 8192, 0);
            continue;
        }
        if res != 0 || (size as usize) < 4 {
            return (0, 0);
        }
        let num_entries =
            unsafe { std::ptr::read_unaligned(fallback_buf.as_ptr() as *const u32) } as usize;
        let rows_offset = 4usize;
        let row_size = std::mem::size_of::<MIB_IFROW>();
        let max_rows = fallback_buf.len().saturating_sub(rows_offset) / row_size;
        let count = num_entries.min(max_rows);

        let mut delta_rx = 0u64;
        let mut delta_tx = 0u64;
        let mut current_if = HashMap::with_capacity(count);

        for i in 0..count {
            let row = unsafe {
                std::ptr::read_unaligned(
                    fallback_buf.as_ptr().add(rows_offset + i * row_size) as *const MIB_IFROW
                )
            };
            if row.dw_type == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            if row.dw_oper_status != MIB_IF_OPER_STATUS_OPERATIONAL
                && row.dw_oper_status != MIB_IF_OPER_STATUS_CONNECTED
            {
                continue;
            }
            let key = 0x8000_0000_0000_0000u64 | (row.dw_index as u64);
            let curr_in = row.dw_in_octets as u64;
            let curr_out = row.dw_out_octets as u64;
            if let Some(&(p_in, p_out)) = prev_if.get(&key) {
                delta_rx =
                    delta_rx.saturating_add((row.dw_in_octets.wrapping_sub(p_in as u32)) as u64);
                delta_tx =
                    delta_tx.saturating_add((row.dw_out_octets.wrapping_sub(p_out as u32)) as u64);
            }
            current_if.insert(key, (curr_in, curr_out));
        }

        *prev_if = current_if;
        return (delta_rx, delta_tx);
    }

    (0, 0)
}

#[inline]
fn decode_net_port(raw_dword: u32) -> u16 {
    let b = raw_dword.to_ne_bytes();
    u16::from_be_bytes([b[0], b[1]])
}

#[inline]
fn format_ipv6_endpoint(ip6: Ipv6Addr, port: u16) -> String {
    if let Some(v4) = ip6.to_ipv4_mapped() {
        format!("{}:{}", v4, port)
    } else {
        format!("[{}]:{}", ip6, port)
    }
}

fn fill_iphlp_table<F>(buf: &mut Vec<u8>, mut call: F) -> bool
where
    F: FnMut(*mut c_void, *mut u32) -> u32,
{
    if buf.len() < 32 * 1024 {
        buf.resize(32 * 1024, 0);
    }
    let mut size = buf.len() as u32;
    for _ in 0..5 {
        let rc = call(buf.as_mut_ptr() as *mut c_void, &mut size);
        if rc == ERROR_INSUFFICIENT_BUFFER {
            buf.resize((size as usize).max(buf.len() * 2) + 8192, 0);
            size = buf.len() as u32;
            continue;
        }
        return rc == 0 && (size as usize) >= 4;
    }
    false
}

fn collect_network_snapshot(
    own_pid: u32,
    net_buf: &mut Vec<u8>,
    prev_ext_set: &mut HashSet<(u32, String)>,
    out_sockets: &mut Vec<RawSocketRow>,
    out_listen_ports: &mut HashSet<(u32, u16)>,
) -> HashMap<u32, PidNetInfo> {
    out_sockets.clear();
    out_listen_ports.clear();

    let mut map: HashMap<u32, PidNetInfo> = HashMap::with_capacity(64);
    let mut curr_ext_set: HashSet<(u32, String)> = HashSet::with_capacity(128);

    // 1. IPv4 TCP connections (LISTEN + active states)
    if fill_iphlp_table(net_buf, |ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        let count = unsafe { std::ptr::read_unaligned(net_buf.as_ptr() as *const u32) } as usize;
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let max_rows = net_buf.len().saturating_sub(4) / row_size;
        for i in 0..count.min(max_rows) {
            let row = unsafe {
                std::ptr::read_unaligned(
                    net_buf.as_ptr().add(4 + i * row_size) as *const MIB_TCPROW_OWNER_PID
                )
            };
            let pid = row.dw_owning_pid;
            if pid == 0 || pid == own_pid {
                continue;
            }
            let st = row.dw_state;
            let local_ip = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes());
            let local_port = decode_net_port(row.dw_local_port);
            let local_zone = classify_ipv4_zone(local_ip);

            if st == MIB_TCP_STATE_LISTEN {
                out_listen_ports.insert((pid, local_port));
                out_sockets.push(RawSocketRow {
                    is_tcp: true,
                    tcp_state: st,
                    pid,
                    local_port,
                    remote_port: 0,
                    local_addr: format!("{}:{}", local_ip, local_port),
                    remote_addr: "*:*".to_string(),
                    local_zone,
                    remote_zone: NetZone::AnyInterface,
                });
                continue;
            }

            let is_active_state = (MIB_TCP_STATE_SYN_SENT..=MIB_TCP_STATE_LAST_ACK).contains(&st);
            if !is_active_state {
                continue;
            }

            let remote_ip = Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes());
            let remote_port = decode_net_port(row.dw_remote_port);
            let remote_zone = classify_ipv4_zone(remote_ip);
            let ep = format!("{}:{}", remote_ip, remote_port);

            out_sockets.push(RawSocketRow {
                is_tcp: true,
                tcp_state: st,
                pid,
                local_port,
                remote_port,
                local_addr: format!("{}:{}", local_ip, local_port),
                remote_addr: ep.clone(),
                local_zone,
                remote_zone,
            });

            let info = map.entry(pid).or_default();
            info.total_conns = info.total_conns.saturating_add(1);

            if !remote_ip.is_unspecified() && !remote_ip.is_loopback() && remote_port > 0 {
                if st == MIB_TCP_STATE_ESTAB
                    || st == MIB_TCP_STATE_SYN_SENT
                    || st == MIB_TCP_STATE_SYN_RCVD
                {
                    info.ext_primary_conns = info.ext_primary_conns.saturating_add(1);
                    let pair = (pid, ep.clone());
                    let is_new = !prev_ext_set.contains(&pair);
                    if is_new {
                        info.new_ext_conns = info.new_ext_conns.saturating_add(1);
                        info.primary_endpoints.insert(0, ep);
                    } else if info.primary_endpoints.len() < 6 {
                        info.primary_endpoints.push(ep);
                    }
                    curr_ext_set.insert(pair);
                } else if matches!(
                    st,
                    MIB_TCP_STATE_FIN_WAIT1
                        | MIB_TCP_STATE_FIN_WAIT2
                        | MIB_TCP_STATE_CLOSE_WAIT
                        | MIB_TCP_STATE_CLOSING
                        | MIB_TCP_STATE_LAST_ACK
                ) && info.closing_endpoints.len() < 4
                {
                    info.closing_endpoints.push(ep);
                }
            }
        }
    }

    // 2. IPv6 TCP connections (LISTEN + active states)
    if fill_iphlp_table(net_buf, |ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        let count = unsafe { std::ptr::read_unaligned(net_buf.as_ptr() as *const u32) } as usize;
        let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        let max_rows = net_buf.len().saturating_sub(4) / row_size;
        for i in 0..count.min(max_rows) {
            let row = unsafe {
                std::ptr::read_unaligned(
                    net_buf.as_ptr().add(4 + i * row_size) as *const MIB_TCP6ROW_OWNER_PID
                )
            };
            let pid = row.dw_owning_pid;
            if pid == 0 || pid == own_pid {
                continue;
            }
            let st = row.dw_state;
            let local_ip6 = Ipv6Addr::from(row.uc_local_addr);
            let local_port = decode_net_port(row.dw_local_port);
            let local_zone = classify_ipv6_zone(local_ip6);

            if st == MIB_TCP_STATE_LISTEN {
                out_listen_ports.insert((pid, local_port));
                out_sockets.push(RawSocketRow {
                    is_tcp: true,
                    tcp_state: st,
                    pid,
                    local_port,
                    remote_port: 0,
                    local_addr: format_ipv6_endpoint(local_ip6, local_port),
                    remote_addr: "*:*".to_string(),
                    local_zone,
                    remote_zone: NetZone::AnyInterface,
                });
                continue;
            }

            let is_active_state = (MIB_TCP_STATE_SYN_SENT..=MIB_TCP_STATE_LAST_ACK).contains(&st);
            if !is_active_state {
                continue;
            }

            let remote_ip6 = Ipv6Addr::from(row.uc_remote_addr);
            let remote_port = decode_net_port(row.dw_remote_port);
            let remote_zone = classify_ipv6_zone(remote_ip6);
            let ep = format_ipv6_endpoint(remote_ip6, remote_port);

            out_sockets.push(RawSocketRow {
                is_tcp: true,
                tcp_state: st,
                pid,
                local_port,
                remote_port,
                local_addr: format_ipv6_endpoint(local_ip6, local_port),
                remote_addr: ep.clone(),
                local_zone,
                remote_zone,
            });

            let info = map.entry(pid).or_default();
            info.total_conns = info.total_conns.saturating_add(1);

            let is_local_or_unspec =
                matches!(remote_zone, NetZone::Localhost | NetZone::AnyInterface);

            if !is_local_or_unspec && remote_port > 0 {
                if st == MIB_TCP_STATE_ESTAB
                    || st == MIB_TCP_STATE_SYN_SENT
                    || st == MIB_TCP_STATE_SYN_RCVD
                {
                    info.ext_primary_conns = info.ext_primary_conns.saturating_add(1);
                    let pair = (pid, ep.clone());
                    let is_new = !prev_ext_set.contains(&pair);
                    if is_new {
                        info.new_ext_conns = info.new_ext_conns.saturating_add(1);
                        info.primary_endpoints.insert(0, ep);
                    } else if info.primary_endpoints.len() < 6 {
                        info.primary_endpoints.push(ep);
                    }
                    curr_ext_set.insert(pair);
                } else if info.closing_endpoints.len() < 4 {
                    info.closing_endpoints.push(ep);
                }
            }
        }
    }

    // 3. IPv4 UDP endpoints
    if fill_iphlp_table(net_buf, |ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)
    }) {
        let count = unsafe { std::ptr::read_unaligned(net_buf.as_ptr() as *const u32) } as usize;
        let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
        let max_rows = net_buf.len().saturating_sub(4) / row_size;
        for i in 0..count.min(max_rows) {
            let row = unsafe {
                std::ptr::read_unaligned(
                    net_buf.as_ptr().add(4 + i * row_size) as *const MIB_UDPROW_OWNER_PID
                )
            };
            let pid = row.dw_owning_pid;
            if pid == 0 || pid == own_pid {
                continue;
            }
            let local_ip = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes());
            let local_port = decode_net_port(row.dw_local_port);
            let local_zone = classify_ipv4_zone(local_ip);

            out_sockets.push(RawSocketRow {
                is_tcp: false,
                tcp_state: 0,
                pid,
                local_port,
                remote_port: 0,
                local_addr: format!("{}:{}", local_ip, local_port),
                remote_addr: "*:*".to_string(),
                local_zone,
                remote_zone: NetZone::AnyInterface,
            });

            if !local_ip.is_loopback() {
                let info = map.entry(pid).or_default();
                info.total_conns = info.total_conns.saturating_add(1);
            }
        }
    }

    // 4. IPv6 UDP endpoints
    if fill_iphlp_table(net_buf, |ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0)
    }) {
        let count = unsafe { std::ptr::read_unaligned(net_buf.as_ptr() as *const u32) } as usize;
        let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
        let max_rows = net_buf.len().saturating_sub(4) / row_size;
        for i in 0..count.min(max_rows) {
            let row = unsafe {
                std::ptr::read_unaligned(
                    net_buf.as_ptr().add(4 + i * row_size) as *const MIB_UDP6ROW_OWNER_PID
                )
            };
            let pid = row.dw_owning_pid;
            if pid == 0 || pid == own_pid {
                continue;
            }
            let local_ip6 = Ipv6Addr::from(row.uc_local_addr);
            let local_port = decode_net_port(row.dw_local_port);
            let local_zone = classify_ipv6_zone(local_ip6);

            out_sockets.push(RawSocketRow {
                is_tcp: false,
                tcp_state: 0,
                pid,
                local_port,
                remote_port: 0,
                local_addr: format_ipv6_endpoint(local_ip6, local_port),
                remote_addr: "*:*".to_string(),
                local_zone,
                remote_zone: NetZone::AnyInterface,
            });

            if !local_ip6.is_loopback() {
                let info = map.entry(pid).or_default();
                info.total_conns = info.total_conns.saturating_add(1);
            }
        }
    }

    *prev_ext_set = curr_ext_set;
    map
}

#[allow(clippy::too_many_arguments)]
fn build_net_conn_entries(
    ctx: &SharedContext,
    raw_sockets: &[RawSocketRow],
    listen_ports: &HashSet<(u32, u16)>,
    pid_meta_by_pid: &HashMap<u32, (String, String)>,
    conn_tracker: &mut HashMap<(String, u32, String, String), ConnTrackInfo>,
    whitelist: &BTreeSet<String>,
    sig_cache: &HashMap<String, (SignatureStatus, String)>,
    now_tick_ms: u64,
    idle_secs_now: u64,
    idle_threshold_secs: u64,
    is_initial_seed: bool,
) -> (Vec<NetConnEntry>, usize, Vec<(u64, String, String)>) {
    let mut entries = Vec::with_capacity(raw_sockets.len());
    let mut next_tracker = HashMap::with_capacity(raw_sockets.len());
    let mut seen_this_tick: HashSet<(String, u32, String, String)> =
        HashSet::with_capacity(raw_sockets.len());
    let mut notable_events: Vec<(u64, String, String)> = Vec::new();

    for sock in raw_sockets {
        let proto = if sock.is_tcp { "TCP" } else { "UDP" };
        let key = (
            proto.to_string(),
            sock.pid,
            sock.local_addr.clone(),
            sock.remote_addr.clone(),
        );
        if !seen_this_tick.insert(key.clone()) {
            continue;
        }

        let (track, is_brand_new) = if let Some(&existing) = conn_tracker.get(&key) {
            (existing, false)
        } else {
            let info = ConnTrackInfo {
                id: ctx.next_event_id(),
                first_seen_ms: now_tick_ms,
                idle_secs_when_opened: if is_initial_seed { 0 } else { idle_secs_now },
                opened_during_monitoring: !is_initial_seed,
            };
            (info, !is_initial_seed)
        };
        next_tracker.insert(key, track);

        let (process_name, exe_path) = if let Some((n, p)) = pid_meta_by_pid.get(&sock.pid) {
            (n.clone(), p.clone())
        } else if sock.pid == 4 {
            ("System".to_string(), String::new())
        } else {
            let exe = query_process_exe_path(sock.pid);
            let name = if !exe.is_empty() {
                exe.rsplit(['\\', '/']).next().unwrap_or(&exe).to_string()
            } else {
                format!("PID {}", sock.pid)
            };
            (name, exe)
        };

        let (direction, zone) = if sock.is_tcp {
            classify_tcp_direction_and_zone(
                sock.tcp_state,
                sock.pid,
                sock.local_port,
                sock.local_zone,
                sock.remote_zone,
                listen_ports,
            )
        } else {
            (NetDirection::Listening, sock.local_zone)
        };

        let state_str = if sock.is_tcp {
            tcp_state_label(sock.tcp_state).to_string()
        } else {
            "UDP".to_string()
        };

        let whitelisted = is_proc_whitelisted(whitelist, &process_name, &exe_path);
        let is_unsigned = is_exe_unsigned_in_cache(sig_cache, &exe_path);
        let is_non_sys = is_non_system_exe(&exe_path);

        let _ = sock.remote_port;
        let (alert, alert_reason_pl, alert_reason_en) = evaluate_net_conn_alert(
            direction,
            zone,
            sock.pid,
            is_non_sys,
            is_unsigned,
            whitelisted,
            track.opened_during_monitoring,
            track.idle_secs_when_opened,
            idle_threshold_secs,
        );

        if is_brand_new && !whitelisted {
            if direction == NetDirection::Inbound && zone != NetZone::Localhost {
                notable_events.push((
                    now_tick_ms,
                    format!(
                        "PRZYCHODZĄCE {} (PID {}) z {}",
                        process_name, sock.pid, sock.remote_addr
                    ),
                    format!(
                        "INBOUND {} (PID {}) from {}",
                        process_name, sock.pid, sock.remote_addr
                    ),
                ));
            } else if direction == NetDirection::Outbound
                && zone == NetZone::External
                && (track.idle_secs_when_opened >= idle_threshold_secs || is_unsigned)
            {
                notable_events.push((
                    now_tick_ms,
                    format!(
                        "{} (PID {}) -> {}",
                        process_name, sock.pid, sock.remote_addr
                    ),
                    format!(
                        "{} (PID {}) -> {}",
                        process_name, sock.pid, sock.remote_addr
                    ),
                ));
            }
        }

        entries.push(NetConnEntry {
            id: track.id,
            protocol: proto.to_string(),
            direction,
            zone,
            alert,
            alert_reason_pl,
            alert_reason_en,
            pid: sock.pid,
            process_name,
            exe_path,
            local_addr: sock.local_addr.clone(),
            remote_addr: sock.remote_addr.clone(),
            state_str,
            first_seen_ms: track.first_seen_ms,
            idle_secs_when_opened: track.idle_secs_when_opened,
            is_unsigned,
        });
    }

    *conn_tracker = next_tracker;

    entries.sort_by(|a, b| {
        b.alert
            .cmp(&a.alert)
            .then_with(|| {
                (b.direction == NetDirection::Inbound)
                    .cmp(&(a.direction == NetDirection::Inbound))
            })
            .then_with(|| (b.zone == NetZone::External).cmp(&(a.zone == NetZone::External)))
            .then_with(|| b.first_seen_ms.cmp(&a.first_seen_ms))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    let alerts_count = entries
        .iter()
        .filter(|e| e.alert >= NetAlertLevel::Warning)
        .count();

    (entries, alerts_count, notable_events)
}

fn build_top_processes(procs: &[Proc1sMetric]) -> Vec<ProcessSnap> {
    let mut ranked: Vec<(f64, usize, ProcessSnap)> = Vec::with_capacity(procs.len());
    for p in procs {
        let disk_bps = p.disk_read_bps.saturating_add(p.disk_write_bps);
        let score = (p.cpu_pct as f64) * 12.0
            + (disk_bps as f64) / (32.0 * 1024.0)
            + (p.ext_primary_conns as f64) * 6.0
            + (p.net_conns as f64) * 1.5
            + if !p.remote_endpoints.is_empty() {
                5.0
            } else {
                0.0
            };

        ranked.push((
            score,
            p.working_set_size,
            ProcessSnap {
                pid: p.pid,
                name: p.name.clone(),
                exe_path: p.exe_path.clone(),
                cpu_pct: p.cpu_pct,
                disk_read_bps: p.disk_read_bps,
                disk_write_bps: p.disk_write_bps,
                net_conns: p.net_conns,
                remote_endpoints: p.remote_endpoints.clone(),
            },
        ));
    }

    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.cmp(&a.1))
    });
    ranked
        .into_iter()
        .take(TOP_PROCESSES_LIMIT)
        .map(|(_, _, snap)| snap)
        .collect()
}

pub fn spawn_sysmon(ctx: Arc<SharedContext>) -> JoinHandle<()> {
    thread::Builder::new()
        .name("idle-guardian-sysmon".to_string())
        .spawn(move || sysmon_loop(ctx))
        .unwrap_or_else(|_| panic!("failed to spawn sysmon thread"))
}

fn sysmon_loop(ctx: Arc<SharedContext>) {
    let own_pid = std::process::id();
    let num_cpus = logical_cpu_count().max(1);

    let mut proc_buf: Vec<u8> = Vec::with_capacity(512 * 1024);
    let mut net_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut if_fallback_buf: Vec<u8> = Vec::new();
    let mut raw_sockets: Vec<RawSocketRow> = Vec::with_capacity(256);
    let mut listen_ports: HashSet<(u32, u16)> = HashSet::with_capacity(64);
    let mut conn_tracker: HashMap<(String, u32, String, String), ConnTrackInfo> =
        HashMap::with_capacity(256);

    let mut meta_cache: HashMap<(u32, i64), CachedProcMeta> = HashMap::with_capacity(384);
    let mut prev_200ms: HashMap<(u32, i64), u64> = HashMap::with_capacity(384);
    let mut prev_1s: HashMap<(u32, i64), PrevProc1s> = HashMap::with_capacity(384);
    let mut recent_active_map: HashMap<u32, RecentCpuActive> = HashMap::with_capacity(64);
    let mut prev_if_octets: HashMap<u64, (u64, u64)> = HashMap::with_capacity(16);
    let mut prev_ext_endpoints: HashSet<(u32, String)> = HashSet::with_capacity(128);

    let mut epoch: u64 = 1;
    let init_tick_ms = get_tick_ms();
    let initial_records = query_all_processes(&mut proc_buf);
    let initial_net_map = collect_network_snapshot(
        own_pid,
        &mut net_buf,
        &mut prev_ext_endpoints,
        &mut raw_sockets,
        &mut listen_ports,
    );
    let _ = sample_network_octets(&mut prev_if_octets, &mut if_fallback_buf);
    let mut prev_sys_times = query_system_times();

    let mut initial_metrics = Vec::with_capacity(initial_records.len());
    let mut init_pid_meta: HashMap<u32, (String, String)> =
        HashMap::with_capacity(initial_records.len());

    for rec in &initial_records {
        let key = (rec.pid, rec.create_time);
        if rec.pid != 0 && rec.pid != 4 && rec.pid != own_pid {
            prev_200ms.insert(key, rec.cpu_ticks);
        }
        if rec.pid != 0 && rec.pid != own_pid {
            prev_1s.insert(
                key,
                PrevProc1s {
                    cpu_ticks: rec.cpu_ticks,
                    read_bytes: rec.read_bytes,
                    write_bytes: rec.write_bytes,
                    other_bytes: rec.other_bytes,
                },
            );
            let (name, exe_path) = resolve_proc_meta(&mut meta_cache, rec, epoch);
            init_pid_meta.insert(rec.pid, (name.to_string(), exe_path.to_string()));
            let net_info = initial_net_map.get(&rec.pid);
            initial_metrics.push(Proc1sMetric {
                pid: rec.pid,
                key,
                name: name.to_string(),
                exe_path: exe_path.to_string(),
                working_set_size: rec.working_set_size,
                cpu_pct: 0.0,
                disk_read_bps: 0,
                disk_write_bps: 0,
                other_bps: 0,
                net_conns: net_info.map_or(0, |n| n.total_conns),
                ext_primary_conns: net_info.map_or(0, |n| n.ext_primary_conns),
                new_ext_conns: 0,
                remote_endpoints: net_info.map_or_else(String::new, |n| n.formatted_endpoints()),
            });
        }
    }

    let (init_wl, init_sig_cache, init_idle_thresh) = {
        let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.whitelist.clone(),
            st.signature_cache.clone(),
            st.config.idle_threshold_secs,
        )
    };
    let (initial_conns, initial_alerts, _) = build_net_conn_entries(
        &ctx,
        &raw_sockets,
        &listen_ports,
        &init_pid_meta,
        &mut conn_tracker,
        &init_wl,
        &init_sig_cache,
        init_tick_ms,
        0,
        init_idle_thresh,
        true,
    );
    let initial_top = build_top_processes(&initial_metrics);
    {
        let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        st.top_processes = initial_top;
        st.net_connections = initial_conns;
        st.net_alerts_count = initial_alerts;
        st.sysmon_alive = true;
    }

    let mut prev_200_instant = Instant::now();
    let mut prev_1s_instant = prev_200_instant;
    let mut detector = SpikeDetector::new();
    let mut last_armed_ms = ctx.armed_since_tick_ms.load(Ordering::Relaxed);
    let mut tick_counter: u64 = 0;

    while !ctx.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if ctx.shutdown.load(Ordering::Relaxed) {
            break;
        }

        tick_counter = tick_counter.wrapping_add(1);
        epoch = epoch.wrapping_add(1);

        let now_instant = Instant::now();
        let now_tick_ms = get_tick_ms();
        let dt_200 = now_instant
            .duration_since(prev_200_instant)
            .as_secs_f64()
            .max(0.005);
        prev_200_instant = now_instant;
        let avail_200_ticks = dt_200 * 10_000_000.0 * (num_cpus as f64);

        let records = query_all_processes(&mut proc_buf);

        // Fast 200ms CPU activity tracking (excludes PID 0, PID 4, and own PID)
        let mut next_200ms = HashMap::with_capacity(records.len());
        for rec in &records {
            if rec.pid == 0 || rec.pid == 4 || rec.pid == own_pid {
                continue;
            }
            let key = (rec.pid, rec.create_time);
            let delta_ticks = if let Some(&prev_ticks) = prev_200ms.get(&key) {
                rec.cpu_ticks.saturating_sub(prev_ticks)
            } else {
                rec.cpu_ticks.min(avail_200_ticks as u64)
            };
            next_200ms.insert(key, rec.cpu_ticks);

            if delta_ticks > 0 {
                let cpu_pct_instant = ((delta_ticks as f64 / avail_200_ticks) * 100.0)
                    .clamp(0.01, 100.0) as f32;
                let (name, exe_path) = resolve_proc_meta(&mut meta_cache, rec, epoch);
                recent_active_map.insert(
                    rec.pid,
                    RecentCpuActive {
                        pid: rec.pid,
                        name: name.to_string(),
                        exe_path: exe_path.to_string(),
                        last_active_tick_ms: now_tick_ms,
                        cpu_pct_instant,
                        is_unsigned: false,
                        is_non_system: is_non_system_exe(exe_path),
                    },
                );
            }
        }
        prev_200ms = next_200ms;

        recent_active_map
            .retain(|_, v| now_tick_ms.saturating_sub(v.last_active_tick_ms) <= RECENT_CPU_WINDOW_MS);

        if tick_counter % 5 != 0 {
            let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.recent_cpu_active =
                build_recent_cpu_list(&recent_active_map, &st.whitelist, &st.signature_cache);
            continue;
        }

        // Full 1-second telemetry, network connection audit & sudden spike detection
        let dt_1s = now_instant
            .duration_since(prev_1s_instant)
            .as_secs_f64()
            .max(0.05);
        prev_1s_instant = now_instant;
        let avail_1s_ticks = dt_1s * 10_000_000.0 * (num_cpus as f64);

        let total_cpu_pct = match (prev_sys_times, query_system_times()) {
            (Some((p_idle, p_kern, p_user)), Some((c_idle, c_kern, c_user))) => {
                prev_sys_times = Some((c_idle, c_kern, c_user));
                let d_idle = c_idle.saturating_sub(p_idle);
                let d_kern = c_kern.saturating_sub(p_kern);
                let d_user = c_user.saturating_sub(p_user);
                let d_total = d_kern.saturating_add(d_user);
                let d_busy = d_total.saturating_sub(d_idle);
                if d_total > 0 {
                    ((d_busy as f64 / d_total as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                }
            }
            (_, curr) => {
                prev_sys_times = curr;
                0.0
            }
        };

        let (delta_rx, delta_tx) = sample_network_octets(&mut prev_if_octets, &mut if_fallback_buf);
        let total_net_rx_bps = (delta_rx as f64 / dt_1s).round() as u64;
        let total_net_tx_bps = (delta_tx as f64 / dt_1s).round() as u64;

        let pid_net_map = collect_network_snapshot(
            own_pid,
            &mut net_buf,
            &mut prev_ext_endpoints,
            &mut raw_sockets,
            &mut listen_ports,
        );
        let now_ft = current_filetime_i64();

        let mut next_1s = HashMap::with_capacity(records.len());
        let mut metrics_1s = Vec::with_capacity(records.len());
        let mut pid_meta_by_pid: HashMap<u32, (String, String)> =
            HashMap::with_capacity(records.len());
        let mut total_disk_read_bps = 0u64;
        let mut total_disk_write_bps = 0u64;

        for rec in &records {
            if rec.pid == 0 || rec.pid == own_pid {
                continue;
            }
            let key = (rec.pid, rec.create_time);
            let (d_cpu, d_read, d_write, d_other) = if let Some(prev) = prev_1s.get(&key) {
                (
                    rec.cpu_ticks.saturating_sub(prev.cpu_ticks),
                    rec.read_bytes.saturating_sub(prev.read_bytes),
                    rec.write_bytes.saturating_sub(prev.write_bytes),
                    rec.other_bytes.saturating_sub(prev.other_bytes),
                )
            } else if rec.create_time > 0 && now_ft.saturating_sub(rec.create_time) <= 25_000_000 {
                (
                    rec.cpu_ticks.min(avail_1s_ticks as u64),
                    rec.read_bytes,
                    rec.write_bytes,
                    rec.other_bytes,
                )
            } else {
                (0, 0, 0, 0)
            };

            next_1s.insert(
                key,
                PrevProc1s {
                    cpu_ticks: rec.cpu_ticks,
                    read_bytes: rec.read_bytes,
                    write_bytes: rec.write_bytes,
                    other_bytes: rec.other_bytes,
                },
            );

            let cpu_pct = ((d_cpu as f64 / avail_1s_ticks) * 100.0).clamp(0.0, 100.0) as f32;
            let disk_read_bps = (d_read as f64 / dt_1s).round() as u64;
            let disk_write_bps = (d_write as f64 / dt_1s).round() as u64;
            let other_bps = (d_other as f64 / dt_1s).round() as u64;

            total_disk_read_bps = total_disk_read_bps.saturating_add(disk_read_bps);
            total_disk_write_bps = total_disk_write_bps.saturating_add(disk_write_bps);

            let (name, exe_path) = resolve_proc_meta(&mut meta_cache, rec, epoch);
            pid_meta_by_pid.insert(rec.pid, (name.to_string(), exe_path.to_string()));
            let net_info = pid_net_map.get(&rec.pid);

            metrics_1s.push(Proc1sMetric {
                pid: rec.pid,
                key,
                name: name.to_string(),
                exe_path: exe_path.to_string(),
                working_set_size: rec.working_set_size,
                cpu_pct,
                disk_read_bps,
                disk_write_bps,
                other_bps,
                net_conns: net_info.map_or(0, |n| n.total_conns),
                ext_primary_conns: net_info.map_or(0, |n| n.ext_primary_conns),
                new_ext_conns: net_info.map_or(0, |n| n.new_ext_conns),
                remote_endpoints: net_info.map_or_else(String::new, |n| n.formatted_endpoints()),
            });
        }
        prev_1s = next_1s;

        meta_cache.retain(|_, v| epoch.saturating_sub(v.last_seen_epoch) <= 10);

        let armed_now = ctx.armed_since_tick_ms.load(Ordering::Relaxed);
        if armed_now != last_armed_ms {
            detector.clear_cooldowns();
            last_armed_ms = armed_now;
        }

        // Lazily verify up to 2 uncached external/listening/active non-system exe paths per second
        // outside the state lock so idle CPU overhead stays near 0.00%.
        let paths_to_verify: Vec<String> = {
            let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut candidates: Vec<String> = Vec::with_capacity(2);
            for sock in &raw_sockets {
                if candidates.len() >= 2 {
                    break;
                }
                let interesting = sock.remote_zone == NetZone::External
                    || sock.local_zone == NetZone::AnyInterface
                    || listen_ports.contains(&(sock.pid, sock.local_port));
                if !interesting {
                    continue;
                }
                if let Some((_, exe)) = pid_meta_by_pid.get(&sock.pid) {
                    if !exe.is_empty() {
                        let lower = exe.to_ascii_lowercase();
                        if !st.signature_cache.contains_key(&lower)
                            && !candidates
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(exe.as_str()))
                        {
                            candidates.push(exe.clone());
                        }
                    }
                }
            }
            if candidates.len() < 2 {
                for r in recent_active_map.values() {
                    if candidates.len() >= 2 {
                        break;
                    }
                    if r.is_non_system && !r.exe_path.is_empty() {
                        let lower = r.exe_path.to_ascii_lowercase();
                        if !st.signature_cache.contains_key(&lower)
                            && !candidates
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(r.exe_path.as_str()))
                        {
                            candidates.push(r.exe_path.clone());
                        }
                    }
                }
            }
            candidates
        };

        for path in paths_to_verify {
            let _ = crate::audit::lookup_or_verify_signature(&ctx, &path);
        }

        let (cfg, whitelist_snap, sig_cache_snap) = {
            let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.config.clone(),
                st.whitelist.clone(),
                st.signature_cache.clone(),
            )
        };

        let idle_secs = ctx.current_idle_secs(now_tick_ms);
        let (net_connections, net_alerts_count, notable_net_events) = build_net_conn_entries(
            &ctx,
            &raw_sockets,
            &listen_ports,
            &pid_meta_by_pid,
            &mut conn_tracker,
            &whitelist_snap,
            &sig_cache_snap,
            now_tick_ms,
            idle_secs,
            cfg.idle_threshold_secs,
            false,
        );

        let emit_events = !ctx.paused.load(Ordering::Relaxed);
        let pending_spikes = detector.evaluate_1s(
            now_tick_ms,
            total_cpu_pct,
            total_net_rx_bps,
            total_net_tx_bps,
            &metrics_1s,
            &cfg,
            &whitelist_snap,
            emit_events,
        );

        let top_processes = build_top_processes(&metrics_1s);
        let ts_str = if !pending_spikes.is_empty() {
            local_timestamp_hms_ms()
        } else {
            String::new()
        };

        let mut ready_events: Vec<SpikeEvent> = Vec::with_capacity(pending_spikes.len());
        for sp in pending_spikes {
            ready_events.push(SpikeEvent {
                id: ctx.next_event_id(),
                timestamp_str: ts_str.clone(),
                idle_secs,
                kind: sp.kind,
                pid: sp.pid,
                process_name: sp.process_name,
                exe_path: sp.exe_path,
                value_summary: sp.value_summary,
                details: sp.details,
                value_summary_en: sp.value_summary_en,
                details_en: sp.details_en,
                magnitude: sp.magnitude,
            });
        }

        {
            let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.recent_cpu_active =
                build_recent_cpu_list(&recent_active_map, &st.whitelist, &st.signature_cache);
            st.top_processes = top_processes;
            st.net_connections = net_connections;
            st.net_alerts_count = net_alerts_count;

            if emit_events && !notable_net_events.is_empty() {
                for ev in notable_net_events {
                    st.recent_net_activity.push_front(ev);
                }
                while st.recent_net_activity.len() > MAX_RECENT_NET_ACTIVITY {
                    st.recent_net_activity.pop_back();
                }
            }

            st.summary.total_cpu_pct = total_cpu_pct;
            st.summary.total_disk_read_bps = total_disk_read_bps;
            st.summary.total_disk_write_bps = total_disk_write_bps;
            st.summary.total_net_rx_bps = total_net_rx_bps;
            st.summary.total_net_tx_bps = total_net_tx_bps;

            st.summary.cpu_history.push_back(total_cpu_pct);
            while st.summary.cpu_history.len() > HISTORY_LEN {
                st.summary.cpu_history.pop_front();
            }

            let total_disk_bps = total_disk_read_bps.saturating_add(total_disk_write_bps);
            st.summary.disk_history.push_back(total_disk_bps);
            while st.summary.disk_history.len() > HISTORY_LEN {
                st.summary.disk_history.pop_front();
            }

            let total_net_bps = total_net_rx_bps.saturating_add(total_net_tx_bps);
            st.summary.net_history.push_back(total_net_bps);
            while st.summary.net_history.len() > HISTORY_LEN {
                st.summary.net_history.pop_front();
            }

            for ev in ready_events {
                if !st.is_whitelisted(&ev.process_name) && !st.is_whitelisted(&ev.exe_path) {
                    st.push_spike(ev);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn test_system_process_information_x64_layout() {
        assert_eq!(size_of::<usize>(), 8, "target must be 64-bit x86_64");

        assert_eq!(size_of::<UNICODE_STRING>(), 16);
        assert_eq!(align_of::<UNICODE_STRING>(), 8);
        assert_eq!(offset_of!(UNICODE_STRING, length), 0);
        assert_eq!(offset_of!(UNICODE_STRING, maximum_length), 2);
        assert_eq!(offset_of!(UNICODE_STRING, buffer), 8);

        assert_eq!(size_of::<SYSTEM_PROCESS_INFORMATION>(), 0x100);
        assert_eq!(align_of::<SYSTEM_PROCESS_INFORMATION>(), 8);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, next_entry_offset), 0x00);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, number_of_threads), 0x04);
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, working_set_private_size),
            0x08
        );
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, cycle_time), 0x18);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, create_time), 0x20);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, user_time), 0x28);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, kernel_time), 0x30);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, image_name), 0x38);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, base_priority), 0x48);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, unique_process_id), 0x50);
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, inherited_from_unique_process_id),
            0x58
        );
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, handle_count), 0x60);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, session_id), 0x64);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, virtual_size), 0x78);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, page_fault_count), 0x80);
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, peak_working_set_size),
            0x88
        );
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, working_set_size), 0x90);
        assert_eq!(offset_of!(SYSTEM_PROCESS_INFORMATION, private_page_count), 0xC8);
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, read_operation_count),
            0xD0
        );
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, read_transfer_count),
            0xE8
        );
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, write_transfer_count),
            0xF0
        );
        assert_eq!(
            offset_of!(SYSTEM_PROCESS_INFORMATION, other_transfer_count),
            0xF8
        );

        assert_eq!(size_of::<MIB_IF_ROW2>(), 1352);
        assert_eq!(offset_of!(MIB_IF_ROW2, if_type), 1128);
        assert_eq!(offset_of!(MIB_IF_ROW2, interface_and_oper_status_flags), 1152);
        assert_eq!(offset_of!(MIB_IF_ROW2, oper_status), 1156);
        assert_eq!(offset_of!(MIB_IF_ROW2, in_octets), 1208);
        assert_eq!(offset_of!(MIB_IF_ROW2, out_octets), 1280);

        assert_eq!(size_of::<MIB_TCPROW_OWNER_PID>(), 24);
        assert_eq!(size_of::<MIB_TCP6ROW_OWNER_PID>(), 56);
        assert_eq!(size_of::<MIB_UDPROW_OWNER_PID>(), 12);
    }

    fn make_proc(
        pid: u32,
        name: &str,
        cpu_pct: f32,
        read_bps: u64,
        write_bps: u64,
        other_bps: u64,
        ext_conns: u32,
        new_ext: u32,
        endpoints: &str,
    ) -> Proc1sMetric {
        Proc1sMetric {
            pid,
            key: (pid, 1000),
            name: name.to_string(),
            exe_path: format!("C:\\App\\{}", name),
            working_set_size: 10 * 1024 * 1024,
            cpu_pct,
            disk_read_bps: read_bps,
            disk_write_bps: write_bps,
            other_bps,
            net_conns: ext_conns,
            ext_primary_conns: ext_conns,
            new_ext_conns: new_ext,
            remote_endpoints: endpoints.to_string(),
        }
    }

    #[test]
    fn test_cpu_spike_ema_and_cooldown() {
        let cfg = MonitorConfig::default();
        let empty_wl = BTreeSet::new();
        let mut det = SpikeDetector::new();

        let p0 = [make_proc(1234, "agent.exe", 0.4, 0, 0, 0, 0, 0, "")];
        let s0 = det.evaluate_1s(1000, 1.0, 0, 0, &p0, &cfg, &empty_wl, true);
        assert!(s0.is_empty());

        let p1 = [make_proc(1234, "agent.exe", 14.5, 0, 0, 0, 0, 0, "")];
        let s1 = det.evaluate_1s(2000, 16.0, 0, 0, &p1, &cfg, &empty_wl, true);
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].kind, SpikeKind::Cpu);
        assert_eq!(s1[0].pid, 1234);
        assert!(
            s1[0].value_summary.contains("CPU: 14.5% (skok z 0.4%)"),
            "unexpected summary: {}",
            s1[0].value_summary
        );
        assert!(
            s1[0].value_summary_en.contains("CPU: 14.5% (spike from 0.4%)"),
            "unexpected EN summary: {}",
            s1[0].value_summary_en
        );
        assert!(s1[0].details_en.contains("surge"));

        let p2 = [make_proc(1234, "agent.exe", 15.0, 0, 0, 0, 0, 0, "")];
        let s2 = det.evaluate_1s(3000, 16.0, 0, 0, &p2, &cfg, &empty_wl, true);
        assert!(s2.is_empty(), "cooldown should suppress similar spike");

        let p3 = [make_proc(1234, "agent.exe", 25.0, 0, 0, 0, 0, 0, "")];
        let s3 = det.evaluate_1s(4000, 26.0, 0, 0, &p3, &cfg, &empty_wl, true);
        assert_eq!(s3.len(), 1);
        assert_eq!(s3[0].kind, SpikeKind::Cpu);

        let p4 = [
            make_proc(1234, "agent.exe", 0.5, 0, 0, 0, 0, 0, ""),
            make_proc(9999, "transient_task.exe", 11.2, 0, 0, 0, 0, 0, ""),
        ];
        let s4 = det.evaluate_1s(5000, 12.0, 0, 0, &p4, &cfg, &empty_wl, true);
        assert_eq!(s4.len(), 1);
        assert_eq!(s4[0].pid, 9999);
    }

    #[test]
    fn test_disk_and_network_spike_detection() {
        let cfg = MonitorConfig::default();
        let empty_wl = BTreeSet::new();
        let mut det = SpikeDetector::new();

        let calm = [
            make_proc(200, "bg.exe", 0.1, 2048, 0, 0, 0, 0, ""),
            make_proc(300, "cloud_sync.exe", 0.2, 0, 0, 512, 1, 0, "47.88.12.34:443"),
        ];
        assert!(det
            .evaluate_1s(1000, 1.0, 1024, 512, &calm, &cfg, &empty_wl, true)
            .is_empty());

        let burst = [
            make_proc(200, "bg.exe", 1.2, 2 * 1024 * 1024, 1024 * 1024, 0, 0, 0, ""),
            make_proc(
                300,
                "cloud_sync.exe",
                2.5,
                0,
                0,
                250 * 1024,
                2,
                1,
                "47.88.12.34:443",
            ),
        ];
        let spikes =
            det.evaluate_1s(2000, 4.0, 250 * 1024, 80 * 1024, &burst, &cfg, &empty_wl, true);
        assert_eq!(spikes.len(), 2);

        let disk_sp = spikes.iter().find(|s| s.kind == SpikeKind::Disk).unwrap();
        assert_eq!(disk_sp.pid, 200);
        assert!(disk_sp.value_summary.contains("Odczyt:"));
        assert!(disk_sp.value_summary.contains("Zapis:"));
        assert!(disk_sp.value_summary_en.contains("Read:"));
        assert!(disk_sp.value_summary_en.contains("Write:"));

        let net_sp = spikes.iter().find(|s| s.kind == SpikeKind::Network).unwrap();
        assert_eq!(net_sp.pid, 300);
        assert_eq!(net_sp.process_name, "cloud_sync.exe");
        assert!(net_sp.value_summary.contains("DL:"));
        assert!(net_sp.details.contains("47.88.12.34:443"));
        assert!(net_sp.details_en.contains("Remote IP: 47.88.12.34:443"));
    }

    #[test]
    fn test_whitelist_suppresses_cpu_disk_and_network_spikes() {
        let cfg = MonitorConfig::default();
        let mut wl = BTreeSet::new();
        wl.insert(normalize_process_key("TrustedRender.exe"));
        wl.insert(normalize_process_key("C:\\Program Files\\Steam\\steam.exe"));

        let mut det = SpikeDetector::new();

        let seed = [
            make_proc(101, "TrustedRender.exe", 0.2, 0, 0, 0, 0, 0, ""),
            make_proc(102, "steam.exe", 0.3, 0, 0, 512, 1, 0, "155.133.248.10:443"),
            make_proc(103, "rogue_helper.exe", 0.1, 0, 0, 0, 0, 0, ""),
        ];
        assert!(det
            .evaluate_1s(1000, 1.0, 1024, 512, &seed, &cfg, &wl, true)
            .is_empty());

        let wl_only_burst = [
            make_proc(
                101,
                "TrustedRender.exe",
                45.0,
                6 * 1024 * 1024,
                4 * 1024 * 1024,
                0,
                0,
                0,
                "",
            ),
            make_proc(
                102,
                "steam.exe",
                4.0,
                0,
                0,
                400 * 1024,
                3,
                2,
                "155.133.248.10:443",
            ),
            make_proc(103, "rogue_helper.exe", 0.2, 0, 0, 0, 0, 0, ""),
        ];
        let spikes_wl = det.evaluate_1s(
            2000,
            50.0,
            350 * 1024,
            50 * 1024,
            &wl_only_burst,
            &cfg,
            &wl,
            true,
        );
        assert!(
            spikes_wl.is_empty(),
            "whitelisted processes must emit zero CPU/Disk/Network spikes, got: {:?}",
            spikes_wl
        );

        let mixed_burst = [
            make_proc(
                101,
                "TrustedRender.exe",
                48.0,
                5 * 1024 * 1024,
                5 * 1024 * 1024,
                0,
                0,
                0,
                "",
            ),
            make_proc(
                102,
                "steam.exe",
                3.0,
                0,
                0,
                900 * 1024,
                4,
                2,
                "155.133.248.10:443",
            ),
            make_proc(
                103,
                "rogue_helper.exe",
                18.0,
                1024 * 1024,
                1024 * 1024,
                300 * 1024,
                1,
                1,
                "185.10.20.30:443",
            ),
        ];
        let spikes_mixed = det.evaluate_1s(
            3000,
            70.0,
            900 * 1024,
            300 * 1024,
            &mixed_burst,
            &cfg,
            &wl,
            true,
        );
        assert_eq!(spikes_mixed.len(), 3);
        assert!(spikes_mixed.iter().all(|s| s.pid == 103));
        assert!(spikes_mixed.iter().any(|s| s.kind == SpikeKind::Cpu));
        assert!(spikes_mixed.iter().any(|s| s.kind == SpikeKind::Disk));
        let net_sp = spikes_mixed
            .iter()
            .find(|s| s.kind == SpikeKind::Network)
            .unwrap();
        assert_eq!(net_sp.process_name, "rogue_helper.exe");
        assert!(net_sp.details.contains("185.10.20.30:443"));
        assert!(!net_sp.details.contains("steam.exe"));
        assert!(!net_sp.details_en.contains("steam.exe"));
    }

    #[test]
    fn test_whitelist_recent_cpu_excluded_and_unsigned_flags_populated() {
        let mut wl = BTreeSet::new();
        wl.insert(normalize_process_key("ffmpeg.exe"));

        let mut sig_cache = HashMap::new();
        sig_cache.insert(
            r"c:\app\auto_clicker.exe".to_string(),
            (SignatureStatus::NotSigned, String::new()),
        );
        sig_cache.insert(
            r"c:\windows\system32\svchost.exe".to_string(),
            (SignatureStatus::Valid, "Microsoft Windows".to_string()),
        );

        let mut recent_map = HashMap::new();
        recent_map.insert(
            501,
            RecentCpuActive {
                pid: 501,
                name: "ffmpeg.exe".to_string(),
                exe_path: "C:\\Tools\\ffmpeg.exe".to_string(),
                last_active_tick_ms: 5000,
                cpu_pct_instant: 35.0,
                is_unsigned: false,
                is_non_system: true,
            },
        );
        recent_map.insert(
            502,
            RecentCpuActive {
                pid: 502,
                name: "auto_clicker.exe".to_string(),
                exe_path: "C:\\App\\auto_clicker.exe".to_string(),
                last_active_tick_ms: 5000,
                cpu_pct_instant: 0.4,
                is_unsigned: false,
                is_non_system: false,
            },
        );
        recent_map.insert(
            503,
            RecentCpuActive {
                pid: 503,
                name: "svchost.exe".to_string(),
                exe_path: "C:\\Windows\\System32\\svchost.exe".to_string(),
                last_active_tick_ms: 5000,
                cpu_pct_instant: 9.0,
                is_unsigned: false,
                is_non_system: true,
            },
        );

        let filtered_recent = build_recent_cpu_list(&recent_map, &wl, &sig_cache);
        assert_eq!(filtered_recent.len(), 2);
        // Unsigned non-system process must sort above higher-CPU signed System32 service!
        assert_eq!(filtered_recent[0].pid, 502);
        assert!(filtered_recent[0].is_unsigned);
        assert!(filtered_recent[0].is_non_system);
        assert_eq!(filtered_recent[1].pid, 503);
        assert!(!filtered_recent[1].is_unsigned);
        assert!(!filtered_recent[1].is_non_system);

        let metrics = [
            make_proc(501, "ffmpeg.exe", 35.0, 0, 0, 0, 0, 0, ""),
            make_proc(502, "auto_clicker.exe", 2.5, 0, 0, 0, 0, 0, ""),
        ];
        let top = build_top_processes(&metrics);
        assert_eq!(top.len(), 2);
        assert!(top.iter().any(|p| p.pid == 501 && p.name == "ffmpeg.exe"));
        assert!(top.iter().any(|p| p.pid == 502 && p.name == "auto_clicker.exe"));
    }

    #[test]
    fn test_ip_zones_directions_and_network_alert_rules() {
        // 1. IPv4 & IPv6 Zone classification
        assert_eq!(
            classify_ipv4_zone(Ipv4Addr::new(0, 0, 0, 0)),
            NetZone::AnyInterface
        );
        assert_eq!(
            classify_ipv4_zone(Ipv4Addr::new(127, 0, 0, 1)),
            NetZone::Localhost
        );
        assert_eq!(
            classify_ipv4_zone(Ipv4Addr::new(192, 168, 1, 45)),
            NetZone::Lan
        );
        assert_eq!(classify_ipv4_zone(Ipv4Addr::new(10, 0, 0, 5)), NetZone::Lan);
        assert_eq!(
            classify_ipv4_zone(Ipv4Addr::new(172, 20, 1, 9)),
            NetZone::Lan
        );
        assert_eq!(
            classify_ipv4_zone(Ipv4Addr::new(203, 0, 113, 42)),
            NetZone::External
        );

        assert_eq!(classify_ipv6_zone(Ipv6Addr::UNSPECIFIED), NetZone::AnyInterface);
        assert_eq!(classify_ipv6_zone(Ipv6Addr::LOCALHOST), NetZone::Localhost);
        assert_eq!(
            classify_ipv6_zone("fe80::1".parse().unwrap()),
            NetZone::Lan
        );
        assert_eq!(
            classify_ipv6_zone("fd00::1234".parse().unwrap()),
            NetZone::Lan
        );
        assert_eq!(
            classify_ipv6_zone("2606:4700:4700::1111".parse().unwrap()),
            NetZone::External
        );

        // 2. Direction classification (Inbound vs Outbound vs Listening)
        let mut listen_set = HashSet::new();
        listen_set.insert((6420u32, 5985u16));

        assert_eq!(
            classify_tcp_direction_and_zone(
                MIB_TCP_STATE_LISTEN,
                6420,
                5985,
                NetZone::AnyInterface,
                NetZone::AnyInterface,
                &listen_set,
            ),
            (NetDirection::Listening, NetZone::AnyInterface)
        );
        assert_eq!(
            classify_tcp_direction_and_zone(
                MIB_TCP_STATE_ESTAB,
                6420,
                5985,
                NetZone::Lan,
                NetZone::Lan,
                &listen_set,
            ),
            (NetDirection::Inbound, NetZone::Lan)
        );
        // Loopback connection to local listener stays Outbound/Localhost (not a remote Inbound alert)
        assert_eq!(
            classify_tcp_direction_and_zone(
                MIB_TCP_STATE_ESTAB,
                6420,
                5985,
                NetZone::Localhost,
                NetZone::Localhost,
                &listen_set,
            ),
            (NetDirection::Outbound, NetZone::Localhost)
        );
        assert_eq!(
            classify_tcp_direction_and_zone(
                MIB_TCP_STATE_ESTAB,
                4812,
                54190,
                NetZone::Lan,
                NetZone::External,
                &listen_set,
            ),
            (NetDirection::Outbound, NetZone::External)
        );

        // 3. Alert level rules + whitelist suppression
        let (lvl_high, pl_high, en_high) = evaluate_net_conn_alert(
            NetDirection::Inbound,
            NetZone::Lan,
            6420,
            true,
            true,
            false,
            true,
            120,
            15,
        );
        assert_eq!(lvl_high, NetAlertLevel::High);
        assert!(pl_high.contains("Przychodzące"));
        assert!(en_high.contains("Inbound"));

        // Whitelisted Inbound gets NetAlertLevel::None
        let (lvl_wl, _, _) = evaluate_net_conn_alert(
            NetDirection::Inbound,
            NetZone::External,
            6420,
            true,
            true,
            true,
            true,
            120,
            15,
        );
        assert_eq!(lvl_wl, NetAlertLevel::None);

        // Outbound External opened during idle -> Warning
        let (lvl_idle_ext, _, _) = evaluate_net_conn_alert(
            NetDirection::Outbound,
            NetZone::External,
            4812,
            false,
            false,
            false,
            true,
            45,
            15,
        );
        assert_eq!(lvl_idle_ext, NetAlertLevel::Warning);

        // Unsigned AnyInterface listener -> Warning; Signed non-System32 AnyInterface listener -> Info
        let (lvl_unsigned_listen, _, _) = evaluate_net_conn_alert(
            NetDirection::Listening,
            NetZone::AnyInterface,
            6420,
            true,
            true,
            false,
            false,
            0,
            15,
        );
        assert_eq!(lvl_unsigned_listen, NetAlertLevel::Warning);

        let (lvl_info_listen, _, _) = evaluate_net_conn_alert(
            NetDirection::Listening,
            NetZone::AnyInterface,
            5540,
            true,
            false,
            false,
            false,
            0,
            15,
        );
        assert_eq!(lvl_info_listen, NetAlertLevel::Info);
    }

    #[test]
    fn test_live_nt_query_and_exe_resolution() {
        let mut buf = Vec::new();
        let procs = query_all_processes(&mut buf);
        assert!(!procs.is_empty(), "NtQuerySystemInformation returned empty");

        let me = std::process::id();
        let found = procs.iter().find(|p| p.pid == me);
        assert!(found.is_some(), "own PID not found in process snapshot");

        let exe = query_process_exe_path(me);
        assert!(!exe.is_empty(), "failed to resolve own process exe path");
    }
}
