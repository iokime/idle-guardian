use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const APP_NAME: &str = "Idle Guardian";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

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
pub enum Lang {
    Pl,
    En,
}

impl Default for Lang {
    fn default() -> Self {
        Lang::Pl
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewTab {
    Inputs,
    Spikes,
    Processes,
    Network,
    Audit,
    Debloat,
}

impl Default for ViewTab {
    fn default() -> Self {
        ViewTab::Inputs
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetDirection {
    Outbound,
    Inbound,
    Listening,
}

impl NetDirection {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (NetDirection::Outbound, Lang::Pl) => "WYCHODZĄCE",
            (NetDirection::Outbound, Lang::En) => "OUTBOUND",
            (NetDirection::Inbound, Lang::Pl) => "PRZYCHODZĄCE",
            (NetDirection::Inbound, Lang::En) => "INBOUND",
            (NetDirection::Listening, Lang::Pl) => "NASŁUCH",
            (NetDirection::Listening, Lang::En) => "LISTENING",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetZone {
    External,
    Lan,
    Localhost,
    AnyInterface,
}

impl NetZone {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (NetZone::External, Lang::Pl) => "Zewn. IP",
            (NetZone::External, Lang::En) => "External",
            (NetZone::Lan, _) => "LAN",
            (NetZone::Localhost, _) => "Localhost",
            (NetZone::AnyInterface, Lang::Pl) => "Wszystkie (0.0.0.0)",
            (NetZone::AnyInterface, Lang::En) => "All (0.0.0.0)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetAlertLevel {
    None,
    Info,
    Warning,
    High,
}

impl Default for NetAlertLevel {
    fn default() -> Self {
        NetAlertLevel::None
    }
}

#[derive(Clone, Debug)]
pub struct NetConnEntry {
    pub id: u64,
    pub protocol: String,
    pub direction: NetDirection,
    pub zone: NetZone,
    pub alert: NetAlertLevel,
    pub alert_reason_pl: String,
    pub alert_reason_en: String,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state_str: String,
    pub first_seen_ms: u64,
    pub idle_secs_when_opened: u64,
    pub is_unsigned: bool,
}

impl NetConnEntry {
    pub fn alert_reason_for(&self, lang: Lang) -> &str {
        match lang {
            Lang::Pl => &self.alert_reason_pl,
            Lang::En => {
                if self.alert_reason_en.is_empty() {
                    &self.alert_reason_pl
                } else {
                    &self.alert_reason_en
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditKind {
    UnsignedProcess,
    ThirdPartyService,
    StartupEntry,
}

impl AuditKind {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (AuditKind::UnsignedProcess, Lang::Pl) => "Niepodpisany",
            (AuditKind::UnsignedProcess, Lang::En) => "Unsigned",
            (AuditKind::ThirdPartyService, Lang::Pl) => "Usługa 3rd",
            (AuditKind::ThirdPartyService, Lang::En) => "3rd-Party Svc",
            (AuditKind::StartupEntry, Lang::Pl) => "Autostart",
            (AuditKind::StartupEntry, Lang::En) => "Startup",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureStatus {
    Valid,
    NotSigned,
    Untrusted,
    Unknown,
}

impl Default for SignatureStatus {
    fn default() -> Self {
        SignatureStatus::Unknown
    }
}

impl SignatureStatus {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (SignatureStatus::Valid, Lang::Pl) => "Podpisany",
            (SignatureStatus::Valid, Lang::En) => "Valid",
            (SignatureStatus::NotSigned, Lang::Pl) => "Niepodpisany",
            (SignatureStatus::NotSigned, Lang::En) => "NotSigned",
            (SignatureStatus::Untrusted, Lang::Pl) => "Niezaufany",
            (SignatureStatus::Untrusted, Lang::En) => "Untrusted",
            (SignatureStatus::Unknown, Lang::Pl) => "Nieznany",
            (SignatureStatus::Unknown, Lang::En) => "Unknown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub kind: AuditKind,
    pub name: String,
    pub detail: String,
    pub exe_path: String,
    pub command_line: String,
    pub signature: SignatureStatus,
    pub signer: String,
}

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress_block(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let needed = 64 - self.buf_len;
            if data.len() < needed {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..needed]);
            Self::compress_block(&mut self.h, &self.buf);
            self.buf_len = 0;
            data = &data[needed..];
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress_block(&mut self.h, &block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            Self::compress_block(&mut self.h, &self.buf);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        Self::compress_block(&mut self.h, &self.buf);

        let mut out = String::with_capacity(64);
        for word in &self.h {
            let _ = write!(out, "{:08x}", word);
        }
        out
    }
}

pub fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut st = Sha256State::new();
    st.update(data);
    st.finalize_hex()
}

pub fn sha256_file_hex(path: &str) -> Result<String, String> {
    let clean = path.trim().trim_matches('"').trim();
    if clean.is_empty() {
        return Err("empty file path".to_string());
    }
    let mut file =
        std::fs::File::open(clean).map_err(|e| format!("failed to open {}: {}", clean, e))?;
    let mut hasher = Sha256State::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut chunk)
            .map_err(|e| format!("failed reading {}: {}", clean, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(hasher.finalize_hex())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebloatKind {
    Service,
    Registry,
}

impl Default for DebloatKind {
    fn default() -> Self {
        DebloatKind::Service
    }
}

impl DebloatKind {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (DebloatKind::Service, Lang::Pl) => "Usługa",
            (DebloatKind::Registry, Lang::Pl) => "Rejestr",
            (DebloatKind::Service, Lang::En) => "Service",
            (DebloatKind::Registry, Lang::En) => "Registry",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStartMode {
    Auto,
    Manual,
    Disabled,
    BootOrSystem,
    NotInstalled,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRunState {
    Running,
    Stopped,
    Pending,
    NotInstalled,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct DebloatServiceEntry {
    pub service_name: String,
    pub display_name: String,
    pub kind: DebloatKind,
    pub requires_admin: bool,
    pub is_privacy_marketing: bool,
    pub registry_disabled: Option<bool>,
    pub start_mode: ServiceStartMode,
    pub run_state: ServiceRunState,
    pub purpose_pl: String,
    pub purpose_en: String,
    pub disable_impact_pl: String,
    pub disable_impact_en: String,
}

impl DebloatServiceEntry {
    pub fn is_disabled(&self) -> bool {
        match self.kind {
            DebloatKind::Service => {
                self.start_mode == ServiceStartMode::Disabled
                    && self.run_state == ServiceRunState::Stopped
            }
            DebloatKind::Registry => {
                self.start_mode == ServiceStartMode::Disabled
                    || self.registry_disabled == Some(true)
            }
        }
    }

    pub fn is_enabled_or_running(&self) -> bool {
        match self.kind {
            DebloatKind::Service => {
                self.run_state == ServiceRunState::Running
                    || matches!(
                        self.start_mode,
                        ServiceStartMode::Auto
                            | ServiceStartMode::Manual
                            | ServiceStartMode::BootOrSystem
                    )
            }
            DebloatKind::Registry => {
                !self.is_disabled()
                    && self.start_mode != ServiceStartMode::Disabled
                    && self.start_mode != ServiceStartMode::NotInstalled
            }
        }
    }

    pub fn status_label(&self, lang: Lang) -> String {
        if self.kind == DebloatKind::Registry {
            if self.start_mode == ServiceStartMode::Disabled
                || self.registry_disabled == Some(true)
            {
                return match lang {
                    Lang::Pl => "WYŁĄCZONE (Zablokowane)".to_string(),
                    Lang::En => "DISABLED (Blocked)".to_string(),
                };
            }
            return match (self.start_mode, lang) {
                (ServiceStartMode::Manual, Lang::Pl) => "CZĘŚCIOWO WŁĄCZONE".to_string(),
                (ServiceStartMode::Manual, Lang::En) => "PARTIALLY ENABLED".to_string(),
                (ServiceStartMode::Auto, Lang::Pl) => "WŁĄCZONE (Domyślne)".to_string(),
                (ServiceStartMode::Auto, Lang::En) => "ENABLED (Default)".to_string(),
                (_, Lang::Pl) => "Nieznany".to_string(),
                (_, Lang::En) => "Unknown".to_string(),
            };
        }

        if self.start_mode == ServiceStartMode::NotInstalled
            || self.run_state == ServiceRunState::NotInstalled
        {
            return match lang {
                Lang::Pl => "Nie zainstalowano".to_string(),
                Lang::En => "Not installed".to_string(),
            };
        }
        if self.start_mode == ServiceStartMode::Unknown && self.run_state == ServiceRunState::Unknown
        {
            return match lang {
                Lang::Pl => "Nieznany".to_string(),
                Lang::En => "Unknown".to_string(),
            };
        }
        if self.is_disabled() {
            return match lang {
                Lang::Pl => "WYŁĄCZONA (Disabled)".to_string(),
                Lang::En => "DISABLED (Stopped)".to_string(),
            };
        }

        let (run_pl, run_en) = match self.run_state {
            ServiceRunState::Running => ("Uruchomiona", "Running"),
            ServiceRunState::Stopped => ("Zatrzymana", "Stopped"),
            ServiceRunState::Pending => ("W toku", "Pending"),
            ServiceRunState::NotInstalled => ("Nie zainstalowano", "Not installed"),
            ServiceRunState::Unknown => ("Nieznany", "Unknown"),
        };

        if self.start_mode == ServiceStartMode::Disabled {
            return match lang {
                Lang::Pl => format!("WYŁĄCZONA ({} / Disabled)", run_pl),
                Lang::En => format!("DISABLED ({} / Disabled)", run_en),
            };
        }

        let (mode_pl, mode_en) = match self.start_mode {
            ServiceStartMode::Auto => ("Auto", "Auto"),
            ServiceStartMode::Manual => ("Ręczny", "Manual"),
            ServiceStartMode::BootOrSystem => ("System", "Boot/System"),
            ServiceStartMode::Disabled => ("Disabled", "Disabled"),
            ServiceStartMode::NotInstalled => ("Nie zainstalowano", "Not installed"),
            ServiceStartMode::Unknown => ("Nieznany", "Unknown"),
        };

        match lang {
            Lang::Pl => format!("WŁĄCZONA ({} / {})", run_pl, mode_pl),
            Lang::En => format!("ENABLED ({} / {})", run_en, mode_en),
        }
    }

    pub fn purpose_for(&self, lang: Lang) -> &str {
        match lang {
            Lang::Pl => &self.purpose_pl,
            Lang::En => {
                if self.purpose_en.is_empty() {
                    &self.purpose_pl
                } else {
                    &self.purpose_en
                }
            }
        }
    }

    pub fn impact_for(&self, lang: Lang) -> &str {
        match lang {
            Lang::Pl => &self.disable_impact_pl,
            Lang::En => {
                if self.disable_impact_en.is_empty() {
                    &self.disable_impact_pl
                } else {
                    &self.disable_impact_en
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuiOptions {
    pub initial_lang: Lang,
    pub initial_tab: ViewTab,
    pub initial_select_row: Option<usize>,
    pub preview_mode: bool,
}

pub fn normalize_process_key(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() || trimmed == "-" {
        return String::new();
    }

    let full_lower = trimmed.to_ascii_lowercase();
    if matches!(
        full_lower.as_str(),
        "brak"
            | "none"
            | "n/a"
            | "unknown"
            | "nieznane"
            | "system / stos sieciowy"
            | "system / network stack"
            | "brak widocznego procesu user-mode"
            | "no visible user-mode process"
    ) || full_lower.starts_with("system / stos sieciowy")
        || full_lower.starts_with("system / network stack")
    {
        return String::new();
    }

    let mut paren_depth = 0usize;
    let mut last_sep_end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '\\' | '/' if paren_depth == 0 => {
                last_sep_end = idx + ch.len_utf8();
            }
            _ => {}
        }
    }

    let mut base = trimmed[last_sep_end..].trim();
    if let Some(idx) = base.find(" (") {
        base = base[..idx].trim();
    }
    if let Some(idx) = base.find(" [") {
        base = base[..idx].trim();
    }

    let base = base.trim_matches(|c: char| c == '"' || c == '\'').trim();
    if base.is_empty() || base == "-" || base.starts_with('(') {
        return String::new();
    }

    let key = base.to_ascii_lowercase();
    if matches!(
        key.as_str(),
        "brak"
            | "none"
            | "n/a"
            | "unknown"
            | "nieznane"
            | "system / stos sieciowy"
            | "system / network stack"
    ) {
        return String::new();
    }

    if let Some(rest) = key.strip_prefix("pid") {
        if rest.is_empty() {
            return String::new();
        }
        let rest_trimmed =
            rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':' || c == '#');
        if !rest_trimmed.is_empty() && rest_trimmed.chars().all(|c| c.is_ascii_digit()) {
            return String::new();
        }
    }

    key
}

pub fn localize_sentinel(s: &str, lang: Lang) -> String {
    match lang {
        Lang::Pl => s.to_string(),
        Lang::En => {
            if s == "(brak procesu)" {
                "(no process)".to_string()
            } else if s == "(brak okna)" {
                "(no window)".to_string()
            } else if s == "(brak okna aktywnego)" {
                "(no active window)".to_string()
            } else if s == "(nieznany PID)" {
                "(unknown PID)".to_string()
            } else if s == "System / Stos sieciowy" {
                "System / Network stack".to_string()
            } else if s.contains("(proces systemowy/chroniony)") {
                s.replace(
                    "(proces systemowy/chroniony)",
                    "(system/protected process)",
                )
            } else {
                s.to_string()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpikeKind {
    Cpu,
    Disk,
    Network,
}

impl SpikeKind {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (SpikeKind::Cpu, Lang::Pl) => "CPU",
            (SpikeKind::Disk, Lang::Pl) => "DYSK",
            (SpikeKind::Network, Lang::Pl) => "SIEĆ",
            (SpikeKind::Cpu, Lang::En) => "CPU",
            (SpikeKind::Disk, Lang::En) => "DISK",
            (SpikeKind::Network, Lang::En) => "NETWORK",
        }
    }

    pub fn label_pl(self) -> &'static str {
        self.label(Lang::Pl)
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
    pub value_summary_en: String,
    pub details_en: String,
    pub magnitude: f64,
}

impl SpikeEvent {
    pub fn value_summary_for(&self, lang: Lang) -> &str {
        if lang == Lang::En && !self.value_summary_en.is_empty() {
            &self.value_summary_en
        } else {
            &self.value_summary
        }
    }

    pub fn details_for(&self, lang: Lang) -> &str {
        if lang == Lang::En && !self.details_en.is_empty() {
            &self.details_en
        } else {
            &self.details
        }
    }

    pub fn process_name_for(&self, lang: Lang) -> &str {
        if lang == Lang::En && self.process_name == "System / Stos sieciowy" {
            "System / Network stack"
        } else {
            &self.process_name
        }
    }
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
    pub is_unsigned: bool,
    pub is_non_system: bool,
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
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (InputEventKind::LeftDown, Lang::Pl) => "Klik LPM",
            (InputEventKind::LeftUp, Lang::Pl) => "Puszczenie LPM",
            (InputEventKind::RightDown, Lang::Pl) => "Klik PPM",
            (InputEventKind::RightUp, Lang::Pl) => "Puszczenie PPM",
            (InputEventKind::MiddleDown, Lang::Pl) => "Klik ŚPM",
            (InputEventKind::MouseMove, Lang::Pl) => "Ruch myszy",
            (InputEventKind::CursorJump, Lang::Pl) => "Skok kursora!",
            (InputEventKind::LeftDown, Lang::En) => "Left Click",
            (InputEventKind::LeftUp, Lang::En) => "Left Up",
            (InputEventKind::RightDown, Lang::En) => "Right Click",
            (InputEventKind::RightUp, Lang::En) => "Right Up",
            (InputEventKind::MiddleDown, Lang::En) => "Middle Click",
            (InputEventKind::MouseMove, Lang::En) => "Mouse Move",
            (InputEventKind::CursorJump, Lang::En) => "Cursor Jump!",
        }
    }

    pub fn label_pl(self) -> &'static str {
        self.label(Lang::Pl)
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
    pub fn short_label(&self, lang: Lang) -> &'static str {
        match (self, lang) {
            (InputOrigin::TouchScreen { .. }, Lang::Pl) => "DOTYK (Ekran)",
            (InputOrigin::Pen { .. }, Lang::Pl) => "PIÓRO (Digitizer)",
            (InputOrigin::SoftwareInjected { .. }, Lang::Pl) => "PROGRAM (SendInput)",
            (InputOrigin::PhysicalMouse { .. }, Lang::Pl) => "MYSZ (Sprzęt HID)",
            (InputOrigin::Unknown { .. }, Lang::Pl) => "NIEZNANE",
            (InputOrigin::TouchScreen { .. }, Lang::En) => "TOUCH (Screen)",
            (InputOrigin::Pen { .. }, Lang::En) => "PEN (Digitizer)",
            (InputOrigin::SoftwareInjected { .. }, Lang::En) => "PROGRAM (SendInput)",
            (InputOrigin::PhysicalMouse { .. }, Lang::En) => "MOUSE (HID)",
            (InputOrigin::Unknown { .. }, Lang::En) => "UNKNOWN",
        }
    }

    pub fn short_label_pl(&self) -> &'static str {
        self.short_label(Lang::Pl)
    }

    pub fn detail(&self, lang: Lang) -> String {
        match (self, lang) {
            (
                InputOrigin::TouchScreen {
                    contact_id,
                    device_name,
                },
                Lang::Pl,
            ) => {
                if device_name.is_empty() {
                    format!("Digitizer dotykowy (kontakt #{})", contact_id)
                } else {
                    format!(
                        "Digitizer dotykowy (kontakt #{}, HID: {})",
                        contact_id, device_name
                    )
                }
            }
            (
                InputOrigin::TouchScreen {
                    contact_id,
                    device_name,
                },
                Lang::En,
            ) => {
                if device_name.is_empty() {
                    format!("Touch digitizer (contact #{})", contact_id)
                } else {
                    format!(
                        "Touch digitizer (contact #{}, HID: {})",
                        contact_id, device_name
                    )
                }
            }
            (InputOrigin::Pen { device_name }, Lang::Pl) => {
                if device_name.is_empty() {
                    "Digitizer pióra / rysik".to_string()
                } else {
                    format!("Digitizer pióra (HID: {})", device_name)
                }
            }
            (InputOrigin::Pen { device_name }, Lang::En) => {
                if device_name.is_empty() {
                    "Pen / stylus digitizer".to_string()
                } else {
                    format!("Pen digitizer (HID: {})", device_name)
                }
            }
            (
                InputOrigin::SoftwareInjected {
                    lower_il,
                    suspect_processes,
                },
                Lang::Pl,
            ) => {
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
            (
                InputOrigin::SoftwareInjected {
                    lower_il,
                    suspect_processes,
                },
                Lang::En,
            ) => {
                let il_info = if *lower_il {
                    "lower-IL injection"
                } else {
                    "SendInput/mouse_event injection"
                };
                if suspect_processes.is_empty()
                    || suspect_processes == "brak widocznego procesu user-mode"
                {
                    format!("{} | no visible user-mode process", il_info)
                } else {
                    format!("{} | Active CPU: {}", il_info, suspect_processes)
                }
            }
            (InputOrigin::PhysicalMouse { device_name }, Lang::Pl) => {
                if device_name.is_empty() {
                    "Fizyczna mysz / touchpad HID".to_string()
                } else {
                    format!("Urządzenie HID: {}", device_name)
                }
            }
            (InputOrigin::PhysicalMouse { device_name }, Lang::En) => {
                if device_name.is_empty() || device_name == "HID Mysz" {
                    "Physical HID mouse / touchpad".to_string()
                } else {
                    format!("HID device: {}", device_name)
                }
            }
            (InputOrigin::Unknown { raw_extra }, Lang::Pl) => {
                format!("Nieznane źródło (dwExtraInfo=0x{:X})", raw_extra)
            }
            (InputOrigin::Unknown { raw_extra }, Lang::En) => {
                format!("Unknown source (dwExtraInfo=0x{:X})", raw_extra)
            }
        }
    }

    pub fn detail_pl(&self) -> String {
        self.detail(Lang::Pl)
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

fn parse_zone_pct(s: &str) -> Option<i32> {
    let open = s.find('(')?;
    let after_open = &s[open + 1..];
    let pct = after_open.find('%')?;
    after_open[..pct].trim().parse::<i32>().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZoneKind {
    Bottom,
    Top,
    Center,
}

impl MouseInputEvent {
    fn zone_kind(&self) -> ZoneKind {
        if self.is_bottom_zone
            || self.screen_zone.starts_with("DÓŁ")
            || self.screen_zone.starts_with("BOTTOM")
        {
            ZoneKind::Bottom
        } else if self.screen_zone.starts_with("Góra")
            || self.screen_zone.starts_with("GÓRA")
            || self.screen_zone.starts_with("TOP")
        {
            ZoneKind::Top
        } else {
            ZoneKind::Center
        }
    }

    pub fn screen_zone_for(&self, lang: Lang) -> String {
        match lang {
            Lang::Pl => self.screen_zone.clone(),
            Lang::En => {
                let prefix = match self.zone_kind() {
                    ZoneKind::Bottom => "BOTTOM",
                    ZoneKind::Top => "TOP",
                    ZoneKind::Center => "CENTER",
                };
                match parse_zone_pct(&self.screen_zone) {
                    Some(pct) => format!("{} ({}%)", prefix, pct),
                    None => prefix.to_string(),
                }
            }
        }
    }

    pub fn screen_zone_short(&self, lang: Lang) -> String {
        let prefix = match (self.zone_kind(), lang) {
            (ZoneKind::Bottom, Lang::Pl) => "DÓŁ",
            (ZoneKind::Top, Lang::Pl) => "GÓRA",
            (ZoneKind::Center, Lang::Pl) => "ŚRODEK",
            (ZoneKind::Bottom, Lang::En) => "BOTTOM",
            (ZoneKind::Top, Lang::En) => "TOP",
            (ZoneKind::Center, Lang::En) => "CENTER",
        };
        match parse_zone_pct(&self.screen_zone) {
            Some(pct) => format!("{} ({}%)", prefix, pct),
            None => prefix.to_string(),
        }
    }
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
    pub net_connections: Vec<NetConnEntry>,
    pub net_alerts_count: usize,
    pub audit_entries: Vec<AuditEntry>,
    pub recent_net_activity: VecDeque<(u64, String, String)>,
    pub signature_cache: HashMap<String, (SignatureStatus, String)>,
    pub debloat_services: Vec<DebloatServiceEntry>,
    pub config: MonitorConfig,
    pub whitelist: BTreeSet<String>,
    pub touch_clicks_count: u64,
    pub injected_clicks_count: u64,
    pub hardware_mouse_clicks_count: u64,
    pub bottom_screen_events_count: u64,
    pub sysmon_alive: bool,
    pub inputmon_alive: bool,
}

impl AppState {
    pub fn is_whitelisted(&self, raw_name_or_path: &str) -> bool {
        if self.whitelist.is_empty() {
            return false;
        }
        let key = normalize_process_key(raw_name_or_path);
        !key.is_empty() && self.whitelist.contains(&key)
    }

    pub fn add_to_whitelist(&mut self, raw_name_or_path: &str) -> Option<String> {
        let key = normalize_process_key(raw_name_or_path);
        if key.is_empty() {
            return None;
        }
        self.whitelist.insert(key.clone());
        self.spikes.retain(|sp| {
            normalize_process_key(&sp.process_name) != key
                && normalize_process_key(&sp.exe_path) != key
        });
        self.recent_cpu_active.retain(|r| {
            normalize_process_key(&r.name) != key && normalize_process_key(&r.exe_path) != key
        });
        for conn in &mut self.net_connections {
            if normalize_process_key(&conn.process_name) == key
                || normalize_process_key(&conn.exe_path) == key
            {
                conn.alert = NetAlertLevel::None;
                conn.alert_reason_pl.clear();
                conn.alert_reason_en.clear();
            }
        }
        self.net_alerts_count = self
            .net_connections
            .iter()
            .filter(|c| c.alert >= NetAlertLevel::Warning)
            .count();
        Some(key)
    }

    pub fn remove_from_whitelist(&mut self, raw_name_or_path: &str) -> bool {
        let key = normalize_process_key(raw_name_or_path);
        if key.is_empty() {
            return false;
        }
        self.whitelist.remove(&key)
    }

    pub fn clear_whitelist(&mut self) {
        self.whitelist.clear();
    }

    pub fn push_spike(&mut self, ev: SpikeEvent) {
        if !self.whitelist.is_empty()
            && (self.is_whitelisted(&ev.process_name) || self.is_whitelisted(&ev.exe_path))
        {
            return;
        }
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
    pub launch_options: Mutex<GuiOptions>,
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
            launch_options: Mutex::new(GuiOptions::default()),
            paused: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            last_input_tick_ms: AtomicU64::new(now),
            armed_since_tick_ms: AtomicU64::new(now),
            next_id: AtomicU64::new(1),
        })
    }

    pub fn set_launch_options(&self, opts: GuiOptions) {
        let mut guard = self.launch_options.lock().unwrap_or_else(|e| e.into_inner());
        *guard = opts;
    }

    pub fn launch_options(&self) -> GuiOptions {
        self.launch_options
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        st.recent_net_activity.clear();
        st.touch_clicks_count = 0;
        st.injected_clicks_count = 0;
        st.hardware_mouse_clicks_count = 0;
        st.bottom_screen_events_count = 0;
    }

    pub fn whitelist_file_path() -> PathBuf {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                return dir.join("idle-guardian-whitelist.txt");
            }
        }
        PathBuf::from("idle-guardian-whitelist.txt")
    }

    fn load_whitelist_from_path(&self, path: &Path) {
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let _ = st.add_to_whitelist(trimmed);
        }
    }

    pub fn load_whitelist_from_disk(&self) {
        let path = Self::whitelist_file_path();
        self.load_whitelist_from_path(&path);
    }

    fn save_whitelist_to_path(&self, path: &Path) -> Result<(), String> {
        let entries: Vec<String> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.whitelist.iter().cloned().collect()
        };
        let mut out = String::from(
            "# Idle Guardian — process whitelist (one process name per line)\n",
        );
        for item in &entries {
            out.push_str(item);
            out.push('\n');
        }
        std::fs::write(path, out).map_err(|e| format!("{}: {}", path.display(), e))
    }

    pub fn save_whitelist_to_disk(&self) -> Result<(), String> {
        let path = Self::whitelist_file_path();
        self.save_whitelist_to_path(&path)
    }

    pub fn add_process_to_whitelist(&self, raw_name_or_path: &str, persist: bool) -> Option<String> {
        let added = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.add_to_whitelist(raw_name_or_path)
        };
        if added.is_some() && persist {
            let _ = self.save_whitelist_to_disk();
        }
        added
    }

    pub fn remove_process_from_whitelist(&self, raw_name_or_path: &str, persist: bool) -> bool {
        let removed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.remove_from_whitelist(raw_name_or_path)
        };
        if removed && persist {
            let _ = self.save_whitelist_to_disk();
        }
        removed
    }

    pub fn clear_whitelist(&self, persist: bool) {
        let had_any = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let non_empty = !st.whitelist.is_empty();
            st.clear_whitelist();
            non_empty
        };
        if persist && (had_any || Self::whitelist_file_path().exists()) {
            let _ = self.save_whitelist_to_disk();
        }
    }

    pub fn export_report_pl(&self) -> String {
        self.export_report(Lang::Pl)
    }

    pub fn export_report_for(&self, lang: Lang) -> String {
        self.export_report(lang)
    }

    pub fn export_report(&self, lang: Lang) -> String {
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
        match lang {
            Lang::Pl => {
                let _ = writeln!(out, "======================================================================");
                let _ = writeln!(
                    out,
                    "  RAPORT DIAGNOSTYCZNY — {} v{} (idle-guardian.exe)",
                    APP_NAME.to_ascii_uppercase(),
                    APP_VERSION
                );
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

                if !st.whitelist.is_empty() {
                    let list: Vec<&str> = st.whitelist.iter().map(|s| s.as_str()).collect();
                    let _ = writeln!(
                        out,
                        "--- BIAŁA LISTA PROCESÓW (ignorowane: {}) -----------------------------",
                        list.len()
                    );
                    let _ = writeln!(out, "  {}", list.join(", "));
                    let _ = writeln!(out);
                }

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
                            ev.kind.label(Lang::Pl),
                            ev.origin.short_label(Lang::Pl),
                            ev.x,
                            ev.y,
                            ev.screen_zone_for(Lang::Pl),
                            ev.target_process,
                            ev.target_window,
                            ev.foreground_process,
                            ev.origin.detail(Lang::Pl)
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
                            sp.kind.label(Lang::Pl),
                            sp.process_name_for(Lang::Pl),
                            sp.pid,
                            sp.value_summary_for(Lang::Pl),
                            sp.details_for(Lang::Pl),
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
            }
            Lang::En => {
                let _ = writeln!(out, "======================================================================");
                let _ = writeln!(
                    out,
                    "  DIAGNOSTIC REPORT — {} v{} (idle-guardian.exe)",
                    APP_NAME.to_ascii_uppercase(),
                    APP_VERSION
                );
                let _ = writeln!(out, "======================================================================");
                let _ = writeln!(out, "Generated at       : {}", local_datetime_full());
                let _ = writeln!(
                    out,
                    "Armed session time : {}m {:02}s (current idle time: {}m {:02}s)",
                    session_secs / 60,
                    session_secs % 60,
                    idle_now / 60,
                    idle_now % 60
                );
                let _ = writeln!(
                    out,
                    "Monitor status     : SysMon={}, InputMon={}, State={}",
                    if st.sysmon_alive { "ACTIVE" } else { "INACTIVE" },
                    if st.inputmon_alive { "ACTIVE" } else { "INACTIVE" },
                    if is_paused { "PAUSED" } else { "MONITORING" }
                );
                let _ = writeln!(
                    out,
                    "Privacy            : NO keyboard monitoring (mouse/touch & CPU/Disk/Network telemetry only)"
                );
                let _ = writeln!(out);

                let _ = writeln!(out, "--- 1. DIAGNOSTIC VERDICT (TOUCH vs PROGRAM vs MOUSE) ----------------");
                let _ = writeln!(
                    out,
                    "  Touch screen / stylus clicks     : {} (after >={}s idle: {}, bottom screen: {})",
                    st.touch_clicks_count, idle_thresh, idle_touch_events, idle_touch_bottom
                );
                let _ = writeln!(
                    out,
                    "  Software-injected clicks         : {} (after >={}s idle: {}, bottom screen: {})",
                    st.injected_clicks_count, idle_thresh, idle_injected_events, idle_injected_bottom
                );
                let _ = writeln!(
                    out,
                    "  Physical HID mouse clicks        : {} (after >={}s idle: {})",
                    st.hardware_mouse_clicks_count, idle_thresh, idle_hw_mouse_events
                );
                let _ = writeln!(
                    out,
                    "  Total bottom-screen events       : {}",
                    st.bottom_screen_events_count
                );
                let _ = writeln!(out);

                if st.touch_clicks_count > 0 || idle_touch_events > 0 {
                    let _ = writeln!(
                        out,
                        "  [!] FINDING — TOUCH SCREEN (GHOST TOUCH):"
                    );
                    let _ = writeln!(
                        out,
                        "      Detected input events tagged with Windows touch digitizer hardware signature."
                    );
                    if idle_touch_bottom > 0 || st.bottom_screen_events_count > 0 {
                        let _ = writeln!(
                            out,
                            "      Events occur in the bottom screen zone — a classic symptom of a failing"
                        );
                        let _ = writeln!(
                            out,
                            "      or electrically noisy touch digitizer (especially near the bottom bezel)."
                        );
                    }
                    let _ = writeln!(
                        out,
                        "      Recommendation: In Device Manager -> 'Human Interface Devices', disable"
                    );
                    let _ = writeln!(
                        out,
                        "      'HID-compliant touch screen' and verify whether the issue stops."
                    );
                }

                if st.injected_clicks_count > 0 || idle_injected_events > 0 {
                    let _ = writeln!(
                        out,
                        "  [!] FINDING — SOFTWARE INJECTION (SendInput / mouse_event):"
                    );
                    let _ = writeln!(
                        out,
                        "      Detected synthetic clicks or cursor movements generated by software"
                    );
                    let _ = writeln!(
                        out,
                        "      (Windows LLMHF_INJECTED flag). Inspect 'Active CPU' in the events below."
                    );
                }

                if st.touch_clicks_count == 0
                    && idle_touch_events == 0
                    && st.injected_clicks_count == 0
                    && idle_injected_events == 0
                {
                    let _ = writeln!(
                        out,
                        "  [i] FINDING: No touch screen clicks or programmatic SendInput injections"
                    );
                    let _ = writeln!(
                        out,
                        "      have been recorded yet. Click 'Arm / Clear' and leave the PC untouched"
                    );
                    let _ = writeln!(
                        out,
                        "      for a few minutes until an anomaly occurs."
                    );
                }
                let _ = writeln!(out);

                let _ = writeln!(out, "--- 2. CURRENT SYSTEM RESOURCE USAGE ---------------------------------");
                let _ = writeln!(
                    out,
                    "  Total CPU : {:.1}% | Disk R: {} / W: {} | Network DL: {} / UL: {}",
                    st.summary.total_cpu_pct,
                    format_bytes_per_sec(st.summary.total_disk_read_bps),
                    format_bytes_per_sec(st.summary.total_disk_write_bps),
                    format_bytes_per_sec(st.summary.total_net_rx_bps),
                    format_bytes_per_sec(st.summary.total_net_tx_bps)
                );
                let _ = writeln!(out);

                if !st.whitelist.is_empty() {
                    let list: Vec<&str> = st.whitelist.iter().map(|s| s.as_str()).collect();
                    let _ = writeln!(
                        out,
                        "--- PROCESS WHITELIST (ignored: {}) -----------------------------------",
                        list.len()
                    );
                    let _ = writeln!(out, "  {}", list.join(", "));
                    let _ = writeln!(out);
                }

                let _ = writeln!(
                    out,
                    "--- 3. MOUSE & TOUCH EVENTS (latest {} of {}) ------------------------",
                    st.inputs.len().min(200),
                    st.inputs.len()
                );
                if st.inputs.is_empty() {
                    let _ = writeln!(out, "  (no events recorded)");
                } else {
                    for ev in st.inputs.iter().take(200) {
                        let _ = writeln!(
                            out,
                            "  [{}] #{} | idle={}s | {} | {} | ({}, {}) [{}] | target: {} ({}) | fg: {} | {}",
                            ev.timestamp_str,
                            ev.id,
                            ev.idle_secs_before,
                            ev.kind.label(Lang::En),
                            ev.origin.short_label(Lang::En),
                            ev.x,
                            ev.y,
                            ev.screen_zone_for(Lang::En),
                            localize_sentinel(&ev.target_process, Lang::En),
                            localize_sentinel(&ev.target_window, Lang::En),
                            localize_sentinel(&ev.foreground_process, Lang::En),
                            ev.origin.detail(Lang::En)
                        );
                    }
                }
                let _ = writeln!(out);

                let _ = writeln!(
                    out,
                    "--- 4. RESOURCE SPIKES: CPU / DISK / NETWORK (latest {} of {}) -------",
                    st.spikes.len().min(200),
                    st.spikes.len()
                );
                if st.spikes.is_empty() {
                    let _ = writeln!(out, "  (no spikes recorded)");
                } else {
                    for sp in st.spikes.iter().take(200) {
                        let _ = writeln!(
                            out,
                            "  [{}] #{} | idle={}s | [{}] {} (PID {}) | {} | {} | path: {}",
                            sp.timestamp_str,
                            sp.id,
                            sp.idle_secs,
                            sp.kind.label(Lang::En),
                            sp.process_name_for(Lang::En),
                            sp.pid,
                            sp.value_summary_for(Lang::En),
                            sp.details_for(Lang::En),
                            sp.exe_path
                        );
                    }
                }
                let _ = writeln!(out);

                let _ = writeln!(
                    out,
                    "--- 5. ACTIVE PROCESSES SNAPSHOT (top {}) ----------------------------",
                    st.top_processes.len().min(25)
                );
                for p in st.top_processes.iter().take(25) {
                    let _ = writeln!(
                        out,
                        "  PID {:>6} | {:<26} | CPU {:>5.1}% | R {:>10} | W {:>10} | Net: {} conns ({}) | {}",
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
            }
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

        let report_pl = ctx.export_report_pl();
        assert!(report_pl.contains("GHOST TOUCH"));
        assert!(report_pl.contains("DOTYK (Ekran)"));

        let report_en = ctx.export_report(Lang::En);
        assert!(report_en.contains("DIAGNOSTIC REPORT"));
        assert!(report_en.contains("TOUCH (Screen)"));
        assert!(report_en.contains("BOTTOM"));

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

    #[test]
    fn test_bilingual_localization_and_screen_zone_parsing() {
        assert_eq!(SpikeKind::Cpu.label(Lang::Pl), "CPU");
        assert_eq!(SpikeKind::Disk.label(Lang::Pl), "DYSK");
        assert_eq!(SpikeKind::Network.label(Lang::Pl), "SIEĆ");
        assert_eq!(SpikeKind::Disk.label(Lang::En), "DISK");
        assert_eq!(SpikeKind::Network.label(Lang::En), "NETWORK");

        assert_eq!(InputEventKind::CursorJump.label(Lang::Pl), "Skok kursora!");
        assert_eq!(InputEventKind::CursorJump.label(Lang::En), "Cursor Jump!");

        let inj_empty = InputOrigin::SoftwareInjected {
            lower_il: true,
            suspect_processes: "brak widocznego procesu user-mode".to_string(),
        };
        assert_eq!(inj_empty.short_label(Lang::En), "PROGRAM (SendInput)");
        assert_eq!(
            inj_empty.detail(Lang::En),
            "lower-IL injection | no visible user-mode process"
        );

        let default_mouse = InputOrigin::PhysicalMouse {
            device_name: "HID Mysz".to_string(),
        };
        assert_eq!(
            default_mouse.detail(Lang::En),
            "Physical HID mouse / touchpad"
        );

        let make_ev = |is_bottom: bool, zone: &str| MouseInputEvent {
            id: 1,
            timestamp_str: "12:00:00.000".to_string(),
            idle_secs_before: 10,
            kind: InputEventKind::LeftDown,
            x: 100,
            y: 100,
            is_bottom_zone: is_bottom,
            screen_zone: zone.to_string(),
            origin: InputOrigin::PhysicalMouse {
                device_name: String::new(),
            },
            target_process: "(brak procesu)".to_string(),
            target_window: "(brak okna)".to_string(),
            foreground_process: "(brak okna aktywnego)".to_string(),
        };

        let ev_bot = make_ev(true, "DÓŁ EKRANU (97% wys.)");
        assert_eq!(ev_bot.screen_zone_for(Lang::Pl), "DÓŁ EKRANU (97% wys.)");
        assert_eq!(ev_bot.screen_zone_short(Lang::Pl), "DÓŁ (97%)");
        assert_eq!(ev_bot.screen_zone_for(Lang::En), "BOTTOM (97%)");
        assert_eq!(ev_bot.screen_zone_short(Lang::En), "BOTTOM (97%)");

        let ev_top_neg = make_ev(false, "Góra ekranu (-12% wys.)");
        assert_eq!(ev_top_neg.screen_zone_short(Lang::Pl), "GÓRA (-12%)");
        assert_eq!(ev_top_neg.screen_zone_for(Lang::En), "TOP (-12%)");

        let ev_no_pct = make_ev(true, "DÓŁ EKRANU");
        assert_eq!(ev_no_pct.screen_zone_short(Lang::Pl), "DÓŁ");
        assert_eq!(ev_no_pct.screen_zone_for(Lang::En), "BOTTOM");

        assert_eq!(localize_sentinel("(brak procesu)", Lang::En), "(no process)");
        assert_eq!(
            localize_sentinel("PID 42 (proces systemowy/chroniony)", Lang::En),
            "PID 42 (system/protected process)"
        );

        let ctx = SharedContext::new();
        assert_eq!(ctx.launch_options(), GuiOptions::default());
        let opts = GuiOptions {
            initial_lang: Lang::En,
            initial_tab: ViewTab::Spikes,
            initial_select_row: Some(2),
            preview_mode: true,
        };
        ctx.set_launch_options(opts.clone());
        assert_eq!(ctx.launch_options(), opts);
    }

    #[test]
    fn test_normalize_process_key_cases() {
        assert_eq!(normalize_process_key(""), "");
        assert_eq!(normalize_process_key("   "), "");
        assert_eq!(normalize_process_key("-"), "");
        assert_eq!(normalize_process_key("(brak procesu)"), "");
        assert_eq!(normalize_process_key("(no process)"), "");
        assert_eq!(normalize_process_key("(PID 0)"), "");
        assert_eq!(normalize_process_key("(nieznany PID)"), "");
        assert_eq!(normalize_process_key("System / Stos sieciowy"), "");
        assert_eq!(normalize_process_key("System / Network stack"), "");
        assert_eq!(normalize_process_key("pid 123"), "");
        assert_eq!(normalize_process_key("PID 9876"), "");
        assert_eq!(
            normalize_process_key("PID 42 (proces systemowy/chroniony)"),
            ""
        );
        assert_eq!(
            normalize_process_key("PID 42 (system/protected process)"),
            ""
        );

        assert_eq!(normalize_process_key("Explorer.EXE"), "explorer.exe");
        assert_eq!(
            normalize_process_key("  \"C:\\Windows\\System32\\svchost.exe\"  "),
            "svchost.exe"
        );
        assert_eq!(
            normalize_process_key("C:\\Program Files (x86)\\Vendor\\Updater.EXE (PID 4321)"),
            "updater.exe"
        );
        assert_eq!(
            normalize_process_key("C:/Program Files (x86)/App/Helper.exe"),
            "helper.exe"
        );
        assert_eq!(
            normalize_process_key("chrome.exe (PID 1122)"),
            "chrome.exe"
        );
        assert_eq!(
            normalize_process_key("onedrive.exe [Biała lista]"),
            "onedrive.exe"
        );
    }

    #[test]
    fn test_whitelist_operations_retroactive_purge_and_disk_io() {
        let mut st = AppState::default();

        let make_spike = |id: u64, name: &str, path: &str| SpikeEvent {
            id,
            timestamp_str: "12:00:00.000".to_string(),
            idle_secs: 30,
            kind: SpikeKind::Cpu,
            pid: 100 + id as u32,
            process_name: name.to_string(),
            exe_path: path.to_string(),
            value_summary: "CPU: 25.0%".to_string(),
            details: String::new(),
            value_summary_en: "CPU: 25.0%".to_string(),
            details_en: String::new(),
            magnitude: 25.0,
        };

        st.push_spike(make_spike(
            1,
            "Defender.exe",
            "C:\\Program Files\\Windows Defender\\Defender.exe",
        ));
        st.push_spike(make_spike(
            2,
            "mystery.exe",
            "C:\\ProgramData\\Mystery\\mystery.exe",
        ));
        st.push_spike(make_spike(
            3,
            "other_label",
            "C:\\Program Files (x86)\\Tools\\Defender.EXE",
        ));
        assert_eq!(st.spikes.len(), 3);

        // Sentinel cannot be added
        assert_eq!(st.add_to_whitelist("(brak procesu)"), None);
        assert_eq!(st.add_to_whitelist("System / Stos sieciowy"), None);
        assert!(st.whitelist.is_empty());

        // Adding Defender.exe normalizes and retroactively purges spikes #1 and #3
        let key = st.add_to_whitelist("C:\\Program Files\\Windows Defender\\Defender.EXE (PID 101)");
        assert_eq!(key.as_deref(), Some("defender.exe"));
        assert!(st.is_whitelisted("defender.exe"));
        assert!(st.is_whitelisted("C:\\Windows\\Defender.EXE"));
        assert!(!st.is_whitelisted("mystery.exe"));
        assert_eq!(st.spikes.len(), 1);
        assert_eq!(st.spikes[0].id, 2);

        // Pushing a new spike for an already-whitelisted process is suppressed
        st.push_spike(make_spike(4, "defender.exe", ""));
        assert_eq!(st.spikes.len(), 1);

        // Removing restores false on is_whitelisted
        assert!(st.remove_from_whitelist("DEFENDER.EXE"));
        assert!(!st.remove_from_whitelist("DEFENDER.EXE"));
        assert!(!st.is_whitelisted("defender.exe"));

        // SharedContext persistence & report rendering
        let ctx = SharedContext::new();
        assert_eq!(
            ctx.add_process_to_whitelist("svchost.exe (PID 800)", false)
                .as_deref(),
            Some("svchost.exe")
        );
        let rep_pl = ctx.export_report(Lang::Pl);
        let rep_en = ctx.export_report_for(Lang::En);
        assert!(rep_pl.contains("BIAŁA LISTA PROCESÓW"));
        assert!(rep_pl.contains("svchost.exe"));
        assert!(rep_en.contains("PROCESS WHITELIST"));
        assert!(rep_en.contains("svchost.exe"));

        let tmp = std::env::temp_dir().join(format!(
            "idle_guardian_wl_test_{}.txt",
            std::process::id()
        ));
        ctx.save_whitelist_to_path(&tmp).expect("save whitelist");

        let ctx2 = SharedContext::new();
        ctx2.load_whitelist_from_path(&tmp);
        assert!(ctx2.state.lock().unwrap().is_whitelisted("SVCHOST.EXE"));

        ctx2.clear_whitelist(false);
        assert!(!ctx2.state.lock().unwrap().is_whitelisted("svchost.exe"));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_debloat_service_entry_helpers_and_brand() {
        assert_eq!(APP_NAME, "Idle Guardian");
        assert!(!APP_VERSION.is_empty());
        assert_eq!(DebloatKind::Service.label(Lang::Pl), "Usługa");
        assert_eq!(DebloatKind::Registry.label(Lang::Pl), "Rejestr");
        assert_eq!(DebloatKind::Service.label(Lang::En), "Service");
        assert_eq!(DebloatKind::Registry.label(Lang::En), "Registry");

        let mut entry = DebloatServiceEntry {
            service_name: "DiagTrack".to_string(),
            display_name: "Connected User Experiences and Telemetry".to_string(),
            kind: DebloatKind::Service,
            requires_admin: true,
            is_privacy_marketing: true,
            registry_disabled: None,
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Telemetria Windows".to_string(),
            purpose_en: "Windows telemetry".to_string(),
            disable_impact_pl: "Brak telemetrii".to_string(),
            disable_impact_en: "No telemetry".to_string(),
        };

        assert!(!entry.is_disabled());
        assert!(entry.is_enabled_or_running());
        assert_eq!(entry.status_label(Lang::Pl), "WŁĄCZONA (Uruchomiona / Auto)");
        assert_eq!(entry.status_label(Lang::En), "ENABLED (Running / Auto)");
        assert_eq!(entry.purpose_for(Lang::Pl), "Telemetria Windows");
        assert_eq!(entry.purpose_for(Lang::En), "Windows telemetry");
        assert_eq!(entry.impact_for(Lang::Pl), "Brak telemetrii");
        assert_eq!(entry.impact_for(Lang::En), "No telemetry");

        entry.start_mode = ServiceStartMode::Manual;
        entry.run_state = ServiceRunState::Stopped;
        assert!(!entry.is_disabled());
        assert!(entry.is_enabled_or_running());
        assert_eq!(entry.status_label(Lang::Pl), "WŁĄCZONA (Zatrzymana / Ręczny)");
        assert_eq!(entry.status_label(Lang::En), "ENABLED (Stopped / Manual)");

        entry.start_mode = ServiceStartMode::Disabled;
        entry.run_state = ServiceRunState::Stopped;
        assert!(entry.is_disabled());
        assert!(!entry.is_enabled_or_running());
        assert_eq!(entry.status_label(Lang::Pl), "WYŁĄCZONA (Disabled)");
        assert_eq!(entry.status_label(Lang::En), "DISABLED (Stopped)");

        entry.start_mode = ServiceStartMode::NotInstalled;
        entry.run_state = ServiceRunState::NotInstalled;
        assert_eq!(entry.status_label(Lang::Pl), "Nie zainstalowano");
        assert_eq!(entry.status_label(Lang::En), "Not installed");

        // Registry toggle states
        let mut reg = DebloatServiceEntry {
            service_name: "reg_advertising_marketing".to_string(),
            display_name: "Advertising ID & Tailored Experiences".to_string(),
            kind: DebloatKind::Registry,
            requires_admin: false,
            is_privacy_marketing: true,
            registry_disabled: Some(false),
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            purpose_pl: "Zgody marketingowe".to_string(),
            purpose_en: "Marketing consents".to_string(),
            disable_impact_pl: "Brak reklam spersonalizowanych".to_string(),
            disable_impact_en: "No personalized ads".to_string(),
        };
        assert!(!reg.is_disabled());
        assert!(reg.is_enabled_or_running());
        assert_eq!(reg.status_label(Lang::Pl), "WŁĄCZONE (Domyślne)");
        assert_eq!(reg.status_label(Lang::En), "ENABLED (Default)");

        reg.start_mode = ServiceStartMode::Manual;
        reg.registry_disabled = None;
        assert!(!reg.is_disabled());
        assert!(reg.is_enabled_or_running());
        assert_eq!(reg.status_label(Lang::Pl), "CZĘŚCIOWO WŁĄCZONE");
        assert_eq!(reg.status_label(Lang::En), "PARTIALLY ENABLED");

        reg.start_mode = ServiceStartMode::Disabled;
        reg.run_state = ServiceRunState::Stopped;
        reg.registry_disabled = Some(true);
        assert!(reg.is_disabled());
        assert!(!reg.is_enabled_or_running());
        assert_eq!(reg.status_label(Lang::Pl), "WYŁĄCZONE (Zablokowane)");
        assert_eq!(reg.status_label(Lang::En), "DISABLED (Blocked)");
    }

    #[test]
    fn test_sha256_vectors_and_v060_network_audit_types() {
        // NIST FIPS 180-4 test vectors
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // Multi-chunk (>64 KB) file SHA-256 test (1,000,000 'a' bytes = NIST 1MB vector)
        let tmp = std::env::temp_dir().join(format!(
            "idle_guardian_sha256_1mb_{}.bin",
            std::process::id()
        ));
        let million_a = vec![b'a'; 1_000_000];
        std::fs::write(&tmp, &million_a).expect("write 1MB test file");
        let tmp_str = tmp.to_string_lossy().to_string();
        let file_hash = sha256_file_hex(&format!("\"{}\"", tmp_str)).expect("sha256_file_hex");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(
            file_hash,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        assert_eq!(NetDirection::Inbound.label(Lang::Pl), "PRZYCHODZĄCE");
        assert_eq!(NetDirection::Inbound.label(Lang::En), "INBOUND");
        assert_eq!(NetZone::External.label(Lang::Pl), "Zewn. IP");
        assert_eq!(NetZone::AnyInterface.label(Lang::En), "All (0.0.0.0)");
        assert!(NetAlertLevel::High > NetAlertLevel::Warning);
        assert!(NetAlertLevel::Warning > NetAlertLevel::Info);

        assert_eq!(AuditKind::UnsignedProcess.label(Lang::Pl), "Niepodpisany");
        assert_eq!(AuditKind::ThirdPartyService.label(Lang::En), "3rd-Party Svc");
        assert_eq!(SignatureStatus::NotSigned.label(Lang::En), "NotSigned");
        assert_eq!(SignatureStatus::Valid.label(Lang::Pl), "Podpisany");
    }
}
