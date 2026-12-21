use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};

use crate::types::{AuditEntry, AuditKind, SharedContext, SignatureStatus};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_ALL: u32 = 0x0000_0007;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_PROV_FLAGS_OFFLINE: u32 = 0x0000_1010; // WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SC_ENUM_PROCESS_INFO: u32 = 0;
const SERVICE_WIN32: u32 = 0x0000_0030;
const SERVICE_ACTIVE: u32 = 0x0000_0001;

const ERROR_SUCCESS: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const HKEY_CURRENT_USER_BITS: usize = (0x8000_0001u32 as i32) as isize as usize;
const HKEY_LOCAL_MACHINE_BITS: usize = (0x8000_0002u32 as i32) as isize as usize;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

#[repr(C)]
#[derive(Clone, Copy)]
struct WINTRUST_FILE_INFO {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: *mut c_void,
    pg_known_subject: *const GUID,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WINTRUST_DATA {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_union_data: *mut c_void,
    dw_state_action: u32,
    h_wvt_state_data: *mut c_void,
    pwsz_url_reference: *mut u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CRYPT_PROVIDER_CERT_HEAD {
    cb_struct: u32,
    p_cert: *const c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CATALOG_INFO {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UNICODE_STRING {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SYSTEM_PROCESS_INFO_HEAD {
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
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SERVICE_STATUS_PROCESS {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
    dw_process_id: u32,
    dw_service_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ENUM_SERVICE_STATUS_PROCESSW {
    lp_service_name: *mut u16,
    lp_display_name: *mut u16,
    service_status_process: SERVICE_STATUS_PROCESS,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct QUERY_SERVICE_CONFIGW {
    dw_service_type: u32,
    dw_start_type: u32,
    dw_error_control: u32,
    lp_binary_path_name: *mut u16,
    lp_load_order_group: *mut u16,
    dw_tag_id: u32,
    lp_dependencies: *mut u16,
    lp_service_start_name: *mut u16,
    lp_display_name: *mut u16,
}

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(
        hwnd: *mut c_void,
        pg_action_id: *const GUID,
        p_wvt_data: *mut WINTRUST_DATA,
    ) -> i32;
    fn WTHelperProvDataFromStateData(h_state_data: *mut c_void) -> *mut c_void;
    fn WTHelperGetProvSignerFromChain(
        p_prov_data: *mut c_void,
        idx_signer: u32,
        f_counter_signer: i32,
        idx_counter_signer: u32,
    ) -> *mut c_void;
    fn WTHelperGetProvCertFromChain(
        p_sgnr: *mut c_void,
        idx_cert: u32,
    ) -> *const CRYPT_PROVIDER_CERT_HEAD;

    fn CryptCATAdminAcquireContext2(
        ph_cat_admin: *mut *mut c_void,
        pg_subsystem: *const GUID,
        pwsz_hash_algorithm: *const u16,
        p_strong_hash_policy: *const c_void,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminAcquireContext(
        ph_cat_admin: *mut *mut c_void,
        pg_subsystem: *const GUID,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(
        h_cat_admin: *mut c_void,
        h_file: *mut c_void,
        pcb_hash: *mut u32,
        pb_hash: *mut u8,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle(
        h_file: *mut c_void,
        pcb_hash: *mut u32,
        pb_hash: *mut u8,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(
        h_cat_admin: *mut c_void,
        pb_hash: *const u8,
        cb_hash: u32,
        dw_flags: u32,
        ph_prev_cat_info: *mut *mut c_void,
    ) -> *mut c_void;
    fn CryptCATCatalogInfoFromContext(
        h_cat_info: *mut c_void,
        ps_cat_info: *mut CATALOG_INFO,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminReleaseCatalogContext(
        h_cat_admin: *mut c_void,
        h_cat_info: *mut c_void,
        dw_flags: u32,
    ) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    fn CertGetNameStringW(
        p_cert_context: *const c_void,
        dw_type: u32,
        dw_flags: u32,
        pv_type_para: *mut c_void,
        psz_name_string: *mut u16,
        cch_name_string: u32,
    ) -> u32;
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
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        h_process: *mut c_void,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(
        lp_machine_name: *const u16,
        lp_database_name: *const u16,
        dw_desired_access: u32,
    ) -> *mut c_void;
    fn OpenServiceW(
        h_sc_manager: *mut c_void,
        lp_service_name: *const u16,
        dw_desired_access: u32,
    ) -> *mut c_void;
    fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    fn EnumServicesStatusExW(
        h_sc_manager: *mut c_void,
        info_level: u32,
        dw_service_type: u32,
        dw_service_state: u32,
        lp_services: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
        lp_services_returned: *mut u32,
        lp_resume_handle: *mut u32,
        psz_group_name: *const u16,
    ) -> i32;
    fn QueryServiceConfigW(
        h_service: *mut c_void,
        lp_service_config: *mut c_void,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        h_key: *mut c_void,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut *mut c_void,
    ) -> u32;
    fn RegEnumValueW(
        h_key: *mut c_void,
        dw_index: u32,
        lp_value_name: *mut u16,
        lpcch_value_name: *mut u32,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: *mut c_void) -> u32;
}

struct ScHandle(*mut c_void);
impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

struct RegKeyGuard(*mut c_void);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct FileHandle(*mut c_void);
impl Drop for FileHandle {
    fn drop(&mut self) {
        let invalid = (-1isize) as *mut c_void;
        if !self.0.is_null() && self.0 != invalid {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

unsafe fn read_pwstr_bounded(ptr: *const u16, buf_start: usize, buf_end: usize) -> String {
    let addr = ptr as usize;
    if ptr.is_null() || addr < buf_start || addr >= buf_end || (addr & 1) != 0 {
        return String::new();
    }
    let max_u16 = (buf_end - addr) / 2;
    let mut len = 0usize;
    while len < max_u16 {
        if *ptr.add(len) == 0 {
            break;
        }
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn extract_signer_from_state(h_state: *mut c_void) -> String {
    if h_state.is_null() {
        return String::new();
    }
    unsafe {
        let prov = WTHelperProvDataFromStateData(h_state);
        if prov.is_null() {
            return String::new();
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() {
            return String::new();
        }
        let cert_entry = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert_entry.is_null() || (*cert_entry).p_cert.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 256];
        let len = CertGetNameStringW(
            (*cert_entry).p_cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        if len > 1 && (len as usize) <= buf.len() {
            String::from_utf16_lossy(&buf[..(len as usize - 1)])
        } else {
            String::new()
        }
    }
}

fn verify_direct_file_wide(path_w: &[u16]) -> (i32, String) {
    let mut fi = WINTRUST_FILE_INFO {
        cb_struct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwsz_file_path: path_w.as_ptr(),
        h_file: null_mut(),
        pg_known_subject: null(),
    };
    let mut wtd = WINTRUST_DATA {
        cb_struct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        p_policy_callback_data: null_mut(),
        p_sip_client_data: null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_union_data: &mut fi as *mut WINTRUST_FILE_INFO as *mut c_void,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: null_mut(),
        pwsz_url_reference: null_mut(),
        dw_prov_flags: WTD_PROV_FLAGS_OFFLINE,
        dw_ui_context: 0,
        p_signature_settings: null_mut(),
    };

    let invalid_hwnd = (-1isize) as *mut c_void;
    let action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe { WinVerifyTrust(invalid_hwnd, &action, &mut wtd) };
    let signer = extract_signer_from_state(wtd.h_wvt_state_data);

    wtd.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(invalid_hwnd, &action, &mut wtd);
    }

    (status, signer)
}

struct CatAdminCache {
    h_sha256: usize,
    h_sha1: usize,
    verified_cats: HashMap<String, (i32, String)>,
}

static CAT_ADMIN_CACHE: OnceLock<Mutex<CatAdminCache>> = OnceLock::new();

fn get_cat_admin_cache() -> &'static Mutex<CatAdminCache> {
    CAT_ADMIN_CACHE.get_or_init(|| {
        let sha256_w = to_wide_z("SHA256");
        let mut h256: *mut c_void = null_mut();
        let ok256 = unsafe {
            CryptCATAdminAcquireContext2(&mut h256, null(), sha256_w.as_ptr(), null(), 0)
        };
        if ok256 == 0 {
            h256 = null_mut();
        }

        let mut h1: *mut c_void = null_mut();
        let ok1 = unsafe { CryptCATAdminAcquireContext(&mut h1, null(), 0) };
        if ok1 == 0 {
            h1 = null_mut();
        }

        Mutex::new(CatAdminCache {
            h_sha256: h256 as usize,
            h_sha1: h1 as usize,
            verified_cats: HashMap::with_capacity(32),
        })
    })
}

fn verify_via_system_catalog(trimmed_path: &str, path_w: &[u16]) -> Option<(i32, String)> {
    let lower_path = trimmed_path.to_ascii_lowercase();
    // Only Windows OS/inbox binaries under \Windows\ are catalog-signed in CatRoot;
    // skipping CatRoot miss-scans on non-Windows paths avoids ~400ms per unsigned 3rd-party binary.
    if !lower_path.contains(r"\windows\") {
        return None;
    }

    let invalid = (-1isize) as *mut c_void;
    let h_file_raw = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h_file_raw.is_null() || h_file_raw == invalid {
        return None;
    }
    let _file_guard = FileHandle(h_file_raw);

    let mut cache = get_cat_admin_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    for use_sha256 in [true, false] {
        let h_cat_admin = if use_sha256 {
            cache.h_sha256 as *mut c_void
        } else {
            cache.h_sha1 as *mut c_void
        };
        if h_cat_admin.is_null() {
            continue;
        }

        let mut hash_buf = [0u8; 64];
        let mut hash_len = hash_buf.len() as u32;
        let ok_hash = unsafe {
            if use_sha256 {
                CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin,
                    h_file_raw,
                    &mut hash_len,
                    hash_buf.as_mut_ptr(),
                    0,
                )
            } else {
                CryptCATAdminCalcHashFromFileHandle(
                    h_file_raw,
                    &mut hash_len,
                    hash_buf.as_mut_ptr(),
                    0,
                )
            }
        };

        if ok_hash != 0 && hash_len > 0 {
            let h_cat_info = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin,
                    hash_buf.as_ptr(),
                    hash_len,
                    0,
                    null_mut(),
                )
            };
            if !h_cat_info.is_null() {
                let mut cat_info = CATALOG_INFO {
                    cb_struct: std::mem::size_of::<CATALOG_INFO>() as u32,
                    wsz_catalog_file: [0u16; 260],
                };
                let ok_info =
                    unsafe { CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) };
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
                }
                if ok_info != 0 {
                    let end = cat_info
                        .wsz_catalog_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(cat_info.wsz_catalog_file.len());
                    let cat_key = String::from_utf16_lossy(&cat_info.wsz_catalog_file[..end])
                        .to_ascii_lowercase();
                    if let Some(cached_cat) = cache.verified_cats.get(&cat_key) {
                        return Some(cached_cat.clone());
                    }
                    let res = verify_direct_file_wide(&cat_info.wsz_catalog_file);
                    cache.verified_cats.insert(cat_key, res.clone());
                    return Some(res);
                }
                return None;
            }
        }
    }

    None
}

pub fn verify_pe_signature(path: &str) -> (SignatureStatus, String) {
    let trimmed = path.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return (SignatureStatus::Unknown, String::new());
    }
    if !Path::new(trimmed).is_file() {
        return (SignatureStatus::Unknown, String::new());
    }

    let path_w = to_wide_z(trimmed);
    let (status, signer) = verify_direct_file_wide(&path_w);
    if status == 0 {
        return (SignatureStatus::Valid, signer);
    }
    if status == TRUST_E_NOSIGNATURE {
        if let Some((cat_status, cat_signer)) = verify_via_system_catalog(trimmed, &path_w) {
            if cat_status == 0 {
                return (SignatureStatus::Valid, cat_signer);
            }
            return (SignatureStatus::Untrusted, cat_signer);
        }
        return (SignatureStatus::NotSigned, String::new());
    }
    (SignatureStatus::Untrusted, signer)
}

pub fn lookup_or_verify_signature(
    ctx: &SharedContext,
    path: &str,
) -> (SignatureStatus, String) {
    let trimmed = path.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return (SignatureStatus::Unknown, String::new());
    }
    let key = trimmed.to_ascii_lowercase();
    {
        let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = st.signature_cache.get(&key) {
            return cached.clone();
        }
    }

    let verified = verify_pe_signature(trimmed);
    {
        let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        st.signature_cache.insert(key, verified.clone());
    }
    verified
}

fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(var_name) {
                    out.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            out.push('%');
            out.push_str(var_name);
            out.push('%');
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn extract_exe_path_from_cmdline(raw_cmd: &str) -> String {
    let expanded = expand_env_vars(raw_cmd.trim());
    let mut s = expanded.trim();
    if s.is_empty() {
        return String::new();
    }

    if let Some(stripped) = s.strip_prefix(r"\??\") {
        s = stripped;
    }

    let candidate = if let Some(after_quote) = s.strip_prefix('"') {
        if let Some(end_q) = after_quote.find('"') {
            after_quote[..end_q].trim().to_string()
        } else {
            after_quote.trim().to_string()
        }
    } else {
        let lower = s.to_ascii_lowercase();
        let mut found_end = None;
        for ext in [".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd"] {
            let mut search_from = 0usize;
            while let Some(rel) = lower[search_from..].find(ext) {
                let end_pos = search_from + rel + ext.len();
                let boundary_ok = end_pos == lower.len()
                    || matches!(lower.as_bytes()[end_pos], b' ' | b'\t' | b'"' | b',' | b'/');
                if boundary_ok {
                    found_end = Some(end_pos);
                    break;
                }
                search_from = end_pos;
            }
            if found_end.is_some() {
                break;
            }
        }
        if let Some(end_pos) = found_end {
            s[..end_pos].trim().to_string()
        } else {
            s.split_whitespace().next().unwrap_or("").to_string()
        }
    };

    if candidate.is_empty() {
        return String::new();
    }

    let lower_cand = candidate.to_ascii_lowercase();
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    if let Some(rel) = lower_cand.strip_prefix(r"\systemroot\") {
        let orig_rel = &candidate[r"\systemroot\".len()..];
        let _ = rel;
        return format!(r"{}\{}", win_dir.trim_end_matches('\\'), orig_rel);
    }
    if lower_cand.starts_with(r"system32\") || lower_cand.starts_with(r"syswow64\") {
        return format!(r"{}\{}", win_dir.trim_end_matches('\\'), candidate);
    }

    candidate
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

struct RawAuditCandidate {
    kind: AuditKind,
    name: String,
    detail: String,
    exe_path: String,
    command_line: String,
}

fn collect_raw_process_candidates(out: &mut Vec<RawAuditCandidate>) {
    let own_pid = std::process::id();
    let mut buf = vec![0u8; 512 * 1024];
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
        return;
    }

    let valid_len = if ret_len > 0 && (ret_len as usize) <= buf.len() {
        ret_len as usize
    } else {
        buf.len()
    };
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + valid_len;

    let mut by_exe: BTreeMap<String, (String, String, Vec<u32>)> = BTreeMap::new();
    let mut offset = 0usize;
    while offset + std::mem::size_of::<SYSTEM_PROCESS_INFO_HEAD>() <= valid_len {
        let head = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFO_HEAD
            )
        };
        let pid = head.unique_process_id as u32;
        if pid != 0 && pid != 4 && pid != own_pid {
            let exe_path = query_process_exe_path(pid);
            if !exe_path.is_empty() {
                let lower = exe_path.to_ascii_lowercase();
                let proc_name = if !head.image_name.buffer.is_null() && head.image_name.length >= 2
                {
                    let char_len = (head.image_name.length as usize) / 2;
                    let ptr_addr = head.image_name.buffer as usize;
                    if ptr_addr >= buf_start
                        && ptr_addr.saturating_add(char_len.saturating_mul(2)) <= buf_end
                    {
                        let slice =
                            unsafe { std::slice::from_raw_parts(head.image_name.buffer, char_len) };
                        String::from_utf16_lossy(slice)
                    } else {
                        exe_path
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(&exe_path)
                            .to_string()
                    }
                } else {
                    exe_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&exe_path)
                        .to_string()
                };

                let entry = by_exe
                    .entry(lower)
                    .or_insert_with(|| (proc_name, exe_path.clone(), Vec::new()));
                entry.2.push(pid);
            }
        }

        if head.next_entry_offset == 0 {
            break;
        }
        match offset.checked_add(head.next_entry_offset as usize) {
            Some(next) if next > offset => offset = next,
            _ => break,
        }
    }

    for (_lower, (name, exe_path, pids)) in by_exe {
        let detail = if pids.len() == 1 {
            format!("PID {}", pids[0])
        } else {
            format!("PID {} (+{})", pids[0], pids.len() - 1)
        };
        out.push(RawAuditCandidate {
            kind: AuditKind::UnsignedProcess,
            name,
            detail,
            exe_path: exe_path.clone(),
            command_line: exe_path,
        });
    }
}

fn query_service_binary_command(scm: *mut c_void, service_name: &str) -> String {
    let wide_name = to_wide_z(service_name);
    let svc_raw = unsafe { OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_CONFIG) };
    if svc_raw.is_null() {
        return String::new();
    }
    let _svc = ScHandle(svc_raw);

    let mut aligned_buf: Vec<u64> = vec![0u64; 256];
    let mut needed = 0u32;
    for _ in 0..4 {
        let byte_cap = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let ok = unsafe {
            QueryServiceConfigW(
                svc_raw,
                aligned_buf.as_mut_ptr() as *mut c_void,
                byte_cap,
                &mut needed,
            )
        };
        if ok != 0 {
            let buf_start = aligned_buf.as_ptr() as usize;
            let buf_end = buf_start + (byte_cap as usize);
            let cfg = unsafe {
                std::ptr::read_unaligned(aligned_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW)
            };
            return unsafe {
                read_pwstr_bounded(cfg.lp_binary_path_name, buf_start, buf_end)
            };
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && needed > 0 {
            let u64_len = ((needed as usize) + 7) / 8 + 8;
            aligned_buf.resize(u64_len, 0);
            continue;
        }
        break;
    }
    String::new()
}

fn collect_raw_third_party_services(out: &mut Vec<RawAuditCandidate>) {
    let scm_raw = unsafe {
        OpenSCManagerW(
            null(),
            null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if scm_raw.is_null() {
        return;
    }
    let _scm = ScHandle(scm_raw);

    let mut aligned_buf: Vec<u64> = vec![0u64; 8192];
    let mut needed = 0u32;
    let mut returned = 0u32;
    let mut ok = false;

    for _ in 0..5 {
        let byte_cap = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let mut resume = 0u32;
        let rc = unsafe {
            EnumServicesStatusExW(
                scm_raw,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                aligned_buf.as_mut_ptr() as *mut u8,
                byte_cap,
                &mut needed,
                &mut returned,
                &mut resume,
                null(),
            )
        };
        if rc != 0 {
            ok = true;
            break;
        }
        let err = unsafe { GetLastError() };
        if (err == ERROR_MORE_DATA || err == ERROR_INSUFFICIENT_BUFFER) && needed > 0 {
            let total_bytes = (byte_cap as usize).saturating_add(needed as usize) + 4096;
            aligned_buf.resize((total_bytes + 7) / 8, 0);
            continue;
        }
        break;
    }

    if !ok || returned == 0 {
        return;
    }

    let buf_start = aligned_buf.as_ptr() as usize;
    let buf_bytes = aligned_buf.len() * std::mem::size_of::<u64>();
    let buf_end = buf_start + buf_bytes;
    let item_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let count = (returned as usize).min(buf_bytes / item_size);

    for i in 0..count {
        let item = unsafe {
            std::ptr::read_unaligned(
                (buf_start + i * item_size) as *const ENUM_SERVICE_STATUS_PROCESSW
            )
        };
        let svc_name =
            unsafe { read_pwstr_bounded(item.lp_service_name, buf_start, buf_end) };
        if svc_name.is_empty() {
            continue;
        }
        let disp_name =
            unsafe { read_pwstr_bounded(item.lp_display_name, buf_start, buf_end) };
        let cmd_line = query_service_binary_command(scm_raw, &svc_name);
        if cmd_line.is_empty() {
            continue;
        }

        let exe_path = extract_exe_path_from_cmdline(&cmd_line);
        if exe_path.is_empty() {
            continue;
        }
        let lower_exe = exe_path.to_ascii_lowercase();
        if lower_exe.contains(r"\windows\system32\") || lower_exe.contains(r"\windows\syswow64\")
        {
            continue;
        }

        let pid = item.service_status_process.dw_process_id;
        let detail = if pid > 0 {
            format!("{} (Running, PID {})", svc_name, pid)
        } else {
            format!("{} (Running)", svc_name)
        };

        out.push(RawAuditCandidate {
            kind: AuditKind::ThirdPartyService,
            name: if !disp_name.is_empty() {
                disp_name
            } else {
                svc_name
            },
            detail,
            exe_path,
            command_line: cmd_line,
        });
    }
}

fn extract_target_exe_from_lnk(lnk_path: &Path) -> Option<String> {
    let bytes = fs::read(lnk_path).ok()?;
    if bytes.len() < 76 || bytes.len() > 512 * 1024 {
        return None;
    }

    let mut candidates: Vec<String> = Vec::new();

    // Scan UTF-16LE embedded drive paths (e.g. "C:\...\app.exe")
    if bytes.len() >= 16 {
        let mut i = 0usize;
        while i + 12 < bytes.len() {
            let c0 = bytes[i];
            let c1 = bytes[i + 1];
            let c2 = bytes[i + 2];
            let c3 = bytes[i + 3];
            let c4 = bytes[i + 4];
            let c5 = bytes[i + 5];
            if c1 == 0 && c3 == 0 && c5 == 0 && c0.is_ascii_alphabetic() && c2 == b':' && c4 == b'\\'
            {
                let mut u16s = Vec::with_capacity(128);
                let mut j = i;
                while j + 1 < bytes.len() && u16s.len() < 520 {
                    let w = u16::from_le_bytes([bytes[j], bytes[j + 1]]);
                    if w == 0 || w < 0x20 {
                        break;
                    }
                    u16s.push(w);
                    j += 2;
                }
                let s = String::from_utf16_lossy(&u16s);
                if s.to_ascii_lowercase().ends_with(".exe") {
                    candidates.push(s);
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }

    // Scan ANSI embedded drive paths (e.g. "C:\...\app.exe")
    let mut i = 0usize;
    while i + 8 < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && bytes[i + 1] == b':' && bytes[i + 2] == b'\\' {
            let mut j = i;
            while j < bytes.len()
                && (j - i) < 520
                && bytes[j] >= 0x20
                && bytes[j] < 0x7F
            {
                j += 1;
            }
            if let Ok(s) = std::str::from_utf8(&bytes[i..j]) {
                if s.to_ascii_lowercase().ends_with(".exe") {
                    candidates.push(s.to_string());
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }

    candidates
        .iter()
        .find(|p| Path::new(p.as_str()).is_file())
        .cloned()
        .or_else(|| candidates.into_iter().next())
}

fn collect_raw_registry_run_entries(
    hkey_root: *mut c_void,
    subkey: &str,
    location_label: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<RawAuditCandidate>,
) {
    let subkey_w = to_wide_z(subkey);
    let mut hkey: *mut c_void = null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            hkey_root,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return;
    }
    let _guard = RegKeyGuard(hkey);

    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 4096];

    for idx in 0..512u32 {
        let mut name_cch = name_buf.len() as u32;
        let mut reg_type = 0u32;
        let mut data_cb = data_buf.len() as u32;

        let mut erc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_cch,
                null_mut(),
                &mut reg_type,
                data_buf.as_mut_ptr(),
                &mut data_cb,
            )
        };
        if erc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if erc == ERROR_MORE_DATA {
            if (name_cch as usize) >= name_buf.len() {
                name_buf.resize((name_cch as usize) + 64, 0);
            }
            if (data_cb as usize) > data_buf.len() {
                data_buf.resize((data_cb as usize) + 256, 0);
            }
            name_cch = name_buf.len() as u32;
            data_cb = data_buf.len() as u32;
            erc = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_cch,
                    null_mut(),
                    &mut reg_type,
                    data_buf.as_mut_ptr(),
                    &mut data_cb,
                )
            };
        }
        if erc != ERROR_SUCCESS {
            continue;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            continue;
        }

        let val_name =
            String::from_utf16_lossy(&name_buf[..(name_cch as usize).min(name_buf.len())])
                .trim()
                .to_string();
        let u16_count = ((data_cb as usize).min(data_buf.len())) / 2;
        let mut raw_u16 = Vec::with_capacity(u16_count);
        for k in 0..u16_count {
            let w = u16::from_le_bytes([data_buf[k * 2], data_buf[k * 2 + 1]]);
            if w == 0 {
                break;
            }
            raw_u16.push(w);
        }
        let cmd_line = String::from_utf16_lossy(&raw_u16).trim().to_string();
        if val_name.is_empty() && cmd_line.is_empty() {
            continue;
        }

        let dedup_key = format!(
            "{}|{}|{}",
            location_label,
            val_name.to_ascii_lowercase(),
            cmd_line.to_ascii_lowercase()
        );
        if !seen.insert(dedup_key) {
            continue;
        }

        let exe_path = extract_exe_path_from_cmdline(&cmd_line);
        out.push(RawAuditCandidate {
            kind: AuditKind::StartupEntry,
            name: if val_name.is_empty() {
                "(Default)".to_string()
            } else {
                val_name
            },
            detail: location_label.to_string(),
            exe_path,
            command_line: cmd_line,
        });
    }
}

fn collect_raw_startup_folder_entries(
    folder: &Path,
    location_label: &str,
    out: &mut Vec<RawAuditCandidate>,
) {
    let Ok(rd) = fs::read_dir(folder) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().to_string();
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "lnk" | "exe" | "bat" | "cmd" | "vbs" | "ps1" | "url"
        ) {
            continue;
        }

        let full_item_path = path.to_string_lossy().to_string();
        let exe_path = if ext == "lnk" {
            extract_target_exe_from_lnk(&path).unwrap_or_default()
        } else if ext == "exe" {
            full_item_path.clone()
        } else {
            String::new()
        };

        let command_line = if !exe_path.is_empty() && ext == "lnk" {
            format!("{} -> {}", full_item_path, exe_path)
        } else {
            full_item_path
        };

        out.push(RawAuditCandidate {
            kind: AuditKind::StartupEntry,
            name: file_name,
            detail: location_label.to_string(),
            exe_path,
            command_line,
        });
    }
}

fn sig_risk_rank(sig: SignatureStatus) -> u8 {
    match sig {
        SignatureStatus::Untrusted => 0,
        SignatureStatus::NotSigned => 1,
        SignatureStatus::Unknown => 2,
        SignatureStatus::Valid => 3,
    }
}

fn kind_rank(kind: AuditKind) -> u8 {
    match kind {
        AuditKind::UnsignedProcess => 0,
        AuditKind::ThirdPartyService => 1,
        AuditKind::StartupEntry => 2,
    }
}

fn prewarm_signatures_parallel(ctx: &SharedContext, paths: &[String]) {
    let uncached: Vec<String> = {
        let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = HashSet::with_capacity(paths.len());
        let mut out = Vec::new();
        for p in paths {
            let trimmed = p.trim().trim_matches('"').trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            if !st.signature_cache.contains_key(&key) && seen.insert(key) {
                out.push(trimmed.to_string());
            }
        }
        out
    };

    if uncached.is_empty() {
        return;
    }

    let workers = uncached.len().min(8);
    if workers <= 1 {
        for p in &uncached {
            let _ = lookup_or_verify_signature(ctx, p);
        }
        return;
    }

    let idx = std::sync::atomic::AtomicUsize::new(0);
    let results: Mutex<Vec<(String, (SignatureStatus, String))>> =
        Mutex::new(Vec::with_capacity(uncached.len()));

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= uncached.len() {
                        break;
                    }
                    let path = &uncached[i];
                    let verified = verify_pe_signature(path);
                    let mut guard = results.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push((path.to_ascii_lowercase(), verified));
                }
            });
        }
    });

    let computed = results.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
    for (k, v) in computed {
        st.signature_cache.insert(k, v);
    }
}

pub fn refresh_audit_entries(ctx: &SharedContext) {
    let mut raw_candidates = Vec::with_capacity(96);

    collect_raw_process_candidates(&mut raw_candidates);
    collect_raw_third_party_services(&mut raw_candidates);

    let mut seen_run = HashSet::new();
    collect_raw_registry_run_entries(
        HKEY_CURRENT_USER_BITS as *mut c_void,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\...\Run",
        &mut seen_run,
        &mut raw_candidates,
    );
    collect_raw_registry_run_entries(
        HKEY_LOCAL_MACHINE_BITS as *mut c_void,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\...\Run",
        &mut seen_run,
        &mut raw_candidates,
    );
    collect_raw_registry_run_entries(
        HKEY_LOCAL_MACHINE_BITS as *mut c_void,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\WOW6432Node\...\Run",
        &mut seen_run,
        &mut raw_candidates,
    );

    if let Some(appdata) = std::env::var_os("APPDATA") {
        let user_startup = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        collect_raw_startup_folder_entries(&user_startup, "Startup (User)", &mut raw_candidates);
    }
    if let Some(progdata) = std::env::var_os("ProgramData") {
        let common_startup = PathBuf::from(progdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        collect_raw_startup_folder_entries(
            &common_startup,
            "Startup (Common)",
            &mut raw_candidates,
        );
    }

    // Verify all unique uncached executable paths across processes, services, and startup items in parallel!
    let all_paths: Vec<String> = raw_candidates
        .iter()
        .filter(|c| !c.exe_path.is_empty())
        .map(|c| c.exe_path.clone())
        .collect();
    prewarm_signatures_parallel(ctx, &all_paths);

    let mut entries = Vec::with_capacity(raw_candidates.len());
    for cand in raw_candidates {
        let (signature, signer) = if !cand.exe_path.is_empty() {
            lookup_or_verify_signature(ctx, &cand.exe_path)
        } else {
            (SignatureStatus::Unknown, String::new())
        };

        if cand.kind == AuditKind::UnsignedProcess
            && (signature == SignatureStatus::Valid || signature == SignatureStatus::Unknown)
        {
            continue;
        }

        entries.push(AuditEntry {
            kind: cand.kind,
            name: cand.name,
            detail: cand.detail,
            exe_path: cand.exe_path,
            command_line: cand.command_line,
            signature,
            signer,
        });
    }

    entries.sort_by(|a, b| {
        sig_risk_rank(a.signature)
            .cmp(&sig_risk_rank(b.signature))
            .then_with(|| kind_rank(a.kind).cmp(&kind_rank(b.kind)))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });

    let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
    st.audit_entries = entries;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn test_wintrust_and_service_enum_x64_layouts() {
        assert_eq!(size_of::<usize>(), 8);

        assert_eq!(size_of::<WINTRUST_FILE_INFO>(), 32);
        assert_eq!(align_of::<WINTRUST_FILE_INFO>(), 8);
        assert_eq!(offset_of!(WINTRUST_FILE_INFO, pcwsz_file_path), 8);

        assert_eq!(size_of::<WINTRUST_DATA>(), 88);
        assert_eq!(align_of::<WINTRUST_DATA>(), 8);
        assert_eq!(offset_of!(WINTRUST_DATA, dw_ui_choice), 0x18);
        assert_eq!(offset_of!(WINTRUST_DATA, fdw_revocation_checks), 0x1C);
        assert_eq!(offset_of!(WINTRUST_DATA, dw_union_choice), 0x20);
        assert_eq!(offset_of!(WINTRUST_DATA, p_union_data), 0x28);
        assert_eq!(offset_of!(WINTRUST_DATA, dw_state_action), 0x30);
        assert_eq!(offset_of!(WINTRUST_DATA, h_wvt_state_data), 0x38);
        assert_eq!(offset_of!(WINTRUST_DATA, dw_prov_flags), 0x48);
        assert_eq!(offset_of!(WINTRUST_DATA, p_signature_settings), 0x50);

        assert_eq!(offset_of!(CRYPT_PROVIDER_CERT_HEAD, p_cert), 8);
        assert_eq!(size_of::<CATALOG_INFO>(), 524);

        assert_eq!(size_of::<ENUM_SERVICE_STATUS_PROCESSW>(), 56);
        assert_eq!(align_of::<ENUM_SERVICE_STATUS_PROCESSW>(), 8);
        assert_eq!(
            offset_of!(ENUM_SERVICE_STATUS_PROCESSW, service_status_process),
            16
        );
    }

    #[test]
    fn test_cmdline_exe_extraction() {
        assert_eq!(
            extract_exe_path_from_cmdline(r#""C:\Program Files\Vendor App\agent.exe" --background"#),
            r"C:\Program Files\Vendor App\agent.exe"
        );
        assert_eq!(
            extract_exe_path_from_cmdline(r"C:\Program Files (x86)\Service\daemon.exe -k run"),
            r"C:\Program Files (x86)\Service\daemon.exe"
        );
        let sys_expanded = extract_exe_path_from_cmdline(r"\SystemRoot\System32\svchost.exe -k netsvcs");
        assert!(
            sys_expanded.to_ascii_lowercase().ends_with(r"\windows\system32\svchost.exe"),
            "unexpected expansion: {}",
            sys_expanded
        );
    }

    #[test]
    fn test_verify_pe_signature_signed_system_binaries_and_unsigned_self() {
        let (sig_k32, signer_k32) = verify_pe_signature(r"C:\Windows\System32\kernel32.dll");
        assert_eq!(sig_k32, SignatureStatus::Valid);
        assert!(
            !signer_k32.is_empty(),
            "expected non-empty Microsoft signer for kernel32.dll"
        );

        if Path::new(r"C:\Windows\System32\notepad.exe").is_file() {
            let (sig_np, signer_np) = verify_pe_signature(r"C:\Windows\System32\notepad.exe");
            assert_eq!(sig_np, SignatureStatus::Valid);
            assert!(!signer_np.is_empty());
        }

        let (sig_missing, _) =
            verify_pe_signature(r"C:\Windows\System32\__nonexistent_idle_guardian_check__.exe");
        assert_eq!(sig_missing, SignatureStatus::Unknown);

        // Our own un-signed test binary should report NotSigned, and caching should retain it.
        if let Ok(self_exe) = std::env::current_exe() {
            let self_str = self_exe.to_string_lossy().to_string();
            let ctx = SharedContext::new();
            let (sig_self, _) = lookup_or_verify_signature(&ctx, &self_str);
            assert_eq!(sig_self, SignatureStatus::NotSigned);
            let st = ctx.state.lock().unwrap();
            assert!(st
                .signature_cache
                .contains_key(&self_str.to_ascii_lowercase()));
        }
    }
}
