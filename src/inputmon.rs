use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut, read_unaligned};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::types::{
    get_tick_ms, local_timestamp_hms_ms, normalize_process_key, InputEventKind, InputOrigin,
    MouseInputEvent, RecentCpuActive, SharedContext,
};

type HWND = isize;
type HANDLE = isize;
type HHOOK = isize;
type HINSTANCE = isize;
type HICON = isize;
type HCURSOR = isize;
type HBRUSH = isize;
type HRAWINPUT = isize;

const HWND_MESSAGE: HWND = -3;
const WS_POPUP: u32 = 0x8000_0000;

const WH_MOUSE_LL: i32 = 14;
const HC_ACTION: i32 = 0;

const WM_INPUT: u32 = 0x00FF;
const WM_TIMER: u32 = 0x0113;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;

const RIDEV_INPUTSINK: u32 = 0x0000_0100;
const RID_INPUT: u32 = 0x1000_0003;
const RIDI_DEVICENAME: u32 = 0x2000_0007;
const RIDI_DEVICEINFO: u32 = 0x2000_000B;

const RIM_TYPEMOUSE: u32 = 0;
const RIM_TYPEHID: u32 = 2;

const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;
const HID_USAGE_PAGE_DIGITIZER: u16 = 0x0D;
const HID_USAGE_DIGITIZER_PEN: u16 = 0x02;
const HID_USAGE_DIGITIZER_TOUCH_SCREEN: u16 = 0x04;
const HID_USAGE_DIGITIZER_TOUCH_PAD: u16 = 0x05;

const LLMHF_INJECTED: u32 = 0x0000_0001;
const LLMHF_LOWER_IL_INJECTED: u32 = 0x0000_0002;

const MI_WP_SIGNATURE: usize = 0xFF51_5700;
const MI_WP_SIGNATURE_MASK: usize = 0xFFFF_FF00;
const MI_WP_TOUCH_BIT: usize = 0x0000_0080;
const MI_WP_CONTACT_MASK: usize = 0x0000_007F;

const SM_CYSCREEN: i32 = 1;
const GA_ROOT: u32 = 2;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SHUTDOWN_TIMER_ID: usize = 1;
const SHUTDOWN_POLL_MS: u32 = 150;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MSG {
    hwnd: HWND,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: POINT,
}

type WndProc = Option<unsafe extern "system" fn(HWND, u32, usize, isize) -> isize>;
type HookProc = Option<unsafe extern "system" fn(i32, usize, isize) -> isize>;

#[repr(C)]
struct WNDCLASSEXW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: WndProc,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: HINSTANCE,
    h_icon: HICON,
    h_cursor: HCURSOR,
    hbr_background: HBRUSH,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: HICON,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RAWINPUTDEVICE {
    us_usage_page: u16,
    us_usage: u16,
    dw_flags: u32,
    hwnd_target: HWND,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RAWINPUTHEADER {
    dw_type: u32,
    dw_size: u32,
    h_device: HANDLE,
    w_param: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RID_DEVICE_INFO_MOUSE {
    dw_id: u32,
    dw_number_of_buttons: u32,
    dw_sample_rate: u32,
    f_has_horizontal_wheel: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RID_DEVICE_INFO_HID {
    dw_vendor_id: u32,
    dw_product_id: u32,
    dw_version_number: u32,
    us_usage_page: u16,
    us_usage: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
union RID_DEVICE_INFO_UNION {
    mouse: RID_DEVICE_INFO_MOUSE,
    hid: RID_DEVICE_INFO_HID,
    pad_words: [u32; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RID_DEVICE_INFO {
    cb_size: u32,
    dw_type: u32,
    u: RID_DEVICE_INFO_UNION,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MSLLHOOKSTRUCT {
    pt: POINT,
    mouse_data: u32,
    flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        h_process: *mut c_void,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(lpwcx: *const c_void) -> u16;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: *mut c_void,
        h_menu: *mut c_void,
        h_instance: *mut c_void,
        lp_param: *mut c_void,
    ) -> *mut c_void;
    fn DestroyWindow(h_wnd: *mut c_void) -> i32;
    fn DefWindowProcW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn GetMessageW(
        lp_msg: *mut c_void,
        h_wnd: *mut c_void,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
    ) -> i32;
    fn TranslateMessage(lp_msg: *const c_void) -> i32;
    fn DispatchMessageW(lp_msg: *const c_void) -> isize;
    fn PostQuitMessage(n_exit_code: i32);
    fn SetTimer(
        h_wnd: *mut c_void,
        n_id_event: usize,
        u_elapse: u32,
        lp_timer_func: *const c_void,
    ) -> usize;
    fn KillTimer(h_wnd: *mut c_void, u_id_event: usize) -> i32;
    fn RegisterRawInputDevices(
        p_raw_input_devices: *const RAWINPUTDEVICE,
        ui_num_devices: u32,
        cb_size: u32,
    ) -> i32;
    fn GetRawInputData(
        h_raw_input: HRAWINPUT,
        ui_command: u32,
        p_data: *mut c_void,
        pcb_size: *mut u32,
        cb_size_header: u32,
    ) -> u32;
    fn GetRawInputDeviceInfoW(
        h_device: HANDLE,
        ui_command: u32,
        p_data: *mut c_void,
        pcb_size: *mut u32,
    ) -> u32;
    fn SetWindowsHookExW(
        id_hook: i32,
        lpfn: HookProc,
        hmod: HINSTANCE,
        dw_thread_id: u32,
    ) -> HHOOK;
    fn UnhookWindowsHookEx(hhk: HHOOK) -> i32;
    fn CallNextHookEx(hhk: HHOOK, n_code: i32, w_param: usize, l_param: isize) -> isize;
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn WindowFromPoint(point: POINT) -> HWND;
    fn GetAncestor(hwnd: HWND, ga_flags: u32) -> HWND;
    fn GetForegroundWindow() -> HWND;
    fn GetWindowThreadProcessId(h_wnd: HWND, lpdw_process_id: *mut u32) -> u32;
    fn GetWindowTextW(h_wnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn GetClassNameW(h_wnd: HWND, lp_class_name: *mut u16, n_max_count: i32) -> i32;
}

#[derive(Clone, Debug)]
struct RawHookEvent {
    kind: InputEventKind,
    x: i32,
    y: i32,
    flags: u32,
    dw_extra_info: usize,
    tick_ms: u64,
}

#[derive(Clone, Debug)]
struct CachedHidDevice {
    dw_type: u32,
    usage_page: u16,
    usage: u16,
    device_name: String,
}

#[derive(Clone, Debug)]
struct RawInputSnapshot {
    tick_ms: u64,
    h_device: HANDLE,
    #[allow(dead_code)]
    dw_type: u32,
    usage_page: u16,
    usage: u16,
    device_name: String,
}

#[derive(Default)]
struct SharedRawInputState {
    latest_any: Option<RawInputSnapshot>,
    latest_touch_digitizer: Option<RawInputSnapshot>,
    latest_pen_digitizer: Option<RawInputSnapshot>,
    last_known_mouse_name: Option<String>,
    last_known_touch_name: Option<String>,
    last_known_pen_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Default)]
struct MoveFilterState {
    has_last_pos: bool,
    last_x: i32,
    last_y: i32,
    has_sent_move: bool,
    last_move_sent_ms: u64,
    last_move_flags: u32,
    last_move_extra_sig: usize,
}

struct HookThreadState {
    tx: mpsc::Sender<RawHookEvent>,
    ctx: Arc<SharedContext>,
    move_filter: Cell<MoveFilterState>,
}

struct WndThreadState {
    ctx: Arc<SharedContext>,
    raw_state: Arc<Mutex<SharedRawInputState>>,
    device_cache: RefCell<HashMap<HANDLE, CachedHidDevice>>,
}

thread_local! {
    static CURRENT_HHOOK: Cell<HHOOK> = const { Cell::new(0) };
    static HOOK_STATE: RefCell<Option<HookThreadState>> = const { RefCell::new(None) };
    static WND_STATE: RefCell<Option<WndThreadState>> = const { RefCell::new(None) };
}

pub fn spawn_inputmon(ctx: Arc<SharedContext>) -> JoinHandle<()> {
    thread::Builder::new()
        .name("idle-guardian-input-pump".to_string())
        .spawn(move || run_input_pump_thread(ctx))
        .expect("nie udało się uruchomić wątku inputmon")
}

fn run_input_pump_thread(ctx: Arc<SharedContext>) {
    let (tx, rx) = mpsc::channel::<RawHookEvent>();
    let raw_state = Arc::new(Mutex::new(SharedRawInputState::default()));

    let enrich_ctx = ctx.clone();
    let enrich_raw = raw_state.clone();
    let enrich_handle = thread::Builder::new()
        .name("idle-guardian-input-enrich".to_string())
        .spawn(move || run_enrichment_worker(enrich_ctx, rx, enrich_raw))
        .expect("nie udało się uruchomić wątku wzbogacania inputmon");

    WND_STATE.with(|slot| {
        *slot.borrow_mut() = Some(WndThreadState {
            ctx: ctx.clone(),
            raw_state: raw_state.clone(),
            device_cache: RefCell::new(HashMap::new()),
        });
    });

    HOOK_STATE.with(|slot| {
        *slot.borrow_mut() = Some(HookThreadState {
            tx,
            ctx: ctx.clone(),
            move_filter: Cell::new(MoveFilterState::default()),
        });
    });

    let hinstance = unsafe { GetModuleHandleW(null()) } as HINSTANCE;
    let class_name = encode_wide_null("IdleGuardianRawMouseTouchSink");
    let window_name = encode_wide_null("IdleGuardianInputSink");

    let wc = WNDCLASSEXW {
        cb_size: size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfn_wnd_proc: Some(sink_wnd_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinstance,
        h_icon: 0,
        h_cursor: 0,
        hbr_background: 0,
        lpsz_menu_name: null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: 0,
    };

    unsafe {
        let _ = RegisterClassExW(&wc as *const WNDCLASSEXW as *const c_void);
    }

    let mut hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE as *mut c_void,
            null_mut(),
            hinstance as *mut c_void,
            null_mut(),
        )
    } as HWND;
    if hwnd == 0 {
        hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                window_name.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinstance as *mut c_void,
                null_mut(),
            )
        } as HWND;
    }

    if hwnd != 0 {
        register_mouse_and_digitizer_raw_input(hwnd);
    }

    let hhook = unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_ll_proc), hinstance, 0) };
    CURRENT_HHOOK.with(|c| c.set(hhook));

    let mut win_timer_id = 0usize;
    let mut thread_timer_id = 0usize;
    if hwnd != 0 {
        win_timer_id = unsafe {
            SetTimer(
                hwnd as *mut c_void,
                SHUTDOWN_TIMER_ID,
                SHUTDOWN_POLL_MS,
                null(),
            )
        };
    }
    if win_timer_id == 0 {
        thread_timer_id = unsafe { SetTimer(null_mut(), 0, SHUTDOWN_POLL_MS, null()) };
    }

    if hhook != 0 || hwnd != 0 {
        let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        st.inputmon_alive = true;
    }

    if !ctx.shutdown.load(Ordering::Relaxed) && (hhook != 0 || hwnd != 0) {
        let mut msg: MSG = unsafe { zeroed() };
        loop {
            if ctx.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let ret =
                unsafe { GetMessageW(&mut msg as *mut MSG as *mut c_void, null_mut(), 0, 0) };
            if ret <= 0 {
                break;
            }
            if msg.message == WM_TIMER && ctx.shutdown.load(Ordering::Relaxed) {
                break;
            }
            unsafe {
                let _ = TranslateMessage(&msg as *const MSG as *const c_void);
                let _ = DispatchMessageW(&msg as *const MSG as *const c_void);
            }
            if ctx.shutdown.load(Ordering::Relaxed) {
                break;
            }
        }
    }

    if win_timer_id != 0 && hwnd != 0 {
        unsafe {
            let _ = KillTimer(hwnd as *mut c_void, SHUTDOWN_TIMER_ID);
        }
    }
    if thread_timer_id != 0 {
        unsafe {
            let _ = KillTimer(null_mut(), thread_timer_id);
        }
    }

    if hhook != 0 {
        unsafe {
            let _ = UnhookWindowsHookEx(hhook);
        }
        CURRENT_HHOOK.with(|c| c.set(0));
    }

    // Drop mpsc::Sender so the enrichment worker wakes and exits cleanly.
    HOOK_STATE.with(|slot| {
        *slot.borrow_mut() = None;
    });

    if hwnd != 0 {
        unsafe {
            let _ = DestroyWindow(hwnd as *mut c_void);
        }
    }

    WND_STATE.with(|slot| {
        *slot.borrow_mut() = None;
    });

    let _ = enrich_handle.join();
}

fn register_mouse_and_digitizer_raw_input(hwnd: HWND) {
    // Strictly mouse + touch screen digitizer + touch pad digitizer ONLY.
    let devices = [
        RAWINPUTDEVICE {
            us_usage_page: HID_USAGE_PAGE_GENERIC,
            us_usage: HID_USAGE_GENERIC_MOUSE,
            dw_flags: RIDEV_INPUTSINK,
            hwnd_target: hwnd,
        },
        RAWINPUTDEVICE {
            us_usage_page: HID_USAGE_PAGE_DIGITIZER,
            us_usage: HID_USAGE_DIGITIZER_TOUCH_SCREEN,
            dw_flags: RIDEV_INPUTSINK,
            hwnd_target: hwnd,
        },
        RAWINPUTDEVICE {
            us_usage_page: HID_USAGE_PAGE_DIGITIZER,
            us_usage: HID_USAGE_DIGITIZER_TOUCH_PAD,
            dw_flags: RIDEV_INPUTSINK,
            hwnd_target: hwnd,
        },
    ];

    let cb = size_of::<RAWINPUTDEVICE>() as u32;
    let ok = unsafe { RegisterRawInputDevices(devices.as_ptr(), devices.len() as u32, cb) };
    if ok == 0 {
        for dev in &devices {
            unsafe {
                let _ = RegisterRawInputDevices(dev as *const RAWINPUTDEVICE, 1, cb);
            }
        }
    }
}

unsafe extern "system" fn sink_wnd_proc(
    hwnd: HWND,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    match msg {
        WM_INPUT => {
            handle_wm_input(l_param);
            unsafe { DefWindowProcW(hwnd as *mut c_void, msg, w_param, l_param) }
        }
        WM_TIMER => {
            let should_quit = WND_STATE.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map(|s| s.ctx.shutdown.load(Ordering::Relaxed))
                    .unwrap_or(true)
            });
            if should_quit {
                unsafe {
                    PostQuitMessage(0);
                }
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd as *mut c_void, msg, w_param, l_param) },
    }
}

fn handle_wm_input(hrawinput: HRAWINPUT) {
    let header_size = size_of::<RAWINPUTHEADER>() as u32;
    let mut cb_size = 0u32;
    let query_res =
        unsafe { GetRawInputData(hrawinput, RID_INPUT, null_mut(), &mut cb_size, header_size) };
    if query_res == u32::MAX || cb_size < header_size {
        return;
    }

    let mut stack_buf = [0u8; 256];
    let mut heap_buf = Vec::new();
    let buf_ptr: *mut u8 = if (cb_size as usize) <= stack_buf.len() {
        stack_buf.as_mut_ptr()
    } else {
        heap_buf.resize(cb_size as usize, 0u8);
        heap_buf.as_mut_ptr()
    };

    let mut read_size = cb_size;
    let copied = unsafe {
        GetRawInputData(
            hrawinput,
            RID_INPUT,
            buf_ptr as *mut c_void,
            &mut read_size,
            header_size,
        )
    };
    if copied == u32::MAX || copied < header_size {
        return;
    }

    let header: RAWINPUTHEADER = unsafe { read_unaligned(buf_ptr as *const RAWINPUTHEADER) };
    let tick_ms = get_tick_ms();

    WND_STATE.with(|slot| {
        let borrow = slot.borrow();
        let Some(wnd_state) = borrow.as_ref() else {
            return;
        };

        let snap = if header.h_device == 0 {
            RawInputSnapshot {
                tick_ms,
                h_device: 0,
                dw_type: header.dw_type,
                usage_page: 0,
                usage: 0,
                device_name: String::new(),
            }
        } else {
            let cached = {
                let mut cache = wnd_state.device_cache.borrow_mut();
                if let Some(existing) = cache.get(&header.h_device) {
                    existing.clone()
                } else {
                    let queried = query_hid_device_details(header.h_device, header.dw_type);
                    if cache.len() > 128 {
                        cache.clear();
                    }
                    cache.insert(header.h_device, queried.clone());
                    queried
                }
            };

            RawInputSnapshot {
                tick_ms,
                h_device: header.h_device,
                dw_type: cached.dw_type,
                usage_page: cached.usage_page,
                usage: cached.usage,
                device_name: cached.device_name,
            }
        };

        let mut shared = wnd_state
            .raw_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if snap.h_device != 0 {
            if snap.usage_page == HID_USAGE_PAGE_DIGITIZER
                && snap.usage == HID_USAGE_DIGITIZER_TOUCH_SCREEN
            {
                if !snap.device_name.is_empty() {
                    shared.last_known_touch_name = Some(snap.device_name.clone());
                }
                shared.latest_touch_digitizer = Some(snap.clone());
            } else if snap.usage_page == HID_USAGE_PAGE_DIGITIZER
                && snap.usage == HID_USAGE_DIGITIZER_PEN
            {
                if !snap.device_name.is_empty() {
                    shared.last_known_pen_name = Some(snap.device_name.clone());
                }
                shared.latest_pen_digitizer = Some(snap.clone());
            } else if !snap.device_name.is_empty() {
                shared.last_known_mouse_name = Some(snap.device_name.clone());
            }
        }
        shared.latest_any = Some(snap);
    });
}

fn query_hid_device_details(h_device: HANDLE, fallback_dw_type: u32) -> CachedHidDevice {
    let raw_name = query_raw_device_name(h_device);
    let cleaned_name = clean_hid_device_name(&raw_name);

    let mut info: RID_DEVICE_INFO = unsafe { zeroed() };
    info.cb_size = size_of::<RID_DEVICE_INFO>() as u32;
    let mut cb = info.cb_size;

    let res = unsafe {
        GetRawInputDeviceInfoW(
            h_device,
            RIDI_DEVICEINFO,
            &mut info as *mut RID_DEVICE_INFO as *mut c_void,
            &mut cb,
        )
    };

    let (dw_type, usage_page, usage) = if res != u32::MAX && res > 0 {
        if info.dw_type == RIM_TYPEMOUSE {
            (
                RIM_TYPEMOUSE,
                HID_USAGE_PAGE_GENERIC,
                HID_USAGE_GENERIC_MOUSE,
            )
        } else if info.dw_type == RIM_TYPEHID {
            let hid = unsafe { info.u.hid };
            (RIM_TYPEHID, hid.us_usage_page, hid.us_usage)
        } else {
            (
                info.dw_type,
                HID_USAGE_PAGE_GENERIC,
                HID_USAGE_GENERIC_MOUSE,
            )
        }
    } else if fallback_dw_type == RIM_TYPEHID {
        (
            RIM_TYPEHID,
            HID_USAGE_PAGE_DIGITIZER,
            HID_USAGE_DIGITIZER_TOUCH_SCREEN,
        )
    } else {
        (
            RIM_TYPEMOUSE,
            HID_USAGE_PAGE_GENERIC,
            HID_USAGE_GENERIC_MOUSE,
        )
    };

    let final_name = if usage_page == HID_USAGE_PAGE_DIGITIZER
        && usage == HID_USAGE_DIGITIZER_TOUCH_PAD
        && !cleaned_name.is_empty()
    {
        format!("Touchpad {}", cleaned_name)
    } else {
        cleaned_name
    };

    CachedHidDevice {
        dw_type,
        usage_page,
        usage,
        device_name: final_name,
    }
}

fn query_raw_device_name(h_device: HANDLE) -> String {
    let mut cch = 0u32;
    let first = unsafe { GetRawInputDeviceInfoW(h_device, RIDI_DEVICENAME, null_mut(), &mut cch) };
    if first == u32::MAX || cch == 0 || cch > 2048 {
        return String::new();
    }
    let mut buf = vec![0u16; (cch as usize) + 1];
    let mut cch_read = buf.len() as u32;
    let copied = unsafe {
        GetRawInputDeviceInfoW(
            h_device,
            RIDI_DEVICENAME,
            buf.as_mut_ptr() as *mut c_void,
            &mut cch_read,
        )
    };
    if copied == u32::MAX || copied == 0 {
        return String::new();
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..nul_pos])
}

fn clean_hid_device_name(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('\0').trim();
    for prefix in [r"\\?\", r"\\.\", r"\??\"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    if let Some(guid_pos) = s.rfind("#{") {
        if guid_pos > 0 && s.ends_with('}') {
            s = &s[..guid_pos];
        }
    }
    s.to_string()
}

unsafe extern "system" fn mouse_ll_proc(n_code: i32, w_param: usize, l_param: isize) -> isize {
    if n_code == HC_ACTION && l_param != 0 {
        let info = unsafe { &*(l_param as *const MSLLHOOKSTRUCT) };
        let msg = w_param as u32;

        HOOK_STATE.with(|slot| {
            let borrow = slot.borrow();
            let Some(state) = borrow.as_ref() else {
                return;
            };

            let tick_ms = get_tick_ms();
            let maybe_kind = match msg {
                WM_LBUTTONDOWN => {
                    record_hook_cursor_pos(&state.move_filter, info.pt.x, info.pt.y);
                    Some(InputEventKind::LeftDown)
                }
                WM_LBUTTONUP => {
                    record_hook_cursor_pos(&state.move_filter, info.pt.x, info.pt.y);
                    Some(InputEventKind::LeftUp)
                }
                WM_RBUTTONDOWN => {
                    record_hook_cursor_pos(&state.move_filter, info.pt.x, info.pt.y);
                    Some(InputEventKind::RightDown)
                }
                WM_RBUTTONUP => {
                    record_hook_cursor_pos(&state.move_filter, info.pt.x, info.pt.y);
                    Some(InputEventKind::RightUp)
                }
                WM_MBUTTONDOWN => {
                    record_hook_cursor_pos(&state.move_filter, info.pt.x, info.pt.y);
                    Some(InputEventKind::MiddleDown)
                }
                WM_MOUSEMOVE => {
                    let idle_secs = state.ctx.current_idle_secs(tick_ms);
                    let mut mf = state.move_filter.get();
                    let decision = decide_mouse_move_hook_action(
                        &mut mf,
                        info.pt.x,
                        info.pt.y,
                        info.flags,
                        info.dw_extra_info,
                        tick_ms,
                        idle_secs,
                    );
                    state.move_filter.set(mf);
                    decision
                }
                _ => None,
            };

            if let Some(kind) = maybe_kind {
                let _ = state.tx.send(RawHookEvent {
                    kind,
                    x: info.pt.x,
                    y: info.pt.y,
                    flags: info.flags,
                    dw_extra_info: info.dw_extra_info,
                    tick_ms,
                });
            }
        });
    }

    let hhook = CURRENT_HHOOK.with(|c| c.get());
    unsafe { CallNextHookEx(hhook, n_code, w_param, l_param) }
}

fn record_hook_cursor_pos(cell: &Cell<MoveFilterState>, x: i32, y: i32) {
    let mut mf = cell.get();
    mf.has_last_pos = true;
    mf.last_x = x;
    mf.last_y = y;
    cell.set(mf);
}

fn decide_mouse_move_hook_action(
    mf: &mut MoveFilterState,
    x: i32,
    y: i32,
    flags: u32,
    dw_extra_info: usize,
    tick_ms: u64,
    idle_secs: u64,
) -> Option<InputEventKind> {
    let is_jump = if mf.has_last_pos {
        let dx = (x as i64 - mf.last_x as i64).abs();
        let dy = (y as i64 - mf.last_y as i64).abs();
        (dx + dy) > 180
    } else {
        false
    };

    mf.has_last_pos = true;
    mf.last_x = x;
    mf.last_y = y;

    let flags_sig = flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED);
    let extra_sig = dw_extra_info & (MI_WP_SIGNATURE_MASK | MI_WP_TOUCH_BIT);
    let origin_changed = !mf.has_sent_move
        || mf.last_move_flags != flags_sig
        || mf.last_move_extra_sig != extra_sig;

    let elapsed_ms = tick_ms.saturating_sub(mf.last_move_sent_ms);
    let idle_break = idle_secs >= 2 && (!mf.has_sent_move || elapsed_ms >= 200);

    if is_jump || origin_changed || idle_break || elapsed_ms >= 400 {
        mf.has_sent_move = true;
        mf.last_move_sent_ms = tick_ms;
        mf.last_move_flags = flags_sig;
        mf.last_move_extra_sig = extra_sig;
        Some(if is_jump {
            InputEventKind::CursorJump
        } else {
            InputEventKind::MouseMove
        })
    } else {
        None
    }
}

struct CachedProcPath {
    fetched_ms: u64,
    short_name: String,
    full_path: String,
}

fn run_enrichment_worker(
    ctx: Arc<SharedContext>,
    rx: mpsc::Receiver<RawHookEvent>,
    raw_state: Arc<Mutex<SharedRawInputState>>,
) {
    let own_pid = std::process::id();
    let mut pid_cache: HashMap<u32, CachedProcPath> = HashMap::new();

    while let Ok(raw) = rx.recv() {
        if ctx.shutdown.load(Ordering::Relaxed) {
            break;
        }

        let timestamp_str = local_timestamp_hms_ms();

        let (
            latest_any,
            latest_touch,
            latest_pen,
            fallback_mouse,
            fallback_touch,
            fallback_pen,
        ) = {
            let guard = raw_state.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.latest_any.clone(),
                guard.latest_touch_digitizer.clone(),
                guard.latest_pen_digitizer.clone(),
                guard.last_known_mouse_name.clone(),
                guard.last_known_touch_name.clone(),
                guard.last_known_pen_name.clone(),
            )
        };

        let (recent_cpu_snapshot, recent_net_snapshot, whitelist_snapshot) = {
            let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.recent_cpu_active.clone(),
                st.recent_net_activity.clone(),
                st.whitelist.clone(),
            )
        };

        let suspect_summary = summarize_suspect_processes(
            &recent_cpu_snapshot,
            &recent_net_snapshot,
            raw.tick_ms,
            &whitelist_snapshot,
        );

        let origin = classify_origin(
            raw.flags,
            raw.dw_extra_info,
            raw.tick_ms,
            latest_touch.as_ref(),
            latest_pen.as_ref(),
            latest_any.as_ref(),
            fallback_touch.as_deref(),
            fallback_pen.as_deref(),
            fallback_mouse.as_deref(),
            &recent_cpu_snapshot,
            &recent_net_snapshot,
            &whitelist_snapshot,
        );

        let is_injected = matches!(origin, InputOrigin::SoftwareInjected { .. });
        let idle_secs_before = ctx.current_idle_secs(raw.tick_ms);
        if !is_injected {
            ctx.last_input_tick_ms
                .fetch_max(raw.tick_ms, Ordering::Relaxed);
        }

        let paused = ctx.paused.load(Ordering::Relaxed);
        if paused {
            continue;
        }

        let log_mouse_moves = {
            let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.config.log_mouse_moves
        };
        if !should_record_event(paused, raw.kind, log_mouse_moves, idle_secs_before) {
            continue;
        }

        let screen_h = {
            let h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
            if h > 0 {
                h
            } else {
                1080
            }
        };
        let (is_bottom_zone, screen_zone) = classify_screen_zone(raw.y, screen_h);

        let (target_process, target_window) =
            inspect_target_window_at(raw.x, raw.y, raw.tick_ms, own_pid, &mut pid_cache);

        if should_suppress_injected_event(
            &origin,
            &target_process,
            &suspect_summary,
            &whitelist_snapshot,
        ) {
            continue;
        }

        let foreground_process = inspect_foreground_process(raw.tick_ms, own_pid, &mut pid_cache);

        let ev = MouseInputEvent {
            id: ctx.next_event_id(),
            timestamp_str,
            idle_secs_before,
            kind: raw.kind,
            x: raw.x,
            y: raw.y,
            is_bottom_zone,
            screen_zone,
            origin,
            target_process,
            target_window,
            foreground_process,
        };

        let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        if !ctx.paused.load(Ordering::Relaxed)
            && should_record_event(false, ev.kind, st.config.log_mouse_moves, ev.idle_secs_before)
            && !should_suppress_injected_event(
                &ev.origin,
                &ev.target_process,
                &suspect_summary,
                &st.whitelist,
            )
        {
            st.push_input(ev);
        }
    }
}

fn should_record_event(
    paused: bool,
    kind: InputEventKind,
    log_mouse_moves: bool,
    idle_secs_before: u64,
) -> bool {
    if paused {
        return false;
    }
    match kind {
        InputEventKind::MouseMove => log_mouse_moves || idle_secs_before >= 5,
        _ => true,
    }
}

fn is_mi_wp_signature(dw_extra_info: usize) -> bool {
    let upper = (dw_extra_info as u64) >> 32;
    let valid_upper = upper == 0 || upper == 0xFFFF_FFFF;
    valid_upper && (dw_extra_info & MI_WP_SIGNATURE_MASK) == MI_WP_SIGNATURE
}

fn is_process_whitelisted(whitelist: &BTreeSet<String>, raw: &str) -> bool {
    if whitelist.is_empty() {
        return false;
    }
    let key = normalize_process_key(raw);
    if !key.is_empty() && whitelist.contains(&key) {
        return true;
    }
    if let Some((prefix, _)) = raw.split_once(" (PID ") {
        let pkey = normalize_process_key(prefix);
        if !pkey.is_empty() && whitelist.contains(&pkey) {
            return true;
        }
    }
    false
}

fn is_recent_cpu_whitelisted(whitelist: &BTreeSet<String>, p: &RecentCpuActive) -> bool {
    is_process_whitelisted(whitelist, &p.name) || is_process_whitelisted(whitelist, &p.exe_path)
}

fn is_token_boundary_char(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\\' | b'/' | b'"' | b'\'' | b'[' | b']' | b'(' | b')' | b':' | b'|'
            | b',' | b';'
    )
}

fn is_net_summary_whitelisted(summary: &str, whitelist: &BTreeSet<String>) -> bool {
    if whitelist.is_empty() || summary.trim().is_empty() {
        return false;
    }
    if is_process_whitelisted(whitelist, summary) {
        return true;
    }
    let lower = summary.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for wl_key in whitelist {
        if wl_key.is_empty() {
            continue;
        }
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(wl_key.as_str()) {
            let start = search_from + rel;
            let end = start + wl_key.len();
            let prev_ok = start == 0 || is_token_boundary_char(bytes[start - 1]);
            let next_ok = end == bytes.len() || is_token_boundary_char(bytes[end]);
            if prev_ok && next_ok {
                return true;
            }
            search_from = end;
        }
    }
    false
}

fn correlate_recent_net_activity(
    recent_net: &VecDeque<(u64, String, String)>,
    event_tick_ms: u64,
    whitelist: &BTreeSet<String>,
) -> Option<String> {
    let mut candidates: Vec<(u64, &str)> = recent_net
        .iter()
        .filter_map(|(net_ms, sum_pl, sum_en)| {
            let diff = net_ms.abs_diff(event_tick_ms);
            if diff > 2000 {
                return None;
            }
            if is_net_summary_whitelisted(sum_pl, whitelist)
                || is_net_summary_whitelisted(sum_en, whitelist)
            {
                return None;
            }
            let chosen = if !sum_pl.trim().is_empty() {
                sum_pl.trim()
            } else {
                sum_en.trim()
            };
            if chosen.is_empty() {
                None
            } else {
                Some((diff, chosen))
            }
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }

    candidates.sort_by_key(|(diff, _)| *diff);

    let mut unique: Vec<&str> = Vec::with_capacity(2);
    for (_, text) in candidates {
        if !unique.contains(&text) {
            unique.push(text);
            if unique.len() >= 2 {
                break;
            }
        }
    }

    if unique.is_empty() {
        None
    } else {
        Some(unique.join("; "))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SuspectSummary {
    formatted: String,
    non_whitelisted_count: usize,
    has_correlated_net: bool,
}

fn summarize_suspect_processes(
    recent_cpu: &[RecentCpuActive],
    recent_net: &VecDeque<(u64, String, String)>,
    event_tick_ms: u64,
    whitelist: &BTreeSet<String>,
) -> SuspectSummary {
    let mut matches: Vec<&RecentCpuActive> = recent_cpu
        .iter()
        .filter(|p| {
            p.pid != 0
                && p.last_active_tick_ms.abs_diff(event_tick_ms) <= 400
                && !is_recent_cpu_whitelisted(whitelist, p)
        })
        .collect();

    matches.sort_by(|a, b| {
        b.is_unsigned
            .cmp(&a.is_unsigned)
            .then_with(|| b.is_non_system.cmp(&a.is_non_system))
            .then_with(|| {
                b.cpu_pct_instant
                    .partial_cmp(&a.cpu_pct_instant)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });

    let non_whitelisted_count = matches.len();
    let cpu_part = if matches.is_empty() {
        "brak widocznego procesu user-mode".to_string()
    } else {
        matches
            .into_iter()
            .take(4)
            .map(|p| {
                if p.is_unsigned {
                    format!("{} {} [NIEPODPISANY] ({:.1}%)", p.pid, p.name, p.cpu_pct_instant)
                } else {
                    format!("{} {} ({:.1}%)", p.pid, p.name, p.cpu_pct_instant)
                }
            })
            .collect::<Vec<String>>()
            .join(", ")
    };

    let net_note = correlate_recent_net_activity(recent_net, event_tick_ms, whitelist);
    let has_correlated_net = net_note.is_some();
    let formatted = match net_note {
        Some(net_summary) => format!("{} | Sieć ±2s: {}", cpu_part, net_summary),
        None => cpu_part,
    };

    SuspectSummary {
        formatted,
        non_whitelisted_count,
        has_correlated_net,
    }
}

fn format_suspect_processes(
    recent_cpu: &[RecentCpuActive],
    recent_net: &VecDeque<(u64, String, String)>,
    event_tick_ms: u64,
    whitelist: &BTreeSet<String>,
) -> String {
    summarize_suspect_processes(recent_cpu, recent_net, event_tick_ms, whitelist).formatted
}

fn should_suppress_injected_event(
    origin: &InputOrigin,
    target_process: &str,
    suspect_summary: &SuspectSummary,
    whitelist: &BTreeSet<String>,
) -> bool {
    if !matches!(origin, InputOrigin::SoftwareInjected { .. }) {
        return false;
    }
    suspect_summary.non_whitelisted_count == 0
        && !suspect_summary.has_correlated_net
        && is_process_whitelisted(whitelist, target_process)
}

#[allow(clippy::too_many_arguments)]
fn classify_origin(
    flags: u32,
    dw_extra_info: usize,
    event_tick_ms: u64,
    recent_touch_digitizer: Option<&RawInputSnapshot>,
    recent_pen_digitizer: Option<&RawInputSnapshot>,
    recent_any_raw: Option<&RawInputSnapshot>,
    fallback_touch_name: Option<&str>,
    fallback_pen_name: Option<&str>,
    fallback_mouse_name: Option<&str>,
    recent_cpu_active: &[RecentCpuActive],
    recent_net_activity: &VecDeque<(u64, String, String)>,
    whitelist: &BTreeSet<String>,
) -> InputOrigin {
    // a) Check LLMHF_INJECTED (0x01) or LLMHF_LOWER_IL_INJECTED (0x02)
    if (flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0 {
        let lower_il = (flags & LLMHF_LOWER_IL_INJECTED) != 0;
        let suspect_processes = format_suspect_processes(
            recent_cpu_active,
            recent_net_activity,
            event_tick_ms,
            whitelist,
        );
        return InputOrigin::SoftwareInjected {
            lower_il,
            suspect_processes,
        };
    }

    // b) Check Windows Touch / Pen dwExtraInfo signature (MI_WP_SIGNATURE = 0xFF515700)
    if is_mi_wp_signature(dw_extra_info) {
        if (dw_extra_info & MI_WP_TOUCH_BIT) != 0 {
            let contact_id = (dw_extra_info & MI_WP_CONTACT_MASK) as u8;
            let device_name = recent_touch_digitizer
                .filter(|d| {
                    d.tick_ms.abs_diff(event_tick_ms) <= 250 && !d.device_name.is_empty()
                })
                .map(|d| d.device_name.clone())
                .or_else(|| {
                    fallback_touch_name
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            return InputOrigin::TouchScreen {
                contact_id,
                device_name,
            };
        } else {
            let device_name = recent_pen_digitizer
                .filter(|d| {
                    d.tick_ms.abs_diff(event_tick_ms) <= 250 && !d.device_name.is_empty()
                })
                .map(|d| d.device_name.clone())
                .or_else(|| {
                    recent_touch_digitizer
                        .filter(|d| {
                            d.tick_ms.abs_diff(event_tick_ms) <= 250 && !d.device_name.is_empty()
                        })
                        .map(|d| d.device_name.clone())
                })
                .or_else(|| {
                    fallback_pen_name
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            return InputOrigin::Pen { device_name };
        }
    }

    // c) Check recent WM_INPUT within 150ms
    if let Some(touch) =
        recent_touch_digitizer.filter(|d| d.tick_ms.abs_diff(event_tick_ms) <= 150)
    {
        return InputOrigin::TouchScreen {
            contact_id: 0,
            device_name: touch.device_name.clone(),
        };
    }

    if let Some(raw) = recent_any_raw.filter(|r| r.tick_ms.abs_diff(event_tick_ms) <= 150) {
        if raw.h_device == 0 {
            let suspect_processes = format_suspect_processes(
                recent_cpu_active,
                recent_net_activity,
                event_tick_ms,
                whitelist,
            );
            return InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes,
            };
        }
        if raw.usage_page == HID_USAGE_PAGE_DIGITIZER
            && raw.usage == HID_USAGE_DIGITIZER_TOUCH_SCREEN
        {
            return InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: raw.device_name.clone(),
            };
        }
        if raw.usage_page == HID_USAGE_PAGE_DIGITIZER && raw.usage == HID_USAGE_DIGITIZER_PEN {
            return InputOrigin::Pen {
                device_name: raw.device_name.clone(),
            };
        }
        let device_name = if raw.device_name.is_empty() {
            fallback_mouse_name
                .filter(|s| !s.is_empty())
                .unwrap_or("HID Mysz")
                .to_string()
        } else {
            raw.device_name.clone()
        };
        return InputOrigin::PhysicalMouse { device_name };
    }

    // d) Fallback if no LLMHF_INJECTED and no touch signature
    let device_name = fallback_mouse_name
        .filter(|s| !s.is_empty())
        .unwrap_or("HID Mysz")
        .to_string();
    InputOrigin::PhysicalMouse { device_name }
}

fn classify_screen_zone(y: i32, screen_h: i32) -> (bool, String) {
    let safe_h = screen_h.max(1);
    let pct = ((y as i64 * 100) / (safe_h as i64)) as i32;
    let bottom_thresh = ((safe_h as i64 * 82) / 100) as i32;
    let top_thresh = ((safe_h as i64 * 25) / 100) as i32;

    if screen_h > 0 && y >= bottom_thresh {
        (true, format!("DÓŁ EKRANU ({}% wys.)", pct))
    } else if y < top_thresh {
        (false, format!("Góra ekranu ({}% wys.)", pct))
    } else {
        (false, format!("Środek ekranu ({}% wys.)", pct))
    }
}

fn inspect_target_window_at(
    x: i32,
    y: i32,
    now_ms: u64,
    own_pid: u32,
    pid_cache: &mut HashMap<u32, CachedProcPath>,
) -> (String, String) {
    let hwnd = unsafe { WindowFromPoint(POINT { x, y }) };
    if hwnd == 0 {
        return ("(brak procesu)".to_string(), "(brak okna)".to_string());
    }

    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }

    let class_name = query_window_class(hwnd);
    // Avoid synchronous WM_GETTEXT cross-thread send on our own GUI window.
    let mut title = if pid == own_pid {
        crate::types::APP_NAME.to_string()
    } else {
        query_window_title_safe(hwnd)
    };

    if title.is_empty() && pid != own_pid {
        let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
        if root != 0 && root != hwnd {
            title = query_window_title_safe(root);
        }
    }

    let title_short = truncate_chars(&title, 72);
    let target_window = match (!title_short.is_empty(), !class_name.is_empty()) {
        (true, true) => format!("\"{}\" [{}]", title_short, class_name),
        (true, false) => format!("\"{}\"", title_short),
        (false, true) => format!("[{}]", class_name),
        (false, false) => format!("HWND 0x{:X}", hwnd),
    };

    let target_process = format_process_with_path(pid, now_ms, pid_cache);
    (target_process, target_window)
}

fn inspect_foreground_process(
    now_ms: u64,
    own_pid: u32,
    pid_cache: &mut HashMap<u32, CachedProcPath>,
) -> String {
    let fg_hwnd = unsafe { GetForegroundWindow() };
    if fg_hwnd == 0 {
        return "(brak okna aktywnego)".to_string();
    }
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(fg_hwnd, &mut pid);
    }
    if pid == 0 {
        return "(nieznany PID)".to_string();
    }
    if pid == own_pid {
        return format!("idle-guardian.exe (PID {})", pid);
    }
    let (short_name, _full_path) = resolve_pid_exe(pid, now_ms, pid_cache);
    if short_name.is_empty() {
        format!("PID {}", pid)
    } else {
        format!("{} (PID {})", short_name, pid)
    }
}

fn format_process_with_path(
    pid: u32,
    now_ms: u64,
    pid_cache: &mut HashMap<u32, CachedProcPath>,
) -> String {
    if pid == 0 {
        return "(PID 0)".to_string();
    }
    let (short_name, full_path) = resolve_pid_exe(pid, now_ms, pid_cache);
    if !short_name.is_empty() && !full_path.is_empty() {
        format!("{} (PID {} | {})", short_name, pid, full_path)
    } else if !short_name.is_empty() {
        format!("{} (PID {})", short_name, pid)
    } else {
        format!("PID {} (proces systemowy/chroniony)", pid)
    }
}

fn resolve_pid_exe(
    pid: u32,
    now_ms: u64,
    pid_cache: &mut HashMap<u32, CachedProcPath>,
) -> (String, String) {
    if let Some(entry) = pid_cache.get(&pid) {
        if now_ms.saturating_sub(entry.fetched_ms) <= 5000 {
            return (entry.short_name.clone(), entry.full_path.clone());
        }
    }

    let full_path = query_process_image_path(pid);
    let short_name = full_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_string();

    if pid_cache.len() > 256 {
        pid_cache.clear();
    }
    pid_cache.insert(
        pid,
        CachedProcPath {
            fetched_ms: now_ms,
            short_name: short_name.clone(),
            full_path: full_path.clone(),
        },
    );
    (short_name, full_path)
}

fn query_process_image_path(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    let h_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h_proc.is_null() {
        return String::new();
    }

    let mut buf = [0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h_proc, 0, buf.as_mut_ptr(), &mut size) };
    unsafe {
        let _ = CloseHandle(h_proc);
    }

    if ok == 0 || size == 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())])
}

fn query_window_title_safe(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])
        .trim()
        .to_string()
}

fn query_window_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])
        .trim()
        .to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}…", head)
    } else {
        head
    }
}

fn encode_wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_win32_struct_sizes_x64() {
        assert_eq!(size_of::<POINT>(), 8);
        assert_eq!(size_of::<RAWINPUTDEVICE>(), 16);
        assert_eq!(size_of::<RAWINPUTHEADER>(), 24);
        assert_eq!(size_of::<RID_DEVICE_INFO>(), 32);
        assert_eq!(size_of::<MSLLHOOKSTRUCT>(), 32);
    }

    #[test]
    fn test_classify_mi_wp_signature_touch_vs_pen() {
        let empty_wl = BTreeSet::new();
        let empty_net = VecDeque::new();
        let touch_snap = RawInputSnapshot {
            tick_ms: 9900,
            h_device: 0x1234,
            dw_type: RIM_TYPEHID,
            usage_page: HID_USAGE_PAGE_DIGITIZER,
            usage: HID_USAGE_DIGITIZER_TOUCH_SCREEN,
            device_name: "HID#VID_27C6&PID_0111&Col01".to_string(),
        };

        // Touch contact #3: 0xFF515700 | 0x80 | 0x03 = 0xFF515783
        let origin_touch = classify_origin(
            0,
            0xFF51_5783,
            10_000,
            Some(&touch_snap),
            None,
            None,
            None,
            None,
            Some("HID#Mouse"),
            &[],
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            origin_touch,
            InputOrigin::TouchScreen {
                contact_id: 3,
                device_name: "HID#VID_27C6&PID_0111&Col01".to_string(),
            }
        );

        // Sign-extended 64-bit ULONG_PTR touch contact #0: 0xFFFF_FFFF_FF51_5780
        let sign_ext_touch: usize = 0xFFFF_FFFF_FF51_5780u64 as usize;
        let origin_touch_se = classify_origin(
            0,
            sign_ext_touch,
            10_100,
            Some(&touch_snap),
            None,
            None,
            None,
            None,
            None,
            &[],
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            origin_touch_se,
            InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#VID_27C6&PID_0111&Col01".to_string(),
            }
        );

        // Pen / Stylus (bit 0x80 == 0): 0xFF515701
        let origin_pen = classify_origin(
            0,
            0xFF51_5701,
            10_050,
            None,
            None,
            None,
            None,
            Some("HID#VID_056A&PID_508E"),
            None,
            &[],
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            origin_pen,
            InputOrigin::Pen {
                device_name: "HID#VID_056A&PID_508E".to_string(),
            }
        );
    }

    #[test]
    fn test_classify_llmhf_injected_and_suspects() {
        let empty_wl = BTreeSet::new();
        let empty_net = VecDeque::new();
        let recent_cpu = vec![
            RecentCpuActive {
                pid: 4100,
                name: "helper_svc.exe".to_string(),
                exe_path: r"C:\ProgramData\helper_svc.exe".to_string(),
                last_active_tick_ms: 49_720,
                cpu_pct_instant: 12.4,
                is_unsigned: false,
                is_non_system: true,
            },
            RecentCpuActive {
                pid: 8820,
                name: "tray_clicker.exe".to_string(),
                exe_path: r"C:\Temp\tray_clicker.exe".to_string(),
                last_active_tick_ms: 49_920,
                cpu_pct_instant: 24.8,
                is_unsigned: false,
                is_non_system: true,
            },
            RecentCpuActive {
                pid: 1900,
                name: "stale_app.exe".to_string(),
                exe_path: r"C:\Temp\stale_app.exe".to_string(),
                last_active_tick_ms: 49_450, // >400ms older than event_tick_ms=50_000
                cpu_pct_instant: 80.0,
                is_unsigned: true,
                is_non_system: true,
            },
        ];

        // Even if dwExtraInfo carries fake touch signature, LLMHF_INJECTED takes priority!
        let injected = classify_origin(
            LLMHF_INJECTED,
            0xFF51_5780,
            50_000,
            None,
            None,
            None,
            None,
            None,
            None,
            &recent_cpu,
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            injected,
            InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes: "8820 tray_clicker.exe (24.8%), 4100 helper_svc.exe (12.4%)"
                    .to_string(),
            }
        );

        // Lower IL injected with no user-mode CPU process active in last 400ms
        let lower_il_empty = classify_origin(
            LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED,
            0,
            60_000,
            None,
            None,
            None,
            None,
            None,
            None,
            &recent_cpu,
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            lower_il_empty,
            InputOrigin::SoftwareInjected {
                lower_il: true,
                suspect_processes: "brak widocznego procesu user-mode".to_string(),
            }
        );
    }

    #[test]
    fn test_v060_unsigned_nonsystem_priority_top4_and_net_correlation() {
        let empty_wl = BTreeSet::new();
        let recent_cpu = vec![
            // High-CPU System32 service (signed, system -> lowest priority bucket)
            RecentCpuActive {
                pid: 1120,
                name: "svchost.exe".to_string(),
                exe_path: r"C:\Windows\System32\svchost.exe".to_string(),
                last_active_tick_ms: 100_050,
                cpu_pct_instant: 42.0,
                is_unsigned: false,
                is_non_system: false,
            },
            // Medium-CPU signed non-system browser
            RecentCpuActive {
                pid: 3340,
                name: "browser.exe".to_string(),
                exe_path: r"C:\Program Files\Browser\browser.exe".to_string(),
                last_active_tick_ms: 99_880,
                cpu_pct_instant: 18.5,
                is_unsigned: false,
                is_non_system: true,
            },
            // Lower-CPU signed non-system helper
            RecentCpuActive {
                pid: 4410,
                name: "overlay_app.exe".to_string(),
                exe_path: r"C:\Program Files\Overlay\overlay_app.exe".to_string(),
                last_active_tick_ms: 99_960,
                cpu_pct_instant: 3.2,
                is_unsigned: false,
                is_non_system: true,
            },
            // Tiny-CPU UNSIGNED injector (0.4% CPU -> MUST still rank #1 and carry [NIEPODPISANY]!)
            RecentCpuActive {
                pid: 9012,
                name: "macro_agent.exe".to_string(),
                exe_path: r"C:\Temp\macro_agent.exe".to_string(),
                last_active_tick_ms: 100_120,
                cpu_pct_instant: 0.4,
                is_unsigned: true,
                is_non_system: true,
            },
            // Second system process (5th overall -> dropped past top 4)
            RecentCpuActive {
                pid: 980,
                name: "lsass.exe".to_string(),
                exe_path: r"C:\Windows\System32\lsass.exe".to_string(),
                last_active_tick_ms: 99_990,
                cpu_pct_instant: 5.0,
                is_unsigned: false,
                is_non_system: false,
            },
        ];

        let mut recent_net = VecDeque::new();
        // Outside ±2000ms -> ignored
        recent_net.push_back((
            95_000,
            "old_tool.exe -> 198.51.100.10:443".to_string(),
            "old_tool.exe -> 198.51.100.10:443".to_string(),
        ));
        // Whitelisted network event -> ignored when browser.exe is whitelisted
        recent_net.push_back((
            99_100,
            "browser.exe (PID 3340) -> 203.0.113.20:443".to_string(),
            "browser.exe (PID 3340) -> 203.0.113.20:443".to_string(),
        ));
        // Correlated within ±2000ms -> appended!
        recent_net.push_back((
            101_400,
            "PRZYCHODZĄCE macro_agent.exe <- 192.168.1.55:4444".to_string(),
            "INBOUND macro_agent.exe <- 192.168.1.55:4444".to_string(),
        ));

        let origin = classify_origin(
            LLMHF_INJECTED,
            0,
            100_000,
            None,
            None,
            None,
            None,
            None,
            None,
            &recent_cpu,
            &recent_net,
            &empty_wl,
        );
        assert_eq!(
            origin,
            InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes: "9012 macro_agent.exe [NIEPODPISANY] (0.4%), 3340 browser.exe (18.5%), 4410 overlay_app.exe (3.2%), 1120 svchost.exe (42.0%) | Sieć ±2s: browser.exe (PID 3340) -> 203.0.113.20:443; PRZYCHODZĄCE macro_agent.exe <- 192.168.1.55:4444".to_string(),
            }
        );

        // With browser.exe whitelisted, it is excluded from BOTH CPU suspects and ±2s network correlation!
        let mut wl = BTreeSet::new();
        wl.insert(normalize_process_key("browser.exe"));
        let filtered = format_suspect_processes(&recent_cpu, &recent_net, 100_000, &wl);
        assert_eq!(
            filtered,
            "9012 macro_agent.exe [NIEPODPISANY] (0.4%), 4410 overlay_app.exe (3.2%), 1120 svchost.exe (42.0%), 980 lsass.exe (5.0%) | Sieć ±2s: PRZYCHODZĄCE macro_agent.exe <- 192.168.1.55:4444"
        );
    }

    #[test]
    fn test_whitelist_excludes_suspects_and_filters_injected_warnings() {
        let empty_net = VecDeque::new();
        let recent_cpu = vec![
            RecentCpuActive {
                pid: 4100,
                name: "helper_svc.exe".to_string(),
                exe_path: r"C:\ProgramData\helper_svc.exe".to_string(),
                last_active_tick_ms: 49_750,
                cpu_pct_instant: 12.4,
                is_unsigned: false,
                is_non_system: true,
            },
            RecentCpuActive {
                pid: 8820,
                name: "tray_clicker.exe".to_string(),
                exe_path: r"C:\Temp\tray_clicker.exe".to_string(),
                last_active_tick_ms: 49_920,
                cpu_pct_instant: 24.8,
                is_unsigned: false,
                is_non_system: true,
            },
        ];

        let mut wl = BTreeSet::new();
        wl.insert(normalize_process_key("TRAY_CLICKER.EXE"));

        // Whitelisted tray_clicker.exe is excluded from format_suspect_processes
        let formatted_partial = format_suspect_processes(&recent_cpu, &empty_net, 50_000, &wl);
        assert_eq!(formatted_partial, "4100 helper_svc.exe (12.4%)");

        let partial_origin = classify_origin(
            LLMHF_INJECTED,
            0,
            50_000,
            None,
            None,
            None,
            None,
            None,
            None,
            &recent_cpu,
            &empty_net,
            &wl,
        );
        assert_eq!(
            partial_origin,
            InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes: "4100 helper_svc.exe (12.4%)".to_string(),
            }
        );

        let partial_summary = summarize_suspect_processes(&recent_cpu, &empty_net, 50_000, &wl);
        // Non-whitelisted suspect helper_svc.exe is still active, so never suppress even on whitelisted target
        assert!(!should_suppress_injected_event(
            &partial_origin,
            r"tray_clicker.exe (PID 8820 | C:\Temp\tray_clicker.exe)",
            &partial_summary,
            &wl,
        ));

        // Now whitelist both active CPU processes
        wl.insert(normalize_process_key(r"C:\ProgramData\helper_svc.exe"));
        let all_wl_summary = summarize_suspect_processes(&recent_cpu, &empty_net, 50_000, &wl);
        assert_eq!(all_wl_summary.non_whitelisted_count, 0);
        assert_eq!(
            all_wl_summary.formatted,
            "brak widocznego procesu user-mode"
        );

        let injected_all_wl = InputOrigin::SoftwareInjected {
            lower_il: false,
            suspect_processes: all_wl_summary.formatted.clone(),
        };

        // Suppressed when target_process is also whitelisted and 0 non-whitelisted suspects exist
        assert!(should_suppress_injected_event(
            &injected_all_wl,
            r"tray_clicker.exe (PID 8820 | C:\Temp\tray_clicker.exe)",
            &all_wl_summary,
            &wl,
        ));

        // NOT suppressed when target_process is non-whitelisted (e.g. explorer.exe)
        assert!(!should_suppress_injected_event(
            &injected_all_wl,
            r"explorer.exe (PID 1200 | C:\Windows\explorer.exe)",
            &all_wl_summary,
            &wl,
        ));

        // Hardware TouchScreen / Pen / PhysicalMouse events are NEVER suppressed even on whitelisted target
        let touch_origin = InputOrigin::TouchScreen {
            contact_id: 0,
            device_name: "HID#VID_27C6".to_string(),
        };
        assert!(!should_suppress_injected_event(
            &touch_origin,
            r"tray_clicker.exe (PID 8820 | C:\Temp\tray_clicker.exe)",
            &all_wl_summary,
            &wl,
        ));
    }

    #[test]
    fn test_classify_raw_input_and_physical_mouse_fallback() {
        let empty_wl = BTreeSet::new();
        let empty_net = VecDeque::new();
        let digitizer_raw = RawInputSnapshot {
            tick_ms: 19_920,
            h_device: 0x77,
            dw_type: RIM_TYPEHID,
            usage_page: HID_USAGE_PAGE_DIGITIZER,
            usage: HID_USAGE_DIGITIZER_TOUCH_SCREEN,
            device_name: "HID#VID_04F3&PID_2A44".to_string(),
        };

        // Recent WM_INPUT within 150ms from Touch Screen Digitizer (0x0D / 0x04)
        let origin_raw_touch = classify_origin(
            0,
            0,
            20_000,
            Some(&digitizer_raw),
            None,
            Some(&digitizer_raw),
            None,
            None,
            Some("HID#Mouse"),
            &[],
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            origin_raw_touch,
            InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#VID_04F3&PID_2A44".to_string(),
            }
        );

        // Recent WM_INPUT with hDevice == 0 -> SoftwareInjected
        let synth_raw = RawInputSnapshot {
            tick_ms: 29_950,
            h_device: 0,
            dw_type: RIM_TYPEMOUSE,
            usage_page: 0,
            usage: 0,
            device_name: String::new(),
        };
        let origin_synth = classify_origin(
            0,
            0,
            30_000,
            None,
            None,
            Some(&synth_raw),
            None,
            None,
            None,
            &[],
            &empty_net,
            &empty_wl,
        );
        assert!(matches!(
            origin_synth,
            InputOrigin::SoftwareInjected {
                lower_il: false,
                ..
            }
        ));

        // Physical mouse fallback when no recent WM_INPUT
        let origin_mouse = classify_origin(
            0,
            0,
            40_000,
            Some(&digitizer_raw), // 20s old (>150ms)
            None,
            None,
            None,
            None,
            Some("HID#VID_046D&PID_C52B"),
            &[],
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            origin_mouse,
            InputOrigin::PhysicalMouse {
                device_name: "HID#VID_046D&PID_C52B".to_string(),
            }
        );

        // Default Polish fallback name when no mouse HID seen yet
        let origin_default_mouse = classify_origin(
            0,
            0,
            40_000,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            &empty_net,
            &empty_wl,
        );
        assert_eq!(
            origin_default_mouse,
            InputOrigin::PhysicalMouse {
                device_name: "HID Mysz".to_string(),
            }
        );
    }

    #[test]
    fn test_bottom_screen_zone_detection() {
        // 1080p screen: 82% threshold is (1080 * 82) / 100 = 885
        let (is_bot_taskbar, label_taskbar) = classify_screen_zone(1055, 1080);
        assert!(is_bot_taskbar);
        assert_eq!(label_taskbar, "DÓŁ EKRANU (97% wys.)");

        let (is_bot_edge, label_edge) = classify_screen_zone(885, 1080);
        assert!(is_bot_edge);
        assert!(label_edge.starts_with("DÓŁ EKRANU"));

        let (is_bot_mid, label_mid) = classify_screen_zone(884, 1080);
        assert!(!is_bot_mid);
        assert!(label_mid.starts_with("Środek ekranu"));

        let (is_bot_top, label_top) = classify_screen_zone(120, 1080);
        assert!(!is_bot_top);
        assert!(label_top.starts_with("Góra ekranu"));
    }

    #[test]
    fn test_mouse_move_fast_filter_and_cursor_jump() {
        let mut mf = MoveFilterState::default();

        // Initial move is forwarded
        let first = decide_mouse_move_hook_action(&mut mf, 100, 100, 0, 0, 1000, 0);
        assert_eq!(first, Some(InputEventKind::MouseMove));

        // Small move 10ms later while active -> throttled
        let second = decide_mouse_move_hook_action(&mut mf, 104, 103, 0, 0, 1010, 0);
        assert_eq!(second, None);

        // Large single-step teleport (>180 px Manhattan distance) 15ms later -> CursorJump!
        let jump = decide_mouse_move_hook_action(&mut mf, 104, 950, 0, 0, 1025, 0);
        assert_eq!(jump, Some(InputEventKind::CursorJump));

        // Small move breaking >=2s idle -> immediately forwarded
        let idle_break = decide_mouse_move_hook_action(&mut mf, 105, 951, 0, 0, 3500, 2);
        assert_eq!(idle_break, Some(InputEventKind::MouseMove));

        // Origin change to LLMHF_INJECTED 5ms later -> immediately forwarded
        let origin_chg =
            decide_mouse_move_hook_action(&mut mf, 106, 952, LLMHF_INJECTED, 0, 3505, 0);
        assert_eq!(origin_chg, Some(InputEventKind::MouseMove));
    }

    #[test]
    fn test_clean_hid_device_name() {
        let raw = r"\\?\HID#VID_27C6&PID_0111&MI_00#7&1a2b3c4d&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
        assert_eq!(
            clean_hid_device_name(raw),
            "HID#VID_27C6&PID_0111&MI_00#7&1a2b3c4d&0&0000"
        );
    }

    #[test]
    fn test_should_record_event_rules() {
        assert!(!should_record_event(true, InputEventKind::LeftDown, true, 30));
        assert!(should_record_event(false, InputEventKind::LeftDown, false, 0));
        assert!(should_record_event(false, InputEventKind::CursorJump, false, 0));
        assert!(!should_record_event(false, InputEventKind::MouseMove, false, 2));
        assert!(should_record_event(false, InputEventKind::MouseMove, false, 5));
        assert!(should_record_event(false, InputEventKind::MouseMove, true, 0));
    }

    #[test]
    fn test_spawn_inputmon_lifecycle_and_clean_shutdown() {
        let ctx = SharedContext::new();
        let handle = spawn_inputmon(ctx.clone());
        std::thread::sleep(std::time::Duration::from_millis(120));
        let alive = {
            let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.inputmon_alive
        };
        assert!(alive, "inputmon_alive should be true once hook and sink window start");

        ctx.shutdown.store(true, Ordering::SeqCst);
        assert!(handle.join().is_ok());
    }
}
