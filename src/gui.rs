use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::types::{
    format_bytes_per_sec, get_tick_ms, localize_sentinel, normalize_process_key, sha256_file_hex,
    AuditEntry, AuditKind, DebloatKind, DebloatServiceEntry, GuiOptions, InputEventKind,
    InputOrigin, Lang, MouseInputEvent, NetAlertLevel, NetConnEntry, NetDirection, NetZone,
    ProcessSnap, ServiceRunState, ServiceStartMode, SharedContext, SignatureStatus, SpikeEvent,
    SpikeKind, ViewTab, APP_NAME, APP_VERSION, HISTORY_LEN,
};

// Generated 18x18 premultiplied BGRA toolbar icons (top-down rows, 1296 bytes each)
const TOOLBAR_ICON_PX: i32 = 18;
const TOOLBAR_ICON_BYTES: usize = (TOOLBAR_ICON_PX * TOOLBAR_ICON_PX * 4) as usize;
static ICON_ARM_BGRA: &[u8] = include_bytes!("../assets/icons/icon_arm_18.bgra");
static ICON_PAUSE_BGRA: &[u8] = include_bytes!("../assets/icons/icon_pause_18.bgra");
static ICON_SAVE_BGRA: &[u8] = include_bytes!("../assets/icons/icon_save_18.bgra");
static ICON_WHITELIST_BGRA: &[u8] = include_bytes!("../assets/icons/icon_whitelist_18.bgra");

type BOOL = i32;
type WPARAM = usize;
type LPARAM = isize;
type LRESULT = isize;
type HANDLE = *mut c_void;
type HWND = HANDLE;
type HINSTANCE = HANDLE;
type HMENU = HANDLE;
type HICON = HANDLE;
type HCURSOR = HANDLE;
type HBRUSH = HANDLE;
type HPEN = HANDLE;
type HFONT = HANDLE;
type HDC = HANDLE;
type HBITMAP = HANDLE;
type HGDIOBJ = HANDLE;
type WNDPROC = Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>;
type LPOFNHOOKPROC = Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> usize>;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

// Dark theme palette
const CLR_BG_MAIN: u32 = rgb(13, 17, 23); // #0D1117
const CLR_BG_CARD: u32 = rgb(22, 27, 34); // #161B22
const CLR_BG_INSPECTOR: u32 = rgb(18, 24, 33); // #121821
const CLR_BG_BTN: u32 = rgb(33, 38, 45); // #21262D
const CLR_BG_BTN_PRESSED: u32 = rgb(48, 54, 61); // #30363D
const CLR_BG_BTN_ARM: u32 = rgb(19, 44, 33); // #132C21
const CLR_BG_BTN_PAUSED: u32 = rgb(59, 40, 12); // #3B280C
const CLR_BG_TAB_ACTIVE: u32 = rgb(30, 41, 59); // #1E293B
const CLR_BG_TAB_INACTIVE: u32 = rgb(20, 25, 32); // #141920
const CLR_BORDER: u32 = rgb(48, 54, 61); // #30363D
const CLR_BORDER_LIGHT: u32 = rgb(68, 76, 86); // #444C56

const CLR_TEXT_PRIMARY: u32 = rgb(230, 237, 243); // #E6EDF3
const CLR_TEXT_SECONDARY: u32 = rgb(139, 148, 158); // #8B949E
const CLR_TEXT_DIM: u32 = rgb(88, 96, 105); // #586069

const CLR_ACCENT_GREEN: u32 = rgb(63, 185, 80); // #3FB950
const CLR_ACCENT_AMBER: u32 = rgb(210, 153, 34); // #D29922
const CLR_ACCENT_AMBER_TEXT: u32 = rgb(242, 204, 96); // #F2CC60
const CLR_ACCENT_RED: u32 = rgb(248, 81, 73); // #F85149
const CLR_ACCENT_RED_TEXT: u32 = rgb(255, 123, 114); // #FF7B72
const CLR_ACCENT_PURPLE: u32 = rgb(163, 113, 247); // #A371F7
const CLR_ACCENT_PURPLE_TEXT: u32 = rgb(210, 168, 255); // #D2A8FF
const CLR_ACCENT_BLUE: u32 = rgb(88, 166, 255); // #58A6FF
const CLR_ACCENT_BLUE_HOT: u32 = rgb(56, 139, 253); // #388BFD
const CLR_ACCENT_CYAN_TEXT: u32 = rgb(121, 192, 255); // #79C0FF
const CLR_ACCENT_ORANGE: u32 = rgb(255, 166, 87); // #FFA657

// Sparkline colors
const CLR_SPARK_CPU_LINE: u32 = rgb(88, 166, 255);
const CLR_SPARK_CPU_FILL: u32 = rgb(18, 42, 72);
const CLR_SPARK_DISK_LINE: u32 = rgb(63, 185, 80);
const CLR_SPARK_DISK_FILL: u32 = rgb(18, 46, 31);
const CLR_SPARK_NET_LINE: u32 = rgb(188, 140, 255);
const CLR_SPARK_NET_FILL: u32 = rgb(39, 25, 62);
const CLR_SPARK_GRID: u32 = rgb(33, 39, 48);

// ListView row highlight colors (refined dark theme)
const CLR_ROW_EVEN_BG: u32 = rgb(15, 20, 27); // #0F141B
const CLR_ROW_ODD_BG: u32 = rgb(19, 25, 34); // #131922
const CLR_ROW_SELECTED_BG: u32 = rgb(29, 51, 77); // #1D334D
const CLR_ROW_BORDER: u32 = rgb(28, 35, 46); // #1C232E
const CLR_ROW_NORMAL_FG: u32 = rgb(226, 232, 240);

const CLR_ROW_TOUCH_BG: u32 = rgb(44, 20, 24); // #2C1418
const CLR_ROW_TOUCH_FG: u32 = rgb(255, 196, 190);

const CLR_ROW_BOTTOM_BG: u32 = rgb(40, 29, 16); // #281D10
const CLR_ROW_BOTTOM_FG: u32 = rgb(255, 214, 168);

const CLR_ROW_INJECTED_BG: u32 = rgb(38, 22, 50); // #261632
const CLR_ROW_INJECTED_FG: u32 = rgb(234, 198, 255);

const CLR_ROW_SPIKE_CPU_BG: u32 = rgb(17, 34, 52); // #112234
const CLR_ROW_SPIKE_CPU_FG: u32 = rgb(184, 222, 255);

const CLR_ROW_SPIKE_DISK_BG: u32 = rgb(17, 38, 28); // #11261C
const CLR_ROW_SPIKE_DISK_FG: u32 = rgb(164, 242, 190);

const CLR_ROW_SPIKE_NET_BG: u32 = rgb(40, 30, 16); // #281E10
const CLR_ROW_SPIKE_NET_FG: u32 = rgb(250, 218, 146);

const CLR_ROW_PROC_HOT_BG: u32 = rgb(21, 31, 45); // #151F2D
const CLR_ROW_PROC_HOT_FG: u32 = rgb(235, 242, 250);

const CLR_ROW_WHITELIST_BG: u32 = rgb(16, 22, 28); // #10161C
const CLR_ROW_WHITELIST_FG: u32 = rgb(134, 146, 158);
const CLR_ROW_PINNED_BG: u32 = rgb(48, 38, 18); // #302612
const CLR_BG_BTN_WHITELIST_ACTIVE: u32 = rgb(22, 38, 56); // #162638

// Win32 window styles & messages
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF0000;
const WS_CLIPCHILDREN: u32 = 0x02000000;
const WS_CHILD: u32 = 0x40000000;
const WS_VISIBLE: u32 = 0x10000000;
const WS_TABSTOP: u32 = 0x00010000;

const BS_OWNERDRAW: u32 = 0x0000000B;

const ES_MULTILINE: u32 = 0x0004;
const ES_AUTOVSCROLL: u32 = 0x0040;
const ES_READONLY: u32 = 0x0800;
const EM_SETMARGINS: u32 = 0x00D3;
const EC_LEFTMARGIN: usize = 0x0001;
const EC_RIGHTMARGIN: usize = 0x0002;

const LVS_REPORT: u32 = 0x0001;
const LVS_SINGLESEL: u32 = 0x0004;
const LVS_SHOWSELALWAYS: u32 = 0x0008;
const LVS_OWNERDRAWFIXED: u32 = 0x0400;
const LVS_EX_FULLROWSELECT: usize = 0x00000020;
const LVS_EX_LABELTIP: usize = 0x00004000;
const LVS_EX_DOUBLEBUFFER: usize = 0x00010000;

const ICC_LISTVIEW_CLASSES: u32 = 0x00000001;
const ICC_TAB_CLASSES: u32 = 0x00000008;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const GWLP_WNDPROC: i32 = -4;
const GWLP_USERDATA: i32 = -21;

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_SETREDRAW: u32 = 0x000B;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_DRAWITEM: u32 = 0x002B;
const WM_MEASUREITEM: u32 = 0x002C;
const WM_SETFONT: u32 = 0x0030;
const WM_NOTIFY: u32 = 0x004E;
const WM_CONTEXTMENU: u32 = 0x007B;
const WM_NCCREATE: u32 = 0x0081;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORSTATIC: u32 = 0x0138;

const ODS_SELECTED: u32 = 0x0001;

// ListView messages & structs
const LVM_FIRST: u32 = 0x1000;
const LVM_SETBKCOLOR: u32 = LVM_FIRST + 1;
const LVM_DELETEITEM: u32 = LVM_FIRST + 8;
const LVM_DELETEALLITEMS: u32 = LVM_FIRST + 9;
const LVM_HITTEST: u32 = LVM_FIRST + 18;
const LVM_SCROLL: u32 = LVM_FIRST + 20;
const LVM_DELETECOLUMN: u32 = LVM_FIRST + 28;
const LVM_GETHEADER: u32 = LVM_FIRST + 31;
const LVM_SETTEXTCOLOR: u32 = LVM_FIRST + 36;
const LVM_SETTEXTBKCOLOR: u32 = LVM_FIRST + 38;
const LVM_GETTOPINDEX: u32 = LVM_FIRST + 39;
const LVM_SETITEMSTATE: u32 = LVM_FIRST + 43;
const LVM_GETCOLUMNWIDTH: u32 = LVM_FIRST + 29;
const LVM_SETCOLUMNWIDTH: u32 = LVM_FIRST + 30;
const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
const LVM_INSERTITEMW: u32 = LVM_FIRST + 77;
const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
const LVM_SETITEMTEXTW: u32 = LVM_FIRST + 116;

const LVCF_FMT: u32 = 0x0001;
const LVCF_WIDTH: u32 = 0x0002;
const LVCF_TEXT: u32 = 0x0004;
const LVCF_SUBITEM: u32 = 0x0008;
const LVCFMT_LEFT: i32 = 0x0000;
const LVCFMT_RIGHT: i32 = 0x0001;

const LVIF_TEXT: u32 = 0x0001;
const LVIF_STATE: u32 = 0x0008;
const LVIS_FOCUSED: u32 = 0x0001;
const LVIS_SELECTED: u32 = 0x0002;

// Header messages
const HDM_FIRST: u32 = 0x1200;
const HDM_GETITEMW: u32 = HDM_FIRST + 11;
const HDI_TEXT: u32 = 0x0002;
const HDI_FORMAT: u32 = 0x0004;
const HDF_RIGHT: i32 = 0x0001;
const HDF_CENTER: i32 = 0x0002;

// Notifications & CustomDraw
const NM_CLICK: u32 = (-2i32) as u32;
const NM_DBLCLK: u32 = (-3i32) as u32;
const NM_RCLICK: u32 = (-5i32) as u32;
const NM_CUSTOMDRAW: u32 = (-12i32) as u32;
const LVN_ITEMCHANGED: u32 = (-101i32) as u32;

// Clipboard & Popup Menu constants
const GMEM_MOVEABLE: u32 = 0x0002;
const CF_UNICODETEXT: u32 = 13;

const MF_STRING: u32 = 0x00000000;
const MF_GRAYED: u32 = 0x00000001;
const MF_DISABLED: u32 = 0x00000002;
const MF_SEPARATOR: u32 = 0x00000800;

const TPM_LEFTALIGN: u32 = 0x0000;
const TPM_TOPALIGN: u32 = 0x0000;
const TPM_RIGHTBUTTON: u32 = 0x0002;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_RETURNCMD: u32 = 0x0100;

const CMD_COPY_FULL_ROW: usize = 1000;
const CMD_COPY_FIELD_BASE: usize = 1100;
const CMD_TOGGLE_WHITELIST: usize = 1200;
const CMD_UNPIN_ROW: usize = 1300;
const CMD_DEBLOAT_TOGGLE: usize = 1400;
const CMD_DEBLOAT_REFRESH: usize = 1401;
const CMD_DEBLOAT_DISABLE_ALL_PRIVACY: usize = 1402;
const CMD_OPEN_EXPLORER: usize = 1500;
const CMD_COPY_SHA256: usize = 1501;
const CMD_AUDIT_REFRESH: usize = 1502;
const SW_SHOWNORMAL: i32 = 1;

// Icons, DIB sections & AlphaBlend
const WM_SETICON: u32 = 0x0080;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const IMAGE_ICON: u32 = 1;
const LR_DEFAULTCOLOR: u32 = 0x0000;
const SM_CXICON: i32 = 11;
const SM_CYICON: i32 = 12;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;
const APP_ICON_RESOURCE_ID: usize = 1;
const DIB_RGB_COLORS: u32 = 0;
const BI_RGB: u32 = 0;
const AC_SRC_OVER: u8 = 0x00;
const AC_SRC_ALPHA: u8 = 0x01;

const MB_YESNO: u32 = 0x00000004;
const MB_ICONQUESTION: u32 = 0x00000020;
const MB_ICONWARNING: u32 = 0x00000030;
const IDYES: i32 = 6;
const CMD_WL_CLEAR_ALL: usize = 1999;
const CMD_WL_REMOVE_BASE: usize = 2000;

const CDDS_PREPAINT: u32 = 0x00000001;
const CDDS_POSTPAINT: u32 = 0x00000002;
const CDDS_ITEM: u32 = 0x00010000;
const CDDS_ITEMPREPAINT: u32 = CDDS_ITEM | CDDS_PREPAINT;

const CDRF_DODEFAULT: LRESULT = 0x00000000;
const CDRF_SKIPDEFAULT: LRESULT = 0x00000004;
const CDRF_NOTIFYPOSTPAINT: LRESULT = 0x00000010;
const CDRF_NOTIFYITEMDRAW: LRESULT = 0x00000020;

const CDIS_SELECTED: u32 = 0x0001;

// GDI & DrawText constants
const LOGPIXELSY: i32 = 90;
const TRANSPARENT: i32 = 1;
const PS_SOLID: i32 = 0;
const NULL_PEN: i32 = 8;
const SRCCOPY: u32 = 0x00CC0020;
const DEFAULT_CHARSET: u32 = 1;
const CLEARTYPE_QUALITY: u32 = 5;

const DT_LEFT: u32 = 0x00000000;
const DT_CENTER: u32 = 0x00000001;
const DT_RIGHT: u32 = 0x00000002;
const DT_VCENTER: u32 = 0x00000004;
const DT_WORDBREAK: u32 = 0x00000010;
const DT_SINGLELINE: u32 = 0x00000020;
const DT_NOPREFIX: u32 = 0x00000800;
const DT_CALCRECT: u32 = 0x00000400;
const DT_END_ELLIPSIS: u32 = 0x00008000;

// Common Dialog & MessageBox
const OFN_OVERWRITEPROMPT: u32 = 0x00000002;
const OFN_NOCHANGEDIR: u32 = 0x00000008;
const OFN_PATHMUSTEXIST: u32 = 0x00000800;
const OFN_EXPLORER: u32 = 0x00080000;

const MB_ICONERROR: u32 = 0x00000010;
const MB_ICONINFORMATION: u32 = 0x00000040;

const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const IDC_ARROW_ID: usize = 32512;
const IDI_APPLICATION_ID: usize = 32512;

// Child control IDs & Timers
const IDC_BTN_ARM: usize = 101;
const IDC_BTN_PAUSE: usize = 102;
const IDC_BTN_SAVE: usize = 103;
const IDC_CHK_IDLE: usize = 104;
const IDC_CHK_MOVES: usize = 105;
const IDC_BTN_WHITELIST: usize = 107;
const IDC_BTN_UNPIN: usize = 108;
const IDC_BTN_FILTER: usize = 109;
const IDC_TAB_INPUTS: usize = 111;
const IDC_TAB_SPIKES: usize = 112;
const IDC_TAB_PROCS: usize = 113;
const IDC_TAB_DEBLOAT: usize = 114;
const IDC_TAB_NETWORK: usize = 115;
const IDC_TAB_AUDIT: usize = 116;
const IDC_BTN_LANG_PL: usize = 121;
const IDC_BTN_LANG_EN: usize = 122;
const IDC_LISTVIEW: usize = 201;
const IDC_INSPECTOR: usize = 202;

const TIMER_ID_REFRESH: usize = 1;
const TIMER_ID_AUTOCLOSE: usize = 2;
const MAX_DISPLAY_ROWS: usize = 400;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PAINTSTRUCT {
    hdc: HDC,
    f_erase: BOOL,
    rc_paint: RECT,
    f_restore: BOOL,
    f_inc_update: BOOL,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct WNDCLASSEXW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: WNDPROC,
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
struct CREATESTRUCTW {
    lp_create_params: *mut c_void,
    h_instance: HINSTANCE,
    h_menu: HMENU,
    hwnd_parent: HWND,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: u32,
}

#[repr(C)]
#[derive(Default)]
struct MSG {
    hwnd: HWND,
    message: u32,
    w_param: WPARAM,
    l_param: LPARAM,
    time: u32,
    pt: POINT,
}

#[repr(C)]
struct MINMAXINFO {
    pt_reserved: POINT,
    pt_max_size: POINT,
    pt_max_position: POINT,
    pt_min_track_size: POINT,
    pt_max_track_size: POINT,
}

#[repr(C)]
struct INITCOMMONCONTROLSEX {
    dw_size: u32,
    dw_icc: u32,
}

#[repr(C)]
struct DRAWITEMSTRUCT {
    ctl_type: u32,
    ctl_id: u32,
    item_id: u32,
    item_action: u32,
    item_state: u32,
    hwnd_item: HWND,
    hdc: HDC,
    rc_item: RECT,
    item_data: usize,
}

#[repr(C)]
struct MEASUREITEMSTRUCT {
    ctl_type: u32,
    ctl_id: u32,
    item_id: u32,
    item_width: u32,
    item_height: u32,
    item_data: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NMHDR {
    hwnd_from: HWND,
    id_from: usize,
    code: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NMCUSTOMDRAW {
    hdr: NMHDR,
    dw_draw_stage: u32,
    hdc: HDC,
    rc: RECT,
    dw_item_spec: usize,
    u_item_state: u32,
    l_item_lparam: isize,
}

#[repr(C)]
struct NMLVCUSTOMDRAW {
    nmcd: NMCUSTOMDRAW,
    clr_text: u32,
    clr_text_bk: u32,
    i_sub_item: i32,
    dw_item_type: u32,
    clr_face: u32,
    i_icon_effect: i32,
    i_icon_phase: i32,
    i_part_id: i32,
    i_state_id: i32,
    rc_text: RECT,
    u_align: u32,
}

#[repr(C)]
struct NMLISTVIEW {
    hdr: NMHDR,
    i_item: i32,
    i_sub_item: i32,
    u_new_state: u32,
    u_old_state: u32,
    u_changed: u32,
    pt_action: POINT,
    l_param: isize,
}

#[repr(C)]
struct NMITEMACTIVATE {
    hdr: NMHDR,
    i_item: i32,
    i_sub_item: i32,
    u_new_state: u32,
    u_old_state: u32,
    u_changed: u32,
    pt_action: POINT,
    l_param: isize,
    u_key_flags: u32,
}

#[repr(C)]
struct LVCOLUMNW {
    mask: u32,
    fmt: i32,
    cx: i32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_sub_item: i32,
    i_image: i32,
    i_order: i32,
    cx_min: i32,
    cx_default: i32,
    cx_ideal: i32,
}

#[repr(C)]
struct LVITEMW {
    mask: u32,
    i_item: i32,
    i_sub_item: i32,
    state: u32,
    state_mask: u32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_image: i32,
    l_param: isize,
    i_indent: i32,
    i_group_id: i32,
    c_columns: u32,
    pu_columns: *mut u32,
    pi_col_fmt: *mut i32,
    i_group: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BITMAPINFOHEADER {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BITMAPINFO {
    bmi_header: BITMAPINFOHEADER,
    bmi_colors: [u32; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BLENDFUNCTION {
    blend_op: u8,
    blend_flags: u8,
    source_constant_alpha: u8,
    alpha_format: u8,
}

#[repr(C)]
#[derive(Default)]
struct LVHITTESTINFO {
    pt: POINT,
    flags: u32,
    i_item: i32,
    i_sub_item: i32,
    i_group: i32,
}

#[repr(C)]
struct HDITEMW {
    mask: u32,
    cxy: i32,
    psz_text: *mut u16,
    hbm: HBITMAP,
    cch_text_max: i32,
    fmt: i32,
    l_param: isize,
    i_image: i32,
    i_order: i32,
    type_: u32,
    pv_filter: *mut c_void,
    state: u32,
}

#[repr(C)]
struct OPENFILENAMEW {
    l_struct_size: u32,
    hwnd_owner: HWND,
    h_instance: HINSTANCE,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: LPOFNHOOKPROC,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
    fn GetLastError() -> u32;
    fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> HANDLE;
    fn GlobalLock(h_mem: HANDLE) -> *mut c_void;
    fn GlobalUnlock(h_mem: HANDLE) -> BOOL;
    fn GlobalFree(h_mem: HANDLE) -> HANDLE;
}

#[link(name = "user32")]
extern "system" {
    fn SetProcessDPIAware() -> BOOL;
    fn RegisterClassExW(lpwcx: *const c_void) -> u16;
    fn UnregisterClassW(lp_class_name: *const u16, h_instance: HINSTANCE) -> BOOL;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: HWND,
        h_menu: HMENU,
        h_instance: HINSTANCE,
        lp_param: *mut c_void,
    ) -> HWND;
    fn DestroyWindow(h_wnd: HWND) -> BOOL;
    fn ShowWindow(h_wnd: HWND, n_cmd_show: i32) -> BOOL;
    fn UpdateWindow(h_wnd: HWND) -> BOOL;
    fn GetMessageW(
        lp_msg: *mut c_void,
        h_wnd: HWND,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
    ) -> BOOL;
    fn TranslateMessage(lp_msg: *const c_void) -> BOOL;
    fn DispatchMessageW(lp_msg: *const c_void) -> LRESULT;
    fn PostQuitMessage(n_exit_code: i32);
    fn PostMessageW(h_wnd: HWND, msg: u32, w_param: WPARAM, l_param: LPARAM) -> BOOL;
    fn SendMessageW(h_wnd: HWND, msg: u32, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
    fn DefWindowProcW(h_wnd: HWND, msg: u32, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
    fn CallWindowProcW(
        lp_prev_wnd_func: WNDPROC,
        h_wnd: HWND,
        msg: u32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT;
    fn SetWindowLongPtrW(h_wnd: HWND, n_index: i32, dw_new_long: isize) -> isize;
    fn GetWindowLongPtrW(h_wnd: HWND, n_index: i32) -> isize;
    fn MoveWindow(
        h_wnd: HWND,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        b_repaint: BOOL,
    ) -> BOOL;
    fn GetClientRect(h_wnd: HWND, lp_rect: *mut RECT) -> BOOL;
    fn InvalidateRect(h_wnd: HWND, lp_rect: *const RECT, b_erase: BOOL) -> BOOL;
    fn BeginPaint(h_wnd: HWND, lp_paint: *mut PAINTSTRUCT) -> HDC;
    fn EndPaint(h_wnd: HWND, lp_paint: *const PAINTSTRUCT) -> BOOL;
    fn GetDC(h_wnd: HWND) -> HDC;
    fn ReleaseDC(h_wnd: HWND, h_dc: HDC) -> i32;
    fn FillRect(h_dc: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
    fn FrameRect(h_dc: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
    fn DrawTextW(
        hdc: HDC,
        lpch_text: *const u16,
        cch_text: i32,
        lprc: *mut RECT,
        format: u32,
    ) -> i32;
    fn SetWindowTextW(h_wnd: HWND, lp_string: *const u16) -> BOOL;
    fn GetFocus() -> HWND;
    fn SetTimer(
        h_wnd: HWND,
        n_id_event: usize,
        u_elapse: u32,
        lp_timer_func: *const c_void,
    ) -> usize;
    fn KillTimer(h_wnd: HWND, u_id_event: usize) -> BOOL;
    fn LoadCursorW(h_instance: HINSTANCE, lp_cursor_name: *const u16) -> HCURSOR;
    fn LoadIconW(h_instance: HINSTANCE, lp_icon_name: *const u16) -> HICON;
    fn MessageBoxW(
        h_wnd: HWND,
        lp_text: *const u16,
        lp_caption: *const u16,
        u_type: u32,
    ) -> i32;
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn GetCursorPos(lp_point: *mut c_void) -> BOOL;
    fn ClientToScreen(h_wnd: HWND, lp_point: *mut c_void) -> BOOL;
    fn ScreenToClient(h_wnd: HWND, lp_point: *mut c_void) -> BOOL;
    fn GetWindowRect(h_wnd: HWND, lp_rect: *mut c_void) -> BOOL;
    fn OpenClipboard(h_wnd_new_owner: HWND) -> BOOL;
    fn CloseClipboard() -> BOOL;
    fn EmptyClipboard() -> BOOL;
    fn SetClipboardData(u_format: u32, h_mem: HANDLE) -> HANDLE;
    fn CreatePopupMenu() -> HMENU;
    fn DestroyMenu(h_menu: HMENU) -> BOOL;
    fn AppendMenuW(
        h_menu: HMENU,
        u_flags: u32,
        u_id_new_item: usize,
        lp_new_item: *const u16,
    ) -> BOOL;
    fn TrackPopupMenuEx(
        h_menu: HMENU,
        u_flags: u32,
        x: i32,
        y: i32,
        hwnd: HWND,
        lptpm: *const c_void,
    ) -> i32;
    fn LoadImageW(
        h_inst: HINSTANCE,
        name: *const u16,
        image_type: u32,
        cx: i32,
        cy: i32,
        fu_load: u32,
    ) -> HANDLE;
    fn DestroyIcon(h_icon: HICON) -> BOOL;
}

#[link(name = "msimg32")]
extern "system" {
    fn AlphaBlend(
        hdc_dest: HDC,
        x_origin_dest: i32,
        y_origin_dest: i32,
        w_dest: i32,
        h_dest: i32,
        hdc_src: HDC,
        x_origin_src: i32,
        y_origin_src: i32,
        w_src: i32,
        h_src: i32,
        ftn: BLENDFUNCTION,
    ) -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    fn GetDeviceCaps(hdc: HDC, index: i32) -> i32;
    fn CreateFontW(
        c_height: i32,
        c_width: i32,
        c_escapement: i32,
        c_orientation: i32,
        c_weight: i32,
        b_italic: u32,
        b_underline: u32,
        b_strike_out: u32,
        i_char_set: u32,
        i_out_precision: u32,
        i_clip_precision: u32,
        i_quality: u32,
        i_pitch_and_family: u32,
        psz_face_name: *const u16,
    ) -> HFONT;
    fn CreateSolidBrush(color: u32) -> HBRUSH;
    fn CreatePen(i_style: i32, c_width: i32, color: u32) -> HPEN;
    fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
    fn DeleteObject(ho: HGDIOBJ) -> BOOL;
    fn CreateCompatibleDC(hdc: HDC) -> HDC;
    fn DeleteDC(hdc: HDC) -> BOOL;
    fn CreateCompatibleBitmap(hdc: HDC, cx: i32, cy: i32) -> HBITMAP;
    fn BitBlt(
        hdc: HDC,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdc_src: HDC,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> BOOL;
    fn SetBkMode(hdc: HDC, mode: i32) -> i32;
    fn SetBkColor(hdc: HDC, color: u32) -> u32;
    fn SetTextColor(hdc: HDC, color: u32) -> u32;
    fn Polyline(hdc: HDC, apt: *const POINT, cpt: i32) -> BOOL;
    fn Polygon(hdc: HDC, apt: *const POINT, cpt: i32) -> BOOL;
    fn MoveToEx(hdc: HDC, x: i32, y: i32, lppt: *mut POINT) -> BOOL;
    fn LineTo(hdc: HDC, x: i32, y: i32) -> BOOL;
    fn GetStockObject(i: i32) -> HGDIOBJ;
    fn CreateDIBSection(
        hdc: HDC,
        pbmi: *const c_void,
        usage: u32,
        ppv_bits: *mut *mut c_void,
        h_section: HANDLE,
        offset: u32,
    ) -> HBITMAP;
}

#[link(name = "comctl32")]
extern "system" {
    fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> BOOL;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: HWND,
        dw_attribute: u32,
        pv_attribute: *const c_void,
        cb_attribute: u32,
    ) -> i32;
}

#[link(name = "uxtheme")]
extern "system" {
    fn SetWindowTheme(
        hwnd: HWND,
        psz_sub_app_name: *const u16,
        psz_sub_id_list: *const u16,
    ) -> i32;
}

#[link(name = "comdlg32")]
extern "system" {
    fn GetSaveFileNameW(arg1: *mut OPENFILENAMEW) -> BOOL;
    fn CommDlgExtendedError() -> u32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: HWND,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

fn to_wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

fn format_idle(secs: u64, lang: Lang) -> String {
    if secs >= 3600 {
        let unit = match lang {
            Lang::Pl => 'g',
            Lang::En => 'h',
        };
        format!(
            "{}{} {:02}m {:02}s",
            secs / 3600,
            unit,
            (secs % 3600) / 60,
            secs % 60
        )
    } else {
        format!("{}m {:02}s", secs / 60, secs % 60)
    }
}

#[cfg(test)]
fn format_idle_pl(secs: u64) -> String {
    format_idle(secs, Lang::Pl)
}

fn format_idle_short(secs: u64, lang: Lang) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        let unit = match lang {
            Lang::Pl => 'g',
            Lang::En => 'h',
        };
        format!("{}{} {:02}m", secs / 3600, unit, (secs % 3600) / 60)
    }
}

fn diagnostic_verdict(
    lang: Lang,
    touch_clicks: u64,
    injected_clicks: u64,
    bottom_events: u64,
    spikes_count: usize,
) -> (&'static str, u32) {
    match lang {
        Lang::Pl => {
            if touch_clicks > 0 && injected_clicks > 0 {
                (
                    "UWAGA: Wykryto zarówno kliknięcia z digitizera dotykowego, jak i programowe wstrzyknięcia (SendInput)!",
                    CLR_ACCENT_RED_TEXT,
                )
            } else if touch_clicks > 0 {
                (
                    "Wykryto kliknięcia z digitizera dotykowego (możliwy uszkodzony ekran dotykowy / ghost touch!)",
                    CLR_ACCENT_RED_TEXT,
                )
            } else if injected_clicks > 0 {
                (
                    "Wykryto programowe wstrzyknięcia kliknięć (SendInput — sprawdź kolumnę Podejrzany proces!)",
                    CLR_ACCENT_PURPLE_TEXT,
                )
            } else if bottom_events > 0 {
                (
                    "Aktywność w dolnej strefie ekranu (Mysz HID — brak sygnałów z digitizera dotykowego ani SendInput).",
                    CLR_ACCENT_AMBER_TEXT,
                )
            } else if spikes_count > 0 {
                (
                    "Brak podejrzanych kliknięć; zarejestrowano nagłe skoki zasobów (sprawdź zakładkę Nagłe Skoki).",
                    CLR_ACCENT_CYAN_TEXT,
                )
            } else {
                (
                    "Oczekiwanie na anomalie w bezczynności... Kliknij [Uzbrój / Wyczyść] przed odejściem od PC.",
                    CLR_TEXT_SECONDARY,
                )
            }
        }
        Lang::En => {
            if touch_clicks > 0 && injected_clicks > 0 {
                (
                    "ALERT: Detected both touch digitizer clicks and programmatic SendInput injections!",
                    CLR_ACCENT_RED_TEXT,
                )
            } else if touch_clicks > 0 {
                (
                    "Touch digitizer clicks detected (possible failing touch screen / ghost touch!)",
                    CLR_ACCENT_RED_TEXT,
                )
            } else if injected_clicks > 0 {
                (
                    "Programmatic click injections detected (SendInput — inspect the Details / Suspect column!)",
                    CLR_ACCENT_PURPLE_TEXT,
                )
            } else if bottom_events > 0 {
                (
                    "Bottom-screen activity detected (HID Mouse — no touch digitizer or SendInput signals).",
                    CLR_ACCENT_AMBER_TEXT,
                )
            } else if spikes_count > 0 {
                (
                    "No suspicious clicks; sudden resource spikes recorded (check the Resource Spikes tab).",
                    CLR_ACCENT_CYAN_TEXT,
                )
            } else {
                (
                    "Waiting for idle anomalies... Click [Arm / Clear] before leaving your PC unattended.",
                    CLR_TEXT_SECONDARY,
                )
            }
        }
    }
}

#[cfg(test)]
fn diagnostic_verdict_pl(
    touch_clicks: u64,
    injected_clicks: u64,
    bottom_events: u64,
    spikes_count: usize,
) -> (&'static str, u32) {
    diagnostic_verdict(
        Lang::Pl,
        touch_clicks,
        injected_clicks,
        bottom_events,
        spikes_count,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowHighlight {
    Normal,
    TouchOrBottomIdle,
    BottomZone,
    SoftwareInjected,
    SpikeCpu,
    SpikeDisk,
    SpikeNet,
    ProcessHot,
    ProcessWhitelisted,
    DebloatEnabled,
    DebloatDisabled,
    NetHigh,
    NetWarning,
    NetInfo,
    AuditUnsigned,
    AuditValid,
}

impl RowHighlight {
    fn colors(self, row_idx: usize) -> (u32, u32) {
        match self {
            RowHighlight::Normal => {
                let bg = if row_idx % 2 == 0 {
                    CLR_ROW_EVEN_BG
                } else {
                    CLR_ROW_ODD_BG
                };
                (CLR_ROW_NORMAL_FG, bg)
            }
            RowHighlight::TouchOrBottomIdle => (CLR_ROW_TOUCH_FG, CLR_ROW_TOUCH_BG),
            RowHighlight::BottomZone => (CLR_ROW_BOTTOM_FG, CLR_ROW_BOTTOM_BG),
            RowHighlight::SoftwareInjected => (CLR_ROW_INJECTED_FG, CLR_ROW_INJECTED_BG),
            RowHighlight::SpikeCpu => (CLR_ROW_SPIKE_CPU_FG, CLR_ROW_SPIKE_CPU_BG),
            RowHighlight::SpikeDisk => (CLR_ROW_SPIKE_DISK_FG, CLR_ROW_SPIKE_DISK_BG),
            RowHighlight::SpikeNet => (CLR_ROW_SPIKE_NET_FG, CLR_ROW_SPIKE_NET_BG),
            RowHighlight::ProcessHot => (CLR_ROW_PROC_HOT_FG, CLR_ROW_PROC_HOT_BG),
            RowHighlight::ProcessWhitelisted => (CLR_ROW_WHITELIST_FG, CLR_ROW_WHITELIST_BG),
            RowHighlight::DebloatEnabled => (CLR_ROW_BOTTOM_FG, CLR_ROW_BOTTOM_BG),
            RowHighlight::DebloatDisabled => (CLR_ROW_SPIKE_DISK_FG, CLR_ROW_SPIKE_DISK_BG),
            RowHighlight::NetHigh => (CLR_ROW_TOUCH_FG, CLR_ROW_TOUCH_BG),
            RowHighlight::NetWarning => (CLR_ROW_BOTTOM_FG, CLR_ROW_BOTTOM_BG),
            RowHighlight::NetInfo => (CLR_ROW_SPIKE_NET_FG, CLR_ROW_SPIKE_NET_BG),
            RowHighlight::AuditUnsigned => (CLR_ROW_TOUCH_FG, CLR_ROW_TOUCH_BG),
            RowHighlight::AuditValid => (CLR_ROW_SPIKE_DISK_FG, CLR_ROW_SPIKE_DISK_BG),
        }
    }

    fn semantic_text_color(self) -> u32 {
        match self {
            RowHighlight::Normal => CLR_TEXT_PRIMARY,
            RowHighlight::TouchOrBottomIdle => CLR_ACCENT_RED_TEXT,
            RowHighlight::BottomZone => CLR_ACCENT_AMBER_TEXT,
            RowHighlight::SoftwareInjected => CLR_ACCENT_PURPLE_TEXT,
            RowHighlight::SpikeCpu => CLR_ACCENT_CYAN_TEXT,
            RowHighlight::SpikeDisk => CLR_ACCENT_GREEN,
            RowHighlight::SpikeNet => CLR_ACCENT_AMBER_TEXT,
            RowHighlight::ProcessHot => CLR_ACCENT_CYAN_TEXT,
            RowHighlight::ProcessWhitelisted => CLR_ROW_WHITELIST_FG,
            RowHighlight::DebloatEnabled => CLR_ACCENT_ORANGE,
            RowHighlight::DebloatDisabled => CLR_ACCENT_GREEN,
            RowHighlight::NetHigh => CLR_ACCENT_RED_TEXT,
            RowHighlight::NetWarning => CLR_ACCENT_ORANGE,
            RowHighlight::NetInfo => CLR_ACCENT_AMBER_TEXT,
            RowHighlight::AuditUnsigned => CLR_ACCENT_RED_TEXT,
            RowHighlight::AuditValid => CLR_ACCENT_GREEN,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputsFilter {
    All,
    SendInputOnly,
    TouchOnly,
    BottomEdge,
}

impl InputsFilter {
    fn next(self) -> Self {
        match self {
            Self::All => Self::SendInputOnly,
            Self::SendInputOnly => Self::TouchOnly,
            Self::TouchOnly => Self::BottomEdge,
            Self::BottomEdge => Self::All,
        }
    }

    fn matches(self, ev: &MouseInputEvent) -> bool {
        match self {
            Self::All => true,
            Self::SendInputOnly => matches!(ev.origin, InputOrigin::SoftwareInjected { .. }),
            Self::TouchOnly => {
                matches!(ev.origin, InputOrigin::TouchScreen { .. } | InputOrigin::Pen { .. })
            }
            Self::BottomEdge => ev.is_bottom_zone,
        }
    }

    fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::All, Lang::Pl) => "Filtr: Wszystkie",
            (Self::All, Lang::En) => "Filter: All",
            (Self::SendInputOnly, Lang::Pl) => "Filtr: Tylko SendInput",
            (Self::SendInputOnly, Lang::En) => "Filter: SendInput only",
            (Self::TouchOnly, Lang::Pl) => "Filtr: Tylko Dotyk",
            (Self::TouchOnly, Lang::En) => "Filter: Touch only",
            (Self::BottomEdge, Lang::Pl) => "Filtr: Tylko Dół ekranu",
            (Self::BottomEdge, Lang::En) => "Filter: Bottom edge",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkFilter {
    All,
    AlertsOnly,
    InboundOnly,
    OutboundOnly,
    ListeningOnly,
    ExternalOnly,
}

impl NetworkFilter {
    fn next(self) -> Self {
        match self {
            Self::All => Self::AlertsOnly,
            Self::AlertsOnly => Self::InboundOnly,
            Self::InboundOnly => Self::OutboundOnly,
            Self::OutboundOnly => Self::ListeningOnly,
            Self::ListeningOnly => Self::ExternalOnly,
            Self::ExternalOnly => Self::All,
        }
    }

    fn matches(self, c: &NetConnEntry) -> bool {
        match self {
            Self::All => true,
            Self::AlertsOnly => c.alert >= NetAlertLevel::Info,
            Self::InboundOnly => c.direction == NetDirection::Inbound,
            Self::OutboundOnly => c.direction == NetDirection::Outbound,
            Self::ListeningOnly => c.direction == NetDirection::Listening,
            Self::ExternalOnly => c.zone == NetZone::External,
        }
    }

    fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::All, Lang::Pl) => "Filtr: Wszystkie",
            (Self::All, Lang::En) => "Filter: All",
            (Self::AlertsOnly, Lang::Pl) => "Filtr: Tylko alerty",
            (Self::AlertsOnly, Lang::En) => "Filter: Alerts only",
            (Self::InboundOnly, Lang::Pl) => "Filtr: Przychodzące",
            (Self::InboundOnly, Lang::En) => "Filter: Inbound only",
            (Self::OutboundOnly, Lang::Pl) => "Filtr: Wychodzące",
            (Self::OutboundOnly, Lang::En) => "Filter: Outbound only",
            (Self::ListeningOnly, Lang::Pl) => "Filtr: Nasłuchujące",
            (Self::ListeningOnly, Lang::En) => "Filter: Listening only",
            (Self::ExternalOnly, Lang::Pl) => "Filtr: Tylko zewn. IP",
            (Self::ExternalOnly, Lang::En) => "Filter: External IP only",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuditFilter {
    All,
    UnsignedOnly,
    ThirdPartyServices,
    StartupOnly,
}

impl AuditFilter {
    fn next(self) -> Self {
        match self {
            Self::All => Self::UnsignedOnly,
            Self::UnsignedOnly => Self::ThirdPartyServices,
            Self::ThirdPartyServices => Self::StartupOnly,
            Self::StartupOnly => Self::All,
        }
    }

    fn matches(self, e: &AuditEntry) -> bool {
        match self {
            Self::All => true,
            Self::UnsignedOnly => e.kind == AuditKind::UnsignedProcess,
            Self::ThirdPartyServices => e.kind == AuditKind::ThirdPartyService,
            Self::StartupOnly => e.kind == AuditKind::StartupEntry,
        }
    }

    fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::All, Lang::Pl) => "Filtr: Wszystkie",
            (Self::All, Lang::En) => "Filter: All",
            (Self::UnsignedOnly, Lang::Pl) => "Filtr: Niepodpisane",
            (Self::UnsignedOnly, Lang::En) => "Filter: Unsigned only",
            (Self::ThirdPartyServices, Lang::Pl) => "Filtr: Usługi 3rd-party",
            (Self::ThirdPartyServices, Lang::En) => "Filter: 3rd-party services",
            (Self::StartupOnly, Lang::Pl) => "Filtr: Autostart",
            (Self::StartupOnly, Lang::En) => "Filter: Startup entries",
        }
    }
}

fn net_conn_fingerprint(conns: &[NetConnEntry]) -> u64 {
    let mut h: u64 = 0x517cc1b727220a95;
    for c in conns {
        h ^= c.id;
        h = h.wrapping_mul(0x100000001b3);
        h ^= ((c.alert as u64) << 16)
            | ((c.direction as u64) << 8)
            | (c.zone as u64)
            | ((c.is_unsigned as u64) << 24);
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^ (conns.len() as u64)
}

fn stable_audit_id(entry: &AuditEntry) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ (entry.kind as u64);
    for s in [&entry.name, &entry.detail, &entry.exe_path] {
        for b in s.to_ascii_lowercase().as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
    }
    h
}

fn audit_fingerprint(entries: &[AuditEntry]) -> u64 {
    let mut h: u64 = 0x9e3779b97f4a7c15;
    for e in entries {
        h ^= stable_audit_id(e);
        h = h.wrapping_mul(0x100000001b3);
        h ^= e.signature as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^ (entries.len() as u64)
}

unsafe fn open_file_in_explorer(hwnd: HWND, exe_path: &str) -> bool {
    let trimmed = exe_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }
    let op = to_wide("open");
    let file = to_wide("explorer.exe");
    let params = to_wide(&format!("/select,\"{}\"", trimmed));
    let res = ShellExecuteW(
        hwnd,
        op.as_ptr(),
        file.as_ptr(),
        params.as_ptr(),
        null(),
        SW_SHOWNORMAL,
    );
    res > 32
}

fn debloat_entry_highlight(entry: &DebloatServiceEntry) -> RowHighlight {
    if entry.is_disabled() {
        RowHighlight::DebloatDisabled
    } else if entry.is_enabled_or_running() {
        RowHighlight::DebloatEnabled
    } else {
        RowHighlight::Normal
    }
}

fn stable_service_id(service_name: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in service_name.to_ascii_lowercase().as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn debloat_fingerprint(entries: &[DebloatServiceEntry]) -> u64 {
    let mut h: u64 = 0x84222325cbf29ce4;
    for e in entries {
        h ^= stable_service_id(&e.service_name);
        h = h.wrapping_mul(0x100000001b3);
        let reg_bits: u64 = match e.registry_disabled {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        h ^= (e.start_mode as u64) << 8
            | (e.run_state as u64)
            | ((e.kind as u64) << 16)
            | (reg_bits << 20);
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^ (entries.len() as u64)
}

fn debloat_toggle_menu_label(
    lang: Lang,
    kind: DebloatKind,
    currently_enabled: bool,
) -> &'static str {
    match (kind, currently_enabled, lang) {
        (DebloatKind::Service, true, Lang::Pl) => "Wyłącz usługę (Disabled + Stop)",
        (DebloatKind::Service, true, Lang::En) => "Disable service (Disabled + Stop)",
        (DebloatKind::Service, false, Lang::Pl) => "Włącz usługę (Auto + Start)",
        (DebloatKind::Service, false, Lang::En) => "Enable service (Auto + Start)",
        (DebloatKind::Registry, true, Lang::Pl) => "Wyłącz pozycję w rejestrze (zablokuj)",
        (DebloatKind::Registry, true, Lang::En) => "Disable registry policy (block)",
        (DebloatKind::Registry, false, Lang::Pl) => "Przywróć pozycję w rejestrze (domyślne)",
        (DebloatKind::Registry, false, Lang::En) => "Restore registry policy (default)",
    }
}

fn debloat_disable_all_privacy_label(lang: Lang) -> &'static str {
    match lang {
        Lang::Pl => "Wyłącz całą telemetrię i zgody marketingowe Microsoft",
        Lang::En => "Disable all Microsoft telemetry & marketing consents",
    }
}

fn debloat_confirm_prompt(
    lang: Lang,
    kind: DebloatKind,
    display_name: &str,
    service_name: &str,
    disable: bool,
    requires_admin: bool,
    impact: &str,
) -> String {
    let admin_note = match (requires_admin, lang) {
        (true, Lang::Pl) => "\r\nUwaga: ta zmiana wymaga uruchomienia Idle Guardian jako Administrator.",
        (true, Lang::En) => "\r\nNote: this change requires running Idle Guardian as Administrator.",
        (false, Lang::Pl) => "\r\nUwaga: wpis rejestru bieżącego użytkownika (HKCU) — działa od razu bez uprawnień Administratora.",
        (false, Lang::En) => "\r\nNote: current-user registry policy (HKCU) — applies immediately without Administrator privileges.",
    };
    match (kind, disable, lang) {
        (DebloatKind::Service, true, Lang::Pl) => format!(
            "Czy na pewno wyłączyć usługę „{}” ({})?\r\n\r\nUsługa zostanie zatrzymana i ustawiona na typ uruchomienia: Wyłączony (Disabled) — także po ponownym uruchomieniu komputera.\r\n\r\nCzego nie będzie po wyłączeniu:\r\n{}{}\r\n\r\nZmianę można w każdej chwili cofnąć opcją „Włącz usługę (Auto + Start)”.",
            display_name, service_name, impact, admin_note
        ),
        (DebloatKind::Service, true, Lang::En) => format!(
            "Disable the \"{}\" ({}) service?\r\n\r\nThe service will be stopped and its startup type set to Disabled — it stays disabled after reboot.\r\n\r\nWhat stops working when disabled:\r\n{}{}\r\n\r\nYou can revert anytime with \"Enable service (Auto + Start)\".",
            display_name, service_name, impact, admin_note
        ),
        (DebloatKind::Service, false, Lang::Pl) => format!(
            "Czy włączyć ponownie usługę „{}” ({})?\r\n\r\nTyp uruchomienia zostanie ustawiony na Automatyczny (Auto), a usługa zostanie uruchomiona.{}",
            display_name, service_name, admin_note
        ),
        (DebloatKind::Service, false, Lang::En) => format!(
            "Re-enable the \"{}\" ({}) service?\r\n\r\nIts startup type will be set to Automatic (Auto) and the service will be started.{}",
            display_name, service_name, admin_note
        ),
        (DebloatKind::Registry, true, Lang::Pl) => format!(
            "Czy na pewno wyłączyć pozycję rejestru „{}” ({})?\r\n\r\nW rejestrze Windows zostaną zapisane odpowiednie klucze blokujące tę funkcję / telemetrię / marketing.\r\n\r\nCzego nie będzie po wyłączeniu:\r\n{}{}\r\n\r\nZmianę można w każdej chwili cofnąć opcją „Przywróć pozycję w rejestrze (domyślne)”.",
            display_name, service_name, impact, admin_note
        ),
        (DebloatKind::Registry, true, Lang::En) => format!(
            "Disable the \"{}\" ({}) registry policy?\r\n\r\nThe corresponding Windows Registry keys will be set to block this telemetry / marketing feature.\r\n\r\nWhat stops working when disabled:\r\n{}{}\r\n\r\nYou can revert anytime with \"Restore registry policy (default)\".",
            display_name, service_name, impact, admin_note
        ),
        (DebloatKind::Registry, false, Lang::Pl) => format!(
            "Czy przywrócić domyślne ustawienia rejestru dla „{}” ({})?\r\n\r\nWartości blokujące w rejestrze Windows zostaną przywrócone do ustawień domyślnych.{}",
            display_name, service_name, admin_note
        ),
        (DebloatKind::Registry, false, Lang::En) => format!(
            "Restore default registry settings for \"{}\" ({})?\r\n\r\nThe blocking registry values will be reverted to Windows defaults.{}",
            display_name, service_name, admin_note
        ),
    }
}

fn escape_menu_ampersands(s: &str) -> String {
    s.replace('&', "&&")
}

fn truncate_menu_preview(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| if c == '\r' || c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    let trimmed = single_line.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return trimmed.to_string();
    }

    // Smart middle-truncation for paths so both drive/prefix and .exe filename stay visible
    if trimmed.contains('\\') || trimmed.contains('/') {
        if let Some(last_sep) = trimmed.rfind(|c| c == '\\' || c == '/') {
            let tail: Vec<char> = trimmed[last_sep..].chars().collect();
            if tail.len() + 6 < max_chars {
                let head_keep = max_chars - tail.len() - 3;
                let head: String = chars[..head_keep].iter().collect();
                let tail_str: String = tail.into_iter().collect();
                return format!("{}...{}", head, tail_str);
            }
        }
    }

    let keep = max_chars.saturating_sub(3);
    let head: String = chars[..keep].iter().collect();
    format!("{}...", head)
}

fn format_copy_field_menu_label(lang: Lang, field_name: &str, value: &str) -> String {
    let preview = escape_menu_ampersands(&truncate_menu_preview(value, 42));
    let field_esc = escape_menu_ampersands(field_name);
    match lang {
        Lang::Pl => format!("Kopiuj: {} ({})", field_esc, preview),
        Lang::En => format!("Copy: {} ({})", field_esc, preview),
    }
}

fn format_full_row_clipboard(cells: &[String]) -> String {
    cells.join(" | ")
}

unsafe fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let wide = to_wide(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    if OpenClipboard(hwnd) == 0 {
        return false;
    }
    let _ = EmptyClipboard();
    let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
    if hmem.is_null() {
        let _ = CloseClipboard();
        return false;
    }
    let ptr = GlobalLock(hmem) as *mut u16;
    if ptr.is_null() {
        let _ = GlobalFree(hmem);
        let _ = CloseClipboard();
        return false;
    }
    std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
    let _ = GlobalUnlock(hmem);
    let handle = SetClipboardData(CF_UNICODETEXT, hmem);
    if handle.is_null() {
        let _ = GlobalFree(hmem);
        let _ = CloseClipboard();
        return false;
    }
    let _ = CloseClipboard();
    true
}

fn extract_suspect_first_process_key(suspect_processes: &str) -> String {
    for part in suspect_processes.split(',') {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        // Format from inputmon: "4321 updater.exe (8.5%)" or "updater.exe (8.5%)"
        let candidate = if let Some((first_tok, rest)) = s.split_once(' ') {
            if !first_tok.is_empty() && first_tok.chars().all(|c| c.is_ascii_digit()) {
                rest.trim()
            } else {
                s
            }
        } else {
            s
        };
        let key = normalize_process_key(candidate);
        if !key.is_empty() {
            return key;
        }
    }
    String::new()
}

fn extract_input_whitelist_key(ev: &MouseInputEvent) -> String {
    if let InputOrigin::SoftwareInjected {
        suspect_processes, ..
    } = &ev.origin
    {
        let suspect_key = extract_suspect_first_process_key(suspect_processes);
        if !suspect_key.is_empty() {
            return suspect_key;
        }
    }
    let target_key = normalize_process_key(&ev.target_process);
    if !target_key.is_empty() {
        return target_key;
    }
    normalize_process_key(&ev.foreground_process)
}

fn extract_spike_whitelist_key(sp: &SpikeEvent) -> String {
    let k1 = normalize_process_key(&sp.process_name);
    if !k1.is_empty() {
        return k1;
    }
    normalize_process_key(&sp.exe_path)
}

fn extract_process_whitelist_key(p: &ProcessSnap) -> String {
    let k1 = normalize_process_key(&p.name);
    if !k1.is_empty() {
        return k1;
    }
    normalize_process_key(&p.exe_path)
}

fn whitelist_fingerprint(wl: &BTreeSet<String>) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for entry in wl {
        for b in entry.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^ (wl.len() as u64)
}

struct ColumnSpec {
    title: &'static str,
    min_px: i32,
    weight: i32,
    fmt: i32,
}

fn tab_columns(tab: ViewTab, lang: Lang) -> &'static [ColumnSpec] {
    match (tab, lang) {
        (ViewTab::Inputs, Lang::Pl) => &[
            ColumnSpec { title: "Czas", min_px: 74, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Idle przed", min_px: 64, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Zdarzenie", min_px: 88, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Źródło", min_px: 120, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Pozycja / Strefa", min_px: 135, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Cel pod kursorem", min_px: 125, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Szczegóły / Podejrzany", min_px: 140, weight: 7, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Inputs, Lang::En) => &[
            ColumnSpec { title: "Time", min_px: 74, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Idle before", min_px: 64, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Event", min_px: 88, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Origin", min_px: 120, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Position / Zone", min_px: 135, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Target under cursor", min_px: 125, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Details / Suspect", min_px: 140, weight: 7, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Spikes, Lang::Pl) => &[
            ColumnSpec { title: "Czas", min_px: 74, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Idle", min_px: 56, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Typ", min_px: 64, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Proces (PID)", min_px: 135, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Skok / Wartość", min_px: 140, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Szczegóły / IP", min_px: 150, weight: 6, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Ścieżka pliku .exe", min_px: 140, weight: 6, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Spikes, Lang::En) => &[
            ColumnSpec { title: "Time", min_px: 74, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Idle", min_px: 56, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Type", min_px: 64, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Process (PID)", min_px: 135, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Spike / Value", min_px: 140, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Details / IP", min_px: 150, weight: 6, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Executable path", min_px: 140, weight: 6, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Processes, Lang::Pl) => &[
            ColumnSpec { title: "PID", min_px: 54, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Proces", min_px: 120, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "CPU %", min_px: 62, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Dysk Odczyt", min_px: 82, weight: 2, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Dysk Zapis", min_px: 82, weight: 2, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Poł.", min_px: 60, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Zdalne IP:Port", min_px: 130, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Ścieżka .exe", min_px: 140, weight: 6, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Processes, Lang::En) => &[
            ColumnSpec { title: "PID", min_px: 54, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Process", min_px: 120, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "CPU %", min_px: 62, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Disk Read", min_px: 82, weight: 2, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Disk Write", min_px: 82, weight: 2, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Conns", min_px: 60, weight: 1, fmt: LVCFMT_RIGHT },
            ColumnSpec { title: "Remote IP:Port", min_px: 130, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Executable path", min_px: 140, weight: 6, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Network, Lang::Pl) => &[
            ColumnSpec { title: "Kierunek / Alert", min_px: 138, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Proces (PID)", min_px: 158, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Proto", min_px: 56, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Lokalny adres", min_px: 152, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Zdalny adres", min_px: 174, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Strefa / Szczegóły", min_px: 240, weight: 6, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Network, Lang::En) => &[
            ColumnSpec { title: "Direction / Alert", min_px: 138, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Process (PID)", min_px: 158, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Proto", min_px: 56, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Local Address", min_px: 152, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Remote Address", min_px: 174, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Zone / Alert Detail", min_px: 240, weight: 6, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Audit, Lang::Pl) => &[
            ColumnSpec { title: "Kategoria", min_px: 112, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Nazwa", min_px: 176, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Podpis", min_px: 110, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Lokalizacja / PID", min_px: 190, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Ścieżka / Polecenie", min_px: 330, weight: 7, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Audit, Lang::En) => &[
            ColumnSpec { title: "Category", min_px: 112, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Name", min_px: 176, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Signature", min_px: 110, weight: 2, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Location / PID", min_px: 190, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Path / Command", min_px: 330, weight: 7, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Debloat, Lang::Pl) => &[
            ColumnSpec { title: "Typ", min_px: 72, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Pozycja", min_px: 230, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Status", min_px: 218, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Do czego służy", min_px: 195, weight: 5, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Czego nie będzie po wyłączeniu", min_px: 205, weight: 5, fmt: LVCFMT_LEFT },
        ],
        (ViewTab::Debloat, Lang::En) => &[
            ColumnSpec { title: "Type", min_px: 72, weight: 1, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Item", min_px: 230, weight: 4, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Status", min_px: 218, weight: 3, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "Purpose", min_px: 195, weight: 5, fmt: LVCFMT_LEFT },
            ColumnSpec { title: "If disabled", min_px: 205, weight: 5, fmt: LVCFMT_LEFT },
        ],
    }
}

fn fit_column_widths(avail_w: i32, mins: &[i32], weights: &[i32]) -> Vec<i32> {
    let n = mins.len();
    if n == 0 || weights.len() != n {
        return Vec::new();
    }
    let min_sum: i64 = mins.iter().map(|&m| m.max(1) as i64).sum();
    let target = (avail_w.max(0) as i64).max(min_sum);
    let extra = target - min_sum;
    let total_weight: i64 = weights.iter().map(|&w| w.max(1) as i64).sum();

    let mut widths: Vec<i32> = Vec::with_capacity(n);
    let mut used_extra: i64 = 0;
    for i in 0..n {
        let w = weights[i].max(1) as i64;
        let add = (extra * w) / total_weight;
        used_extra += add;
        widths.push((mins[i].max(1) as i64 + add) as i32);
    }

    let mut rem = (extra - used_extra) as usize;
    if rem > 0 {
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| weights[b].cmp(&weights[a]).then_with(|| b.cmp(&a)));
        let mut k = 0;
        while rem > 0 {
            let idx = order[k % n];
            widths[idx] += 1;
            rem -= 1;
            k += 1;
        }
    }
    widths
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ViewSignature {
    Empty,
    Inputs {
        total_len: usize,
        newest_id: u64,
        oldest_id: u64,
        only_idle: bool,
        log_moves: bool,
        inputs_filter: InputsFilter,
        wl_fp: u64,
    },
    Spikes {
        total_len: usize,
        newest_id: u64,
        oldest_id: u64,
        only_idle: bool,
        wl_fp: u64,
    },
    Processes {
        sec_bucket: u64,
        wl_fp: u64,
    },
    Network {
        fp: u64,
        filter: NetworkFilter,
        wl_fp: u64,
    },
    Audit {
        fp: u64,
        filter: AuditFilter,
    },
    Debloat {
        fp: u64,
    },
}

#[derive(Clone, Default)]
struct HeaderSnapshot {
    paused: bool,
    is_pinned: bool,
    idle_secs: u64,
    sysmon_alive: bool,
    inputmon_alive: bool,
    touch_clicks_count: u64,
    injected_clicks_count: u64,
    hardware_mouse_clicks_count: u64,
    bottom_screen_events_count: u64,
    only_idle_filter: bool,
    idle_threshold_secs: u64,
    log_mouse_moves: bool,
    total_cpu_pct: f32,
    total_disk_read_bps: u64,
    total_disk_write_bps: u64,
    total_net_rx_bps: u64,
    total_net_tx_bps: u64,
    cpu_history: Vec<f32>,
    disk_history: Vec<u64>,
    net_history: Vec<u64>,
    inputs_count: usize,
    spikes_count: usize,
    procs_count: usize,
    net_count: usize,
    net_alerts_count: usize,
    audit_count: usize,
    whitelist_count: usize,
    debloat_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DebloatRowInfo {
    kind: DebloatKind,
    service_name: String,
    display_name: String,
    requires_admin: bool,
    currently_enabled: bool,
    actionable: bool,
    impact: String,
}

#[derive(Clone, Debug)]
struct PreparedRow {
    entity_id: u64,
    highlight: RowHighlight,
    cells: Vec<String>,
    detail_text: String,
    copy_fields: Vec<(String, String)>,
    whitelist_key: String,
    raw_proc_name: String,
    raw_exe_path: String,
    debloat: Option<DebloatRowInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PinnedRowState {
    tab: ViewTab,
    entity_id: u64,
    visual_row_index: usize,
    top_index: i32,
    frozen_row_ids: Vec<u64>,
}

struct TableMeta {
    rows: Vec<PreparedRow>,
    row_highlights: Vec<RowHighlight>,
    row_ids: Vec<u64>,
    row_details: Vec<String>,
    cached_cells: Vec<Vec<String>>,
    last_sig: ViewSignature,
    selected_id: Option<u64>,
    pinned: Option<PinnedRowState>,
}

impl Default for TableMeta {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            row_highlights: Vec::new(),
            row_ids: Vec::new(),
            row_details: Vec::new(),
            cached_cells: Vec::new(),
            last_sig: ViewSignature::Empty,
            selected_id: None,
            pinned: None,
        }
    }
}

impl TableMeta {
    fn inspector_text_for_index(&self, idx: usize, lang: Lang) -> Option<String> {
        let base = self.row_details.get(idx)?;
        if let Some(pin) = &self.pinned {
            if pin.visual_row_index == idx || Some(pin.entity_id) == self.row_ids.get(idx).copied()
            {
                let prefix = match lang {
                    Lang::Pl => {
                        "📌 WIERSZ PRZYPIĘTY POD KURSOREM (kliknij puste pole lub [Odepnij wiersz], aby wznowić) | "
                    }
                    Lang::En => {
                        "📌 ROW PINNED UNDER CURSOR (click empty area or [Unpin row] to resume) | "
                    }
                };
                return Some(format!("{}{}", prefix, base));
            }
        }
        Some(base.clone())
    }
}

struct GdiResources {
    font_ui: HFONT,
    font_bold: HFONT,
    font_banner: HFONT,
    br_bg_main: HBRUSH,
    br_bg_card: HBRUSH,
    br_bg_inspector: HBRUSH,
    br_bg_btn: HBRUSH,
    br_bg_btn_pressed: HBRUSH,
    br_bg_btn_arm: HBRUSH,
    br_bg_btn_paused: HBRUSH,
    br_bg_btn_whitelist_active: HBRUSH,
    br_bg_tab_active: HBRUSH,
    br_bg_tab_inactive: HBRUSH,
    br_border: HBRUSH,
    br_border_light: HBRUSH,
    br_accent_green: HBRUSH,
    br_accent_amber: HBRUSH,
    br_accent_red: HBRUSH,
    br_accent_purple: HBRUSH,
    br_accent_blue: HBRUSH,
    br_accent_blue_hot: HBRUSH,
    br_row_even: HBRUSH,
    br_row_odd: HBRUSH,
    br_row_selected: HBRUSH,
    br_row_pinned: HBRUSH,
    br_row_touch: HBRUSH,
    br_row_bottom: HBRUSH,
    br_row_injected: HBRUSH,
    br_row_spike_cpu: HBRUSH,
    br_row_spike_disk: HBRUSH,
    br_row_spike_net: HBRUSH,
    br_row_proc_hot: HBRUSH,
    br_row_whitelist: HBRUSH,
    br_spark_cpu_fill: HBRUSH,
    br_spark_disk_fill: HBRUSH,
    br_spark_net_fill: HBRUSH,
    pen_spark_cpu: HPEN,
    pen_spark_disk: HPEN,
    pen_spark_net: HPEN,
    pen_spark_grid: HPEN,
    pen_border: HPEN,
    pen_row_border: HPEN,
    pen_row_selected_edge: HPEN,
    pen_row_pinned_edge: HPEN,
    pen_check_white: HPEN,
}

impl GdiResources {
    unsafe fn create(dpi: i32) -> Self {
        let face = to_wide("Segoe UI");
        let h_9pt = -((9 * dpi + 36) / 72);
        let h_10pt = -((10 * dpi + 36) / 72);

        let font_ui = CreateFontW(
            h_9pt,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            face.as_ptr(),
        );
        let font_bold = CreateFontW(
            h_9pt,
            0,
            0,
            0,
            600,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            face.as_ptr(),
        );
        let font_banner = CreateFontW(
            h_10pt,
            0,
            0,
            0,
            700,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            face.as_ptr(),
        );

        let line_w = ((2 * dpi + 48) / 96).max(1);
        let check_w = ((2 * dpi + 48) / 96).max(2);

        Self {
            font_ui,
            font_bold,
            font_banner,
            br_bg_main: CreateSolidBrush(CLR_BG_MAIN),
            br_bg_card: CreateSolidBrush(CLR_BG_CARD),
            br_bg_inspector: CreateSolidBrush(CLR_BG_INSPECTOR),
            br_bg_btn: CreateSolidBrush(CLR_BG_BTN),
            br_bg_btn_pressed: CreateSolidBrush(CLR_BG_BTN_PRESSED),
            br_bg_btn_arm: CreateSolidBrush(CLR_BG_BTN_ARM),
            br_bg_btn_paused: CreateSolidBrush(CLR_BG_BTN_PAUSED),
            br_bg_btn_whitelist_active: CreateSolidBrush(CLR_BG_BTN_WHITELIST_ACTIVE),
            br_bg_tab_active: CreateSolidBrush(CLR_BG_TAB_ACTIVE),
            br_bg_tab_inactive: CreateSolidBrush(CLR_BG_TAB_INACTIVE),
            br_border: CreateSolidBrush(CLR_BORDER),
            br_border_light: CreateSolidBrush(CLR_BORDER_LIGHT),
            br_accent_green: CreateSolidBrush(CLR_ACCENT_GREEN),
            br_accent_amber: CreateSolidBrush(CLR_ACCENT_AMBER),
            br_accent_red: CreateSolidBrush(CLR_ACCENT_RED),
            br_accent_purple: CreateSolidBrush(CLR_ACCENT_PURPLE),
            br_accent_blue: CreateSolidBrush(CLR_ACCENT_BLUE),
            br_accent_blue_hot: CreateSolidBrush(CLR_ACCENT_BLUE_HOT),
            br_row_even: CreateSolidBrush(CLR_ROW_EVEN_BG),
            br_row_odd: CreateSolidBrush(CLR_ROW_ODD_BG),
            br_row_selected: CreateSolidBrush(CLR_ROW_SELECTED_BG),
            br_row_pinned: CreateSolidBrush(CLR_ROW_PINNED_BG),
            br_row_touch: CreateSolidBrush(CLR_ROW_TOUCH_BG),
            br_row_bottom: CreateSolidBrush(CLR_ROW_BOTTOM_BG),
            br_row_injected: CreateSolidBrush(CLR_ROW_INJECTED_BG),
            br_row_spike_cpu: CreateSolidBrush(CLR_ROW_SPIKE_CPU_BG),
            br_row_spike_disk: CreateSolidBrush(CLR_ROW_SPIKE_DISK_BG),
            br_row_spike_net: CreateSolidBrush(CLR_ROW_SPIKE_NET_BG),
            br_row_proc_hot: CreateSolidBrush(CLR_ROW_PROC_HOT_BG),
            br_row_whitelist: CreateSolidBrush(CLR_ROW_WHITELIST_BG),
            br_spark_cpu_fill: CreateSolidBrush(CLR_SPARK_CPU_FILL),
            br_spark_disk_fill: CreateSolidBrush(CLR_SPARK_DISK_FILL),
            br_spark_net_fill: CreateSolidBrush(CLR_SPARK_NET_FILL),
            pen_spark_cpu: CreatePen(PS_SOLID, line_w, CLR_SPARK_CPU_LINE),
            pen_spark_disk: CreatePen(PS_SOLID, line_w, CLR_SPARK_DISK_LINE),
            pen_spark_net: CreatePen(PS_SOLID, line_w, CLR_SPARK_NET_LINE),
            pen_spark_grid: CreatePen(PS_SOLID, 1, CLR_SPARK_GRID),
            pen_border: CreatePen(PS_SOLID, 1, CLR_BORDER),
            pen_row_border: CreatePen(PS_SOLID, 1, CLR_ROW_BORDER),
            pen_row_selected_edge: CreatePen(PS_SOLID, 1, CLR_ACCENT_BLUE),
            pen_row_pinned_edge: CreatePen(PS_SOLID, 1, CLR_ACCENT_AMBER),
            pen_check_white: CreatePen(PS_SOLID, check_w, CLR_TEXT_PRIMARY),
        }
    }
}

impl Drop for GdiResources {
    fn drop(&mut self) {
        unsafe {
            let objs: [HGDIOBJ; 45] = [
                self.font_ui,
                self.font_bold,
                self.font_banner,
                self.br_bg_main,
                self.br_bg_card,
                self.br_bg_inspector,
                self.br_bg_btn,
                self.br_bg_btn_pressed,
                self.br_bg_btn_arm,
                self.br_bg_btn_paused,
                self.br_bg_btn_whitelist_active,
                self.br_bg_tab_active,
                self.br_bg_tab_inactive,
                self.br_border,
                self.br_border_light,
                self.br_accent_green,
                self.br_accent_amber,
                self.br_accent_red,
                self.br_accent_purple,
                self.br_accent_blue,
                self.br_accent_blue_hot,
                self.br_row_even,
                self.br_row_odd,
                self.br_row_selected,
                self.br_row_pinned,
                self.br_row_touch,
                self.br_row_bottom,
                self.br_row_injected,
                self.br_row_spike_cpu,
                self.br_row_spike_disk,
                self.br_row_spike_net,
                self.br_row_proc_hot,
                self.br_row_whitelist,
                self.br_spark_cpu_fill,
                self.br_spark_disk_fill,
                self.br_spark_net_fill,
                self.pen_spark_cpu,
                self.pen_spark_disk,
                self.pen_spark_net,
                self.pen_spark_grid,
                self.pen_border,
                self.pen_row_border,
                self.pen_row_selected_edge,
                self.pen_row_pinned_edge,
                self.pen_check_white,
            ];
            for obj in objs {
                if !obj.is_null() {
                    let _ = DeleteObject(obj);
                }
            }
        }
    }
}

struct ToolbarIcons {
    arm: HBITMAP,
    pause: HBITMAP,
    save: HBITMAP,
    whitelist: HBITMAP,
}

impl ToolbarIcons {
    unsafe fn create_one(bgra: &[u8]) -> HBITMAP {
        if bgra.len() != TOOLBAR_ICON_BYTES {
            return null_mut();
        }
        let bmi = BITMAPINFO {
            bmi_header: BITMAPINFOHEADER {
                bi_size: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                bi_width: TOOLBAR_ICON_PX,
                bi_height: -TOOLBAR_ICON_PX,
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: TOOLBAR_ICON_BYTES as u32,
                ..BITMAPINFOHEADER::default()
            },
            bmi_colors: [0],
        };
        let mut bits: *mut c_void = null_mut();
        let hbmp = CreateDIBSection(
            null_mut(),
            &bmi as *const BITMAPINFO as *const c_void,
            DIB_RGB_COLORS,
            &mut bits,
            null_mut(),
            0,
        );
        if hbmp.is_null() || bits.is_null() {
            if !hbmp.is_null() {
                let _ = DeleteObject(hbmp);
            }
            return null_mut();
        }
        std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits as *mut u8, TOOLBAR_ICON_BYTES);
        hbmp
    }

    unsafe fn create() -> Self {
        Self {
            arm: Self::create_one(ICON_ARM_BGRA),
            pause: Self::create_one(ICON_PAUSE_BGRA),
            save: Self::create_one(ICON_SAVE_BGRA),
            whitelist: Self::create_one(ICON_WHITELIST_BGRA),
        }
    }

    fn for_button(&self, id: usize) -> HBITMAP {
        match id {
            IDC_BTN_ARM => self.arm,
            IDC_BTN_PAUSE => self.pause,
            IDC_BTN_SAVE => self.save,
            IDC_BTN_WHITELIST => self.whitelist,
            _ => null_mut(),
        }
    }
}

impl Drop for ToolbarIcons {
    fn drop(&mut self) {
        unsafe {
            for hbmp in [self.arm, self.pause, self.save, self.whitelist] {
                if !hbmp.is_null() {
                    let _ = DeleteObject(hbmp);
                }
            }
        }
    }
}

struct GuiState {
    ctx: Arc<SharedContext>,
    hinstance: HINSTANCE,
    dpi: i32,
    gdi: GdiResources,
    icons: ToolbarIcons,
    hwnd: Cell<HWND>,
    hwnd_btn_arm: Cell<HWND>,
    hwnd_btn_pause: Cell<HWND>,
    hwnd_btn_save: Cell<HWND>,
    hwnd_btn_whitelist: Cell<HWND>,
    hwnd_btn_filter: Cell<HWND>,
    hwnd_btn_unpin: Cell<HWND>,
    hwnd_chk_idle: Cell<HWND>,
    hwnd_chk_moves: Cell<HWND>,
    hwnd_tab_inputs: Cell<HWND>,
    hwnd_tab_spikes: Cell<HWND>,
    hwnd_tab_procs: Cell<HWND>,
    hwnd_tab_network: Cell<HWND>,
    hwnd_tab_audit: Cell<HWND>,
    hwnd_tab_debloat: Cell<HWND>,
    hwnd_btn_lang_pl: Cell<HWND>,
    hwnd_btn_lang_en: Cell<HWND>,
    hwnd_list: Cell<HWND>,
    hwnd_list_header: Cell<HWND>,
    orig_list_wndproc: Cell<isize>,
    hwnd_inspector: Cell<HWND>,
    active_tab: Cell<ViewTab>,
    inputs_filter: Cell<InputsFilter>,
    network_filter: Cell<NetworkFilter>,
    audit_filter: Cell<AuditFilter>,
    audit_loaded: Cell<bool>,
    lang: Cell<Lang>,
    initial_select_row: Cell<Option<usize>>,
    suppress_itemchanged: Cell<bool>,
    last_rclick_tick_ms: Cell<u64>,
    inspector_override_until_ms: Cell<u64>,
    preview_mode: bool,
    preview_idle_secs: u64,
    start_tick_ms: u64,
    timer_ticks: Cell<u64>,
    autoclose_ms: Cell<Option<u64>>,
    autoclose_scheduled: Cell<bool>,
    header_snap: RefCell<HeaderSnapshot>,
    table_meta: RefCell<TableMeta>,
}

impl GuiState {
    fn scale(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn header_height(&self) -> i32 {
        self.scale(148)
    }

    fn toolbar_height(&self) -> i32 {
        self.scale(36)
    }

    fn tab_row_height(&self) -> i32 {
        self.scale(32)
    }

    fn inspector_height(&self) -> i32 {
        if self.active_tab.get() == ViewTab::Debloat {
            self.scale(112)
        } else {
            self.scale(56)
        }
    }

    fn window_title(lang: Lang) -> String {
        match lang {
            Lang::Pl => format!(
                "{} v{} — Monitor bezczynności, kliknięć (Dotyk vs Program) i skoków zasobów",
                APP_NAME, APP_VERSION
            ),
            Lang::En => format!(
                "{} v{} — Idle, Click Origin (Touch vs Software) & Resource Spike Monitor",
                APP_NAME, APP_VERSION
            ),
        }
    }

    fn default_inspector_prompt(lang: Lang, tab: ViewTab) -> &'static str {
        match (tab, lang) {
            (ViewTab::Network, Lang::Pl) => "Sieć: kliknij połączenie, aby zobaczyć pełną ścieżkę .exe, kierunek (PRZYCHODZĄCE / WYCHODZĄCE / NASŁUCH), strefę i powód alertu. PPM → Eksplorator, SHA-256, biała lista lub kopiuj.",
            (ViewTab::Network, Lang::En) => "Network: click a connection to inspect its full .exe path, direction (INBOUND / OUTBOUND / LISTENING), zone, and alert reason. Right-click → Explorer, SHA-256, whitelist, or copy.",
            (ViewTab::Audit, Lang::Pl) => "Audyt: niepodpisane procesy, usługi 3rd-party i wpisy Autostartu (weryfikacja WinVerifyTrust). PPM → Eksplorator, SHA-256 pliku .exe, Odśwież audyt lub kopiuj.",
            (ViewTab::Audit, Lang::En) => "Audit: unsigned processes, 3rd-party services, and Startup entries (WinVerifyTrust verification). Right-click → Explorer, .exe SHA-256, Refresh audit, or copy.",
            (ViewTab::Debloat, Lang::Pl) => "Debloat: kliknij usługę lub wpis rejestru, aby zobaczyć pełny opis (do czego służy i czego nie będzie po wyłączeniu). PPM lub dwuklik → wyłącz / włącz pozycję lub wyłącz całą telemetrię i zgody marketingowe Microsoft (wpisy [Admin] wymagają uruchomienia jako Administrator).",
            (ViewTab::Debloat, Lang::En) => "Debloat: click a service or registry policy to see its full description (purpose and what stops working when disabled). Right-click or double-click → disable / enable item or disable all Microsoft telemetry & marketing consents ([Admin] entries require Run as administrator).",
            (_, Lang::Pl) => "Inspektor szczegółów: kliknij dowolny wiersz w tabeli powyżej, aby wyświetlić i skopiować pełną ścieżkę .exe, identyfikator urządzenia HID, podejrzany proces lub adres IP:Port.",
            (_, Lang::En) => "Detail Inspector: click any row above to inspect and copy the full .exe path, HID device ID, suspect process, or remote IP:Port.",
        }
    }

    unsafe fn set_inspector_text(&self, text: &str) {
        let hwnd_ed = self.hwnd_inspector.get();
        if !hwnd_ed.is_null() {
            let wide = to_wide(text);
            let _ = SetWindowTextW(hwnd_ed, wide.as_ptr());
        }
    }

    unsafe fn set_inspector_feedback(&self, text: &str) {
        self.inspector_override_until_ms
            .set(get_tick_ms().saturating_add(3500));
        self.set_inspector_text(text);
    }

    unsafe fn create_children(&self, hwnd: HWND) {
        let btn_class = to_wide("BUTTON");
        let edit_class = to_wide("EDIT");
        let lv_class = to_wide("SysListView32");
        let empty = to_wide("");

        let mk_owner_btn = |id: usize, visible: bool| -> HWND {
            let vis_flag = if visible { WS_VISIBLE } else { 0 };
            CreateWindowExW(
                0,
                btn_class.as_ptr(),
                empty.as_ptr(),
                WS_CHILD | vis_flag | WS_TABSTOP | BS_OWNERDRAW,
                0,
                0,
                10,
                10,
                hwnd,
                id as HMENU,
                self.hinstance,
                null_mut(),
            )
        };

        self.hwnd_btn_arm.set(mk_owner_btn(IDC_BTN_ARM, true));
        self.hwnd_btn_pause.set(mk_owner_btn(IDC_BTN_PAUSE, true));
        self.hwnd_btn_save.set(mk_owner_btn(IDC_BTN_SAVE, true));
        self.hwnd_btn_whitelist
            .set(mk_owner_btn(IDC_BTN_WHITELIST, true));
        self.hwnd_btn_filter.set(mk_owner_btn(IDC_BTN_FILTER, true));
        self.hwnd_btn_unpin.set(mk_owner_btn(IDC_BTN_UNPIN, false));
        self.hwnd_chk_idle.set(mk_owner_btn(IDC_CHK_IDLE, true));
        self.hwnd_chk_moves.set(mk_owner_btn(IDC_CHK_MOVES, true));
        self.hwnd_tab_inputs.set(mk_owner_btn(IDC_TAB_INPUTS, true));
        self.hwnd_tab_spikes.set(mk_owner_btn(IDC_TAB_SPIKES, true));
        self.hwnd_tab_procs.set(mk_owner_btn(IDC_TAB_PROCS, true));
        self.hwnd_tab_network
            .set(mk_owner_btn(IDC_TAB_NETWORK, true));
        self.hwnd_tab_audit.set(mk_owner_btn(IDC_TAB_AUDIT, true));
        self.hwnd_tab_debloat
            .set(mk_owner_btn(IDC_TAB_DEBLOAT, true));
        self.hwnd_btn_lang_pl
            .set(mk_owner_btn(IDC_BTN_LANG_PL, true));
        self.hwnd_btn_lang_en
            .set(mk_owner_btn(IDC_BTN_LANG_EN, true));

        let hwnd_lv = CreateWindowExW(
            0,
            lv_class.as_ptr(),
            empty.as_ptr(),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | LVS_REPORT
                | LVS_SINGLESEL
                | LVS_SHOWSELALWAYS
                | LVS_OWNERDRAWFIXED,
            0,
            0,
            100,
            100,
            hwnd,
            IDC_LISTVIEW as HMENU,
            self.hinstance,
            null_mut(),
        );
        self.hwnd_list.set(hwnd_lv);

        let ex_styles = (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP) as isize;
        let _ = SendMessageW(hwnd_lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, ex_styles);
        let _ = SendMessageW(hwnd_lv, WM_SETFONT, self.gdi.font_ui as usize, 1);

        let dark_explorer = to_wide("DarkMode_Explorer");
        let _ = SetWindowTheme(hwnd_lv, dark_explorer.as_ptr(), null());
        let _ = SendMessageW(hwnd_lv, LVM_SETBKCOLOR, 0, CLR_BG_MAIN as isize);
        let _ = SendMessageW(hwnd_lv, LVM_SETTEXTBKCOLOR, 0, CLR_BG_MAIN as isize);
        let _ = SendMessageW(hwnd_lv, LVM_SETTEXTCOLOR, 0, CLR_TEXT_PRIMARY as isize);

        let hwnd_hdr = SendMessageW(hwnd_lv, LVM_GETHEADER, 0, 0) as HWND;
        self.hwnd_list_header.set(hwnd_hdr);
        if !hwnd_hdr.is_null() {
            let _ = SendMessageW(hwnd_hdr, WM_SETFONT, self.gdi.font_bold as usize, 1);
            let _ = SetWindowLongPtrW(hwnd_lv, GWLP_USERDATA, self as *const Self as isize);
            let prev = SetWindowLongPtrW(
                hwnd_lv,
                GWLP_WNDPROC,
                listview_subclass_proc as *const () as usize as isize,
            );
            self.orig_list_wndproc.set(prev);
        }

        let default_inspector = to_wide(Self::default_inspector_prompt(
            self.lang.get(),
            self.active_tab.get(),
        ));
        let hwnd_ed = CreateWindowExW(
            0,
            edit_class.as_ptr(),
            default_inspector.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            0,
            0,
            100,
            56,
            hwnd,
            IDC_INSPECTOR as HMENU,
            self.hinstance,
            null_mut(),
        );
        let _ = SetWindowTheme(hwnd_ed, dark_explorer.as_ptr(), null());
        let _ = SendMessageW(hwnd_ed, WM_SETFONT, self.gdi.font_ui as usize, 1);
        let ed_margin = (self.scale(8) as usize) & 0xFFFF;
        let _ = SendMessageW(
            hwnd_ed,
            EM_SETMARGINS,
            EC_LEFTMARGIN | EC_RIGHTMARGIN,
            ((ed_margin << 16) | ed_margin) as isize,
        );
        self.hwnd_inspector.set(hwnd_ed);

        if self.active_tab.get() == ViewTab::Audit && !self.preview_mode && !self.audit_loaded.get()
        {
            crate::audit::refresh_audit_entries(&self.ctx);
            self.audit_loaded.set(true);
        }
        self.rebuild_listview_columns();
        self.layout_children();
        self.refresh_ui(true);
    }

    unsafe fn layout_children(&self) {
        let hwnd = self.hwnd.get();
        if hwnd.is_null() {
            return;
        }
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let w = (rc.right - rc.left).max(self.scale(720));
        let h = (rc.bottom - rc.top).max(self.scale(420));

        let pad = self.scale(10);
        let gap = self.scale(6);
        let hdr_h = self.header_height();
        let tb_h = self.toolbar_height();
        let tab_h = self.tab_row_height();
        let insp_h = self.inspector_height();

        // Row 1: Action buttons + Whitelist button (left) & context filter / checkboxes (right)
        let tb_y = hdr_h + self.scale(3);
        let btn_h = tb_h - self.scale(6);
        let active_tab = self.active_tab.get();
        let mut x = pad;

        let compact = w < self.scale(1060) && active_tab == ViewTab::Inputs;
        let arm_w = self.scale(if compact { 134 } else { 150 });
        let _ = MoveWindow(self.hwnd_btn_arm.get(), x, tb_y, arm_w, btn_h, 1);
        x += arm_w + gap;

        let pause_w = self.scale(if compact { 126 } else { 140 });
        let _ = MoveWindow(self.hwnd_btn_pause.get(), x, tb_y, pause_w, btn_h, 1);
        x += pause_w + gap;

        let save_w = self.scale(if compact { 148 } else { 154 });
        let _ = MoveWindow(self.hwnd_btn_save.get(), x, tb_y, save_w, btn_h, 1);
        x += save_w + gap;

        let wl_w = self.scale(if compact { 118 } else { 130 });
        let _ = MoveWindow(self.hwnd_btn_whitelist.get(), x, tb_y, wl_w, btn_h, 1);
        x += wl_w + gap;

        let show_filter = matches!(active_tab, ViewTab::Inputs | ViewTab::Network | ViewTab::Audit);
        let show_idle_chk = matches!(active_tab, ViewTab::Inputs | ViewTab::Spikes);
        let show_moves_chk = active_tab == ViewTab::Inputs;

        let mut right_edge = w - pad;
        if show_moves_chk {
            let chk_moves_w = self.scale(if compact { 146 } else { 152 });
            let chk_moves_x = (right_edge - chk_moves_w).max(x);
            let _ = MoveWindow(
                self.hwnd_chk_moves.get(),
                chk_moves_x,
                tb_y,
                chk_moves_w,
                btn_h,
                1,
            );
            let _ = ShowWindow(self.hwnd_chk_moves.get(), SW_SHOW);
            right_edge = chk_moves_x - gap;
        } else {
            let _ = ShowWindow(self.hwnd_chk_moves.get(), SW_HIDE);
        }

        if show_idle_chk {
            let chk_idle_w = self.scale(if compact { 144 } else { 158 });
            let chk_idle_x = (right_edge - chk_idle_w).max(x);
            let _ = MoveWindow(
                self.hwnd_chk_idle.get(),
                chk_idle_x,
                tb_y,
                chk_idle_w,
                btn_h,
                1,
            );
            let _ = ShowWindow(self.hwnd_chk_idle.get(), SW_SHOW);
            right_edge = chk_idle_x - gap;
        } else {
            let _ = ShowWindow(self.hwnd_chk_idle.get(), SW_HIDE);
        }

        if show_filter {
            let filter_w = if active_tab == ViewTab::Inputs {
                (right_edge - x).clamp(self.scale(96), self.scale(205))
            } else {
                self.scale(215).min((right_edge - x).max(self.scale(140)))
            };
            let filter_x = if active_tab == ViewTab::Inputs {
                x
            } else {
                (right_edge - filter_w).max(x)
            };
            let _ = MoveWindow(self.hwnd_btn_filter.get(), filter_x, tb_y, filter_w, btn_h, 1);
            let _ = ShowWindow(self.hwnd_btn_filter.get(), SW_SHOW);
        } else {
            let _ = ShowWindow(self.hwnd_btn_filter.get(), SW_HIDE);
        }

        // Row 2: 6 View mode tabs (left) + optional [ Unpin ] pill + [ PL | EN ] switcher (right)
        let tab_y = hdr_h + tb_h + self.scale(2);
        let tab_item_h = tab_h - self.scale(2);
        let lang_btn_w = self.scale(38);
        let en_x = w - pad - lang_btn_w;
        let pl_x = en_x - lang_btn_w;
        let _ = MoveWindow(
            self.hwnd_btn_lang_pl.get(),
            pl_x,
            tab_y,
            lang_btn_w,
            tab_item_h,
            1,
        );
        let _ = MoveWindow(
            self.hwnd_btn_lang_en.get(),
            en_x,
            tab_y,
            lang_btn_w,
            tab_item_h,
            1,
        );

        let is_pinned = self.table_meta.borrow().pinned.is_some();
        let right_controls_left = if is_pinned {
            let unpin_w = self.scale(124);
            let unpin_x = (pl_x - gap - unpin_w).max(pad + self.scale(480));
            let _ = MoveWindow(
                self.hwnd_btn_unpin.get(),
                unpin_x,
                tab_y,
                unpin_w,
                tab_item_h,
                1,
            );
            let _ = ShowWindow(self.hwnd_btn_unpin.get(), SW_SHOW);
            unpin_x
        } else {
            let _ = ShowWindow(self.hwnd_btn_unpin.get(), SW_HIDE);
            pl_x
        };

        let max_tabs_right = (right_controls_left - self.scale(8)).max(pad + self.scale(420));
        let tab_gap = self.scale(4);
        let avail_tabs_w = max_tabs_right - pad - 5 * tab_gap;
        let desired = [
            self.scale(178),
            self.scale(152),
            self.scale(124),
            self.scale(152),
            self.scale(114),
            self.scale(114),
        ];
        let desired_sum: i32 = desired.iter().sum();
        let widths: [i32; 6] = if avail_tabs_w >= desired_sum {
            desired
        } else {
            let mut out = [0i32; 6];
            let mut used = 0i32;
            for i in 0..5 {
                let tw = ((avail_tabs_w * desired[i]) / desired_sum).max(self.scale(72));
                out[i] = tw;
                used += tw;
            }
            out[5] = (avail_tabs_w - used).max(self.scale(72));
            out
        };

        let mut tx = pad;
        let tab_hwnds = [
            self.hwnd_tab_inputs.get(),
            self.hwnd_tab_spikes.get(),
            self.hwnd_tab_procs.get(),
            self.hwnd_tab_network.get(),
            self.hwnd_tab_audit.get(),
            self.hwnd_tab_debloat.get(),
        ];
        for (tab_hwnd, tw) in tab_hwnds.iter().zip(widths.iter()) {
            let _ = MoveWindow(*tab_hwnd, tx, tab_y, *tw, tab_item_h, 1);
            tx += *tw + tab_gap;
        }

        // Main ListView (1px inset inside painted #30363D frame) & Bottom Detail Inspector Strip
        let lv_top = hdr_h + tb_h + tab_h + self.scale(2);
        let insp_bottom_margin = self.scale(8);
        let insp_top = (h - insp_bottom_margin - insp_h).max(lv_top + self.scale(90));
        let lv_h = (insp_top - self.scale(6) - lv_top).max(self.scale(80));

        let _ = MoveWindow(
            self.hwnd_list.get(),
            pad + 1,
            lv_top + 1,
            (w - 2 * pad - 2).max(40),
            (lv_h - 2).max(40),
            1,
        );
        self.fit_listview_columns();

        let insp_pad_y = self.scale(5);
        let _ = MoveWindow(
            self.hwnd_inspector.get(),
            pad + 1,
            insp_top + insp_pad_y,
            (w - 2 * pad - 2).max(40),
            (insp_h - 2 * insp_pad_y).max(20),
            1,
        );
    }

    unsafe fn fit_listview_columns(&self) {
        let hwnd_lv = self.hwnd_list.get();
        if hwnd_lv.is_null() {
            return;
        }
        let mut lv_rc = RECT::default();
        if GetClientRect(hwnd_lv, &mut lv_rc) == 0 {
            return;
        }
        let client_w = lv_rc.right - lv_rc.left;
        if client_w <= 0 {
            return;
        }
        let specs = tab_columns(self.active_tab.get(), self.lang.get());
        let mins: Vec<i32> = specs.iter().map(|c| self.scale(c.min_px)).collect();
        let weights: Vec<i32> = specs.iter().map(|c| c.weight).collect();
        let min_sum: i32 = mins.iter().sum();
        let avail_w = (client_w - self.scale(2)).max(min_sum);
        let widths = fit_column_widths(avail_w, &mins, &weights);
        for (idx, w) in widths.into_iter().enumerate() {
            let _ = SendMessageW(hwnd_lv, LVM_SETCOLUMNWIDTH, idx, w as isize);
        }
    }

    unsafe fn rebuild_listview_columns(&self) {
        let hwnd_lv = self.hwnd_list.get();
        if hwnd_lv.is_null() {
            return;
        }
        let _ = SendMessageW(hwnd_lv, WM_SETREDRAW, 0, 0);
        let _ = SendMessageW(hwnd_lv, LVM_DELETEALLITEMS, 0, 0);
        while SendMessageW(hwnd_lv, LVM_DELETECOLUMN, 0, 0) != 0 {}

        {
            let mut meta = self.table_meta.borrow_mut();
            meta.rows.clear();
            meta.row_highlights.clear();
            meta.row_ids.clear();
            meta.row_details.clear();
            meta.cached_cells.clear();
            meta.last_sig = ViewSignature::Empty;
        }

        let cols = tab_columns(self.active_tab.get(), self.lang.get());
        for (idx, col) in cols.iter().enumerate() {
            let mut wide = to_wide(col.title);
            let px = self.scale(col.min_px);
            let lvc = LVCOLUMNW {
                mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
                fmt: col.fmt,
                cx: px,
                psz_text: wide.as_mut_ptr(),
                cch_text_max: wide.len() as i32,
                i_sub_item: idx as i32,
                i_image: 0,
                i_order: idx as i32,
                cx_min: self.scale(36),
                cx_default: px,
                cx_ideal: px,
            };
            let _ = SendMessageW(
                hwnd_lv,
                LVM_INSERTCOLUMNW,
                idx,
                &lvc as *const LVCOLUMNW as isize,
            );
        }

        self.fit_listview_columns();
        let _ = SendMessageW(hwnd_lv, WM_SETREDRAW, 1, 0);
        let _ = InvalidateRect(hwnd_lv, null(), 0);
    }

    fn prepare_input_row(ev: &MouseInputEvent, lang: Lang) -> PreparedRow {
        let highlight = match &ev.origin {
            InputOrigin::TouchScreen { .. } | InputOrigin::Pen { .. } => {
                RowHighlight::TouchOrBottomIdle
            }
            InputOrigin::SoftwareInjected { .. } => RowHighlight::SoftwareInjected,
            _ if ev.is_bottom_zone && (ev.kind.is_click() || ev.idle_secs_before >= 15) => {
                RowHighlight::TouchOrBottomIdle
            }
            _ if ev.is_bottom_zone => RowHighlight::BottomZone,
            _ => RowHighlight::Normal,
        };

        let target_proc = localize_sentinel(&ev.target_process, lang);
        let target_win = localize_sentinel(&ev.target_window, lang);
        let fg_proc = localize_sentinel(&ev.foreground_process, lang);

        let target_col = if target_win.is_empty() {
            target_proc.clone()
        } else {
            format!("{} [{}]", target_proc, target_win)
        };

        let origin_detail = ev.origin.detail(lang);
        let detail_col = if !ev.foreground_process.is_empty()
            && ev.foreground_process != ev.target_process
        {
            match lang {
                Lang::Pl => format!("{} (tło/fg: {})", origin_detail, fg_proc),
                Lang::En => format!("{} (fg: {})", origin_detail, fg_proc),
            }
        } else {
            origin_detail.clone()
        };

        let zone_cell = ev.screen_zone_short(lang);
        let zone_full = ev.screen_zone_for(lang);

        let full_inspector = match lang {
            Lang::Pl => format!(
                "[Zdarzenie #{}] Czas: {} | Idle przed: {} | Typ: {} | Pozycja: ({}, {}) [{}]\r\nŹródło: {} — {} | Cel pod kursorem: {} (\"{}\") | Aktywne okno: {}",
                ev.id,
                ev.timestamp_str,
                format_idle(ev.idle_secs_before, lang),
                ev.kind.label(lang),
                ev.x,
                ev.y,
                zone_full,
                ev.origin.short_label(lang),
                origin_detail,
                target_proc,
                target_win,
                fg_proc
            ),
            Lang::En => format!(
                "[Event #{}] Time: {} | Idle before: {} | Type: {} | Position: ({}, {}) [{}]\r\nOrigin: {} — {} | Target under cursor: {} (\"{}\") | Active window: {}",
                ev.id,
                ev.timestamp_str,
                format_idle(ev.idle_secs_before, lang),
                ev.kind.label(lang),
                ev.x,
                ev.y,
                zone_full,
                ev.origin.short_label(lang),
                origin_detail,
                target_proc,
                target_win,
                fg_proc
            ),
        };

        let pos_full_val = format!("({}, {}) [{}]", ev.x, ev.y, zone_full);
        let mut copy_fields = match lang {
            Lang::Pl => vec![
                ("Czas".to_string(), ev.timestamp_str.clone()),
                ("Zdarzenie".to_string(), ev.kind.label(lang).to_string()),
                ("Źródło".to_string(), ev.origin.short_label(lang).to_string()),
                ("Pozycja / Strefa".to_string(), pos_full_val),
                ("Cel pod kursorem (proces)".to_string(), target_proc.clone()),
            ],
            Lang::En => vec![
                ("Time".to_string(), ev.timestamp_str.clone()),
                ("Event".to_string(), ev.kind.label(lang).to_string()),
                ("Origin".to_string(), ev.origin.short_label(lang).to_string()),
                ("Position / Zone".to_string(), pos_full_val),
                ("Target process".to_string(), target_proc.clone()),
            ],
        };
        if !target_win.is_empty() {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Okno pod kursorem".to_string(),
                    Lang::En => "Target window".to_string(),
                },
                target_win,
            ));
        }
        copy_fields.push((
            match lang {
                Lang::Pl => "Szczegóły / Podejrzany".to_string(),
                Lang::En => "Details / Suspect".to_string(),
            },
            detail_col.clone(),
        ));

        let whitelist_key = extract_input_whitelist_key(ev);

        PreparedRow {
            entity_id: ev.id,
            highlight,
            cells: vec![
                ev.timestamp_str.clone(),
                format_idle_short(ev.idle_secs_before, lang),
                ev.kind.label(lang).to_string(),
                ev.origin.short_label(lang).to_string(),
                format!("({}, {}) • {}", ev.x, ev.y, zone_cell),
                target_col,
                detail_col,
            ],
            detail_text: full_inspector,
            copy_fields,
            whitelist_key,
            raw_proc_name: ev.target_process.clone(),
            raw_exe_path: String::new(),
            debloat: None,
        }
    }

    fn prepare_spike_row(sp: &SpikeEvent, lang: Lang) -> PreparedRow {
        let highlight = match sp.kind {
            SpikeKind::Cpu => RowHighlight::SpikeCpu,
            SpikeKind::Disk => RowHighlight::SpikeDisk,
            SpikeKind::Network => RowHighlight::SpikeNet,
        };

        let proc_name = sp.process_name_for(lang);
        let val_summary = sp.value_summary_for(lang);
        let details = sp.details_for(lang);

        let full_inspector = match lang {
            Lang::Pl => format!(
                "[Skok #{}] Czas: {} | Idle: {} | Typ: {} | Proces: {} (PID {}) | Wartość: {}\r\nSzczegóły / Sieć: {} | Pełna ścieżka pliku .exe: {}",
                sp.id,
                sp.timestamp_str,
                format_idle(sp.idle_secs, lang),
                sp.kind.label(lang),
                proc_name,
                sp.pid,
                val_summary,
                details,
                if sp.exe_path.is_empty() {
                    "(brak dostępu / proces systemowy)"
                } else {
                    &sp.exe_path
                }
            ),
            Lang::En => format!(
                "[Spike #{}] Time: {} | Idle: {} | Type: {} | Process: {} (PID {}) | Value: {}\r\nDetails / Network: {} | Full .exe path: {}",
                sp.id,
                sp.timestamp_str,
                format_idle(sp.idle_secs, lang),
                sp.kind.label(lang),
                proc_name,
                sp.pid,
                val_summary,
                details,
                if sp.exe_path.is_empty() {
                    "(no access / system process)"
                } else {
                    &sp.exe_path
                }
            ),
        };

        let mut copy_fields = match lang {
            Lang::Pl => vec![
                ("Czas".to_string(), sp.timestamp_str.clone()),
                ("Typ".to_string(), sp.kind.label(lang).to_string()),
                ("Nazwa procesu".to_string(), proc_name.to_string()),
                ("PID".to_string(), sp.pid.to_string()),
                ("Skok / Wartość".to_string(), val_summary.to_string()),
                ("Szczegóły / IP".to_string(), details.to_string()),
            ],
            Lang::En => vec![
                ("Time".to_string(), sp.timestamp_str.clone()),
                ("Type".to_string(), sp.kind.label(lang).to_string()),
                ("Process name".to_string(), proc_name.to_string()),
                ("PID".to_string(), sp.pid.to_string()),
                ("Spike / Value".to_string(), val_summary.to_string()),
                ("Details / IP".to_string(), details.to_string()),
            ],
        };
        if !sp.exe_path.is_empty() {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Ścieżka .exe".to_string(),
                    Lang::En => "Executable path".to_string(),
                },
                sp.exe_path.clone(),
            ));
        }

        let whitelist_key = extract_spike_whitelist_key(sp);

        PreparedRow {
            entity_id: sp.id,
            highlight,
            cells: vec![
                sp.timestamp_str.clone(),
                format_idle_short(sp.idle_secs, lang),
                sp.kind.label(lang).to_string(),
                format!("{} ({})", proc_name, sp.pid),
                val_summary.to_string(),
                details.to_string(),
                sp.exe_path.clone(),
            ],
            detail_text: full_inspector,
            copy_fields,
            whitelist_key,
            raw_proc_name: sp.process_name.clone(),
            raw_exe_path: sp.exe_path.clone(),
            debloat: None,
        }
    }

    fn prepare_process_row(p: &ProcessSnap, is_whitelisted: bool, lang: Lang) -> PreparedRow {
        let is_hot = p.cpu_pct >= 3.0
            || p.disk_read_bps.saturating_add(p.disk_write_bps) >= 256 * 1024
            || p.net_conns > 0;
        let highlight = if is_whitelisted {
            RowHighlight::ProcessWhitelisted
        } else if is_hot {
            RowHighlight::ProcessHot
        } else {
            RowHighlight::Normal
        };

        let remote = if p.remote_endpoints.is_empty() {
            "—".to_string()
        } else {
            p.remote_endpoints.clone()
        };
        let proc_name = localize_sentinel(&p.name, lang);
        let display_proc_name = if is_whitelisted {
            match lang {
                Lang::Pl => format!("{} [Biała lista]", proc_name),
                Lang::En => format!("{} [Whitelisted]", proc_name),
            }
        } else {
            proc_name.clone()
        };
        let wl_note = if is_whitelisted {
            match lang {
                Lang::Pl => " [BIAŁA LISTA — ignorowany]",
                Lang::En => " [WHITELISTED — ignored]",
            }
        } else {
            ""
        };

        let read_str = format_bytes_per_sec(p.disk_read_bps);
        let write_str = format_bytes_per_sec(p.disk_write_bps);

        let full_inspector = match lang {
            Lang::Pl => format!(
                "Proces: {} (PID {}){} | CPU: {:.1}% | Dysk Odczyt: {} | Dysk Zapis: {} | Połączenia: {}\r\nZdalne IP:Port: {} | Pełna ścieżka .exe: {}",
                proc_name,
                p.pid,
                wl_note,
                p.cpu_pct,
                read_str,
                write_str,
                p.net_conns,
                remote,
                if p.exe_path.is_empty() {
                    "(proces systemowy / brak ścieżki)"
                } else {
                    &p.exe_path
                }
            ),
            Lang::En => format!(
                "Process: {} (PID {}){} | CPU: {:.1}% | Disk Read: {} | Disk Write: {} | Connections: {}\r\nRemote IP:Port: {} | Full .exe path: {}",
                proc_name,
                p.pid,
                wl_note,
                p.cpu_pct,
                read_str,
                write_str,
                p.net_conns,
                remote,
                if p.exe_path.is_empty() {
                    "(system process / no path)"
                } else {
                    &p.exe_path
                }
            ),
        };

        let disk_rw_copy = format!("R: {} | W: {}", read_str, write_str);
        let mut copy_fields = match lang {
            Lang::Pl => vec![
                ("PID".to_string(), p.pid.to_string()),
                ("Nazwa procesu".to_string(), proc_name),
                ("CPU %".to_string(), format!("{:.1}%", p.cpu_pct)),
                ("Dysk Odczyt / Zapis".to_string(), disk_rw_copy),
            ],
            Lang::En => vec![
                ("PID".to_string(), p.pid.to_string()),
                ("Process name".to_string(), proc_name),
                ("CPU %".to_string(), format!("{:.1}%", p.cpu_pct)),
                ("Disk Read / Write".to_string(), disk_rw_copy),
            ],
        };
        if !p.remote_endpoints.is_empty() {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Zdalne IP:Port".to_string(),
                    Lang::En => "Remote IP:Port".to_string(),
                },
                p.remote_endpoints.clone(),
            ));
        }
        if !p.exe_path.is_empty() {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Ścieżka .exe".to_string(),
                    Lang::En => "Executable path".to_string(),
                },
                p.exe_path.clone(),
            ));
        }

        let whitelist_key = extract_process_whitelist_key(p);

        PreparedRow {
            entity_id: p.pid as u64,
            highlight,
            cells: vec![
                p.pid.to_string(),
                display_proc_name,
                format!("{:.1}%", p.cpu_pct),
                read_str,
                write_str,
                p.net_conns.to_string(),
                remote,
                p.exe_path.clone(),
            ],
            detail_text: full_inspector,
            copy_fields,
            whitelist_key,
            raw_proc_name: p.name.clone(),
            raw_exe_path: p.exe_path.clone(),
            debloat: None,
        }
    }

    fn prepare_debloat_row(entry: &DebloatServiceEntry, lang: Lang) -> PreparedRow {
        let highlight = debloat_entry_highlight(entry);
        let kind_col = entry.kind.label(lang).to_string();
        let base_name = if entry.display_name.is_empty() {
            entry.service_name.clone()
        } else {
            entry.display_name.clone()
        };
        let item_col = if entry.requires_admin {
            format!("{} [Admin]", base_name)
        } else {
            base_name.clone()
        };
        let status = entry.status_label(lang);
        let purpose = entry.purpose_for(lang).to_string();
        let impact = entry.impact_for(lang).to_string();
        let admin_hint = match (entry.requires_admin, lang) {
            (true, Lang::Pl) => "Wymaga uruchomienia jako Administrator",
            (true, Lang::En) => "Requires Run as administrator",
            (false, Lang::Pl) => "Nie wymaga Administratora (HKCU)",
            (false, Lang::En) => "No admin required (HKCU)",
        };

        let full_inspector = match lang {
            Lang::Pl => format!(
                "{}: {}  [ID: {}]  |  Status: {}  |  {}\r\nDo czego służy: {}\r\nCzego nie będzie po wyłączeniu: {}\r\nAkcje: PPM lub dwuklik → wyłącz / włącz pozycję  |  PPM → „Wyłącz całą telemetrię i zgody marketingowe Microsoft”.",
                kind_col, base_name, entry.service_name, status, admin_hint, purpose, impact
            ),
            Lang::En => format!(
                "{}: {}  [ID: {}]  |  Status: {}  |  {}\r\nPurpose: {}\r\nIf disabled: {}\r\nActions: right-click or double-click → disable / enable item  |  right-click → \"Disable all Microsoft telemetry & marketing consents\".",
                kind_col, base_name, entry.service_name, status, admin_hint, purpose, impact
            ),
        };

        let copy_fields = match lang {
            Lang::Pl => vec![
                ("Typ".to_string(), kind_col.clone()),
                ("Pozycja".to_string(), base_name.clone()),
                ("ID / Klucz".to_string(), entry.service_name.clone()),
                ("Status".to_string(), status.clone()),
                ("Do czego służy".to_string(), purpose.clone()),
                ("Czego nie będzie po wyłączeniu".to_string(), impact.clone()),
            ],
            Lang::En => vec![
                ("Type".to_string(), kind_col.clone()),
                ("Item".to_string(), base_name.clone()),
                ("ID / Key".to_string(), entry.service_name.clone()),
                ("Status".to_string(), status.clone()),
                ("Purpose".to_string(), purpose.clone()),
                ("If disabled".to_string(), impact.clone()),
            ],
        };

        let currently_enabled = !entry.is_disabled() && entry.is_enabled_or_running();
        let actionable = entry.is_disabled() || entry.is_enabled_or_running();

        PreparedRow {
            entity_id: stable_service_id(&entry.service_name),
            highlight,
            cells: vec![kind_col, item_col, status, purpose, impact.clone()],
            detail_text: full_inspector,
            copy_fields,
            whitelist_key: String::new(),
            raw_proc_name: entry.service_name.clone(),
            raw_exe_path: String::new(),
            debloat: Some(DebloatRowInfo {
                kind: entry.kind,
                service_name: entry.service_name.clone(),
                display_name: base_name,
                requires_admin: entry.requires_admin,
                currently_enabled,
                actionable,
                impact,
            }),
        }
    }

    fn prepare_network_row(conn: &NetConnEntry, is_whitelisted: bool, lang: Lang) -> PreparedRow {
        let highlight = if is_whitelisted {
            RowHighlight::ProcessWhitelisted
        } else {
            match conn.alert {
                NetAlertLevel::High => RowHighlight::NetHigh,
                NetAlertLevel::Warning => RowHighlight::NetWarning,
                NetAlertLevel::Info => RowHighlight::NetInfo,
                NetAlertLevel::None => RowHighlight::Normal,
            }
        };

        let dir_prefix = match conn.alert {
            NetAlertLevel::High => "! ",
            NetAlertLevel::Warning => "▲ ",
            NetAlertLevel::Info => "• ",
            NetAlertLevel::None => "",
        };
        let dir_col = format!("{}{}", dir_prefix, conn.direction.label(lang));
        let proc_base = if conn.process_name.is_empty() {
            format!("PID {}", conn.pid)
        } else {
            format!("{} ({})", conn.process_name, conn.pid)
        };
        let proc_col = if is_whitelisted {
            match lang {
                Lang::Pl => format!("{} [ignorowany]", proc_base),
                Lang::En => format!("{} [whitelisted]", proc_base),
            }
        } else if conn.is_unsigned {
            match lang {
                Lang::Pl => format!("{} [NIEPODPISANY]", proc_base),
                Lang::En => format!("{} [UNSIGNED]", proc_base),
            }
        } else {
            proc_base.clone()
        };

        let zone_lbl = conn.zone.label(lang);
        let reason = conn.alert_reason_for(lang);
        let detail_col = if reason.is_empty() {
            if conn.state_str.is_empty() {
                zone_lbl.to_string()
            } else {
                format!("{} ({})", zone_lbl, conn.state_str)
            }
        } else {
            format!("{} — {}", zone_lbl, reason)
        };

        let idle_note = if conn.idle_secs_when_opened > 0 {
            match lang {
                Lang::Pl => format!(" | Idle przy otwarciu: {}", format_idle(conn.idle_secs_when_opened, lang)),
                Lang::En => format!(" | Idle when opened: {}", format_idle(conn.idle_secs_when_opened, lang)),
            }
        } else {
            String::new()
        };

        let full_inspector = match lang {
            Lang::Pl => format!(
                "[Sieć] {} | {} | {} | Lokalny: {} → Zdalny: {} ({}){}\r\nAlert / Strefa: {} | Ścieżka .exe: {}",
                dir_col,
                proc_col,
                conn.protocol,
                conn.local_addr,
                conn.remote_addr,
                conn.state_str,
                idle_note,
                detail_col,
                if conn.exe_path.is_empty() {
                    "(brak dostępu / proces systemowy)"
                } else {
                    &conn.exe_path
                }
            ),
            Lang::En => format!(
                "[Network] {} | {} | {} | Local: {} → Remote: {} ({}){}\r\nAlert / Zone: {} | .exe path: {}",
                dir_col,
                proc_col,
                conn.protocol,
                conn.local_addr,
                conn.remote_addr,
                conn.state_str,
                idle_note,
                detail_col,
                if conn.exe_path.is_empty() {
                    "(no access / system process)"
                } else {
                    &conn.exe_path
                }
            ),
        };

        let mut copy_fields = match lang {
            Lang::Pl => vec![
                ("Kierunek".to_string(), conn.direction.label(lang).to_string()),
                ("Proces".to_string(), conn.process_name.clone()),
                ("PID".to_string(), conn.pid.to_string()),
                ("Lokalny adres".to_string(), conn.local_addr.clone()),
                ("Zdalny adres".to_string(), conn.remote_addr.clone()),
                ("Strefa / Szczegóły".to_string(), detail_col.clone()),
            ],
            Lang::En => vec![
                ("Direction".to_string(), conn.direction.label(lang).to_string()),
                ("Process".to_string(), conn.process_name.clone()),
                ("PID".to_string(), conn.pid.to_string()),
                ("Local Address".to_string(), conn.local_addr.clone()),
                ("Remote Address".to_string(), conn.remote_addr.clone()),
                ("Zone / Detail".to_string(), detail_col.clone()),
            ],
        };
        if !conn.exe_path.is_empty() {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Ścieżka .exe".to_string(),
                    Lang::En => "Executable path".to_string(),
                },
                conn.exe_path.clone(),
            ));
        }

        let wl_key = if !conn.process_name.is_empty() {
            normalize_process_key(&conn.process_name)
        } else if !conn.exe_path.is_empty() {
            normalize_process_key(&conn.exe_path)
        } else {
            String::new()
        };

        PreparedRow {
            entity_id: conn.id,
            highlight,
            cells: vec![
                dir_col,
                proc_col,
                conn.protocol.clone(),
                conn.local_addr.clone(),
                conn.remote_addr.clone(),
                detail_col,
            ],
            detail_text: full_inspector,
            copy_fields,
            whitelist_key: wl_key,
            raw_proc_name: conn.process_name.clone(),
            raw_exe_path: conn.exe_path.clone(),
            debloat: None,
        }
    }

    fn prepare_audit_row(entry: &AuditEntry, lang: Lang) -> PreparedRow {
        let highlight = match entry.signature {
            SignatureStatus::NotSigned | SignatureStatus::Untrusted => RowHighlight::AuditUnsigned,
            SignatureStatus::Valid => RowHighlight::AuditValid,
            SignatureStatus::Unknown => RowHighlight::Normal,
        };
        let kind_col = entry.kind.label(lang).to_string();
        let sig_col = entry.signature.label(lang).to_string();
        let path_or_cmd = if !entry.exe_path.is_empty() {
            entry.exe_path.clone()
        } else {
            entry.command_line.clone()
        };
        let signer_note = if entry.signer.is_empty() {
            String::new()
        } else {
            format!(" ({})", entry.signer)
        };

        let full_inspector = match lang {
            Lang::Pl => format!(
                "[Audyt: {}] {} | Podpis: {}{} | Lokalizacja / PID: {}\r\nŚcieżka .exe: {} | Polecenie: {}",
                kind_col,
                entry.name,
                sig_col,
                signer_note,
                entry.detail,
                if entry.exe_path.is_empty() { "-" } else { &entry.exe_path },
                if entry.command_line.is_empty() { "-" } else { &entry.command_line }
            ),
            Lang::En => format!(
                "[Audit: {}] {} | Signature: {}{} | Location / PID: {}\r\n.exe path: {} | Command: {}",
                kind_col,
                entry.name,
                sig_col,
                signer_note,
                entry.detail,
                if entry.exe_path.is_empty() { "-" } else { &entry.exe_path },
                if entry.command_line.is_empty() { "-" } else { &entry.command_line }
            ),
        };

        let mut copy_fields = match lang {
            Lang::Pl => vec![
                ("Kategoria".to_string(), kind_col.clone()),
                ("Nazwa".to_string(), entry.name.clone()),
                ("Podpis".to_string(), sig_col.clone()),
                ("Lokalizacja / PID".to_string(), entry.detail.clone()),
            ],
            Lang::En => vec![
                ("Category".to_string(), kind_col.clone()),
                ("Name".to_string(), entry.name.clone()),
                ("Signature".to_string(), sig_col.clone()),
                ("Location / PID".to_string(), entry.detail.clone()),
            ],
        };
        if !entry.exe_path.is_empty() {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Ścieżka .exe".to_string(),
                    Lang::En => "Executable path".to_string(),
                },
                entry.exe_path.clone(),
            ));
        }
        if !entry.command_line.is_empty() && entry.command_line != entry.exe_path {
            copy_fields.push((
                match lang {
                    Lang::Pl => "Polecenie".to_string(),
                    Lang::En => "Command line".to_string(),
                },
                entry.command_line.clone(),
            ));
        }

        let wl_key = if !entry.exe_path.is_empty() {
            normalize_process_key(&entry.exe_path)
        } else if entry.name.to_ascii_lowercase().ends_with(".exe") {
            normalize_process_key(&entry.name)
        } else {
            String::new()
        };

        PreparedRow {
            entity_id: stable_audit_id(entry),
            highlight,
            cells: vec![
                kind_col,
                entry.name.clone(),
                sig_col,
                entry.detail.clone(),
                path_or_cmd,
            ],
            detail_text: full_inspector,
            copy_fields,
            whitelist_key: wl_key,
            raw_proc_name: entry.name.clone(),
            raw_exe_path: entry.exe_path.clone(),
            debloat: None,
        }
    }

    fn build_frozen_network_rows(
        frozen_ids: &[u64],
        prev_rows: &[PreparedRow],
        live_conns: &[NetConnEntry],
        whitelist: &BTreeSet<String>,
        lang: Lang,
    ) -> Vec<PreparedRow> {
        let mut out = Vec::with_capacity(frozen_ids.len());
        for &eid in frozen_ids {
            if let Some(c) = live_conns.iter().find(|c| c.id == eid) {
                let wl_key = if !c.process_name.is_empty() {
                    normalize_process_key(&c.process_name)
                } else {
                    normalize_process_key(&c.exe_path)
                };
                let is_wl = !wl_key.is_empty() && whitelist.contains(&wl_key);
                out.push(Self::prepare_network_row(c, is_wl, lang));
            } else if let Some(prev) = prev_rows.iter().find(|r| r.entity_id == eid) {
                out.push(prev.clone());
            }
        }
        out
    }

    fn build_frozen_audit_rows(
        frozen_ids: &[u64],
        prev_rows: &[PreparedRow],
        live_entries: &[AuditEntry],
        lang: Lang,
    ) -> Vec<PreparedRow> {
        let mut out = Vec::with_capacity(frozen_ids.len());
        for &eid in frozen_ids {
            if let Some(e) = live_entries.iter().find(|e| stable_audit_id(e) == eid) {
                out.push(Self::prepare_audit_row(e, lang));
            } else if let Some(prev) = prev_rows.iter().find(|r| r.entity_id == eid) {
                out.push(prev.clone());
            }
        }
        out
    }

    fn build_frozen_debloat_rows(
        frozen_ids: &[u64],
        prev_rows: &[PreparedRow],
        live_entries: &[DebloatServiceEntry],
        lang: Lang,
    ) -> Vec<PreparedRow> {
        let mut out = Vec::with_capacity(frozen_ids.len());
        for &eid in frozen_ids {
            if let Some(entry) = live_entries
                .iter()
                .find(|e| stable_service_id(&e.service_name) == eid)
            {
                out.push(Self::prepare_debloat_row(entry, lang));
            } else if let Some(prev) = prev_rows.iter().find(|r| r.entity_id == eid) {
                out.push(prev.clone());
            }
        }
        out
    }

    fn build_frozen_input_rows(
        frozen_ids: &[u64],
        prev_rows: &[PreparedRow],
        live_inputs: &VecDeque<MouseInputEvent>,
        lang: Lang,
    ) -> Vec<PreparedRow> {
        let mut out = Vec::with_capacity(frozen_ids.len());
        for (idx, &eid) in frozen_ids.iter().enumerate() {
            if let Some(ev) = live_inputs.iter().find(|e| e.id == eid) {
                out.push(Self::prepare_input_row(ev, lang));
            } else if let Some(prev) = prev_rows
                .get(idx)
                .filter(|r| r.entity_id == eid)
                .or_else(|| prev_rows.iter().find(|r| r.entity_id == eid))
            {
                out.push(prev.clone());
            }
        }
        out
    }

    fn build_frozen_spike_rows(
        frozen_ids: &[u64],
        prev_rows: &[PreparedRow],
        live_spikes: &VecDeque<SpikeEvent>,
        lang: Lang,
    ) -> Vec<PreparedRow> {
        let mut out = Vec::with_capacity(frozen_ids.len());
        for (idx, &eid) in frozen_ids.iter().enumerate() {
            if let Some(sp) = live_spikes.iter().find(|s| s.id == eid) {
                out.push(Self::prepare_spike_row(sp, lang));
            } else if let Some(prev) = prev_rows
                .get(idx)
                .filter(|r| r.entity_id == eid)
                .or_else(|| prev_rows.iter().find(|r| r.entity_id == eid))
            {
                out.push(prev.clone());
            }
        }
        out
    }

    fn build_frozen_process_rows(
        frozen_ids: &[u64],
        prev_rows: &[PreparedRow],
        live_procs: &[ProcessSnap],
        whitelist: &BTreeSet<String>,
        lang: Lang,
    ) -> Vec<PreparedRow> {
        let mut out = Vec::with_capacity(frozen_ids.len());
        for (idx, &pid_u64) in frozen_ids.iter().enumerate() {
            let pid = pid_u64 as u32;
            if let Some(live) = live_procs.iter().find(|p| p.pid == pid) {
                let wl_key = extract_process_whitelist_key(live);
                let is_wl = !wl_key.is_empty() && whitelist.contains(&wl_key);
                out.push(Self::prepare_process_row(live, is_wl, lang));
            } else if let Some(prev) = prev_rows
                .get(idx)
                .filter(|r| r.entity_id == pid_u64)
                .or_else(|| prev_rows.iter().find(|r| r.entity_id == pid_u64))
            {
                let idle_snap = ProcessSnap {
                    pid,
                    name: prev.raw_proc_name.clone(),
                    exe_path: prev.raw_exe_path.clone(),
                    cpu_pct: 0.0,
                    disk_read_bps: 0,
                    disk_write_bps: 0,
                    net_conns: 0,
                    remote_endpoints: String::new(),
                };
                let wl_key = extract_process_whitelist_key(&idle_snap);
                let is_wl = !wl_key.is_empty() && whitelist.contains(&wl_key);
                out.push(Self::prepare_process_row(&idle_snap, is_wl, lang));
            }
        }
        out
    }

    unsafe fn refresh_ui(&self, force_table: bool) {
        let now_ms = get_tick_ms();
        let paused = self.ctx.paused.load(Ordering::Relaxed);
        let idle_secs = if self.preview_mode {
            self.preview_idle_secs
        } else {
            self.ctx.current_idle_secs(now_ms)
        };
        let tab = self.active_tab.get();
        let lang = self.lang.get();
        let tick_num = self.timer_ticks.get();
        let (last_sig, pinned_opt) = {
            let meta = self.table_meta.borrow();
            (meta.last_sig, meta.pinned.clone())
        };
        let active_pin = pinned_opt.as_ref().filter(|p| p.tab == tab);
        let prev_rows_for_freeze = if active_pin.is_some() {
            self.table_meta.borrow().rows.clone()
        } else {
            Vec::new()
        };

        let (prev_paused, prev_pinned, prev_counts, prev_wl_count, prev_filters) = {
            let prev = self.header_snap.borrow();
            (
                prev.paused,
                prev.is_pinned,
                (
                    prev.inputs_count,
                    prev.spikes_count,
                    prev.procs_count,
                    prev.net_count,
                    prev.net_alerts_count,
                    prev.audit_count,
                    prev.debloat_count,
                ),
                prev.whitelist_count,
                (
                    prev.only_idle_filter,
                    prev.idle_threshold_secs,
                    prev.log_mouse_moves,
                ),
            )
        };

        let cur_inputs_filter = self.inputs_filter.get();
        let cur_network_filter = self.network_filter.get();
        let cur_audit_filter = self.audit_filter.get();

        let (new_snap, maybe_rows) = {
            let st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            let only_idle = st.config.only_idle_filter;
            let idle_thresh = st.config.idle_threshold_secs;
            let log_moves = st.config.log_mouse_moves;
            let wl_fp = whitelist_fingerprint(&st.whitelist);
            let wl_count = st.whitelist.len();

            let inputs_matching = st
                .inputs
                .iter()
                .filter(|e| {
                    (!only_idle || e.idle_secs_before >= idle_thresh)
                        && (log_moves
                            || e.kind != InputEventKind::MouseMove
                            || e.idle_secs_before >= 5)
                        && cur_inputs_filter.matches(e)
                })
                .count();
            let spikes_matching = st
                .spikes
                .iter()
                .filter(|s| !only_idle || s.idle_secs >= idle_thresh)
                .count();
            let procs_count = st.top_processes.len();
            let net_matching = st
                .net_connections
                .iter()
                .filter(|c| cur_network_filter.matches(c))
                .count();
            let audit_matching = st
                .audit_entries
                .iter()
                .filter(|e| cur_audit_filter.matches(e))
                .count();

            let snap = HeaderSnapshot {
                paused,
                is_pinned: active_pin.is_some(),
                idle_secs,
                sysmon_alive: st.sysmon_alive,
                inputmon_alive: st.inputmon_alive,
                touch_clicks_count: st.touch_clicks_count,
                injected_clicks_count: st.injected_clicks_count,
                hardware_mouse_clicks_count: st.hardware_mouse_clicks_count,
                bottom_screen_events_count: st.bottom_screen_events_count,
                only_idle_filter: only_idle,
                idle_threshold_secs: idle_thresh,
                log_mouse_moves: log_moves,
                total_cpu_pct: st.summary.total_cpu_pct,
                total_disk_read_bps: st.summary.total_disk_read_bps,
                total_disk_write_bps: st.summary.total_disk_write_bps,
                total_net_rx_bps: st.summary.total_net_rx_bps,
                total_net_tx_bps: st.summary.total_net_tx_bps,
                cpu_history: st.summary.cpu_history.iter().copied().collect(),
                disk_history: st.summary.disk_history.iter().copied().collect(),
                net_history: st.summary.net_history.iter().copied().collect(),
                inputs_count: inputs_matching,
                spikes_count: spikes_matching,
                procs_count,
                net_count: net_matching,
                net_alerts_count: st.net_alerts_count,
                audit_count: audit_matching,
                whitelist_count: wl_count,
                debloat_count: st.debloat_services.len(),
            };

            let new_sig = match tab {
                ViewTab::Inputs => ViewSignature::Inputs {
                    total_len: st.inputs.len(),
                    newest_id: st.inputs.front().map(|e| e.id).unwrap_or(0),
                    oldest_id: st.inputs.back().map(|e| e.id).unwrap_or(0),
                    only_idle,
                    log_moves,
                    inputs_filter: cur_inputs_filter,
                    wl_fp,
                },
                ViewTab::Spikes => ViewSignature::Spikes {
                    total_len: st.spikes.len(),
                    newest_id: st.spikes.front().map(|e| e.id).unwrap_or(0),
                    oldest_id: st.spikes.back().map(|e| e.id).unwrap_or(0),
                    only_idle,
                    wl_fp,
                },
                ViewTab::Processes => {
                    let bucket = match last_sig {
                        ViewSignature::Processes { sec_bucket, .. }
                            if !force_table && tick_num % 2 != 0 =>
                        {
                            sec_bucket
                        }
                        _ => tick_num / 2 + 1,
                    };
                    ViewSignature::Processes {
                        sec_bucket: bucket,
                        wl_fp,
                    }
                }
                ViewTab::Network => ViewSignature::Network {
                    fp: net_conn_fingerprint(&st.net_connections),
                    filter: cur_network_filter,
                    wl_fp,
                },
                ViewTab::Audit => ViewSignature::Audit {
                    fp: audit_fingerprint(&st.audit_entries),
                    filter: cur_audit_filter,
                },
                ViewTab::Debloat => ViewSignature::Debloat {
                    fp: debloat_fingerprint(&st.debloat_services),
                },
            };

            let rows = if let Some(pin) = active_pin {
                match tab {
                    ViewTab::Inputs => {
                        if force_table {
                            Some((
                                new_sig,
                                Self::build_frozen_input_rows(
                                    &pin.frozen_row_ids,
                                    &prev_rows_for_freeze,
                                    &st.inputs,
                                    lang,
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    ViewTab::Spikes => {
                        if force_table {
                            Some((
                                new_sig,
                                Self::build_frozen_spike_rows(
                                    &pin.frozen_row_ids,
                                    &prev_rows_for_freeze,
                                    &st.spikes,
                                    lang,
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    ViewTab::Processes => {
                        if force_table || new_sig != last_sig {
                            Some((
                                new_sig,
                                Self::build_frozen_process_rows(
                                    &pin.frozen_row_ids,
                                    &prev_rows_for_freeze,
                                    &st.top_processes,
                                    &st.whitelist,
                                    lang,
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    ViewTab::Network => {
                        if force_table || new_sig != last_sig {
                            Some((
                                new_sig,
                                Self::build_frozen_network_rows(
                                    &pin.frozen_row_ids,
                                    &prev_rows_for_freeze,
                                    &st.net_connections,
                                    &st.whitelist,
                                    lang,
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    ViewTab::Audit => {
                        if force_table || new_sig != last_sig {
                            Some((
                                new_sig,
                                Self::build_frozen_audit_rows(
                                    &pin.frozen_row_ids,
                                    &prev_rows_for_freeze,
                                    &st.audit_entries,
                                    lang,
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    ViewTab::Debloat => {
                        if force_table || new_sig != last_sig {
                            Some((
                                new_sig,
                                Self::build_frozen_debloat_rows(
                                    &pin.frozen_row_ids,
                                    &prev_rows_for_freeze,
                                    &st.debloat_services,
                                    lang,
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                }
            } else if force_table || new_sig != last_sig {
                let built: Vec<PreparedRow> = match tab {
                    ViewTab::Inputs => st
                        .inputs
                        .iter()
                        .filter(|e| {
                            (!only_idle || e.idle_secs_before >= idle_thresh)
                                && (log_moves
                                    || e.kind != InputEventKind::MouseMove
                                    || e.idle_secs_before >= 5)
                                && cur_inputs_filter.matches(e)
                        })
                        .take(MAX_DISPLAY_ROWS)
                        .map(|e| Self::prepare_input_row(e, lang))
                        .collect(),
                    ViewTab::Spikes => st
                        .spikes
                        .iter()
                        .filter(|s| !only_idle || s.idle_secs >= idle_thresh)
                        .take(MAX_DISPLAY_ROWS)
                        .map(|s| Self::prepare_spike_row(s, lang))
                        .collect(),
                    ViewTab::Processes => st
                        .top_processes
                        .iter()
                        .take(MAX_DISPLAY_ROWS)
                        .map(|p| {
                            let wl_key = extract_process_whitelist_key(p);
                            let is_wl = !wl_key.is_empty() && st.whitelist.contains(&wl_key);
                            Self::prepare_process_row(p, is_wl, lang)
                        })
                        .collect(),
                    ViewTab::Network => st
                        .net_connections
                        .iter()
                        .filter(|c| cur_network_filter.matches(c))
                        .take(MAX_DISPLAY_ROWS)
                        .map(|c| {
                            let wl_key = if !c.process_name.is_empty() {
                                normalize_process_key(&c.process_name)
                            } else {
                                normalize_process_key(&c.exe_path)
                            };
                            let is_wl = !wl_key.is_empty() && st.whitelist.contains(&wl_key);
                            Self::prepare_network_row(c, is_wl, lang)
                        })
                        .collect(),
                    ViewTab::Audit => st
                        .audit_entries
                        .iter()
                        .filter(|e| cur_audit_filter.matches(e))
                        .take(MAX_DISPLAY_ROWS)
                        .map(|e| Self::prepare_audit_row(e, lang))
                        .collect(),
                    ViewTab::Debloat => st
                        .debloat_services
                        .iter()
                        .map(|e| Self::prepare_debloat_row(e, lang))
                        .collect(),
                };
                Some((new_sig, built))
            } else {
                None
            };

            (snap, rows)
        };

        let new_counts = (
            new_snap.inputs_count,
            new_snap.spikes_count,
            new_snap.procs_count,
            new_snap.net_count,
            new_snap.net_alerts_count,
            new_snap.audit_count,
            new_snap.debloat_count,
        );
        let new_wl_count = new_snap.whitelist_count;
        let new_is_pinned = new_snap.is_pinned;
        let new_filters = (
            new_snap.only_idle_filter,
            new_snap.idle_threshold_secs,
            new_snap.log_mouse_moves,
        );
        *self.header_snap.borrow_mut() = new_snap;

        // Invalidate only the top dashboard header
        let hwnd = self.hwnd.get();
        if !hwnd.is_null() {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let hdr_rc = RECT {
                left: 0,
                top: 0,
                right: rc.right,
                bottom: self.header_height(),
            };
            let _ = InvalidateRect(hwnd, &hdr_rc, 0);
        }

        if force_table || paused != prev_paused {
            let _ = InvalidateRect(self.hwnd_btn_pause.get(), null(), 0);
        }
        if force_table || new_wl_count != prev_wl_count {
            let _ = InvalidateRect(self.hwnd_btn_whitelist.get(), null(), 0);
        }
        if force_table || new_is_pinned != prev_pinned {
            let _ = InvalidateRect(self.hwnd_btn_unpin.get(), null(), 0);
        }
        if force_table || new_filters != prev_filters {
            let _ = InvalidateRect(self.hwnd_chk_idle.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_chk_moves.get(), null(), 0);
        }
        if force_table || new_counts != prev_counts {
            let _ = InvalidateRect(self.hwnd_tab_inputs.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_tab_spikes.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_tab_procs.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_tab_network.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_tab_audit.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_tab_debloat.get(), null(), 0);
        }
        if force_table {
            let _ = InvalidateRect(self.hwnd_btn_arm.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_btn_save.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_btn_filter.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_btn_lang_pl.get(), null(), 0);
            let _ = InvalidateRect(self.hwnd_btn_lang_en.get(), null(), 0);
        }

        if let Some((sig, rows)) = maybe_rows {
            self.apply_listview_rows(sig, rows);
        }
    }

    unsafe fn apply_listview_rows(&self, new_sig: ViewSignature, rows: Vec<PreparedRow>) {
        let hwnd_lv = self.hwnd_list.get();
        if hwnd_lv.is_null() {
            return;
        }

        let saved_top_before = SendMessageW(hwnd_lv, LVM_GETTOPINDEX, 0, 0) as i32;

        let (old_cells, selected_id, is_pinned) = {
            let mut meta = self.table_meta.borrow_mut();
            let old = std::mem::take(&mut meta.cached_cells);
            meta.row_highlights = rows.iter().map(|r| r.highlight).collect();
            meta.row_ids = rows.iter().map(|r| r.entity_id).collect();
            meta.row_details = rows.iter().map(|r| r.detail_text.clone()).collect();
            meta.rows = rows.clone();
            meta.last_sig = new_sig;
            if let Some(init_idx) = self.initial_select_row.take() {
                if init_idx < meta.row_ids.len() {
                    meta.selected_id = Some(meta.row_ids[init_idx]);
                }
            }
            (old, meta.selected_id, meta.pinned.is_some())
        };

        let _ = SendMessageW(hwnd_lv, WM_SETREDRAW, 0, 0);

        let old_len = old_cells.len();
        let new_len = rows.len();

        if new_len < old_len {
            for idx in (new_len..old_len).rev() {
                let _ = SendMessageW(hwnd_lv, LVM_DELETEITEM, idx, 0);
            }
        }

        let mut new_cached_cells = Vec::with_capacity(new_len);
        let mut matched_sel_idx: Option<usize> = None;

        for (row_idx, row) in rows.into_iter().enumerate() {
            if Some(row.entity_id) == selected_id {
                matched_sel_idx = Some(row_idx);
            }

            if row_idx >= old_len {
                let first_text = row.cells.first().map(|s| s.as_str()).unwrap_or("");
                let mut wide0 = to_wide(first_text);
                let lvi = LVITEMW {
                    mask: LVIF_TEXT,
                    i_item: row_idx as i32,
                    i_sub_item: 0,
                    state: 0,
                    state_mask: 0,
                    psz_text: wide0.as_mut_ptr(),
                    cch_text_max: wide0.len() as i32,
                    i_image: 0,
                    l_param: 0,
                    i_indent: 0,
                    i_group_id: 0,
                    c_columns: 0,
                    pu_columns: null_mut(),
                    pi_col_fmt: null_mut(),
                    i_group: 0,
                };
                let _ = SendMessageW(
                    hwnd_lv,
                    LVM_INSERTITEMW,
                    0,
                    &lvi as *const LVITEMW as isize,
                );

                for (col_idx, cell_str) in row.cells.iter().enumerate().skip(1) {
                    self.set_listview_cell_text(hwnd_lv, row_idx, col_idx, cell_str);
                }
            } else {
                let prev_row = &old_cells[row_idx];
                for (col_idx, cell_str) in row.cells.iter().enumerate() {
                    if prev_row.get(col_idx).map(|s| s.as_str()) != Some(cell_str.as_str()) {
                        self.set_listview_cell_text(hwnd_lv, row_idx, col_idx, cell_str);
                    }
                }
            }

            new_cached_cells.push(row.cells);
        }

        self.table_meta.borrow_mut().cached_cells = new_cached_cells;

        if let Some(sel_idx) = matched_sel_idx {
            self.suppress_itemchanged.set(true);
            for idx in 0..new_len {
                let want_state = if idx == sel_idx {
                    LVIS_SELECTED | LVIS_FOCUSED
                } else {
                    0
                };
                let lvi = LVITEMW {
                    mask: LVIF_STATE,
                    i_item: idx as i32,
                    i_sub_item: 0,
                    state: want_state,
                    state_mask: LVIS_SELECTED | LVIS_FOCUSED,
                    psz_text: null_mut(),
                    cch_text_max: 0,
                    i_image: 0,
                    l_param: 0,
                    i_indent: 0,
                    i_group_id: 0,
                    c_columns: 0,
                    pu_columns: null_mut(),
                    pi_col_fmt: null_mut(),
                    i_group: 0,
                };
                let _ = SendMessageW(
                    hwnd_lv,
                    LVM_SETITEMSTATE,
                    idx,
                    &lvi as *const LVITEMW as isize,
                );
            }
            self.suppress_itemchanged.set(false);

            if GetFocus() != self.hwnd_inspector.get()
                && get_tick_ms() >= self.inspector_override_until_ms.get()
            {
                let insp_opt = self
                    .table_meta
                    .borrow()
                    .inspector_text_for_index(sel_idx, self.lang.get());
                if let Some(detail) = insp_opt {
                    self.set_inspector_text(&detail);
                }
            }
        }

        if is_pinned && old_len > 0 {
            let cur_top = SendMessageW(hwnd_lv, LVM_GETTOPINDEX, 0, 0) as i32;
            if cur_top != saved_top_before {
                let row_h = self.scale(26).max(18);
                let dy = (saved_top_before - cur_top) * row_h;
                let _ = SendMessageW(hwnd_lv, LVM_SCROLL, 0, dy as isize);
            }
        }

        let _ = SendMessageW(hwnd_lv, WM_SETREDRAW, 1, 0);
        self.fit_listview_columns();
        let _ = InvalidateRect(hwnd_lv, null(), 0);
    }

    unsafe fn set_listview_cell_text(&self, hwnd_lv: HWND, row: usize, col: usize, text: &str) {
        let mut wide = to_wide(text);
        let lvi = LVITEMW {
            mask: LVIF_TEXT,
            i_item: row as i32,
            i_sub_item: col as i32,
            state: 0,
            state_mask: 0,
            psz_text: wide.as_mut_ptr(),
            cch_text_max: wide.len() as i32,
            i_image: 0,
            l_param: 0,
            i_indent: 0,
            i_group_id: 0,
            c_columns: 0,
            pu_columns: null_mut(),
            pi_col_fmt: null_mut(),
            i_group: 0,
        };
        let _ = SendMessageW(
            hwnd_lv,
            LVM_SETITEMTEXTW,
            row,
            &lvi as *const LVITEMW as isize,
        );
    }

    unsafe fn on_paint(&self, hwnd: HWND) {
        let mut ps = PAINTSTRUCT {
            hdc: null_mut(),
            f_erase: 0,
            rc_paint: RECT::default(),
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0; 32],
        };
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc.is_null() {
            return;
        }

        let mut client_rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut client_rc);
        let w = (client_rc.right - client_rc.left).max(1);
        let h = (client_rc.bottom - client_rc.top).max(1);
        let hdr_h = self.header_height();

        // Double-buffer top dashboard header
        let mem_dc = CreateCompatibleDC(hdc);
        let mem_bmp = CreateCompatibleBitmap(hdc, w, hdr_h);
        if !mem_dc.is_null() && !mem_bmp.is_null() {
            let old_bmp = SelectObject(mem_dc, mem_bmp);
            self.paint_dashboard_header(mem_dc, w, hdr_h);
            let _ = BitBlt(hdc, 0, 0, w, hdr_h, mem_dc, 0, 0, SRCCOPY);
            let _ = SelectObject(mem_dc, old_bmp);
        }
        if !mem_bmp.is_null() {
            let _ = DeleteObject(mem_bmp);
        }
        if !mem_dc.is_null() {
            let _ = DeleteDC(mem_dc);
        }

        // Paint dark background for toolbar/tabs/inspector margins (WS_CLIPCHILDREN protects child controls)
        if ps.rc_paint.bottom > hdr_h {
            let lower_rc = RECT {
                left: 0,
                top: hdr_h,
                right: w,
                bottom: h,
            };
            let _ = FillRect(hdc, &lower_rc, self.gdi.br_bg_main);

            let pad = self.scale(10);
            let insp_h = self.inspector_height();
            let lv_top = hdr_h + self.toolbar_height() + self.tab_row_height() + self.scale(2);
            let insp_top = (h - self.scale(8) - insp_h).max(lv_top + self.scale(90));
            let lv_h = (insp_top - self.scale(6) - lv_top).max(self.scale(80));

            let lv_border_rc = RECT {
                left: pad,
                top: lv_top,
                right: w - pad,
                bottom: lv_top + lv_h,
            };
            let _ = FrameRect(hdc, &lv_border_rc, self.gdi.br_border);

            let insp_border_rc = RECT {
                left: pad,
                top: insp_top,
                right: w - pad,
                bottom: insp_top + insp_h,
            };
            let _ = FillRect(hdc, &insp_border_rc, self.gdi.br_bg_inspector);
            let _ = FrameRect(hdc, &insp_border_rc, self.gdi.br_border);
        }

        let _ = EndPaint(hwnd, &ps);
    }

    unsafe fn paint_dashboard_header(&self, hdc: HDC, w: i32, hdr_h: i32) {
        let snap = self.header_snap.borrow().clone();
        let lang = self.lang.get();
        let full_rc = RECT {
            left: 0,
            top: 0,
            right: w,
            bottom: hdr_h,
        };
        let _ = FillRect(hdc, &full_rc, self.gdi.br_bg_main);
        let _ = SetBkMode(hdc, TRANSPARENT);

        let pad = self.scale(10);

        // 1. Live Idle & Verdict Banner Card
        let banner_rc = RECT {
            left: pad,
            top: self.scale(6),
            right: w - pad,
            bottom: self.scale(78),
        };
        let _ = FillRect(hdc, &banner_rc, self.gdi.br_bg_card);
        let _ = FrameRect(hdc, &banner_rc, self.gdi.br_border);

        let accent_br = if snap.paused {
            self.gdi.br_accent_amber
        } else if snap.touch_clicks_count > 0 {
            self.gdi.br_accent_red
        } else if snap.injected_clicks_count > 0 {
            self.gdi.br_accent_purple
        } else if snap.bottom_screen_events_count > 0 {
            self.gdi.br_accent_amber
        } else {
            self.gdi.br_accent_green
        };
        let stripe_rc = RECT {
            left: banner_rc.left,
            top: banner_rc.top,
            right: banner_rc.left + self.scale(4),
            bottom: banner_rc.bottom,
        };
        let _ = FillRect(hdc, &stripe_rc, accent_br);

        let inner_left = banner_rc.left + self.scale(12);
        let inner_right = banner_rc.right - self.scale(10);

        // Banner Row 1: State + Idle duration + Sensor health
        let row1_top = banner_rc.top + self.scale(5);
        let row1_bottom = row1_top + self.scale(20);

        let (state_label, state_clr) = match (snap.paused, lang) {
            (true, Lang::Pl) => ("WSTRZYMANO (PAUZA)", CLR_ACCENT_AMBER_TEXT),
            (true, Lang::En) => ("PAUSED", CLR_ACCENT_AMBER_TEXT),
            (false, Lang::Pl) => ("MONITOROWANIE AKTYWNE", CLR_ACCENT_GREEN),
            (false, Lang::En) => ("MONITORING ACTIVE", CLR_ACCENT_GREEN),
        };
        let mut x_cursor = inner_left;
        x_cursor = self.draw_text_segment(
            hdc,
            self.gdi.font_banner,
            state_clr,
            x_cursor,
            row1_top,
            row1_bottom,
            inner_right,
            state_label,
        );
        x_cursor += self.scale(18);

        let idle_str = match lang {
            Lang::Pl => format!("Czas bezczynności: {}", format_idle(snap.idle_secs, lang)),
            Lang::En => format!("Idle time: {}", format_idle(snap.idle_secs, lang)),
        };
        x_cursor = self.draw_text_segment(
            hdc,
            self.gdi.font_banner,
            CLR_ACCENT_CYAN_TEXT,
            x_cursor,
            row1_top,
            row1_bottom,
            inner_right,
            &idle_str,
        );

        if snap.is_pinned {
            x_cursor += self.scale(14);
            let pin_badge = match lang {
                Lang::Pl => "📌 WIERSZ PRZYPIĘTY POD KURSOREM",
                Lang::En => "📌 ROW PINNED UNDER CURSOR",
            };
            x_cursor = self.draw_text_segment(
                hdc,
                self.gdi.font_bold,
                CLR_ACCENT_AMBER_TEXT,
                x_cursor,
                row1_top,
                row1_bottom,
                inner_right,
                pin_badge,
            );
        }

        let sensors_str = format!(
            "SysMon: {} • InputMon: {}",
            if snap.sysmon_alive { "OK" } else { "init" },
            if snap.inputmon_alive { "OK" } else { "init" }
        );
        let mut sensor_rc = RECT {
            left: x_cursor + self.scale(16),
            top: row1_top,
            right: inner_right,
            bottom: row1_bottom,
        };
        if sensor_rc.right > sensor_rc.left + self.scale(60) {
            let _ = SelectObject(hdc, self.gdi.font_ui);
            let _ = SetTextColor(hdc, CLR_TEXT_SECONDARY);
            let wide = to_wide(&sensors_str);
            let _ = DrawTextW(
                hdc,
                wide.as_ptr(),
                -1,
                &mut sensor_rc,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
        }

        // Banner Row 2: Click diagnosis counters
        let row2_top = row1_bottom + self.scale(2);
        let row2_bottom = row2_top + self.scale(19);
        let mut x2 = inner_left;

        let diag_prefix = match lang {
            Lang::Pl => "Diagnoza kliknięć:  ",
            Lang::En => "Click diagnosis:  ",
        };
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_bold,
            CLR_TEXT_SECONDARY,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            diag_prefix,
        );

        let touch_txt = match lang {
            Lang::Pl => format!("Dotyk (Ekran): {}", snap.touch_clicks_count),
            Lang::En => format!("Touch (Screen): {}", snap.touch_clicks_count),
        };
        let touch_clr = if snap.touch_clicks_count > 0 {
            CLR_ACCENT_RED_TEXT
        } else {
            CLR_TEXT_PRIMARY
        };
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_bold,
            touch_clr,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            &touch_txt,
        );
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_ui,
            CLR_TEXT_DIM,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            "   |   ",
        );

        let inj_txt = format!("Program (SendInput): {}", snap.injected_clicks_count);
        let inj_clr = if snap.injected_clicks_count > 0 {
            CLR_ACCENT_PURPLE_TEXT
        } else {
            CLR_TEXT_PRIMARY
        };
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_bold,
            inj_clr,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            &inj_txt,
        );
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_ui,
            CLR_TEXT_DIM,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            "   |   ",
        );

        let hid_txt = match lang {
            Lang::Pl => format!("Mysz HID: {}", snap.hardware_mouse_clicks_count),
            Lang::En => format!("HID Mouse: {}", snap.hardware_mouse_clicks_count),
        };
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_ui,
            CLR_TEXT_PRIMARY,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            &hid_txt,
        );
        x2 = self.draw_text_segment(
            hdc,
            self.gdi.font_ui,
            CLR_TEXT_DIM,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            "   |   ",
        );

        let bot_txt = match lang {
            Lang::Pl => format!("Dół ekranu: {}", snap.bottom_screen_events_count),
            Lang::En => format!("Bottom screen: {}", snap.bottom_screen_events_count),
        };
        let bot_clr = if snap.bottom_screen_events_count > 0 {
            CLR_ACCENT_ORANGE
        } else {
            CLR_TEXT_PRIMARY
        };
        let _ = self.draw_text_segment(
            hdc,
            self.gdi.font_bold,
            bot_clr,
            x2,
            row2_top,
            row2_bottom,
            inner_right,
            &bot_txt,
        );

        // Banner Row 3: Dynamic bilingual diagnostic hint
        let row3_top = row2_bottom + self.scale(2);
        let row3_bottom = banner_rc.bottom - self.scale(4);
        let (verdict_txt, verdict_clr) = diagnostic_verdict(
            lang,
            snap.touch_clicks_count,
            snap.injected_clicks_count,
            snap.bottom_screen_events_count,
            snap.spikes_count,
        );
        let mut verdict_rc = RECT {
            left: inner_left,
            top: row3_top,
            right: inner_right,
            bottom: row3_bottom,
        };
        let _ = SelectObject(hdc, self.gdi.font_bold);
        let _ = SetTextColor(hdc, verdict_clr);
        let wide_verdict = to_wide(verdict_txt);
        let _ = DrawTextW(
            hdc,
            wide_verdict.as_ptr(),
            -1,
            &mut verdict_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
        );

        // 2. Three Live Mini-Sparkline Cards
        let cards_top = self.scale(84);
        let cards_bottom = hdr_h - self.scale(2);
        let card_gap = self.scale(8);
        let avail_w = (w - 2 * pad - 2 * card_gap).max(120);
        let c1_w = avail_w / 3;
        let c2_w = avail_w / 3;
        let c3_w = avail_w - c1_w - c2_w;

        let rc_cpu = RECT {
            left: pad,
            top: cards_top,
            right: pad + c1_w,
            bottom: cards_bottom,
        };
        let rc_disk = RECT {
            left: rc_cpu.right + card_gap,
            top: cards_top,
            right: rc_cpu.right + card_gap + c2_w,
            bottom: cards_bottom,
        };
        let rc_net = RECT {
            left: rc_disk.right + card_gap,
            top: cards_top,
            right: rc_disk.right + card_gap + c3_w,
            bottom: cards_bottom,
        };

        let cpu_val_str = format!("{:.1}%", snap.total_cpu_pct);
        let cpu_norm: Vec<f32> = snap
            .cpu_history
            .iter()
            .map(|v| (*v / 100.0).clamp(0.0, 1.0))
            .collect();
        self.paint_sparkline_card(
            hdc,
            rc_cpu,
            "CPU %",
            &cpu_val_str,
            if snap.total_cpu_pct >= 50.0 {
                CLR_ACCENT_RED_TEXT
            } else {
                CLR_SPARK_CPU_LINE
            },
            &cpu_norm,
            self.gdi.br_spark_cpu_fill,
            self.gdi.pen_spark_cpu,
        );

        let disk_total = snap
            .total_disk_read_bps
            .saturating_add(snap.total_disk_write_bps);
        let disk_val_str = format_bytes_per_sec(disk_total);
        let disk_max = snap
            .disk_history
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .max(512 * 1024) as f32;
        let disk_norm: Vec<f32> = snap
            .disk_history
            .iter()
            .map(|v| ((*v as f32) / disk_max).clamp(0.0, 1.0))
            .collect();
        let disk_title = match lang {
            Lang::Pl => "Dysk R+W/s",
            Lang::En => "Disk R+W/s",
        };
        self.paint_sparkline_card(
            hdc,
            rc_disk,
            disk_title,
            &disk_val_str,
            CLR_SPARK_DISK_LINE,
            &disk_norm,
            self.gdi.br_spark_disk_fill,
            self.gdi.pen_spark_disk,
        );

        let net_total = snap
            .total_net_rx_bps
            .saturating_add(snap.total_net_tx_bps);
        let net_val_str = format_bytes_per_sec(net_total);
        let net_max = snap
            .net_history
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .max(64 * 1024) as f32;
        let net_norm: Vec<f32> = snap
            .net_history
            .iter()
            .map(|v| ((*v as f32) / net_max).clamp(0.0, 1.0))
            .collect();
        let net_title = match lang {
            Lang::Pl => "Sieć DL+UL/s",
            Lang::En => "Network DL+UL/s",
        };
        self.paint_sparkline_card(
            hdc,
            rc_net,
            net_title,
            &net_val_str,
            CLR_SPARK_NET_LINE,
            &net_norm,
            self.gdi.br_spark_net_fill,
            self.gdi.pen_spark_net,
        );
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_text_segment(
        &self,
        hdc: HDC,
        font: HFONT,
        color: u32,
        x: i32,
        top: i32,
        bottom: i32,
        max_right: i32,
        text: &str,
    ) -> i32 {
        if x >= max_right {
            return x;
        }
        let _ = SelectObject(hdc, font);
        let _ = SetTextColor(hdc, color);
        let wide = to_wide(text);

        let mut calc_rc = RECT {
            left: x,
            top,
            right: max_right,
            bottom,
        };
        let _ = DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut calc_rc,
            DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT,
        );
        let seg_w = (calc_rc.right - calc_rc.left).max(0);
        let mut draw_rc = RECT {
            left: x,
            top,
            right: (x + seg_w).min(max_right),
            bottom,
        };
        let _ = DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut draw_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
        );
        draw_rc.right
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn paint_sparkline_card(
        &self,
        hdc: HDC,
        rc: RECT,
        label: &str,
        live_value: &str,
        value_color: u32,
        samples: &[f32],
        fill_brush: HBRUSH,
        line_pen: HPEN,
    ) {
        let _ = FillRect(hdc, &rc, self.gdi.br_bg_card);
        let _ = FrameRect(hdc, &rc, self.gdi.br_border);

        let pad_x = self.scale(8);
        let title_top = rc.top + self.scale(3);
        let title_bottom = title_top + self.scale(17);

        let mut lbl_rc = RECT {
            left: rc.left + pad_x,
            top: title_top,
            right: rc.right - pad_x,
            bottom: title_bottom,
        };
        let _ = SelectObject(hdc, self.gdi.font_bold);
        let _ = SetTextColor(hdc, CLR_TEXT_SECONDARY);
        let wide_lbl = to_wide(label);
        let _ = DrawTextW(
            hdc,
            wide_lbl.as_ptr(),
            -1,
            &mut lbl_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        let mut val_rc = lbl_rc;
        let _ = SelectObject(hdc, self.gdi.font_banner);
        let _ = SetTextColor(hdc, value_color);
        let wide_val = to_wide(live_value);
        let _ = DrawTextW(
            hdc,
            wide_val.as_ptr(),
            -1,
            &mut val_rc,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        let plot_left = rc.left + pad_x;
        let plot_right = (rc.right - pad_x).max(plot_left + 8);
        let plot_top = title_bottom + self.scale(3);
        let plot_bottom = (rc.bottom - self.scale(5)).max(plot_top + 6);
        let plot_w = plot_right - plot_left;
        let plot_h = plot_bottom - plot_top;

        // Midline & baseline grid
        let old_pen = SelectObject(hdc, self.gdi.pen_spark_grid);
        let mid_y = plot_top + plot_h / 2;
        let _ = MoveToEx(hdc, plot_left, mid_y, null_mut());
        let _ = LineTo(hdc, plot_right, mid_y);
        let _ = MoveToEx(hdc, plot_left, plot_bottom, null_mut());
        let _ = LineTo(hdc, plot_right, plot_bottom);

        // Build smooth window of points (minimum 30 slots padded on left so short runs render cleanly)
        let slots = samples.len().clamp(30, HISTORY_LEN);
        let pad_zeros = slots.saturating_sub(samples.len());
        let mut curve_pts: Vec<POINT> = Vec::with_capacity(slots);
        let denom = (slots.saturating_sub(1)).max(1) as i32;

        for i in 0..slots {
            let val = if i < pad_zeros {
                0.0
            } else {
                samples[i - pad_zeros].clamp(0.0, 1.0)
            };
            let px = plot_left + ((i as i32) * plot_w) / denom;
            let py = plot_bottom - ((val * (plot_h as f32)).round() as i32).clamp(0, plot_h);
            curve_pts.push(POINT { x: px, y: py });
        }

        if curve_pts.len() >= 2 {
            // Filled polygon under sparkline curve
            let mut poly_pts: Vec<POINT> = Vec::with_capacity(curve_pts.len() + 2);
            poly_pts.push(POINT {
                x: plot_left,
                y: plot_bottom,
            });
            poly_pts.extend_from_slice(&curve_pts);
            poly_pts.push(POINT {
                x: plot_right,
                y: plot_bottom,
            });

            let null_pen = GetStockObject(NULL_PEN);
            let _ = SelectObject(hdc, null_pen);
            let old_br = SelectObject(hdc, fill_brush);
            let _ = Polygon(hdc, poly_pts.as_ptr(), poly_pts.len() as i32);
            let _ = SelectObject(hdc, old_br);

            // Crisp top signal polyline
            let _ = SelectObject(hdc, line_pen);
            let _ = Polyline(hdc, curve_pts.as_ptr(), curve_pts.len() as i32);
        }

        let _ = SelectObject(hdc, old_pen);
    }

    unsafe fn draw_icon_label_button(
        &self,
        hdc: HDC,
        rc: RECT,
        id: usize,
        label: &str,
        text_clr: u32,
        pressed: bool,
    ) {
        let _ = SelectObject(hdc, self.gdi.font_bold);
        let _ = SetTextColor(hdc, text_clr);
        let wide = to_wide(label);

        let icon_bmp = self.icons.for_button(id);
        let icon_sz = self.scale(TOOLBAR_ICON_PX);
        let left_pad = self.scale(8);
        let icon_gap = self.scale(6);
        let right_pad = self.scale(6);
        let press_off = if pressed { 1 } else { 0 };

        if icon_bmp.is_null() {
            let mut text_rc = RECT {
                left: rc.left + press_off,
                top: rc.top + press_off,
                right: rc.right + press_off,
                bottom: rc.bottom + press_off,
            };
            let _ = DrawTextW(
                hdc,
                wide.as_ptr(),
                -1,
                &mut text_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
            return;
        }

        // Measure label so the [icon + gap + label] group is centered when it fits
        let mut calc_rc = RECT {
            left: 0,
            top: 0,
            right: (rc.right - rc.left).max(1),
            bottom: (rc.bottom - rc.top).max(1),
        };
        let _ = DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut calc_rc,
            DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT,
        );
        let text_w = (calc_rc.right - calc_rc.left).max(0);
        let group_w = icon_sz + icon_gap + text_w;
        let btn_w = rc.right - rc.left;
        let start_x = rc.left + ((btn_w - group_w) / 2).max(left_pad) + press_off;
        let icon_y = rc.top + ((rc.bottom - rc.top) - icon_sz) / 2 + press_off;

        let mem_dc = CreateCompatibleDC(hdc);
        if !mem_dc.is_null() {
            let old_bmp = SelectObject(mem_dc, icon_bmp);
            let blend = BLENDFUNCTION {
                blend_op: AC_SRC_OVER,
                blend_flags: 0,
                source_constant_alpha: 255,
                alpha_format: AC_SRC_ALPHA,
            };
            let _ = AlphaBlend(
                hdc,
                start_x,
                icon_y,
                icon_sz,
                icon_sz,
                mem_dc,
                0,
                0,
                TOOLBAR_ICON_PX,
                TOOLBAR_ICON_PX,
                blend,
            );
            let _ = SelectObject(mem_dc, old_bmp);
            let _ = DeleteDC(mem_dc);
        }

        let mut text_rc = RECT {
            left: start_x + icon_sz + icon_gap,
            top: rc.top + press_off,
            right: rc.right - right_pad,
            bottom: rc.bottom + press_off,
        };
        if text_rc.right > text_rc.left {
            let _ = DrawTextW(
                hdc,
                wide.as_ptr(),
                -1,
                &mut text_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
        }
    }

    unsafe fn on_draw_item(&self, dis: &DRAWITEMSTRUCT) -> LRESULT {
        let hdc = dis.hdc;
        let rc = dis.rc_item;
        let id = dis.ctl_id as usize;
        let pressed = (dis.item_state & ODS_SELECTED) != 0;
        let lang = self.lang.get();
        let snap = self.header_snap.borrow().clone();

        let _ = SetBkMode(hdc, TRANSPARENT);

        match id {
            IDC_BTN_ARM | IDC_BTN_PAUSE | IDC_BTN_SAVE => {
                let (label, bg_br, border_br, text_clr) = match id {
                    IDC_BTN_ARM => (
                        match lang {
                            Lang::Pl => "Uzbrój / Wyczyść",
                            Lang::En => "Arm / Clear",
                        },
                        if pressed {
                            self.gdi.br_bg_btn_pressed
                        } else {
                            self.gdi.br_bg_btn_arm
                        },
                        self.gdi.br_accent_green,
                        CLR_TEXT_PRIMARY,
                    ),
                    IDC_BTN_PAUSE => {
                        if snap.paused {
                            (
                                match lang {
                                    Lang::Pl => "Wznów (PAUZA)",
                                    Lang::En => "Resume (PAUSED)",
                                },
                                if pressed {
                                    self.gdi.br_bg_btn_pressed
                                } else {
                                    self.gdi.br_bg_btn_paused
                                },
                                self.gdi.br_accent_amber,
                                CLR_ACCENT_AMBER_TEXT,
                            )
                        } else {
                            (
                                match lang {
                                    Lang::Pl => "Pauza / Wznów",
                                    Lang::En => "Pause / Resume",
                                },
                                if pressed {
                                    self.gdi.br_bg_btn_pressed
                                } else {
                                    self.gdi.br_bg_btn
                                },
                                self.gdi.br_border_light,
                                CLR_TEXT_PRIMARY,
                            )
                        }
                    }
                    _ => (
                        match lang {
                            Lang::Pl => "Zapisz raport .txt",
                            Lang::En => "Save .txt Report",
                        },
                        if pressed {
                            self.gdi.br_bg_btn_pressed
                        } else {
                            self.gdi.br_bg_btn
                        },
                        self.gdi.br_border_light,
                        CLR_TEXT_PRIMARY,
                    ),
                };

                let _ = FillRect(hdc, &rc, bg_br);
                let _ = FrameRect(hdc, &rc, border_br);
                self.draw_icon_label_button(hdc, rc, id, label, text_clr, pressed);
                1
            }

            IDC_BTN_WHITELIST => {
                let label = match lang {
                    Lang::Pl => format!("Biała lista ({})", snap.whitelist_count),
                    Lang::En => format!("Whitelist ({})", snap.whitelist_count),
                };
                let has_items = snap.whitelist_count > 0;
                let bg_br = if pressed {
                    self.gdi.br_bg_btn_pressed
                } else if has_items {
                    self.gdi.br_bg_btn_whitelist_active
                } else {
                    self.gdi.br_bg_btn
                };
                let border_br = if has_items {
                    self.gdi.br_accent_blue
                } else {
                    self.gdi.br_border_light
                };
                let text_clr = if has_items {
                    CLR_ACCENT_CYAN_TEXT
                } else {
                    CLR_TEXT_PRIMARY
                };

                let _ = FillRect(hdc, &rc, bg_br);
                let _ = FrameRect(hdc, &rc, border_br);
                self.draw_icon_label_button(hdc, rc, id, &label, text_clr, pressed);
                1
            }

            IDC_BTN_FILTER => {
                let (label, is_active_filter) = match self.active_tab.get() {
                    ViewTab::Inputs => {
                        let f = self.inputs_filter.get();
                        (f.label(lang), f != InputsFilter::All)
                    }
                    ViewTab::Network => {
                        let f = self.network_filter.get();
                        (f.label(lang), f != NetworkFilter::All)
                    }
                    ViewTab::Audit => {
                        let f = self.audit_filter.get();
                        (f.label(lang), f != AuditFilter::All)
                    }
                    _ => ("", false),
                };
                let bg_br = if pressed {
                    self.gdi.br_bg_btn_pressed
                } else if is_active_filter {
                    self.gdi.br_bg_btn_whitelist_active
                } else {
                    self.gdi.br_bg_btn
                };
                let border_br = if is_active_filter {
                    self.gdi.br_accent_blue
                } else {
                    self.gdi.br_border_light
                };
                let text_clr = if is_active_filter {
                    CLR_ACCENT_CYAN_TEXT
                } else {
                    CLR_TEXT_PRIMARY
                };
                let _ = FillRect(hdc, &rc, bg_br);
                let _ = FrameRect(hdc, &rc, border_br);
                let _ = SelectObject(
                    hdc,
                    if is_active_filter {
                        self.gdi.font_bold
                    } else {
                        self.gdi.font_ui
                    },
                );
                let _ = SetTextColor(hdc, text_clr);
                let wide = to_wide(&format!("▾ {}", label));
                let mut text_rc = RECT {
                    left: rc.left + self.scale(6),
                    top: rc.top,
                    right: rc.right - self.scale(6),
                    bottom: rc.bottom,
                };
                let _ = DrawTextW(
                    hdc,
                    wide.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
                1
            }

            IDC_BTN_UNPIN => {
                let label = match lang {
                    Lang::Pl => "📌 Odepnij wiersz",
                    Lang::En => "📌 Unpin row",
                };
                let bg_br = if pressed {
                    self.gdi.br_bg_btn_pressed
                } else {
                    self.gdi.br_bg_btn_paused
                };
                let _ = FillRect(hdc, &rc, bg_br);
                let _ = FrameRect(hdc, &rc, self.gdi.br_accent_amber);
                let _ = SelectObject(hdc, self.gdi.font_bold);
                let _ = SetTextColor(hdc, CLR_ACCENT_AMBER_TEXT);
                let wide = to_wide(label);
                let mut text_rc = rc;
                let _ = DrawTextW(
                    hdc,
                    wide.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
                1
            }

            IDC_CHK_IDLE | IDC_CHK_MOVES => {
                let (checked, label) = if id == IDC_CHK_IDLE {
                    (
                        snap.only_idle_filter,
                        match lang {
                            Lang::Pl => format!("Tylko w Idle (>= {}s)", snap.idle_threshold_secs),
                            Lang::En => format!("Idle only (>= {}s)", snap.idle_threshold_secs),
                        },
                    )
                } else {
                    (
                        snap.log_mouse_moves,
                        match lang {
                            Lang::Pl => "Loguj ruchy myszy".to_string(),
                            Lang::En => "Log mouse moves".to_string(),
                        },
                    )
                };

                let _ = FillRect(hdc, &rc, self.gdi.br_bg_main);
                let box_sz = self.scale(15);
                let box_top = rc.top + ((rc.bottom - rc.top) - box_sz) / 2;
                let box_rc = RECT {
                    left: rc.left + self.scale(4),
                    top: box_top,
                    right: rc.left + self.scale(4) + box_sz,
                    bottom: box_top + box_sz,
                };

                if checked {
                    let _ = FillRect(hdc, &box_rc, self.gdi.br_accent_blue);
                    let _ = FrameRect(hdc, &box_rc, self.gdi.br_accent_blue);
                    // Draw crisp white checkmark inside box_rc
                    let old_pen = SelectObject(hdc, self.gdi.pen_check_white);
                    let pts = [
                        POINT {
                            x: box_rc.left + self.scale(3),
                            y: box_rc.top + box_sz / 2,
                        },
                        POINT {
                            x: box_rc.left + box_sz * 2 / 5,
                            y: box_rc.bottom - self.scale(4),
                        },
                        POINT {
                            x: box_rc.right - self.scale(3),
                            y: box_rc.top + self.scale(3),
                        },
                    ];
                    let _ = Polyline(hdc, pts.as_ptr(), 3);
                    let _ = SelectObject(hdc, old_pen);
                } else {
                    let _ = FillRect(hdc, &box_rc, self.gdi.br_bg_card);
                    let _ = FrameRect(hdc, &box_rc, self.gdi.br_border_light);
                }

                let mut text_rc = RECT {
                    left: box_rc.right + self.scale(7),
                    top: rc.top,
                    right: rc.right,
                    bottom: rc.bottom,
                };
                let _ = SelectObject(
                    hdc,
                    if checked {
                        self.gdi.font_bold
                    } else {
                        self.gdi.font_ui
                    },
                );
                let _ = SetTextColor(
                    hdc,
                    if checked {
                        CLR_TEXT_PRIMARY
                    } else {
                        CLR_TEXT_SECONDARY
                    },
                );
                let wide = to_wide(&label);
                let _ = DrawTextW(
                    hdc,
                    wide.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
                1
            }

            IDC_TAB_INPUTS
            | IDC_TAB_SPIKES
            | IDC_TAB_PROCS
            | IDC_TAB_NETWORK
            | IDC_TAB_AUDIT
            | IDC_TAB_DEBLOAT => {
                let (tab_kind, title, has_alert) = match (id, lang) {
                    (IDC_TAB_DEBLOAT, _) => (
                        ViewTab::Debloat,
                        format!("Debloat ({})", snap.debloat_count),
                        false,
                    ),
                    (IDC_TAB_INPUTS, Lang::Pl) => (
                        ViewTab::Inputs,
                        format!("Kliknięcia i Mysz ({})", snap.inputs_count),
                        false,
                    ),
                    (IDC_TAB_INPUTS, Lang::En) => (
                        ViewTab::Inputs,
                        format!("Clicks & Mouse ({})", snap.inputs_count),
                        false,
                    ),
                    (IDC_TAB_SPIKES, Lang::Pl) => (
                        ViewTab::Spikes,
                        format!("Nagłe Skoki ({})", snap.spikes_count),
                        false,
                    ),
                    (IDC_TAB_SPIKES, Lang::En) => (
                        ViewTab::Spikes,
                        format!("Resource Spikes ({})", snap.spikes_count),
                        false,
                    ),
                    (IDC_TAB_PROCS, Lang::Pl) => (
                        ViewTab::Processes,
                        format!("Procesy ({})", snap.procs_count),
                        false,
                    ),
                    (IDC_TAB_PROCS, Lang::En) => (
                        ViewTab::Processes,
                        format!("Processes ({})", snap.procs_count),
                        false,
                    ),
                    (IDC_TAB_NETWORK, Lang::Pl) => {
                        let base = format!("Sieć ({})", snap.net_count);
                        if snap.net_alerts_count > 0 {
                            (
                                ViewTab::Network,
                                format!("{} • !{}", base, snap.net_alerts_count),
                                true,
                            )
                        } else {
                            (ViewTab::Network, base, false)
                        }
                    }
                    (IDC_TAB_NETWORK, Lang::En) => {
                        let base = format!("Network ({})", snap.net_count);
                        if snap.net_alerts_count > 0 {
                            (
                                ViewTab::Network,
                                format!("{} • !{}", base, snap.net_alerts_count),
                                true,
                            )
                        } else {
                            (ViewTab::Network, base, false)
                        }
                    }
                    (_, Lang::Pl) => (
                        ViewTab::Audit,
                        format!("Audyt ({})", snap.audit_count),
                        false,
                    ),
                    (_, Lang::En) => (
                        ViewTab::Audit,
                        format!("Audit ({})", snap.audit_count),
                        false,
                    ),
                };
                let is_active = self.active_tab.get() == tab_kind;

                let bg = if is_active {
                    self.gdi.br_bg_tab_active
                } else if pressed {
                    self.gdi.br_bg_btn_pressed
                } else {
                    self.gdi.br_bg_tab_inactive
                };
                let _ = FillRect(hdc, &rc, bg);
                let _ = FrameRect(hdc, &rc, self.gdi.br_border);

                if is_active {
                    let bar_rc = RECT {
                        left: rc.left + 1,
                        top: rc.bottom - self.scale(3),
                        right: rc.right - 1,
                        bottom: rc.bottom,
                    };
                    let bar_br = if has_alert {
                        self.gdi.br_accent_amber
                    } else {
                        self.gdi.br_accent_blue
                    };
                    let _ = FillRect(hdc, &bar_rc, bar_br);
                }

                let _ = SelectObject(
                    hdc,
                    if is_active || has_alert {
                        self.gdi.font_bold
                    } else {
                        self.gdi.font_ui
                    },
                );
                let _ = SetTextColor(
                    hdc,
                    if has_alert {
                        CLR_ACCENT_ORANGE
                    } else if is_active {
                        CLR_TEXT_PRIMARY
                    } else {
                        CLR_TEXT_SECONDARY
                    },
                );
                let wide = to_wide(&title);
                let mut text_rc = rc;
                let _ = DrawTextW(
                    hdc,
                    wide.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
                1
            }

            IDC_BTN_LANG_PL | IDC_BTN_LANG_EN => {
                let target_lang = if id == IDC_BTN_LANG_PL {
                    Lang::Pl
                } else {
                    Lang::En
                };
                let is_active = lang == target_lang;
                let label = if id == IDC_BTN_LANG_PL { "PL" } else { "EN" };

                let bg = if is_active {
                    self.gdi.br_row_selected
                } else if pressed {
                    self.gdi.br_bg_btn_pressed
                } else {
                    self.gdi.br_bg_tab_inactive
                };
                let border = if is_active {
                    self.gdi.br_accent_blue
                } else {
                    self.gdi.br_border
                };
                let _ = FillRect(hdc, &rc, bg);
                let _ = FrameRect(hdc, &rc, border);

                let _ = SelectObject(
                    hdc,
                    if is_active {
                        self.gdi.font_bold
                    } else {
                        self.gdi.font_ui
                    },
                );
                let _ = SetTextColor(
                    hdc,
                    if is_active {
                        CLR_TEXT_PRIMARY
                    } else {
                        CLR_TEXT_SECONDARY
                    },
                );
                let wide = to_wide(label);
                let mut text_rc = rc;
                let _ = DrawTextW(
                    hdc,
                    wide.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
                1
            }

            IDC_LISTVIEW => {
                if dis.item_id == u32::MAX {
                    return 0;
                }
                let row_idx = dis.item_id as usize;
                let tab = self.active_tab.get();
                let row_data = {
                    let meta = self.table_meta.borrow();
                    if row_idx >= meta.row_ids.len() {
                        None
                    } else {
                        let hl = meta
                            .row_highlights
                            .get(row_idx)
                            .copied()
                            .unwrap_or(RowHighlight::Normal);
                        let cells = meta.cached_cells.get(row_idx).cloned().unwrap_or_default();
                        let row_eid = meta.row_ids[row_idx];
                        let is_pinned_row = meta
                            .pinned
                            .as_ref()
                            .map(|p| p.tab == tab && (p.visual_row_index == row_idx || p.entity_id == row_eid))
                            .unwrap_or(false);
                        Some((hl, cells, is_pinned_row))
                    }
                };
                let Some((hl, cells, is_pinned_row)) = row_data else {
                    return 0;
                };

                let selected = (dis.item_state & ODS_SELECTED) != 0 || is_pinned_row;
                let bg_br = if is_pinned_row {
                    self.gdi.br_row_pinned
                } else if selected {
                    self.gdi.br_row_selected
                } else {
                    match hl {
                        RowHighlight::Normal => {
                            if row_idx % 2 == 0 {
                                self.gdi.br_row_even
                            } else {
                                self.gdi.br_row_odd
                            }
                        }
                        RowHighlight::TouchOrBottomIdle => self.gdi.br_row_touch,
                        RowHighlight::BottomZone => self.gdi.br_row_bottom,
                        RowHighlight::SoftwareInjected => self.gdi.br_row_injected,
                        RowHighlight::SpikeCpu => self.gdi.br_row_spike_cpu,
                        RowHighlight::SpikeDisk => self.gdi.br_row_spike_disk,
                        RowHighlight::SpikeNet => self.gdi.br_row_spike_net,
                        RowHighlight::ProcessHot => self.gdi.br_row_proc_hot,
                        RowHighlight::ProcessWhitelisted => self.gdi.br_row_whitelist,
                        RowHighlight::DebloatEnabled => self.gdi.br_row_bottom,
                        RowHighlight::DebloatDisabled => self.gdi.br_row_spike_disk,
                        RowHighlight::NetHigh => self.gdi.br_row_touch,
                        RowHighlight::NetWarning => self.gdi.br_row_bottom,
                        RowHighlight::NetInfo => self.gdi.br_row_spike_net,
                        RowHighlight::AuditUnsigned => self.gdi.br_row_touch,
                        RowHighlight::AuditValid => self.gdi.br_row_spike_disk,
                    }
                };
                let _ = FillRect(hdc, &rc, bg_br);

                let accent_br = if is_pinned_row {
                    Some(self.gdi.br_accent_amber)
                } else {
                    match hl {
                        RowHighlight::Normal => None,
                        RowHighlight::TouchOrBottomIdle => Some(self.gdi.br_accent_red),
                        RowHighlight::BottomZone => Some(self.gdi.br_accent_amber),
                        RowHighlight::SoftwareInjected => Some(self.gdi.br_accent_purple),
                        RowHighlight::SpikeCpu => Some(self.gdi.br_accent_blue),
                        RowHighlight::SpikeDisk => Some(self.gdi.br_accent_green),
                        RowHighlight::SpikeNet => Some(self.gdi.br_accent_amber),
                        RowHighlight::ProcessHot => Some(self.gdi.br_accent_blue_hot),
                        RowHighlight::ProcessWhitelisted => Some(self.gdi.br_border_light),
                        RowHighlight::DebloatEnabled => Some(self.gdi.br_accent_amber),
                        RowHighlight::DebloatDisabled => Some(self.gdi.br_accent_green),
                        RowHighlight::NetHigh => Some(self.gdi.br_accent_red),
                        RowHighlight::NetWarning => Some(self.gdi.br_accent_amber),
                        RowHighlight::NetInfo => Some(self.gdi.br_accent_amber),
                        RowHighlight::AuditUnsigned => Some(self.gdi.br_accent_red),
                        RowHighlight::AuditValid => Some(self.gdi.br_accent_green),
                    }
                };
                if let Some(abr) = accent_br {
                    let bar_w = if is_pinned_row {
                        self.scale(4)
                    } else {
                        self.scale(3)
                    };
                    let bar_rc = RECT {
                        left: rc.left,
                        top: rc.top,
                        right: (rc.left + bar_w).min(rc.right),
                        bottom: rc.bottom,
                    };
                    let _ = FillRect(hdc, &bar_rc, abr);
                }

                let old_pen = if is_pinned_row {
                    let p = SelectObject(hdc, self.gdi.pen_row_pinned_edge);
                    let _ = MoveToEx(hdc, rc.left, rc.top, null_mut());
                    let _ = LineTo(hdc, rc.right, rc.top);
                    let _ = MoveToEx(hdc, rc.left, rc.bottom - 1, null_mut());
                    let _ = LineTo(hdc, rc.right, rc.bottom - 1);
                    p
                } else if selected {
                    let p = SelectObject(hdc, self.gdi.pen_row_selected_edge);
                    let _ = MoveToEx(hdc, rc.left, rc.top, null_mut());
                    let _ = LineTo(hdc, rc.right, rc.top);
                    let _ = MoveToEx(hdc, rc.left, rc.bottom - 1, null_mut());
                    let _ = LineTo(hdc, rc.right, rc.bottom - 1);
                    p
                } else {
                    let p = SelectObject(hdc, self.gdi.pen_row_border);
                    let _ = MoveToEx(hdc, rc.left, rc.bottom - 1, null_mut());
                    let _ = LineTo(hdc, rc.right, rc.bottom - 1);
                    p
                };
                let _ = SelectObject(hdc, old_pen);

                let (base_fg, _) = hl.colors(row_idx);
                let pad_x = self.scale(8);
                let mut cur_x = rc.left;
                let specs = tab_columns(tab, lang);
                let col_count = specs.len().max(cells.len());

                for col_idx in 0..col_count {
                    let col_w = SendMessageW(dis.hwnd_item, LVM_GETCOLUMNWIDTH, col_idx, 0) as i32;
                    if col_w <= 0 {
                        continue;
                    }
                    let cell_left = cur_x + pad_x;
                    let cell_right = cur_x + col_w - pad_x;
                    cur_x += col_w;

                    if cell_right <= cell_left {
                        continue;
                    }
                    let Some(text) = cells.get(col_idx) else {
                        continue;
                    };
                    if text.is_empty() {
                        continue;
                    }

                    let is_right = specs
                        .get(col_idx)
                        .map(|c| (c.fmt & LVCFMT_RIGHT) != 0)
                        .unwrap_or(false);
                    let align = if is_right { DT_RIGHT } else { DT_LEFT };

                    let (font, fg_clr) = match (tab, col_idx) {
                        (ViewTab::Inputs, 0) | (ViewTab::Spikes, 0) => (
                            self.gdi.font_ui,
                            if selected {
                                CLR_TEXT_PRIMARY
                            } else {
                                CLR_TEXT_SECONDARY
                            },
                        ),
                        (ViewTab::Inputs, 3) => (
                            self.gdi.font_bold,
                            if hl == RowHighlight::Normal {
                                CLR_TEXT_PRIMARY
                            } else {
                                hl.semantic_text_color()
                            },
                        ),
                        (ViewTab::Inputs, 2) if hl != RowHighlight::Normal => {
                            (self.gdi.font_bold, hl.semantic_text_color())
                        }
                        (ViewTab::Spikes, 2) => (self.gdi.font_bold, hl.semantic_text_color()),
                        (ViewTab::Spikes, 3) => (self.gdi.font_bold, CLR_TEXT_PRIMARY),
                        (ViewTab::Processes, 1) if hl == RowHighlight::ProcessWhitelisted => (
                            self.gdi.font_ui,
                            if selected {
                                CLR_ACCENT_AMBER_TEXT
                            } else {
                                CLR_ROW_WHITELIST_FG
                            },
                        ),
                        (ViewTab::Processes, 1) if hl == RowHighlight::ProcessHot => {
                            (self.gdi.font_bold, CLR_TEXT_PRIMARY)
                        }
                        (ViewTab::Processes, 2) if hl == RowHighlight::ProcessHot => {
                            (self.gdi.font_bold, CLR_ACCENT_CYAN_TEXT)
                        }
                        (ViewTab::Network, 0) => (
                            self.gdi.font_bold,
                            match hl {
                                RowHighlight::NetHigh => CLR_ACCENT_RED_TEXT,
                                RowHighlight::NetWarning => CLR_ACCENT_ORANGE,
                                RowHighlight::NetInfo => CLR_ACCENT_AMBER_TEXT,
                                RowHighlight::ProcessWhitelisted => CLR_ROW_WHITELIST_FG,
                                _ => CLR_TEXT_SECONDARY,
                            },
                        ),
                        (ViewTab::Network, 1) => (
                            self.gdi.font_bold,
                            if hl == RowHighlight::ProcessWhitelisted {
                                CLR_ROW_WHITELIST_FG
                            } else {
                                CLR_TEXT_PRIMARY
                            },
                        ),
                        (ViewTab::Network, 5)
                            if matches!(
                                hl,
                                RowHighlight::NetHigh
                                    | RowHighlight::NetWarning
                                    | RowHighlight::NetInfo
                            ) =>
                        {
                            (self.gdi.font_ui, hl.semantic_text_color())
                        }
                        (ViewTab::Audit, 0) => {
                            let cat_clr = if text == "Autostart" || text == "Startup" {
                                CLR_ACCENT_PURPLE_TEXT
                            } else if text.starts_with("Usługa") || text.starts_with("3rd") {
                                CLR_ACCENT_CYAN_TEXT
                            } else {
                                CLR_ACCENT_RED_TEXT
                            };
                            (self.gdi.font_bold, cat_clr)
                        }
                        (ViewTab::Audit, 1) => (self.gdi.font_bold, CLR_TEXT_PRIMARY),
                        (ViewTab::Audit, 2) => (
                            self.gdi.font_bold,
                            match hl {
                                RowHighlight::AuditUnsigned => CLR_ACCENT_RED_TEXT,
                                RowHighlight::AuditValid => CLR_ACCENT_GREEN,
                                _ => CLR_TEXT_SECONDARY,
                            },
                        ),
                        (ViewTab::Debloat, 0) => {
                            let kind_clr = if text == "Rejestr" || text == "Registry" {
                                CLR_ACCENT_PURPLE_TEXT
                            } else {
                                CLR_ACCENT_CYAN_TEXT
                            };
                            (self.gdi.font_bold, kind_clr)
                        }
                        (ViewTab::Debloat, 1) => (self.gdi.font_bold, CLR_TEXT_PRIMARY),
                        (ViewTab::Debloat, 2) => (
                            self.gdi.font_bold,
                            match hl {
                                RowHighlight::DebloatEnabled => CLR_ACCENT_ORANGE,
                                RowHighlight::DebloatDisabled => CLR_ACCENT_GREEN,
                                _ => CLR_TEXT_SECONDARY,
                            },
                        ),
                        _ => (
                            self.gdi.font_ui,
                            if selected {
                                CLR_TEXT_PRIMARY
                            } else {
                                base_fg
                            },
                        ),
                    };

                    let _ = SelectObject(hdc, font);
                    let _ = SetTextColor(hdc, fg_clr);
                    let mut cell_rc = RECT {
                        left: cell_left,
                        top: rc.top,
                        right: cell_right,
                        bottom: rc.bottom - 1,
                    };
                    let display_cell_str = if is_pinned_row && col_idx == 0 {
                        format!("📌 {}", text)
                    } else {
                        text.clone()
                    };
                    let wide = to_wide(&display_cell_str);
                    let _ = DrawTextW(
                        hdc,
                        wide.as_ptr(),
                        -1,
                        &mut cell_rc,
                        align | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                    );
                }

                1
            }

            _ => 0,
        }
    }

    unsafe fn on_command(&self, id: usize, notify_code: u16) {
        if notify_code != 0 {
            return;
        }
        match id {
            IDC_BTN_ARM => {
                self.ctx.reset_and_arm(get_tick_ms());
                {
                    let mut meta = self.table_meta.borrow_mut();
                    meta.selected_id = None;
                    meta.pinned = None;
                }
                self.layout_children();
                let msg = match self.lang.get() {
                    Lang::Pl => "Liczniki i logi zostały wyczyszczone. Komputer uzbrojony — pozostaw go w bezczynności bez dotykania myszy i ekranu.",
                    Lang::En => "Counters and logs cleared. PC armed — leave it idle without touching the mouse or screen.",
                };
                self.set_inspector_feedback(msg);
                self.refresh_ui(true);
            }
            IDC_BTN_PAUSE => {
                let was_paused = self.ctx.paused.load(Ordering::SeqCst);
                self.ctx.paused.store(!was_paused, Ordering::SeqCst);
                self.refresh_ui(true);
            }
            IDC_BTN_SAVE => {
                self.save_report_dialog();
            }
            IDC_BTN_WHITELIST => {
                self.show_whitelist_toolbar_menu();
            }
            IDC_BTN_FILTER => {
                match self.active_tab.get() {
                    ViewTab::Inputs => self.inputs_filter.set(self.inputs_filter.get().next()),
                    ViewTab::Network => self.network_filter.set(self.network_filter.get().next()),
                    ViewTab::Audit => self.audit_filter.set(self.audit_filter.get().next()),
                    _ => {}
                }
                self.table_meta.borrow_mut().pinned = None;
                self.layout_children();
                self.refresh_ui(true);
            }
            IDC_BTN_UNPIN => {
                self.unpin_and_resume(false);
            }
            IDC_CHK_IDLE => {
                {
                    let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.config.only_idle_filter = !st.config.only_idle_filter;
                }
                self.table_meta.borrow_mut().pinned = None;
                self.layout_children();
                self.refresh_ui(true);
            }
            IDC_CHK_MOVES => {
                {
                    let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.config.log_mouse_moves = !st.config.log_mouse_moves;
                }
                self.table_meta.borrow_mut().pinned = None;
                self.layout_children();
                self.refresh_ui(true);
            }
            IDC_TAB_INPUTS => self.switch_tab(ViewTab::Inputs),
            IDC_TAB_SPIKES => self.switch_tab(ViewTab::Spikes),
            IDC_TAB_PROCS => self.switch_tab(ViewTab::Processes),
            IDC_TAB_NETWORK => self.switch_tab(ViewTab::Network),
            IDC_TAB_AUDIT => self.switch_tab(ViewTab::Audit),
            IDC_TAB_DEBLOAT => self.switch_tab(ViewTab::Debloat),
            IDC_BTN_LANG_PL => self.set_language(Lang::Pl),
            IDC_BTN_LANG_EN => self.set_language(Lang::En),
            _ => {}
        }
    }

    unsafe fn set_language(&self, lang: Lang) {
        if self.lang.get() == lang {
            return;
        }
        self.lang.set(lang);

        let hwnd = self.hwnd.get();
        if !hwnd.is_null() {
            let wide_title = to_wide(&Self::window_title(lang));
            let _ = SetWindowTextW(hwnd, wide_title.as_ptr());
        }

        self.rebuild_listview_columns();
        self.refresh_ui(true);

        if self.table_meta.borrow().selected_id.is_none() {
            self.set_inspector_text(Self::default_inspector_prompt(lang, self.active_tab.get()));
        }

        let _ = InvalidateRect(self.hwnd_btn_arm.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_pause.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_save.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_whitelist.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_filter.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_unpin.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_chk_idle.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_chk_moves.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_inputs.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_spikes.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_procs.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_network.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_audit.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_debloat.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_lang_pl.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_btn_lang_en.get(), null(), 0);
    }

    unsafe fn switch_tab(&self, tab: ViewTab) {
        if self.active_tab.get() == tab {
            return;
        }
        self.active_tab.set(tab);
        {
            let mut meta = self.table_meta.borrow_mut();
            meta.selected_id = None;
            meta.pinned = None;
        }
        if tab == ViewTab::Debloat && !self.preview_mode {
            crate::debloat::refresh_debloat_services(&self.ctx);
        } else if tab == ViewTab::Audit && !self.preview_mode && !self.audit_loaded.get() {
            crate::audit::refresh_audit_entries(&self.ctx);
            self.audit_loaded.set(true);
        }
        self.inspector_override_until_ms.set(0);
        self.layout_children();
        self.set_inspector_text(Self::default_inspector_prompt(self.lang.get(), tab));
        self.rebuild_listview_columns();
        self.refresh_ui(true);
        let hwnd = self.hwnd.get();
        if !hwnd.is_null() {
            let _ = InvalidateRect(hwnd, null(), 0);
        }
        let _ = InvalidateRect(self.hwnd_btn_filter.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_inputs.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_spikes.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_procs.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_network.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_audit.get(), null(), 0);
        let _ = InvalidateRect(self.hwnd_tab_debloat.get(), null(), 0);
    }

    unsafe fn hittest_listview_row(&self, client_pt: POINT) -> Option<usize> {
        let hwnd_lv = self.hwnd_list.get();
        if hwnd_lv.is_null() {
            return None;
        }
        let mut hti = LVHITTESTINFO {
            pt: client_pt,
            flags: 0,
            i_item: -1,
            i_sub_item: -1,
            i_group: 0,
        };
        let item = SendMessageW(
            hwnd_lv,
            LVM_HITTEST,
            0,
            &mut hti as *mut LVHITTESTINFO as isize,
        ) as i32;
        let resolved = if item >= 0 { item } else { hti.i_item };
        if resolved >= 0 {
            let idx = resolved as usize;
            if idx < self.table_meta.borrow().row_ids.len() {
                return Some(idx);
            }
        }
        None
    }

    unsafe fn select_single_listview_row(&self, target_idx: usize) {
        let hwnd_lv = self.hwnd_list.get();
        if hwnd_lv.is_null() {
            return;
        }
        let total = self.table_meta.borrow().row_ids.len();
        self.suppress_itemchanged.set(true);
        for idx in 0..total {
            let want = if idx == target_idx {
                LVIS_SELECTED | LVIS_FOCUSED
            } else {
                0
            };
            let lvi = LVITEMW {
                mask: LVIF_STATE,
                i_item: idx as i32,
                i_sub_item: 0,
                state: want,
                state_mask: LVIS_SELECTED | LVIS_FOCUSED,
                psz_text: null_mut(),
                cch_text_max: 0,
                i_image: 0,
                l_param: 0,
                i_indent: 0,
                i_group_id: 0,
                c_columns: 0,
                pu_columns: null_mut(),
                pi_col_fmt: null_mut(),
                i_group: 0,
            };
            let _ = SendMessageW(
                hwnd_lv,
                LVM_SETITEMSTATE,
                idx,
                &lvi as *const LVITEMW as isize,
            );
        }
        self.suppress_itemchanged.set(false);
    }

    unsafe fn pin_row_at_index(&self, idx: usize) -> bool {
        let hwnd_lv = self.hwnd_list.get();
        let top_idx = if !hwnd_lv.is_null() {
            SendMessageW(hwnd_lv, LVM_GETTOPINDEX, 0, 0) as i32
        } else {
            0
        };
        let lang = self.lang.get();
        let tab = self.active_tab.get();

        let (was_pinned, insp_opt) = {
            let mut meta = self.table_meta.borrow_mut();
            if idx >= meta.row_ids.len() {
                return false;
            }
            let was = meta.pinned.is_some();
            let eid = meta.row_ids[idx];
            let frozen_ids = meta.row_ids.clone();
            meta.selected_id = Some(eid);
            meta.pinned = Some(PinnedRowState {
                tab,
                entity_id: eid,
                visual_row_index: idx,
                top_index: top_idx,
                frozen_row_ids: frozen_ids,
            });
            (was, meta.inspector_text_for_index(idx, lang))
        };

        self.inspector_override_until_ms.set(0);
        if let Some(detail) = insp_opt {
            self.set_inspector_text(&detail);
        }
        self.header_snap.borrow_mut().is_pinned = true;
        if !was_pinned {
            self.layout_children();
        }
        let _ = InvalidateRect(self.hwnd_btn_unpin.get(), null(), 0);
        let _ = InvalidateRect(hwnd_lv, null(), 0);
        let hwnd = self.hwnd.get();
        if !hwnd.is_null() {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let hdr_rc = RECT {
                left: 0,
                top: 0,
                right: rc.right,
                bottom: self.header_height(),
            };
            let _ = InvalidateRect(hwnd, &hdr_rc, 0);
            let tab_bar_rc = RECT {
                left: 0,
                top: self.header_height() + self.toolbar_height(),
                right: rc.right,
                bottom: self.header_height() + self.toolbar_height() + self.tab_row_height() + 4,
            };
            let _ = InvalidateRect(hwnd, &tab_bar_rc, 0);
        }
        true
    }

    unsafe fn unpin_and_resume(&self, clear_selection: bool) {
        let had_pin = {
            let mut meta = self.table_meta.borrow_mut();
            let had = meta.pinned.take().is_some();
            if clear_selection {
                meta.selected_id = None;
            }
            meta.last_sig = ViewSignature::Empty;
            had
        };

        if clear_selection {
            let hwnd_lv = self.hwnd_list.get();
            if !hwnd_lv.is_null() {
                let total = self.table_meta.borrow().row_ids.len();
                self.suppress_itemchanged.set(true);
                for idx in 0..total {
                    let lvi = LVITEMW {
                        mask: LVIF_STATE,
                        i_item: idx as i32,
                        i_sub_item: 0,
                        state: 0,
                        state_mask: LVIS_SELECTED | LVIS_FOCUSED,
                        psz_text: null_mut(),
                        cch_text_max: 0,
                        i_image: 0,
                        l_param: 0,
                        i_indent: 0,
                        i_group_id: 0,
                        c_columns: 0,
                        pu_columns: null_mut(),
                        pi_col_fmt: null_mut(),
                        i_group: 0,
                    };
                    let _ = SendMessageW(
                        hwnd_lv,
                        LVM_SETITEMSTATE,
                        idx,
                        &lvi as *const LVITEMW as isize,
                    );
                }
                self.suppress_itemchanged.set(false);
            }
        }

        self.header_snap.borrow_mut().is_pinned = false;
        self.layout_children();
        self.refresh_ui(true);

        if had_pin {
            let msg = match self.lang.get() {
                Lang::Pl => "Odpięto wiersz — wznowiono automatyczne odświeżanie listy na żywo.",
                Lang::En => "Row unpinned — live list updates resumed.",
            };
            self.set_inspector_feedback(msg);
        } else if clear_selection {
            self.inspector_override_until_ms.set(0);
            self.set_inspector_text(Self::default_inspector_prompt(
                self.lang.get(),
                self.active_tab.get(),
            ));
        }

        let hwnd = self.hwnd.get();
        if !hwnd.is_null() {
            let _ = InvalidateRect(hwnd, null(), 0);
        }
    }

    unsafe fn show_row_context_menu(&self, row_idx: usize, screen_x: i32, screen_y: i32) {
        let lang = self.lang.get();
        let (row_opt, is_pinned) = {
            let meta = self.table_meta.borrow();
            (meta.rows.get(row_idx).cloned(), meta.pinned.is_some())
        };
        let Some(row) = row_opt else {
            return;
        };

        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return;
        }

        let full_row_str = format_full_row_clipboard(&row.cells);

        if let Some(info) = &row.debloat {
            let toggle_lbl = to_wide(debloat_toggle_menu_label(
                lang,
                info.kind,
                info.currently_enabled,
            ));
            let toggle_flags = if info.actionable {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED | MF_DISABLED
            };
            let _ = AppendMenuW(hmenu, toggle_flags, CMD_DEBLOAT_TOGGLE, toggle_lbl.as_ptr());
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            let disable_all_lbl = to_wide(debloat_disable_all_privacy_label(lang));
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_DEBLOAT_DISABLE_ALL_PRIVACY,
                disable_all_lbl.as_ptr(),
            );
            let refresh_lbl = to_wide(match lang {
                Lang::Pl => "Odśwież status",
                Lang::En => "Refresh status",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_DEBLOAT_REFRESH, refresh_lbl.as_ptr());
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        }

        let copy_full_lbl = to_wide(match lang {
            Lang::Pl => "Kopiuj cały wiersz",
            Lang::En => "Copy full row",
        });
        let _ = AppendMenuW(hmenu, MF_STRING, CMD_COPY_FULL_ROW, copy_full_lbl.as_ptr());

        if !row.copy_fields.is_empty() {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            for (idx, (field_name, field_val)) in row.copy_fields.iter().enumerate() {
                if field_val.is_empty() {
                    continue;
                }
                let lbl = format_copy_field_menu_label(lang, field_name, field_val);
                let wide_lbl = to_wide(&lbl);
                let _ = AppendMenuW(
                    hmenu,
                    MF_STRING,
                    CMD_COPY_FIELD_BASE + idx,
                    wide_lbl.as_ptr(),
                );
            }
        }

        let resolved_exe_path: String = if !row.raw_exe_path.is_empty() {
            row.raw_exe_path.clone()
        } else if !row.raw_proc_name.is_empty() {
            let target_key = normalize_process_key(&row.raw_proc_name);
            if target_key.is_empty() {
                String::new()
            } else {
                let st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                st.top_processes
                    .iter()
                    .find(|p| {
                        !p.exe_path.is_empty()
                            && normalize_process_key(&p.name) == target_key
                    })
                    .map(|p| p.exe_path.clone())
                    .unwrap_or_default()
            }
        } else {
            String::new()
        };

        if !resolved_exe_path.is_empty() {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            let open_exp_lbl = to_wide(match lang {
                Lang::Pl => "Otwórz lokalizację pliku w Eksploratorze",
                Lang::En => "Open file location in Explorer",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_OPEN_EXPLORER, open_exp_lbl.as_ptr());
            let sha_lbl = to_wide(match lang {
                Lang::Pl => "Kopiuj SHA-256 pliku .exe",
                Lang::En => "Copy .exe SHA-256 hash",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_COPY_SHA256, sha_lbl.as_ptr());
        }

        if self.active_tab.get() == ViewTab::Audit {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            let audit_ref_lbl = to_wide(match lang {
                Lang::Pl => "Odśwież audyt",
                Lang::En => "Refresh audit",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_AUDIT_REFRESH, audit_ref_lbl.as_ptr());
        }

        let currently_whitelisted = if !row.whitelist_key.is_empty() {
            let st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.is_whitelisted(&row.whitelist_key)
        } else {
            false
        };

        if !row.whitelist_key.is_empty() {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            let key_esc = escape_menu_ampersands(&row.whitelist_key);
            let wl_label = match (currently_whitelisted, lang) {
                (false, Lang::Pl) => {
                    format!("Dodaj \"{}\" do białej listy (ignoruj)", key_esc)
                }
                (false, Lang::En) => format!("Add \"{}\" to whitelist (ignore)", key_esc),
                (true, Lang::Pl) => format!("Usuń \"{}\" z białej listy", key_esc),
                (true, Lang::En) => format!("Remove \"{}\" from whitelist", key_esc),
            };
            let wide_wl = to_wide(&wl_label);
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_WHITELIST, wide_wl.as_ptr());
        }

        if is_pinned {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            let unpin_lbl = to_wide(match lang {
                Lang::Pl => "Odepnij wiersz (wznów listę)",
                Lang::En => "Unpin row (resume list)",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_UNPIN_ROW, unpin_lbl.as_ptr());
        }

        let cmd = TrackPopupMenuEx(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            screen_x,
            screen_y,
            self.hwnd.get(),
            null(),
        ) as usize;
        let _ = DestroyMenu(hmenu);

        if cmd == 0 {
            return;
        }

        if cmd == CMD_COPY_FULL_ROW {
            if copy_text_to_clipboard(self.hwnd.get(), &full_row_str) {
                let preview = truncate_menu_preview(&full_row_str, 96);
                let msg = match lang {
                    Lang::Pl => format!("✓ Skopiowano cały wiersz do schowka: {}", preview),
                    Lang::En => format!("✓ Copied full row to clipboard: {}", preview),
                };
                self.set_inspector_feedback(&msg);
            }
        } else if cmd >= CMD_COPY_FIELD_BASE
            && (cmd - CMD_COPY_FIELD_BASE) < row.copy_fields.len()
        {
            let (field_name, field_val) = &row.copy_fields[cmd - CMD_COPY_FIELD_BASE];
            if copy_text_to_clipboard(self.hwnd.get(), field_val) {
                let msg = match lang {
                    Lang::Pl => format!("✓ Skopiowano do schowka [{}]: {}", field_name, field_val),
                    Lang::En => format!("✓ Copied to clipboard [{}]: {}", field_name, field_val),
                };
                self.set_inspector_feedback(&msg);
            }
        } else if cmd == CMD_TOGGLE_WHITELIST && !row.whitelist_key.is_empty() {
            let persist = !self.preview_mode;
            if currently_whitelisted {
                self.ctx
                    .remove_process_from_whitelist(&row.whitelist_key, persist);
                self.refresh_ui(true);
                let msg = match lang {
                    Lang::Pl => format!(
                        "Usunięto proces \"{}\" z białej listy — monitorowanie wznowione.",
                        row.whitelist_key
                    ),
                    Lang::En => format!(
                        "Removed \"{}\" from whitelist — monitoring resumed.",
                        row.whitelist_key
                    ),
                };
                self.set_inspector_feedback(&msg);
            } else {
                self.ctx
                    .add_process_to_whitelist(&row.whitelist_key, persist);
                if self.active_tab.get() == ViewTab::Spikes {
                    self.table_meta.borrow_mut().pinned = None;
                    self.layout_children();
                }
                self.refresh_ui(true);
                let msg = match lang {
                    Lang::Pl => format!(
                        "Dodano \"{}\" do białej listy (skoki zasobów i ostrzeżenia ignorowane).",
                        row.whitelist_key
                    ),
                    Lang::En => format!(
                        "Added \"{}\" to whitelist (resource spikes & warnings ignored).",
                        row.whitelist_key
                    ),
                };
                self.set_inspector_feedback(&msg);
            }
        } else if cmd == CMD_OPEN_EXPLORER && !resolved_exe_path.is_empty() {
            let ok = open_file_in_explorer(self.hwnd.get(), &resolved_exe_path);
            let msg = match (ok, lang) {
                (true, Lang::Pl) => format!("✓ Otwarto lokalizację w Eksploratorze: {}", resolved_exe_path),
                (true, Lang::En) => format!("✓ Opened file location in Explorer: {}", resolved_exe_path),
                (false, Lang::Pl) => format!("✕ Nie udało się otworzyć Eksploratora dla: {}", resolved_exe_path),
                (false, Lang::En) => format!("✕ Failed to open Explorer for: {}", resolved_exe_path),
            };
            self.set_inspector_feedback(&msg);
        } else if cmd == CMD_COPY_SHA256 && !resolved_exe_path.is_empty() {
            match sha256_file_hex(&resolved_exe_path) {
                Ok(hash) => {
                    let _ = copy_text_to_clipboard(self.hwnd.get(), &hash);
                    let msg = match lang {
                        Lang::Pl => format!("✓ Skopiowano SHA-256 ({}): {}", resolved_exe_path, hash),
                        Lang::En => format!("✓ Copied SHA-256 ({}): {}", resolved_exe_path, hash),
                    };
                    self.set_inspector_feedback(&msg);
                }
                Err(err) => {
                    let msg = match lang {
                        Lang::Pl => format!("✕ Błąd obliczania SHA-256 ({}): {}", resolved_exe_path, err),
                        Lang::En => format!("✕ SHA-256 error ({}): {}", resolved_exe_path, err),
                    };
                    self.set_inspector_feedback(&msg);
                }
            }
        } else if cmd == CMD_AUDIT_REFRESH {
            self.refresh_audit_now(true);
        } else if cmd == CMD_UNPIN_ROW {
            self.unpin_and_resume(false);
        } else if cmd == CMD_DEBLOAT_TOGGLE {
            if let Some(info) = &row.debloat {
                self.confirm_and_toggle_service(info);
            }
        } else if cmd == CMD_DEBLOAT_DISABLE_ALL_PRIVACY {
            self.confirm_and_disable_all_privacy_marketing();
        } else if cmd == CMD_DEBLOAT_REFRESH {
            self.refresh_debloat_now(true);
        }
    }

    unsafe fn refresh_audit_now(&self, announce: bool) {
        if !self.preview_mode {
            crate::audit::refresh_audit_entries(&self.ctx);
            self.audit_loaded.set(true);
        }
        self.refresh_ui(true);
        if announce {
            let count = self
                .ctx
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .audit_entries
                .len();
            let msg = match self.lang.get() {
                Lang::Pl => format!("✓ Odświeżono audyt bezpieczeństwa ({} pozycji).", count),
                Lang::En => format!("✓ Refreshed security audit ({} entries).", count),
            };
            self.set_inspector_feedback(&msg);
        }
    }

    unsafe fn refresh_debloat_now(&self, announce: bool) {
        if !self.preview_mode {
            crate::debloat::refresh_debloat_services(&self.ctx);
        }
        self.refresh_ui(true);
        if announce {
            let count = self
                .ctx
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .debloat_services
                .len();
            let msg = match self.lang.get() {
                Lang::Pl => format!("✓ Odświeżono status pozycji Debloat ({}).", count),
                Lang::En => format!("✓ Refreshed Debloat item status ({}).", count),
            };
            self.set_inspector_feedback(&msg);
        }
    }

    unsafe fn confirm_and_disable_all_privacy_marketing(&self) {
        let lang = self.lang.get();
        let caption = to_wide(&format!("{} — Debloat", APP_NAME));
        let prompt = match lang {
            Lang::Pl => "Czy na pewno wyłączyć całą telemetrię i zgody marketingowe Microsoft?\r\n\r\nZostaną zablokowane:\r\n• Usługi telemetrii Windows (DiagTrack, dmwappushservice, DiagSvc, WerSvc)\r\n• Poziom telemetrii i diagnostyki Microsoft (AllowTelemetry)\r\n• Identyfikator reklamowy (Advertising ID) i dopasowane reklamy\r\n• Spersonalizowane wskazówki (Tailored Experiences) i sugestie w menu Start / Ustawieniach / ekranie blokady\r\n• Zapytania o opinie (Feedback), śledzenie uruchamiania aplikacji, Windows Copilot i Recall\r\n\r\nWpisy bieżącego użytkownika (HKCU) zadziałają od razu; pozycje [Admin] (HKLM i usługi) wymagają uruchomienia Idle Guardian jako Administrator.\r\nKażdą pozycję można później osobno przywrócić.",
            Lang::En => "Disable all Microsoft telemetry and marketing consents?\r\n\r\nThis will block:\r\n• Windows telemetry services (DiagTrack, dmwappushservice, DiagSvc, WerSvc)\r\n• Diagnostic data & telemetry policy (AllowTelemetry)\r\n• Advertising ID & targeted ads\r\n• Tailored Experiences and Start Menu / Settings / Lock Screen recommendations\r\n• Feedback prompts, app launch tracking, Windows Copilot, and Recall\r\n\r\nCurrent-user (HKCU) entries apply immediately; [Admin] entries (HKLM & services) require running Idle Guardian as Administrator.\r\nEvery item can be individually restored later.",
        };
        let wide_prompt = to_wide(prompt);
        let answer = MessageBoxW(
            self.hwnd.get(),
            wide_prompt.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONQUESTION,
        );
        if answer != IDYES {
            return;
        }

        let (ok_count, fail_count, summary) = if self.preview_mode {
            let mut disabled_n = 0usize;
            {
                let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                for entry in &mut st.debloat_services {
                    if entry.is_privacy_marketing
                        && entry.start_mode != ServiceStartMode::NotInstalled
                    {
                        entry.start_mode = ServiceStartMode::Disabled;
                        entry.run_state = ServiceRunState::Stopped;
                        if entry.kind == DebloatKind::Registry {
                            entry.registry_disabled = Some(true);
                        }
                        disabled_n += 1;
                    }
                }
            }
            let msg = match lang {
                Lang::Pl => format!(
                    "(Tryb podglądu — symulacja, system nie został zmieniony) Wyłączono {} pozycji telemetrii i zgód marketingowych Microsoft.",
                    disabled_n
                ),
                Lang::En => format!(
                    "(Preview mode — simulated, system unchanged) Disabled {} Microsoft telemetry & marketing consent items.",
                    disabled_n
                ),
            };
            (disabled_n, 0usize, msg)
        } else {
            let res = crate::debloat::disable_all_privacy_marketing(lang);
            crate::debloat::refresh_debloat_services(&self.ctx);
            res
        };

        self.refresh_ui(true);
        let prefix = if fail_count == 0 { "✓" } else { "!" };
        self.set_inspector_feedback(&format!("{} {}", prefix, summary));
        let icon = if fail_count == 0 && ok_count > 0 {
            MB_ICONINFORMATION
        } else {
            MB_ICONWARNING
        };
        let wide_summary = to_wide(&summary);
        let _ = MessageBoxW(
            self.hwnd.get(),
            wide_summary.as_ptr(),
            caption.as_ptr(),
            icon,
        );
    }

    unsafe fn confirm_and_toggle_service(&self, info: &DebloatRowInfo) {
        let lang = self.lang.get();
        let caption = to_wide(&format!("{} — Debloat", APP_NAME));

        if !info.actionable {
            let msg = match lang {
                Lang::Pl => format!(
                    "Pozycja „{}” ({}) nie jest zainstalowana w tym systemie lub jej status jest nieznany — brak dostępnej akcji.",
                    info.display_name, info.service_name
                ),
                Lang::En => format!(
                    "The \"{}\" ({}) item is not installed on this system or its status is unknown — no action available.",
                    info.display_name, info.service_name
                ),
            };
            let wide_msg = to_wide(&msg);
            let _ = MessageBoxW(
                self.hwnd.get(),
                wide_msg.as_ptr(),
                caption.as_ptr(),
                MB_ICONINFORMATION,
            );
            return;
        }

        let disable = info.currently_enabled;
        let prompt = debloat_confirm_prompt(
            lang,
            info.kind,
            &info.display_name,
            &info.service_name,
            disable,
            info.requires_admin,
            &info.impact,
        );
        let wide_prompt = to_wide(&prompt);
        let answer = MessageBoxW(
            self.hwnd.get(),
            wide_prompt.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONQUESTION,
        );
        if answer != IDYES {
            return;
        }

        let result: Result<String, String> = if self.preview_mode {
            {
                let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = st
                    .debloat_services
                    .iter_mut()
                    .find(|e| e.service_name.eq_ignore_ascii_case(&info.service_name))
                {
                    if disable {
                        entry.start_mode = ServiceStartMode::Disabled;
                        entry.run_state = ServiceRunState::Stopped;
                        if entry.kind == DebloatKind::Registry {
                            entry.registry_disabled = Some(true);
                        }
                    } else {
                        entry.start_mode = ServiceStartMode::Auto;
                        entry.run_state = ServiceRunState::Running;
                        if entry.kind == DebloatKind::Registry {
                            entry.registry_disabled = Some(false);
                        }
                    }
                }
            }
            let kind_lbl = info.kind.label(lang);
            Ok(match (disable, lang) {
                (true, Lang::Pl) => format!(
                    "(Tryb podglądu — symulacja, system nie został zmieniony) {}: {} — wyłączono.",
                    kind_lbl, info.service_name
                ),
                (true, Lang::En) => format!(
                    "(Preview mode — simulated, system unchanged) {}: {} — disabled.",
                    kind_lbl, info.service_name
                ),
                (false, Lang::Pl) => format!(
                    "(Tryb podglądu — symulacja, system nie został zmieniony) {}: {} — włączono.",
                    kind_lbl, info.service_name
                ),
                (false, Lang::En) => format!(
                    "(Preview mode — simulated, system unchanged) {}: {} — enabled.",
                    kind_lbl, info.service_name
                ),
            })
        } else {
            crate::debloat::set_service_disabled(&info.service_name, disable, lang)
        };

        if !self.preview_mode {
            crate::debloat::refresh_debloat_services(&self.ctx);
        }
        self.refresh_ui(true);

        match result {
            Ok(msg) => {
                self.set_inspector_feedback(&format!("✓ {}", msg));
            }
            Err(err) => {
                self.set_inspector_feedback(&format!("✕ {}", err));
                let wide_err = to_wide(&err);
                let _ = MessageBoxW(
                    self.hwnd.get(),
                    wide_err.as_ptr(),
                    caption.as_ptr(),
                    MB_ICONWARNING,
                );
            }
        }
    }

    unsafe fn show_empty_area_context_menu(&self, screen_x: i32, screen_y: i32) {
        let is_debloat = self.active_tab.get() == ViewTab::Debloat;
        let is_audit = self.active_tab.get() == ViewTab::Audit;
        let is_pinned = self.table_meta.borrow().pinned.is_some();
        if !is_debloat && !is_audit && !is_pinned {
            return;
        }
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return;
        }
        let lang = self.lang.get();
        if is_debloat {
            let disable_all_lbl = to_wide(debloat_disable_all_privacy_label(lang));
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                CMD_DEBLOAT_DISABLE_ALL_PRIVACY,
                disable_all_lbl.as_ptr(),
            );
            let refresh_lbl = to_wide(match lang {
                Lang::Pl => "Odśwież status",
                Lang::En => "Refresh status",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_DEBLOAT_REFRESH, refresh_lbl.as_ptr());
        } else if is_audit {
            let audit_ref_lbl = to_wide(match lang {
                Lang::Pl => "Odśwież audyt",
                Lang::En => "Refresh audit",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_AUDIT_REFRESH, audit_ref_lbl.as_ptr());
        }
        if is_pinned {
            if is_debloat || is_audit {
                let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            }
            let unpin_lbl = to_wide(match lang {
                Lang::Pl => "Odepnij wiersz (wznów listę)",
                Lang::En => "Unpin row (resume list)",
            });
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_UNPIN_ROW, unpin_lbl.as_ptr());
        }
        let cmd = TrackPopupMenuEx(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            screen_x,
            screen_y,
            self.hwnd.get(),
            null(),
        ) as usize;
        let _ = DestroyMenu(hmenu);
        if cmd == CMD_UNPIN_ROW {
            self.unpin_and_resume(true);
        } else if cmd == CMD_DEBLOAT_DISABLE_ALL_PRIVACY {
            self.confirm_and_disable_all_privacy_marketing();
        } else if cmd == CMD_DEBLOAT_REFRESH {
            self.refresh_debloat_now(true);
        } else if cmd == CMD_AUDIT_REFRESH {
            self.refresh_audit_now(true);
        }
    }

    unsafe fn show_whitelist_toolbar_menu(&self) {
        let lang = self.lang.get();
        let entries: Vec<String> = {
            let st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.whitelist.iter().cloned().collect()
        };

        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return;
        }

        if entries.is_empty() {
            let empty_hint = to_wide(match lang {
                Lang::Pl => {
                    "Biała lista jest pusta (kliknij PPM na dowolny wiersz, aby dodać proces)"
                }
                Lang::En => {
                    "Whitelist is empty (right-click any table row to ignore a process)"
                }
            });
            let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED | MF_DISABLED, 0, empty_hint.as_ptr());
        } else {
            for (idx, proc_key) in entries.iter().take(250).enumerate() {
                let esc = escape_menu_ampersands(proc_key);
                let lbl = match lang {
                    Lang::Pl => format!("✕ Usuń: {}", esc),
                    Lang::En => format!("✕ Remove: {}", esc),
                };
                let wide = to_wide(&lbl);
                let _ = AppendMenuW(hmenu, MF_STRING, CMD_WL_REMOVE_BASE + idx, wide.as_ptr());
            }
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            let clear_lbl = match lang {
                Lang::Pl => format!("Wyczyść całą białą listę ({})", entries.len()),
                Lang::En => format!("Clear entire whitelist ({})", entries.len()),
            };
            let wide_clear = to_wide(&clear_lbl);
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_WL_CLEAR_ALL, wide_clear.as_ptr());
        }

        let mut btn_rc = RECT::default();
        let (mx, my) = if !self.hwnd_btn_whitelist.get().is_null()
            && GetWindowRect(
                self.hwnd_btn_whitelist.get(),
                &mut btn_rc as *mut RECT as *mut c_void,
            ) != 0
        {
            (btn_rc.left, btn_rc.bottom + 2)
        } else {
            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt as *mut POINT as *mut c_void);
            (pt.x, pt.y)
        };

        let cmd = TrackPopupMenuEx(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            mx,
            my,
            self.hwnd.get(),
            null(),
        ) as usize;
        let _ = DestroyMenu(hmenu);

        if cmd == 0 {
            return;
        }
        let persist = !self.preview_mode;
        if cmd == CMD_WL_CLEAR_ALL {
            self.ctx.clear_whitelist(persist);
            self.refresh_ui(true);
            let msg = match lang {
                Lang::Pl => "Wyczyszczono całą białą listę procesów.",
                Lang::En => "Cleared the entire process whitelist.",
            };
            self.set_inspector_feedback(msg);
        } else if cmd >= CMD_WL_REMOVE_BASE && (cmd - CMD_WL_REMOVE_BASE) < entries.len() {
            let target = &entries[cmd - CMD_WL_REMOVE_BASE];
            self.ctx.remove_process_from_whitelist(target, persist);
            self.refresh_ui(true);
            let msg = match lang {
                Lang::Pl => format!("Usunięto z białej listy: {}", target),
                Lang::En => format!("Removed from whitelist: {}", target),
            };
            self.set_inspector_feedback(&msg);
        }
    }

    unsafe fn on_listview_notify(&self, l_param: LPARAM) -> LRESULT {
        let nmhdr = &*(l_param as *const NMHDR);
        match nmhdr.code {
            NM_CUSTOMDRAW => {
                let lvcd = &mut *(l_param as *mut NMLVCUSTOMDRAW);
                match lvcd.nmcd.dw_draw_stage {
                    CDDS_PREPAINT => CDRF_NOTIFYPOSTPAINT,
                    CDDS_POSTPAINT => {
                        let is_empty = self.table_meta.borrow().row_ids.is_empty();
                        if is_empty {
                            let hdr_h = {
                                let hwnd_hdr = self.hwnd_list_header.get();
                                let mut hdr_rc = RECT::default();
                                if !hwnd_hdr.is_null() && GetClientRect(hwnd_hdr, &mut hdr_rc) != 0
                                {
                                    (hdr_rc.bottom - hdr_rc.top).max(self.scale(24))
                                } else {
                                    self.scale(26)
                                }
                            };
                            let mut text_rc = lvcd.nmcd.rc;
                            text_rc.top += hdr_h + self.scale(18);
                            text_rc.left += self.scale(24);
                            text_rc.right -= self.scale(24);
                            if text_rc.bottom > text_rc.top && text_rc.right > text_rc.left {
                                let msg = match (self.active_tab.get(), self.lang.get()) {
                                    (ViewTab::Inputs, Lang::Pl) => {
                                        "Brak zarejestrowanych zdarzeń myszy ani dotyku spełniających bieżący filtr."
                                    }
                                    (ViewTab::Inputs, Lang::En) => {
                                        "No mouse or touch events recorded matching the active filter."
                                    }
                                    (ViewTab::Spikes, Lang::Pl) => {
                                        "Brak wykrytych nagłych skoków CPU / Dysku / Sieci w tej sesji."
                                    }
                                    (ViewTab::Spikes, Lang::En) => {
                                        "No sudden CPU / Disk / Network spikes detected in this session."
                                    }
                                    (ViewTab::Processes, Lang::Pl) => {
                                        "Zbieranie migawki aktywnych procesów..."
                                    }
                                    (ViewTab::Processes, Lang::En) => {
                                        "Collecting active processes snapshot..."
                                    }
                                    (ViewTab::Network, Lang::Pl) => {
                                        "Brak połączeń sieciowych spełniających bieżący filtr."
                                    }
                                    (ViewTab::Network, Lang::En) => {
                                        "No network connections matching the active filter."
                                    }
                                    (ViewTab::Audit, Lang::Pl) => {
                                        "Brak pozycji audytu spełniających bieżący filtr (PPM → Odśwież audyt)."
                                    }
                                    (ViewTab::Audit, Lang::En) => {
                                        "No audit entries matching the active filter (right-click → Refresh audit)."
                                    }
                                    (ViewTab::Debloat, Lang::Pl) => {
                                        "Wczytywanie statusu usług Windows (Debloat)..."
                                    }
                                    (ViewTab::Debloat, Lang::En) => {
                                        "Loading Windows service status (Debloat)..."
                                    }
                                };
                                let _ = SetBkMode(lvcd.nmcd.hdc, TRANSPARENT);
                                let _ = SelectObject(lvcd.nmcd.hdc, self.gdi.font_ui);
                                let _ = SetTextColor(lvcd.nmcd.hdc, CLR_TEXT_SECONDARY);
                                let wide = to_wide(msg);
                                let _ = DrawTextW(
                                    lvcd.nmcd.hdc,
                                    wide.as_ptr(),
                                    -1,
                                    &mut text_rc,
                                    DT_CENTER | DT_WORDBREAK | DT_NOPREFIX,
                                );
                            }
                        }
                        CDRF_DODEFAULT
                    }
                    _ => CDRF_DODEFAULT,
                }
            }
            LVN_ITEMCHANGED => {
                if self.suppress_itemchanged.get() {
                    return 0;
                }
                let nmlv = &*(l_param as *const NMLISTVIEW);
                if nmlv.i_item >= 0
                    && (nmlv.u_changed & LVIF_STATE) != 0
                    && (nmlv.u_new_state & LVIS_SELECTED) != 0
                {
                    let idx = nmlv.i_item as usize;
                    let lang = self.lang.get();
                    let detail_opt = {
                        let mut meta = self.table_meta.borrow_mut();
                        if let Some(&eid) = meta.row_ids.get(idx) {
                            meta.selected_id = Some(eid);
                        }
                        meta.inspector_text_for_index(idx, lang)
                    };
                    if let Some(detail) = detail_opt {
                        if get_tick_ms() >= self.inspector_override_until_ms.get() {
                            self.set_inspector_text(&detail);
                        }
                    }
                }
                0
            }
            NM_CLICK | NM_DBLCLK => {
                let nmia = &*(l_param as *const NMITEMACTIVATE);
                let hit_idx = if nmia.i_item >= 0 {
                    let i = nmia.i_item as usize;
                    if i < self.table_meta.borrow().row_ids.len() {
                        Some(i)
                    } else {
                        None
                    }
                } else {
                    self.hittest_listview_row(nmia.pt_action)
                };

                if let Some(idx) = hit_idx {
                    self.select_single_listview_row(idx);
                    let _ = self.pin_row_at_index(idx);
                    if nmhdr.code == NM_DBLCLK && self.active_tab.get() == ViewTab::Debloat {
                        let info_opt = self
                            .table_meta
                            .borrow()
                            .rows
                            .get(idx)
                            .and_then(|r| r.debloat.clone());
                        if let Some(info) = info_opt {
                            self.confirm_and_toggle_service(&info);
                        }
                    }
                } else {
                    self.unpin_and_resume(true);
                }
                0
            }
            NM_RCLICK => {
                let nmia = &*(l_param as *const NMITEMACTIVATE);
                self.last_rclick_tick_ms.set(get_tick_ms());
                let hit_idx = if nmia.i_item >= 0 {
                    let i = nmia.i_item as usize;
                    if i < self.table_meta.borrow().row_ids.len() {
                        Some(i)
                    } else {
                        None
                    }
                } else {
                    self.hittest_listview_row(nmia.pt_action)
                };

                let mut screen_pt = nmia.pt_action;
                let hwnd_lv = self.hwnd_list.get();
                if !hwnd_lv.is_null() {
                    let _ = ClientToScreen(hwnd_lv, &mut screen_pt as *mut POINT as *mut c_void);
                } else {
                    let _ = GetCursorPos(&mut screen_pt as *mut POINT as *mut c_void);
                }

                if let Some(idx) = hit_idx {
                    self.select_single_listview_row(idx);
                    let _ = self.pin_row_at_index(idx);
                    self.show_row_context_menu(idx, screen_pt.x, screen_pt.y);
                } else {
                    self.show_empty_area_context_menu(screen_pt.x, screen_pt.y);
                }
                1
            }
            _ => 0,
        }
    }

    unsafe fn on_header_custom_draw(&self, l_param: LPARAM) -> LRESULT {
        let nmcd = &mut *(l_param as *mut NMCUSTOMDRAW);
        match nmcd.dw_draw_stage {
            CDDS_PREPAINT => {
                let _ = FillRect(nmcd.hdc, &nmcd.rc, self.gdi.br_bg_card);
                let old_pen = SelectObject(nmcd.hdc, self.gdi.pen_border);
                let _ = MoveToEx(nmcd.hdc, nmcd.rc.left, nmcd.rc.bottom - 1, null_mut());
                let _ = LineTo(nmcd.hdc, nmcd.rc.right, nmcd.rc.bottom - 1);
                let _ = SelectObject(nmcd.hdc, old_pen);
                CDRF_NOTIFYITEMDRAW
            }
            CDDS_ITEMPREPAINT => {
                let pressed = (nmcd.u_item_state & CDIS_SELECTED) != 0;
                let bg = if pressed {
                    self.gdi.br_bg_btn_pressed
                } else {
                    self.gdi.br_bg_card
                };
                let _ = FillRect(nmcd.hdc, &nmcd.rc, bg);

                let old_pen = SelectObject(nmcd.hdc, self.gdi.pen_border);
                let _ = MoveToEx(nmcd.hdc, nmcd.rc.right - 1, nmcd.rc.top + 3, null_mut());
                let _ = LineTo(nmcd.hdc, nmcd.rc.right - 1, nmcd.rc.bottom - 3);
                let _ = MoveToEx(nmcd.hdc, nmcd.rc.left, nmcd.rc.bottom - 1, null_mut());
                let _ = LineTo(nmcd.hdc, nmcd.rc.right, nmcd.rc.bottom - 1);
                let _ = SelectObject(nmcd.hdc, old_pen);

                let mut buf = [0u16; 128];
                let mut hdi = HDITEMW {
                    mask: HDI_TEXT | HDI_FORMAT,
                    cxy: 0,
                    psz_text: buf.as_mut_ptr(),
                    hbm: null_mut(),
                    cch_text_max: buf.len() as i32,
                    fmt: 0,
                    l_param: 0,
                    i_image: 0,
                    i_order: 0,
                    type_: 0,
                    pv_filter: null_mut(),
                    state: 0,
                };
                let _ = SendMessageW(
                    nmcd.hdr.hwnd_from,
                    HDM_GETITEMW,
                    nmcd.dw_item_spec,
                    &mut hdi as *mut HDITEMW as isize,
                );

                let align = if (hdi.fmt & HDF_RIGHT) != 0 {
                    DT_RIGHT
                } else if (hdi.fmt & HDF_CENTER) != 0 {
                    DT_CENTER
                } else {
                    DT_LEFT
                };

                let mut text_rc = RECT {
                    left: nmcd.rc.left + self.scale(6),
                    top: nmcd.rc.top,
                    right: nmcd.rc.right - self.scale(6),
                    bottom: nmcd.rc.bottom - 1,
                };
                let _ = SetBkMode(nmcd.hdc, TRANSPARENT);
                let _ = SelectObject(nmcd.hdc, self.gdi.font_bold);
                let _ = SetTextColor(nmcd.hdc, CLR_TEXT_PRIMARY);
                let _ = DrawTextW(
                    nmcd.hdc,
                    buf.as_ptr(),
                    -1,
                    &mut text_rc,
                    align | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );

                CDRF_SKIPDEFAULT
            }
            _ => CDRF_DODEFAULT,
        }
    }

    unsafe fn save_report_dialog(&self) {
        let lang = self.lang.get();
        let raw_report = self.ctx.export_report(lang);
        // Ensure standard Windows CRLF line endings without doubling existing CRLF
        let normalized = raw_report.replace("\r\n", "\n").replace('\n', "\r\n");

        let base_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));

        let default_filename = match lang {
            Lang::Pl => "raport-idle-guardian.txt",
            Lang::En => "idle-guardian-report.txt",
        };
        let default_path = base_dir.join(default_filename);
        let default_str = default_path.to_string_lossy();

        let mut file_buf = [0u16; 1024];
        for (i, code) in default_str.encode_utf16().take(file_buf.len() - 1).enumerate() {
            file_buf[i] = code;
        }

        let filter: Vec<u16> = match lang {
            Lang::Pl => "Pliki tekstowe (*.txt)\0*.txt\0Wszystkie pliki (*.*)\0*.*\0\0",
            Lang::En => "Text files (*.txt)\0*.txt\0All files (*.*)\0*.*\0\0",
        }
        .encode_utf16()
        .collect();
        let def_ext = to_wide("txt");
        let dlg_title = to_wide(match lang {
            Lang::Pl => "Zapisz raport diagnostyczny — Idle Guardian",
            Lang::En => "Save diagnostic report — Idle Guardian",
        });

        let mut ofn = OPENFILENAMEW {
            l_struct_size: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwnd_owner: self.hwnd.get(),
            h_instance: self.hinstance,
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: null(),
            lpstr_title: dlg_title.as_ptr(),
            flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext.as_ptr(),
            l_cust_data: 0,
            lpfn_hook: None,
            lp_template_name: null(),
            pv_reserved: null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let chosen_path = if GetSaveFileNameW(&mut ofn) != 0 {
            let nul_pos = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            PathBuf::from(String::from_utf16_lossy(&file_buf[..nul_pos]))
        } else if CommDlgExtendedError() == 0 {
            // User cancelled dialog
            return;
        } else {
            // Headless fallback
            default_path
        };

        let caption = to_wide(match lang {
            Lang::Pl => "Idle Guardian — Raport diagnostyczny",
            Lang::En => "Idle Guardian — Diagnostic Report",
        });
        match std::fs::write(&chosen_path, normalized.as_bytes()) {
            Ok(()) => {
                let (msg, insp_msg) = match lang {
                    Lang::Pl => (
                        format!(
                            "Raport diagnostyczny został zapisany pomyślnie:\r\n\r\n{}",
                            chosen_path.display()
                        ),
                        format!("Zapisano raport: {}", chosen_path.display()),
                    ),
                    Lang::En => (
                        format!(
                            "Diagnostic report saved successfully:\r\n\r\n{}",
                            chosen_path.display()
                        ),
                        format!("Report saved: {}", chosen_path.display()),
                    ),
                };
                self.set_inspector_text(&insp_msg);
                let wide_msg = to_wide(&msg);
                let _ = MessageBoxW(
                    self.hwnd.get(),
                    wide_msg.as_ptr(),
                    caption.as_ptr(),
                    MB_ICONINFORMATION,
                );
            }
            Err(err) => {
                let msg = match lang {
                    Lang::Pl => format!(
                        "Nie udało się zapisać raportu pod ścieżką:\r\n{}\r\n\r\nBłąd: {}",
                        chosen_path.display(),
                        err
                    ),
                    Lang::En => format!(
                        "Failed to save the report to:\r\n{}\r\n\r\nError: {}",
                        chosen_path.display(),
                        err
                    ),
                };
                let wide_msg = to_wide(&msg);
                let _ = MessageBoxW(
                    self.hwnd.get(),
                    wide_msg.as_ptr(),
                    caption.as_ptr(),
                    MB_ICONERROR,
                );
            }
        }
    }

    unsafe fn check_autoclose(&self) {
        if let Some(target_ms) = self.autoclose_ms.get() {
            if self.timer_ticks.get() >= 2 {
                let elapsed = get_tick_ms().saturating_sub(self.start_tick_ms);
                if elapsed >= target_ms {
                    self.autoclose_ms.set(None);
                    let _ = PostMessageW(self.hwnd.get(), WM_CLOSE, 0, 0);
                } else if !self.autoclose_scheduled.get() {
                    let rem = (target_ms - elapsed).clamp(20, 60_000) as u32;
                    self.autoclose_scheduled.set(true);
                    let _ = SetTimer(self.hwnd.get(), TIMER_ID_AUTOCLOSE, rem, null());
                }
            }
        }
    }
}

unsafe extern "system" fn listview_subclass_proc(
    hwnd: HWND,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const GuiState;
    if !ptr.is_null() {
        let state = &*ptr;
        if msg == WM_NOTIFY && l_param != 0 {
            let nmhdr = &*(l_param as *const NMHDR);
            if nmhdr.hwnd_from == state.hwnd_list_header.get() && nmhdr.code == NM_CUSTOMDRAW {
                return state.on_header_custom_draw(l_param);
            }
        }
        let orig = state.orig_list_wndproc.get();
        if orig != 0 {
            let prev: WNDPROC = std::mem::transmute(orig);
            return CallWindowProcW(prev, hwnd, msg, w_param, l_param);
        }
    }
    DefWindowProcW(hwnd, msg, w_param, l_param)
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(l_param as *const CREATESTRUCTW);
        let state_ptr = cs.lp_create_params as *const GuiState;
        if !state_ptr.is_null() {
            (*state_ptr).hwnd.set(hwnd);
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        }
        return DefWindowProcW(hwnd, msg, w_param, l_param);
    }

    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const GuiState;
    if state_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, w_param, l_param);
    }
    let state = &*state_ptr;

    match msg {
        WM_CREATE => {
            let dark_on: i32 = 1;
            let hr = DwmSetWindowAttribute(
                hwnd,
                20,
                &dark_on as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            );
            if hr < 0 {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    19,
                    &dark_on as *const i32 as *const c_void,
                    std::mem::size_of::<i32>() as u32,
                );
            }

            state.create_children(hwnd);
            let _ = SetTimer(hwnd, TIMER_ID_REFRESH, 500, null());
            0
        }

        WM_GETMINMAXINFO => {
            if l_param != 0 {
                let mmi = &mut *(l_param as *mut MINMAXINFO);
                mmi.pt_min_track_size.x = state.scale(960);
                mmi.pt_min_track_size.y = state.scale(540);
            }
            0
        }

        WM_MEASUREITEM => {
            if l_param != 0 {
                let mis = &mut *(l_param as *mut MEASUREITEMSTRUCT);
                if mis.ctl_id as usize == IDC_LISTVIEW {
                    mis.item_height = state.scale(26).max(18) as u32;
                    return 1;
                }
            }
            0
        }

        WM_SIZE => {
            state.layout_children();
            let _ = InvalidateRect(hwnd, null(), 0);
            0
        }

        WM_ERASEBKGND => 1,

        WM_PAINT => {
            state.on_paint(hwnd);
            0
        }

        WM_DRAWITEM => {
            if l_param != 0 {
                let dis = &*(l_param as *const DRAWITEMSTRUCT);
                return state.on_draw_item(dis);
            }
            0
        }

        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            let hdc = w_param as HDC;
            let child = l_param as HWND;
            if child == state.hwnd_inspector.get() {
                let _ = SetTextColor(hdc, CLR_TEXT_PRIMARY);
                let _ = SetBkColor(hdc, CLR_BG_INSPECTOR);
                return state.gdi.br_bg_inspector as LRESULT;
            }
            let _ = SetTextColor(hdc, CLR_TEXT_PRIMARY);
            let _ = SetBkColor(hdc, CLR_BG_MAIN);
            state.gdi.br_bg_main as LRESULT
        }

        WM_COMMAND => {
            let id = w_param & 0xFFFF;
            let notify_code = ((w_param >> 16) & 0xFFFF) as u16;
            state.on_command(id, notify_code);
            0
        }

        WM_CONTEXTMENU => {
            let target_hwnd = w_param as HWND;
            let hwnd_lv = state.hwnd_list.get();
            if !hwnd_lv.is_null()
                && target_hwnd == hwnd_lv
                && get_tick_ms().saturating_sub(state.last_rclick_tick_ms.get()) > 150
            {
                let raw_x = (l_param & 0xFFFF) as i16 as i32;
                let raw_y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                let mut screen_pt = if raw_x == -1 && raw_y == -1 {
                    let mut p = POINT::default();
                    let _ = GetCursorPos(&mut p as *mut POINT as *mut c_void);
                    p
                } else {
                    POINT { x: raw_x, y: raw_y }
                };

                let mut client_pt = screen_pt;
                let _ = ScreenToClient(hwnd_lv, &mut client_pt as *mut POINT as *mut c_void);
                let hit_idx = state.hittest_listview_row(client_pt).or_else(|| {
                    let meta = state.table_meta.borrow();
                    let sel_id = meta.selected_id?;
                    meta.row_ids.iter().position(|&id| id == sel_id)
                });

                if let Some(idx) = hit_idx {
                    if raw_x == -1 && raw_y == -1 {
                        let mut lv_rc = RECT::default();
                        if GetWindowRect(hwnd_lv, &mut lv_rc as *mut RECT as *mut c_void) != 0 {
                            screen_pt.x = lv_rc.left + state.scale(48);
                            screen_pt.y = lv_rc.top + state.scale(36);
                        }
                    }
                    state.select_single_listview_row(idx);
                    let _ = state.pin_row_at_index(idx);
                    state.show_row_context_menu(idx, screen_pt.x, screen_pt.y);
                } else {
                    state.show_empty_area_context_menu(screen_pt.x, screen_pt.y);
                }
                return 0;
            }
            DefWindowProcW(hwnd, msg, w_param, l_param)
        }

        WM_NOTIFY => {
            if l_param != 0 {
                let nmhdr = &*(l_param as *const NMHDR);
                if nmhdr.id_from == IDC_LISTVIEW || nmhdr.hwnd_from == state.hwnd_list.get() {
                    return state.on_listview_notify(l_param);
                }
            }
            0
        }

        WM_TIMER => {
            if w_param == TIMER_ID_REFRESH {
                if state.ctx.shutdown.load(Ordering::Relaxed) {
                    let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    return 0;
                }
                let next_tick = state.timer_ticks.get().saturating_add(1);
                state.timer_ticks.set(next_tick);
                state.refresh_ui(false);
                let _ = UpdateWindow(hwnd);
                state.check_autoclose();
            } else if w_param == TIMER_ID_AUTOCLOSE {
                let _ = KillTimer(hwnd, TIMER_ID_AUTOCLOSE);
                state.autoclose_ms.set(None);
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            0
        }

        WM_CLOSE => {
            state.ctx.shutdown.store(true, Ordering::SeqCst);
            let _ = DestroyWindow(hwnd);
            0
        }

        WM_DESTROY => {
            let _ = KillTimer(hwnd, TIMER_ID_REFRESH);
            let _ = KillTimer(hwnd, TIMER_ID_AUTOCLOSE);
            state.ctx.shutdown.store(true, Ordering::SeqCst);
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

pub fn run_gui(ctx: Arc<SharedContext>) -> Result<(), String> {
    let opts = ctx.launch_options();
    run_gui_with_options(ctx, opts)
}

pub fn run_gui_with_options(ctx: Arc<SharedContext>, opts: GuiOptions) -> Result<(), String> {
    unsafe {
        let _ = SetProcessDPIAware();

        let icc = INITCOMMONCONTROLSEX {
            dw_size: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dw_icc: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let hinstance = GetModuleHandleW(null());
        let screen_dc = GetDC(null_mut());
        let dpi = if !screen_dc.is_null() {
            let d = GetDeviceCaps(screen_dc, LOGPIXELSY);
            let _ = ReleaseDC(null_mut(), screen_dc);
            if d > 0 {
                d.clamp(96, 384)
            } else {
                96
            }
        } else {
            96
        };

        let autoclose_ms = std::env::var("IDLE_GUARDIAN_AUTOCLOSE_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0);

        let gdi = GdiResources::create(dpi);
        let bg_brush = gdi.br_bg_main;
        let now_tick = get_tick_ms();
        let preview_idle_secs = ctx.current_idle_secs(now_tick);

        let state = Box::new(GuiState {
            ctx: ctx.clone(),
            hinstance,
            dpi,
            gdi,
            icons: ToolbarIcons::create(),
            hwnd: Cell::new(null_mut()),
            hwnd_btn_arm: Cell::new(null_mut()),
            hwnd_btn_pause: Cell::new(null_mut()),
            hwnd_btn_save: Cell::new(null_mut()),
            hwnd_btn_whitelist: Cell::new(null_mut()),
            hwnd_btn_filter: Cell::new(null_mut()),
            hwnd_btn_unpin: Cell::new(null_mut()),
            hwnd_chk_idle: Cell::new(null_mut()),
            hwnd_chk_moves: Cell::new(null_mut()),
            hwnd_tab_inputs: Cell::new(null_mut()),
            hwnd_tab_spikes: Cell::new(null_mut()),
            hwnd_tab_procs: Cell::new(null_mut()),
            hwnd_tab_network: Cell::new(null_mut()),
            hwnd_tab_audit: Cell::new(null_mut()),
            hwnd_tab_debloat: Cell::new(null_mut()),
            hwnd_btn_lang_pl: Cell::new(null_mut()),
            hwnd_btn_lang_en: Cell::new(null_mut()),
            hwnd_list: Cell::new(null_mut()),
            hwnd_list_header: Cell::new(null_mut()),
            orig_list_wndproc: Cell::new(0),
            hwnd_inspector: Cell::new(null_mut()),
            active_tab: Cell::new(opts.initial_tab),
            inputs_filter: Cell::new(InputsFilter::All),
            network_filter: Cell::new(NetworkFilter::All),
            audit_filter: Cell::new(AuditFilter::All),
            audit_loaded: Cell::new(false),
            lang: Cell::new(opts.initial_lang),
            initial_select_row: Cell::new(opts.initial_select_row),
            suppress_itemchanged: Cell::new(false),
            last_rclick_tick_ms: Cell::new(0),
            inspector_override_until_ms: Cell::new(0),
            preview_mode: opts.preview_mode,
            preview_idle_secs,
            start_tick_ms: now_tick,
            timer_ticks: Cell::new(0),
            autoclose_ms: Cell::new(autoclose_ms),
            autoclose_scheduled: Cell::new(false),
            header_snap: RefCell::new(HeaderSnapshot::default()),
            table_meta: RefCell::new(TableMeta::default()),
        });

        let class_name = to_wide("IdleGuardianMainWindowClass");
        // Embedded multi-size app icon (resource ID 1 compiled by build.rs); fall back to the stock icon
        let icon_big_res = LoadImageW(
            hinstance,
            APP_ICON_RESOURCE_ID as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXICON),
            GetSystemMetrics(SM_CYICON),
            LR_DEFAULTCOLOR,
        );
        let icon_small_res = LoadImageW(
            hinstance,
            APP_ICON_RESOURCE_ID as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_DEFAULTCOLOR,
        );
        let stock_icon = LoadIconW(null_mut(), IDI_APPLICATION_ID as *const u16);
        let class_icon_big = if icon_big_res.is_null() {
            stock_icon
        } else {
            icon_big_res
        };
        let class_icon_small = if icon_small_res.is_null() {
            stock_icon
        } else {
            icon_small_res
        };
        let wcx = WNDCLASSEXW {
            cb_size: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfn_wnd_proc: Some(main_wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinstance,
            h_icon: class_icon_big,
            h_cursor: LoadCursorW(null_mut(), IDC_ARROW_ID as *const u16),
            hbr_background: bg_brush,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: class_icon_small,
        };

        if RegisterClassExW(&wcx as *const WNDCLASSEXW as *const c_void) == 0 {
            let err = GetLastError();
            if err != 1410 {
                return Err(format!(
                    "RegisterClassExW failed (Win32 code: {})",
                    err
                ));
            }
        }

        let scr_w = GetSystemMetrics(SM_CXSCREEN);
        let scr_h = GetSystemMetrics(SM_CYSCREEN);
        let desired_w = state.scale(1160);
        let desired_h = state.scale(720);
        let max_w = if scr_w > 0 {
            (scr_w * 92 / 100).max(640)
        } else {
            desired_w
        };
        let max_h = if scr_h > 0 {
            (scr_h * 92 / 100).max(480)
        } else {
            desired_h
        };
        let win_w = desired_w.min(max_w).max(state.scale(980).min(max_w));
        let win_h = desired_h.min(max_h).max(state.scale(540).min(max_h));

        let pos_x = if scr_w > win_w {
            (scr_w - win_w) / 2
        } else {
            24
        };
        let pos_y = if scr_h > win_h {
            (scr_h - win_h) / 2
        } else {
            24
        };

        let title = to_wide(&GuiState::window_title(opts.initial_lang));
        let state_ptr = &*state as *const GuiState as *mut c_void;

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinstance,
            state_ptr,
        );

        if hwnd.is_null() {
            let err = GetLastError();
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
            for icon in [icon_big_res, icon_small_res] {
                if !icon.is_null() {
                    let _ = DestroyIcon(icon);
                }
            }
            return Err(format!(
                "CreateWindowExW nie powiodło się (kod Win32: {})",
                err
            ));
        }

        if !icon_big_res.is_null() {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon_big_res as isize);
        }
        if !icon_small_res.is_null() {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icon_small_res as isize);
        }

        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);

        let mut msg = MSG::default();
        loop {
            let ret = GetMessageW(&mut msg as *mut MSG as *mut c_void, null_mut(), 0, 0);
            if ret <= 0 {
                break;
            }
            let _ = TranslateMessage(&msg as *const MSG as *const c_void);
            let _ = DispatchMessageW(&msg as *const MSG as *const c_void);
        }

        ctx.shutdown.store(true, Ordering::SeqCst);
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
        for icon in [icon_big_res, icon_small_res] {
            if !icon.is_null() {
                let _ = DestroyIcon(icon);
            }
        }
        drop(state);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_win64_struct_sizes_and_colors() {
        assert_eq!(std::mem::size_of::<POINT>(), 8);
        assert_eq!(std::mem::size_of::<RECT>(), 16);
        assert_eq!(std::mem::size_of::<PAINTSTRUCT>(), 72);
        assert_eq!(std::mem::size_of::<WNDCLASSEXW>(), 80);
        assert_eq!(std::mem::size_of::<MSG>(), 48);
        assert_eq!(std::mem::size_of::<DRAWITEMSTRUCT>(), 64);
        assert_eq!(std::mem::size_of::<MEASUREITEMSTRUCT>(), 32);
        assert_eq!(std::mem::size_of::<NMHDR>(), 24);
        assert_eq!(std::mem::size_of::<NMCUSTOMDRAW>(), 80);
        assert_eq!(std::mem::size_of::<NMLVCUSTOMDRAW>(), 136);
        assert_eq!(std::mem::size_of::<NMLISTVIEW>(), 64);
        assert_eq!(std::mem::size_of::<OPENFILENAMEW>(), 152);
        assert_eq!(rgb(0x11, 0x22, 0x33), 0x00332211);
    }

    #[test]
    fn test_polish_diagnostics_and_idle_formatting() {
        assert_eq!(format_idle_pl(5), "0m 05s");
        assert_eq!(format_idle_pl(125), "2m 05s");
        assert_eq!(format_idle_pl(3665), "1g 01m 05s");
        assert_eq!(format_idle_short(42, Lang::Pl), "42s");
        assert_eq!(format_idle_short(125, Lang::Pl), "2m 05s");
        assert_eq!(format_idle_short(3665, Lang::Pl), "1g 01m");

        assert_eq!(format_idle(3665, Lang::En), "1h 01m 05s");
        assert_eq!(format_idle_short(3665, Lang::En), "1h 01m");

        let (v_touch, _) = diagnostic_verdict_pl(2, 0, 1, 0);
        assert!(v_touch.contains("digitizera dotykowego"));

        let (v_inj, _) = diagnostic_verdict_pl(0, 3, 0, 0);
        assert!(v_inj.contains("SendInput"));

        let (v_idle, _) = diagnostic_verdict_pl(0, 0, 0, 0);
        assert!(v_idle.contains("Oczekiwanie"));

        let (v_touch_en, _) = diagnostic_verdict(Lang::En, 2, 0, 1, 0);
        assert!(v_touch_en.contains("ghost touch"));

        let (v_inj_en, _) = diagnostic_verdict(Lang::En, 0, 3, 0, 0);
        assert!(v_inj_en.contains("SendInput"));

        let (v_idle_en, _) = diagnostic_verdict(Lang::En, 0, 0, 0, 0);
        assert!(v_idle_en.contains("Waiting"));
    }

    #[test]
    fn test_fit_column_widths_distribution() {
        let mins = [74, 64, 88, 120, 135, 125, 140];
        let weights = [1, 1, 2, 3, 4, 4, 7];
        let min_sum: i32 = mins.iter().sum();

        let widths = fit_column_widths(1120, &mins, &weights);
        assert_eq!(widths.len(), mins.len());
        assert_eq!(widths.iter().sum::<i32>(), 1120);
        for (w, m) in widths.iter().zip(mins.iter()) {
            assert!(w >= m);
        }

        // Exact minimum width when avail_w <= min_sum
        let narrow = fit_column_widths(500, &mins, &weights);
        assert_eq!(narrow.iter().sum::<i32>(), min_sum);

        // Large width without overflow
        let wide = fit_column_widths(3840, &mins, &weights);
        assert_eq!(wide.iter().sum::<i32>(), 3840);
    }

    #[test]
    fn test_clipboard_and_menu_preview_formatting() {
        assert_eq!(std::mem::size_of::<LVHITTESTINFO>(), 24);

        let cells = vec![
            "12:30:01.500".to_string(),
            "45s".to_string(),
            "Klik LPM".to_string(),
            "DOTYK (Ekran)".to_string(),
        ];
        assert_eq!(
            format_full_row_clipboard(&cells),
            "12:30:01.500 | 45s | Klik LPM | DOTYK (Ekran)"
        );

        let long_path = r"C:\Windows\System32\DriverStore\FileRepository\LongVendorFolder\explorer.exe";
        let preview = truncate_menu_preview(long_path, 38);
        assert!(preview.starts_with(r"C:\Windows\"));
        assert!(preview.ends_with(r"\explorer.exe"));
        assert!(preview.contains("..."));

        // Verify Win32 menu '&' accelerator escaping (e.g. VID_27C6&PID_011A -> &&)
        let menu_pl = format_copy_field_menu_label(Lang::Pl, "Źródło", "HID#VID_27C6&PID_011A");
        assert_eq!(menu_pl, "Kopiuj: Źródło (HID#VID_27C6&&PID_011A)");
        let menu_en = format_copy_field_menu_label(Lang::En, "Origin", "HID#VID_27C6&PID_011A");
        assert_eq!(menu_en, "Copy: Origin (HID#VID_27C6&&PID_011A)");
    }

    #[test]
    fn test_whitelist_process_extraction_across_tabs() {
        let injected_ev = MouseInputEvent {
            id: 10,
            timestamp_str: "14:00:00.000".to_string(),
            idle_secs_before: 60,
            kind: InputEventKind::LeftDown,
            x: 320,
            y: 900,
            is_bottom_zone: true,
            screen_zone: "DÓŁ EKRANU (90%)".to_string(),
            origin: InputOrigin::SoftwareInjected {
                lower_il: false,
                suspect_processes: "4321 AutoClicker.exe (12.4%), 900 helper.exe (1.0%)".to_string(),
            },
            target_process: "explorer.exe".to_string(),
            target_window: "Pasek zadań".to_string(),
            foreground_process: "explorer.exe".to_string(),
        };
        assert_eq!(extract_input_whitelist_key(&injected_ev), "autoclicker.exe");

        let touch_ev = MouseInputEvent {
            origin: InputOrigin::TouchScreen {
                contact_id: 0,
                device_name: "HID#Touch".to_string(),
            },
            target_process: r"C:\Windows\explorer.exe".to_string(),
            ..injected_ev
        };
        assert_eq!(extract_input_whitelist_key(&touch_ev), "explorer.exe");

        let spike = SpikeEvent {
            id: 20,
            timestamp_str: "14:01:00.000".to_string(),
            idle_secs: 75,
            kind: SpikeKind::Cpu,
            pid: 5120,
            process_name: "VendorUpdater.exe".to_string(),
            exe_path: r"C:\Program Files\VendorApp\VendorUpdater.exe".to_string(),
            value_summary: "CPU: 42.0%".to_string(),
            details: "skok".to_string(),
            value_summary_en: "CPU: 42.0%".to_string(),
            details_en: "spike".to_string(),
            magnitude: 42.0,
        };
        assert_eq!(extract_spike_whitelist_key(&spike), "vendorupdater.exe");

        let sys_net_spike = SpikeEvent {
            process_name: "System / Stos sieciowy".to_string(),
            exe_path: String::new(),
            ..spike
        };
        assert_eq!(extract_spike_whitelist_key(&sys_net_spike), "");
    }

    #[test]
    fn test_v040_branding_icons_and_debloat_rows() {
        // Brand stays untranslated "Idle Guardian" + version in both languages
        let title_pl = GuiState::window_title(Lang::Pl);
        let title_en = GuiState::window_title(Lang::En);
        let expected_prefix = format!("Idle Guardian v{}", APP_VERSION);
        assert!(title_pl.starts_with(&expected_prefix), "{}", title_pl);
        assert!(title_en.starts_with(&expected_prefix), "{}", title_en);
        assert!(!title_pl.contains("Stra\u{17c}nik"));

        // Embedded 18x18 premultiplied BGRA toolbar icons have the exact expected size
        for icon in [ICON_ARM_BGRA, ICON_PAUSE_BGRA, ICON_SAVE_BGRA, ICON_WHITELIST_BGRA] {
            assert_eq!(icon.len(), TOOLBAR_ICON_BYTES);
            assert!(icon.chunks_exact(4).all(|px| px[0] <= px[3] && px[1] <= px[3] && px[2] <= px[3]));
        }
        assert_eq!(std::mem::size_of::<BITMAPINFOHEADER>(), 40);
        assert_eq!(std::mem::size_of::<BLENDFUNCTION>(), 4);

        let mut entry = DebloatServiceEntry {
            kind: DebloatKind::Service,
            service_name: "DiagTrack".to_string(),
            display_name: "Connected User Experiences and Telemetry".to_string(),
            requires_admin: true,
            is_privacy_marketing: true,
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            registry_disabled: None,
            purpose_pl: "Telemetria Windows".to_string(),
            purpose_en: "Windows telemetry".to_string(),
            disable_impact_pl: "Brak Centrum opinii".to_string(),
            disable_impact_en: "No Feedback Hub".to_string(),
        };

        let cols_pl = tab_columns(ViewTab::Debloat, Lang::Pl);
        assert_eq!(cols_pl.len(), 5);
        let mins: Vec<i32> = cols_pl.iter().map(|c| c.min_px).collect();
        let weights: Vec<i32> = cols_pl.iter().map(|c| c.weight).collect();
        let fitted = fit_column_widths(940, &mins, &weights);
        assert_eq!(fitted.iter().sum::<i32>(), 940);

        let enabled_row = GuiState::prepare_debloat_row(&entry, Lang::Pl);
        assert_eq!(enabled_row.cells.len(), 5);
        assert_eq!(enabled_row.cells[0], "Us\u{142}uga");
        assert_eq!(
            enabled_row.cells[1],
            "Connected User Experiences and Telemetry [Admin]"
        );
        assert_eq!(enabled_row.highlight, RowHighlight::DebloatEnabled);
        assert!(enabled_row.detail_text.contains("[ID: DiagTrack]"));
        assert!(enabled_row.detail_text.contains("Do czego s\u{142}u\u{17c}y: Telemetria Windows"));
        assert!(enabled_row
            .detail_text
            .contains("Czego nie b\u{119}dzie po wy\u{142}\u{105}czeniu: Brak Centrum opinii"));
        let info = enabled_row.debloat.clone().expect("debloat info");
        assert_eq!(info.kind, DebloatKind::Service);
        assert!(info.requires_admin && info.currently_enabled && info.actionable);
        assert_eq!(
            debloat_toggle_menu_label(Lang::Pl, info.kind, info.currently_enabled),
            "Wy\u{142}\u{105}cz us\u{142}ug\u{119} (Disabled + Stop)"
        );
        assert!(debloat_confirm_prompt(
            Lang::Pl,
            info.kind,
            &info.display_name,
            &info.service_name,
            true,
            info.requires_admin,
            &info.impact
        )
        .contains("Brak Centrum opinii"));

        // Stable identity survives status changes so a pinned Debloat row never moves
        entry.start_mode = ServiceStartMode::Disabled;
        entry.run_state = ServiceRunState::Stopped;
        let disabled_row = GuiState::prepare_debloat_row(&entry, Lang::En);
        assert_eq!(disabled_row.entity_id, enabled_row.entity_id);
        assert_eq!(disabled_row.highlight, RowHighlight::DebloatDisabled);
        let dinfo = disabled_row.debloat.clone().expect("debloat info");
        assert!(!dinfo.currently_enabled && dinfo.actionable);
        assert_eq!(
            debloat_toggle_menu_label(Lang::En, dinfo.kind, dinfo.currently_enabled),
            "Enable service (Auto + Start)"
        );

        let frozen = GuiState::build_frozen_debloat_rows(
            &[enabled_row.entity_id],
            std::slice::from_ref(&enabled_row),
            std::slice::from_ref(&entry),
            Lang::En,
        );
        assert_eq!(frozen.len(), 1);
        assert_eq!(frozen[0].highlight, RowHighlight::DebloatDisabled);

        // Registry HKCU privacy policy (no [Admin] tag)
        let reg_entry = DebloatServiceEntry {
            kind: DebloatKind::Registry,
            service_name: "reg_advertising_id".to_string(),
            display_name: "Identyfikator reklamowy (Advertising ID)".to_string(),
            requires_admin: false,
            is_privacy_marketing: true,
            start_mode: ServiceStartMode::Auto,
            run_state: ServiceRunState::Running,
            registry_disabled: Some(false),
            purpose_pl: "Spersonalizowane reklamy Microsoft".to_string(),
            purpose_en: "Personalized Microsoft ads".to_string(),
            disable_impact_pl: "Reklamy w aplikacjach nie b\u{119}d\u{105} personalizowane.".to_string(),
            disable_impact_en: "Ads in apps will not be personalized.".to_string(),
        };
        let reg_row = GuiState::prepare_debloat_row(&reg_entry, Lang::Pl);
        assert_eq!(reg_row.cells.len(), 5);
        assert_eq!(reg_row.cells[0], "Rejestr");
        assert_eq!(reg_row.cells[1], "Identyfikator reklamowy (Advertising ID)");
        assert!(!reg_row.cells[1].contains("[Admin]"));
        assert!(reg_row.detail_text.contains("HKCU"));
        let rinfo = reg_row.debloat.expect("registry debloat info");
        assert_eq!(rinfo.kind, DebloatKind::Registry);
        assert!(!rinfo.requires_admin && rinfo.currently_enabled && rinfo.actionable);
        assert_eq!(
            debloat_toggle_menu_label(Lang::En, rinfo.kind, true),
            "Disable registry policy (block)"
        );
        assert_eq!(
            debloat_disable_all_privacy_label(Lang::Pl),
            "Wy\u{142}\u{105}cz ca\u{142}\u{105} telemetri\u{119} i zgody marketingowe Microsoft"
        );

        entry.start_mode = ServiceStartMode::NotInstalled;
        entry.run_state = ServiceRunState::NotInstalled;
        let missing_row = GuiState::prepare_debloat_row(&entry, Lang::Pl);
        assert!(!missing_row.debloat.expect("debloat info").actionable);
        assert_eq!(missing_row.highlight, RowHighlight::Normal);
    }

    #[test]
    fn test_pinned_process_row_freezing_and_in_place_updates() {
        let initial_procs = vec![
            ProcessSnap {
                pid: 100,
                name: "alpha.exe".to_string(),
                exe_path: r"C:\Program Files\Alpha\alpha.exe".to_string(),
                cpu_pct: 22.0,
                disk_read_bps: 1024,
                disk_write_bps: 0,
                net_conns: 1,
                remote_endpoints: "93.184.216.34:443".to_string(),
            },
            ProcessSnap {
                pid: 200,
                name: "pinned_target.exe".to_string(),
                exe_path: r"C:\Program Files\Target\pinned_target.exe".to_string(),
                cpu_pct: 15.0,
                disk_read_bps: 0,
                disk_write_bps: 4096,
                net_conns: 0,
                remote_endpoints: String::new(),
            },
            ProcessSnap {
                pid: 300,
                name: "gamma.exe".to_string(),
                exe_path: r"C:\Windows\System32\gamma.exe".to_string(),
                cpu_pct: 4.0,
                disk_read_bps: 0,
                disk_write_bps: 0,
                net_conns: 0,
                remote_endpoints: String::new(),
            },
        ];

        let mut wl = BTreeSet::new();
        let prev_rows: Vec<PreparedRow> = initial_procs
            .iter()
            .map(|p| GuiState::prepare_process_row(p, false, Lang::Pl))
            .collect();
        let frozen_ids: Vec<u64> = vec![100, 200, 300];

        // Next tick: gamma surges to 80% (sorted 1st in live_procs), a brand-new PID 999 appears,
        // pinned_target (PID 200) drops out of top_processes completely AND gets whitelisted!
        wl.insert("pinned_target.exe".to_string());
        let next_live_procs = vec![
            ProcessSnap {
                pid: 999,
                name: "newcomer.exe".to_string(),
                exe_path: String::new(),
                cpu_pct: 95.0,
                disk_read_bps: 0,
                disk_write_bps: 0,
                net_conns: 0,
                remote_endpoints: String::new(),
            },
            ProcessSnap {
                pid: 300,
                name: "gamma.exe".to_string(),
                exe_path: r"C:\Windows\System32\gamma.exe".to_string(),
                cpu_pct: 80.5,
                disk_read_bps: 0,
                disk_write_bps: 0,
                net_conns: 2,
                remote_endpoints: String::new(),
            },
            ProcessSnap {
                pid: 100,
                name: "alpha.exe".to_string(),
                exe_path: r"C:\Program Files\Alpha\alpha.exe".to_string(),
                cpu_pct: 1.5,
                disk_read_bps: 0,
                disk_write_bps: 0,
                net_conns: 0,
                remote_endpoints: String::new(),
            },
        ];

        let frozen_rows = GuiState::build_frozen_process_rows(
            &frozen_ids,
            &prev_rows,
            &next_live_procs,
            &wl,
            Lang::Pl,
        );

        // Exact visual indices 0, 1, 2 preserved — PID 200 did NOT move from index 1!
        assert_eq!(frozen_rows.len(), 3);
        assert_eq!(frozen_rows[0].entity_id, 100);
        assert_eq!(frozen_rows[1].entity_id, 200);
        assert_eq!(frozen_rows[2].entity_id, 300);

        // In-place metric update on index 2 (gamma.exe jumped to 80.5%)
        assert_eq!(frozen_rows[2].cells[2], "80.5%");

        // Pinned target at index 1 shows 0.0% and [Biała lista] badge while keeping clean copy field
        assert_eq!(frozen_rows[1].cells[2], "0.0%");
        assert!(frozen_rows[1].cells[1].contains("[Biała lista]"));
        assert_eq!(frozen_rows[1].highlight, RowHighlight::ProcessWhitelisted);
        assert_eq!(
            frozen_rows[1].copy_fields[1],
            ("Nazwa procesu".to_string(), "pinned_target.exe".to_string())
        );
    }

    #[test]
    fn test_v060_network_audit_tabs_and_filters() {
        for (tab, expected_cols) in [(ViewTab::Network, 6usize), (ViewTab::Audit, 5usize)] {
            for lang in [Lang::Pl, Lang::En] {
                let cols = tab_columns(tab, lang);
                assert_eq!(cols.len(), expected_cols);
                let mins: Vec<i32> = cols.iter().map(|c| c.min_px).collect();
                let weights: Vec<i32> = cols.iter().map(|c| c.weight).collect();
                assert!(mins.iter().sum::<i32>() <= 940);
                let fitted = fit_column_widths(940, &mins, &weights);
                assert_eq!(fitted.iter().sum::<i32>(), 940);
            }
        }

        let conn = NetConnEntry {
            id: 42,
            protocol: "TCP".to_string(),
            direction: NetDirection::Inbound,
            zone: NetZone::External,
            alert: NetAlertLevel::High,
            alert_reason_pl: "Przychodz\u{105}ce po\u{142}\u{105}czenie na otwarty port!".to_string(),
            alert_reason_en: "Inbound connection to local listening port!".to_string(),
            pid: 4120,
            process_name: "demo_agent.exe".to_string(),
            exe_path: r"C:\Program Files\DemoAgent\demo_agent.exe".to_string(),
            local_addr: "0.0.0.0:4444".to_string(),
            remote_addr: "198.51.100.24:51234".to_string(),
            state_str: "ESTABLISHED".to_string(),
            first_seen_ms: 1000,
            idle_secs_when_opened: 90,
            is_unsigned: true,
        };
        let net_row = GuiState::prepare_network_row(&conn, false, Lang::Pl);
        assert_eq!(net_row.cells.len(), 6);
        assert_eq!(net_row.highlight, RowHighlight::NetHigh);
        assert!(net_row.cells[0].contains("PRZYCHODZ\u{104}CE"));
        assert!(net_row.cells[1].contains("[NIEPODPISANY]"));
        assert_eq!(net_row.raw_exe_path, r"C:\Program Files\DemoAgent\demo_agent.exe");
        assert_eq!(net_row.whitelist_key, "demo_agent.exe");

        let net_wl_row = GuiState::prepare_network_row(&conn, true, Lang::En);
        assert_eq!(net_wl_row.highlight, RowHighlight::ProcessWhitelisted);
        assert!(net_wl_row.cells[1].contains("[whitelisted]"));

        assert!(NetworkFilter::AlertsOnly.matches(&conn));
        assert!(NetworkFilter::InboundOnly.matches(&conn));
        assert!(NetworkFilter::ExternalOnly.matches(&conn));
        assert!(!NetworkFilter::ListeningOnly.matches(&conn));
        assert_eq!(NetworkFilter::All.next(), NetworkFilter::AlertsOnly);

        let audit = AuditEntry {
            kind: AuditKind::UnsignedProcess,
            name: "helper.exe".to_string(),
            detail: "PID 5100".to_string(),
            exe_path: r"C:\ProgramData\Helper\helper.exe".to_string(),
            command_line: r"C:\ProgramData\Helper\helper.exe --bg".to_string(),
            signature: SignatureStatus::NotSigned,
            signer: String::new(),
        };
        let audit_row = GuiState::prepare_audit_row(&audit, Lang::En);
        assert_eq!(audit_row.cells.len(), 5);
        assert_eq!(audit_row.highlight, RowHighlight::AuditUnsigned);
        assert_eq!(audit_row.cells[0], "Unsigned");
        assert_eq!(audit_row.cells[2], "NotSigned");
        assert_eq!(audit_row.raw_exe_path, r"C:\ProgramData\Helper\helper.exe");
        assert!(AuditFilter::UnsignedOnly.matches(&audit));
        assert!(!AuditFilter::StartupOnly.matches(&audit));
        assert_eq!(AuditFilter::StartupOnly.next(), AuditFilter::All);
        assert_eq!(InputsFilter::BottomEdge.next(), InputsFilter::All);
    }
}
