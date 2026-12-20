use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};

use crate::types::{
    DebloatKind, DebloatServiceEntry, Lang, ServiceRunState, ServiceStartMode, SharedContext,
};

const SC_MANAGER_CONNECT: u32 = 0x0001;

const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;

const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;

const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;
const SERVICE_CONTINUE_PENDING: u32 = 0x0000_0005;
const SERVICE_PAUSE_PENDING: u32 = 0x0000_0006;
const SERVICE_PAUSED: u32 = 0x0000_0007;

const SERVICE_BOOT_START: u32 = 0x0000_0000;
const SERVICE_SYSTEM_START: u32 = 0x0000_0001;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_DEMAND_START: u32 = 0x0000_0003;
const SERVICE_DISABLED: u32 = 0x0000_0004;
const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;

const SC_STATUS_PROCESS_INFO: u32 = 0;

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

// Predefined Win64 sign-extended HKEY pseudo-handles ((HKEY)(ULONG_PTR)((LONG)0x80000001/2)).
const HKEY_CURRENT_USER_BITS: usize = (0x8000_0001u32 as i32) as isize as usize;
const HKEY_LOCAL_MACHINE_BITS: usize = (0x8000_0002u32 as i32) as isize as usize;

const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_OPTION_NON_VOLATILE: u32 = 0x0000_0000;
const REG_DWORD: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SERVICE_STATUS {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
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

    fn QueryServiceStatusEx(
        h_service: *mut c_void,
        info_level: u32,
        lp_buffer: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;

    fn QueryServiceConfigW(
        h_service: *mut c_void,
        lp_service_config: *mut c_void,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;

    fn ChangeServiceConfigW(
        h_service: *mut c_void,
        dw_service_type: u32,
        dw_start_type: u32,
        dw_error_control: u32,
        lp_binary_path_name: *const u16,
        lp_load_order_group: *const u16,
        lpdw_tag_id: *mut u32,
        lp_dependencies: *const u16,
        lp_service_start_name: *const u16,
        lp_password: *const u16,
        lp_display_name: *const u16,
    ) -> i32;

    fn ControlService(
        h_service: *mut c_void,
        dw_control: u32,
        lp_service_status: *mut SERVICE_STATUS,
    ) -> i32;

    fn StartServiceW(
        h_service: *mut c_void,
        dw_num_service_args: u32,
        lp_service_arg_vectors: *const *const u16,
    ) -> i32;

    fn RegOpenKeyExW(
        h_key: *mut c_void,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut *mut c_void,
    ) -> u32;

    fn RegCreateKeyExW(
        h_key: *mut c_void,
        lp_sub_key: *const u16,
        reserved: u32,
        lp_class: *const u16,
        dw_options: u32,
        sam_desired: u32,
        lp_security_attributes: *const c_void,
        phk_result: *mut *mut c_void,
        lpdw_disposition: *mut u32,
    ) -> u32;

    fn RegQueryValueExW(
        h_key: *mut c_void,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;

    fn RegSetValueExW(
        h_key: *mut c_void,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> u32;

    fn RegDeleteValueW(h_key: *mut c_void, lp_value_name: *const u16) -> u32;

    fn RegCloseKey(h_key: *mut c_void) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegHive {
    Hkcu,
    Hklm,
}

impl RegHive {
    #[inline]
    fn raw_hkey(self) -> *mut c_void {
        match self {
            RegHive::Hkcu => HKEY_CURRENT_USER_BITS as *mut c_void,
            RegHive::Hklm => HKEY_LOCAL_MACHINE_BITS as *mut c_void,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct RegRule {
    hive: RegHive,
    subkey: &'static str,
    value_name: &'static str,
    disabled_val: u32,
    enabled_val: Option<u32>,
}

#[derive(Clone, Copy, Debug)]
struct ServiceDef {
    service_name: &'static str,
    display_name: &'static str,
    is_privacy_marketing: bool,
    purpose_pl: &'static str,
    purpose_en: &'static str,
    disable_impact_pl: &'static str,
    disable_impact_en: &'static str,
}

#[derive(Clone, Copy, Debug)]
struct RegistryDef {
    id: &'static str,
    aliases: &'static [&'static str],
    display_name: &'static str,
    requires_admin: bool,
    is_privacy_marketing: bool,
    rules: &'static [RegRule],
    purpose_pl: &'static str,
    purpose_en: &'static str,
    disable_impact_pl: &'static str,
    disable_impact_en: &'static str,
}

const SERVICE_CATALOG: &[ServiceDef] = &[
    ServiceDef {
        service_name: "DiagTrack",
        display_name: "Connected User Experiences and Telemetry",
        is_privacy_marketing: true,
        purpose_pl: "Usługa telemetrii i diagnostyki Windows (DiagTrack) — zbiera i wysyła do Microsoft dane diagnostyczne, raporty błędów oraz informacje o używaniu systemu i aplikacji (częsta przyczyna aktywności dysku i sieci w bezczynności).",
        purpose_en: "Windows telemetry and diagnostics service (DiagTrack) — collects and sends diagnostic, crash, and usage telemetry to Microsoft (a common source of background disk/network activity while idle).",
        disable_impact_pl: "Brak wysyłania danych diagnostycznych do Microsoft; nie będzie działać zapis do programu Windows Insider, Centrum opinii (Feedback Hub) oraz spersonalizowane wskazówki i sugestie Windows.",
        disable_impact_en: "No diagnostic telemetry sent to Microsoft; Windows Insider preview enrollment, Feedback Hub telemetry, and personalized Windows tips/suggestions will stop working.",
    },
    ServiceDef {
        service_name: "dmwappushservice",
        display_name: "WAP Push Message Routing Service",
        is_privacy_marketing: true,
        purpose_pl: "Pomocnicza usługa routingu komunikatów WAP Push i MDM towarzysząca usłudze telemetrii DiagTrack.",
        purpose_en: "WAP Push and MDM message routing companion service used alongside DiagTrack telemetry.",
        disable_impact_pl: "Brak zdalnego routingu komunikatów push MDM/telemetrii (na domowym PC bez zarządzania korporacyjnego Intune/MDM brak skutków ubocznych).",
        disable_impact_en: "Disables MDM/telemetry WAP push routing (no side effects on personal PCs not enrolled in enterprise Intune/MDM).",
    },
    ServiceDef {
        service_name: "WerSvc",
        display_name: "Windows Error Reporting Service",
        is_privacy_marketing: true,
        purpose_pl: "Zbiera zrzuty pamięci po awariach programów i wysyła raporty błędów na serwery Microsoft (potrafi skanować dysk i wysyłać duże archiwa w bezczynności).",
        purpose_en: "Collects application crash dumps and uploads error reports to Microsoft servers (can trigger idle disk scans and large uploads).",
        disable_impact_pl: "Raporty o awariach aplikacji i systemu nie będą wysyłane do Microsoft ani automatycznie sprawdzane pod kątem rozwiązań online.",
        disable_impact_en: "Application and OS crash reports will no longer be uploaded to Microsoft or checked online for troubleshooting solutions.",
    },
    ServiceDef {
        service_name: "SysMain",
        display_name: "SysMain (Superfetch)",
        is_privacy_marketing: false,
        purpose_pl: "Analizuje wzorce uruchamiania aplikacji i wstępnie ładuje pliki do pamięci RAM oraz defragmentuje/optymalizuje układ w czasie bezczynności (częste skoki dysku na PC).",
        purpose_en: "Analyzes app launch patterns to preload files into RAM and performs background storage optimizations during idle.",
        disable_impact_pl: "Brak wstępnego ładowania aplikacji do RAM w tle (na dyskach SSD/NVMe różnica czasu startu programów jest znikoma, a znika mielenie dyskiem w idle).",
        disable_impact_en: "Disables background RAM preloading of apps (minimal app-launch difference on modern SSD/NVMe drives while eliminating idle disk churn).",
    },
    ServiceDef {
        service_name: "WSearch",
        display_name: "Windows Search",
        is_privacy_marketing: false,
        purpose_pl: "Indeksuje w tle zawartość plików, poczty i katalogów użytkownika (jedna z najczęstszych przyczyn nagłych skoków CPU i dysku po kilku minutach bezczynności).",
        purpose_en: "Continuously indexes file contents, folders, and mail in the background (one of the top causes of sudden CPU and disk spikes after a few minutes of idle).",
        disable_impact_pl: "Wyszukiwanie plików w Eksploratorze i Menu Start przełączy się na wolniejsze skanowanie bezpośrednie bez indeksu zawartości plików (Outlook może wyszukiwać wolniej).",
        disable_impact_en: "File Explorer and Start Menu searches fall back to direct non-indexed folder scanning (instant content search and Classic Outlook search become slower).",
    },
    ServiceDef {
        service_name: "MapsBroker",
        display_name: "Downloaded Maps Manager",
        is_privacy_marketing: false,
        purpose_pl: "Sprawdza i pobiera w tle aktualizacje map offline Bing/Windows dla aplikacji korzystających z map systemowych.",
        purpose_en: "Checks and downloads background updates for offline Windows/Bing map packages.",
        disable_impact_pl: "Aplikacja Mapy Windows nie będzie pobierać ani automatycznie aktualizować map offline w tle.",
        disable_impact_en: "Windows Maps app will not download or auto-update offline map data in the background.",
    },
    ServiceDef {
        service_name: "RetailDemo",
        display_name: "Retail Demo Service",
        is_privacy_marketing: false,
        purpose_pl: "Usługa sklepowego trybu demonstracyjnego (ekspozycyjnego) wbudowana w Windows.",
        purpose_en: "Built-in retail store display and demonstration mode service.",
        disable_impact_pl: "Brak możliwości uruchomienia sklepowego trybu ekspozycyjnego (całkowicie zbędne na prywatnym komputerze).",
        disable_impact_en: "Retail store kiosk/demo mode cannot be activated (completely unneeded on personal computers).",
    },
    ServiceDef {
        service_name: "WSAIFabricSvc",
        display_name: "Windows AI Fabric Service",
        is_privacy_marketing: true,
        purpose_pl: "Usługa tła infrastruktury sztucznej inteligencji Windows 11 (24H2+) obsługująca lokalne komponenty AI/Copilot+.",
        purpose_en: "Windows 11 (24H2+) background AI infrastructure service supporting local Windows AI/Copilot+ components.",
        disable_impact_pl: "Lokalne funkcje AI systemu Windows 11 (np. Recall / akcje AI wbudowane w powłokę) nie będą działać.",
        disable_impact_en: "Built-in Windows 11 local AI shell features (such as Recall / OS-integrated AI actions) will not function.",
    },
];

const RULES_TELEMETRY: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        value_name: "AllowTelemetry",
        disabled_val: 0,
        enabled_val: None,
    },
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
        value_name: "AllowTelemetry",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        value_name: "DoNotShowFeedbackNotifications",
        disabled_val: 1,
        enabled_val: None,
    },
];

const RULES_ADVERTISING_MARKETING: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        value_name: "Enabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        value_name: "TailoredExperiencesWithDiagnosticDataEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Siuf\Rules",
        value_name: "NumberOfSIUFInPeriod",
        disabled_val: 0,
        enabled_val: None,
    },
];

const RULES_TIPS_ADS: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-338388Enabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-338389Enabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-338393Enabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-353694Enabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-353696Enabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "RotatingLockScreenOverlayEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SoftLandingEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\SystemSettings\AccountNotifications",
        value_name: "EnableAccountNotifications",
        disabled_val: 0,
        enabled_val: Some(1),
    },
];

const RULES_SILENT_APPS: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SilentInstalledAppsEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "OemPreInstalledAppsEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "PreInstalledAppsEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
];

const RULES_INKING_ACTIVITY: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\InputPersonalization",
        value_name: "RestrictImplicitInkCollection",
        disabled_val: 1,
        enabled_val: Some(0),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\InputPersonalization",
        value_name: "RestrictImplicitTextCollection",
        disabled_val: 1,
        enabled_val: Some(0),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\InputPersonalization\TrainedDataStore",
        value_name: "HarvestContacts",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Personalization\Settings",
        value_name: "AcceptedPrivacyPolicy",
        disabled_val: 0,
        enabled_val: Some(1),
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name: "Start_TrackProgs",
        disabled_val: 0,
        enabled_val: Some(1),
    },
];

const RULES_ACTIVITY_UPLOAD: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\System",
        value_name: "PublishUserActivities",
        disabled_val: 0,
        enabled_val: None,
    },
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\System",
        value_name: "UploadUserActivities",
        disabled_val: 0,
        enabled_val: None,
    },
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        value_name: "DisableWindowsConsumerFeatures",
        disabled_val: 1,
        enabled_val: None,
    },
    RegRule {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        value_name: "DisableTailoredExperiencesWithDiagnosticData",
        disabled_val: 1,
        enabled_val: None,
    },
];

const RULES_BING_SEARCH: &[RegRule] = &[
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Policies\Microsoft\Windows\Explorer",
        value_name: "DisableSearchBoxSuggestions",
        disabled_val: 1,
        enabled_val: None,
    },
    RegRule {
        hive: RegHive::Hkcu,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Search",
        value_name: "BingSearchEnabled",
        disabled_val: 0,
        enabled_val: Some(1),
    },
];

const RULES_COPILOT: &[RegRule] = &[RegRule {
    hive: RegHive::Hkcu,
    subkey: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
    value_name: "TurnOffWindowsCopilot",
    disabled_val: 1,
    enabled_val: None,
}];

const RULES_WIDGETS_NEWS: &[RegRule] = &[RegRule {
    hive: RegHive::Hkcu,
    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
    value_name: "TaskbarDa",
    disabled_val: 0,
    enabled_val: Some(1),
}];

const RULES_DELIVERY_OPT: &[RegRule] = &[RegRule {
    hive: RegHive::Hklm,
    subkey: r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
    value_name: "DODownloadMode",
    disabled_val: 0,
    enabled_val: None,
}];

const RULES_BG_UWP: &[RegRule] = &[RegRule {
    hive: RegHive::Hkcu,
    subkey: r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
    value_name: "GlobalUserDisabled",
    disabled_val: 1,
    enabled_val: Some(0),
}];

const REGISTRY_CATALOG: &[RegistryDef] = &[
    RegistryDef {
        id: "reg_telemetry",
        aliases: &["telemetry_level"],
        display_name: "Microsoft Telemetry & Diagnostic Policy (AllowTelemetry)",
        requires_admin: true,
        is_privacy_marketing: true,
        rules: RULES_TELEMETRY,
        purpose_pl: "Polityka systemowa HKLM określająca poziom wysyłania telemetrii diagnostycznej do Microsoft oraz wyskakujące ankiety opinii.",
        purpose_en: "System-wide HKLM policy controlling diagnostic telemetry collection level sent to Microsoft and feedback survey popups.",
        disable_impact_pl: "Ogranicza telemetrię do minimum (0/Security) i blokuje powiadomienia o ankietach; program Windows Insider wymaga włączonej telemetrii.",
        disable_impact_en: "Restricts OS telemetry to minimum (0/Security) and blocks feedback prompts; Windows Insider builds require telemetry enabled.",
    },
    RegistryDef {
        id: "reg_advertising_marketing",
        aliases: &["advertising_marketing"],
        display_name: "Advertising ID & Tailored Marketing Experiences",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_ADVERTISING_MARKETING,
        purpose_pl: "Identyfikator reklamowy użytkownika (Advertising ID), spersonalizowane reklamy/oferty oparte na danych diagnostycznych oraz częstotliwość ankiet SIUF (HKCU — działa bez konta Admina).",
        purpose_en: "Per-user Advertising ID, tailored marketing offers based on diagnostic data, and SIUF feedback prompt frequency (HKCU — works without Admin).",
        disable_impact_pl: "Aplikacje i Microsoft nie mogą profilować reklam po Advertising ID ani wyświetlać spersonalizowanych ofert marketingowych i ankiet.",
        disable_impact_en: "Apps and Microsoft lose access to your Advertising ID profiling, tailored marketing recommendations, and SIUF survey popups.",
    },
    RegistryDef {
        id: "reg_tips_ads",
        aliases: &["tips_suggestions_ads"],
        display_name: "Windows Tips, Lock Screen & Start Menu Ads",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_TIPS_ADS,
        purpose_pl: "Pobieranie w tle banerów promocyjnych, sugestii w Menu Start i Ustawieniach, nakładek reklamowych na ekranie blokady oraz powiadomień konta Microsoft (ContentDeliveryManager).",
        purpose_en: "Background delivery of promotional banners, Start Menu and Settings app suggestions, lock-screen ad overlays, and Microsoft account nudges.",
        disable_impact_pl: "Znikają reklamy, „sugerowane aplikacje” w Menu Start/Ustawieniach i ciekawostki na ekranie blokady (czystszy system i mniej połączeń w tle).",
        disable_impact_en: "Removes promotional app suggestions in Start/Settings, lock-screen ad tips, and account notification nudges.",
    },
    RegistryDef {
        id: "reg_silent_apps",
        aliases: &["silent_installed_apps"],
        display_name: "Silent Store Promotional App Installs",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_SILENT_APPS,
        purpose_pl: "Mechanizm ContentDeliveryManager potrafiący w czasie bezczynności po cichu pobierać i doinstalowywać sponsorowane gry/aplikacje ze Sklepu Microsoft.",
        purpose_en: "ContentDeliveryManager feature that silently downloads and installs sponsored Microsoft Store apps and games while the PC is idle.",
        disable_impact_pl: "Windows przestaje samoczynnie doinstalowywać sponsorowane aplikacje w tle; ręczne instalacje ze Sklepu Microsoft działają normalnie.",
        disable_impact_en: "Prevents silent background installation of sponsored third-party apps; manual Microsoft Store downloads continue working normally.",
    },
    RegistryDef {
        id: "reg_inking_activity",
        aliases: &["inking_typing_tracking"],
        display_name: "Inking, Typing Personalization & App Launch Tracking",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_INKING_ACTIVITY,
        purpose_pl: "Zbieranie próbek pisania/rysika, indeksowanie kontaktów do personalizacji słownika oraz śledzenie uruchamianych programów w Eksploratorze (Start_TrackProgs).",
        purpose_en: "Implicit typing/inking sample harvesting, contact dictionary personalization, and Start Menu app-launch frequency tracking.",
        disable_impact_pl: "Brak profilowania uruchamianych aplikacji (sekcja „Najczęściej używane” w Start nie będzie aktualizowana) oraz brak chmurowej personalizacji słownika.",
        disable_impact_en: "Stops app-launch profiling ('Most used' apps list in Start won't update) and disables cloud typing/inking personalization.",
    },
    RegistryDef {
        id: "reg_activity_upload",
        aliases: &["activity_history_upload"],
        display_name: "Activity History Upload & Cloud Consumer Features",
        requires_admin: true,
        is_privacy_marketing: true,
        rules: RULES_ACTIVITY_UPLOAD,
        purpose_pl: "Polityki HKLM odpowiedzialne za publikowanie i wysyłanie osi czasu aktywności użytkownika do chmury Microsoft oraz tzw. Windows Consumer Features.",
        purpose_en: "HKLM policies governing user Activity History cloud publishing/upload and automatic Microsoft cloud consumer promotions.",
        disable_impact_pl: "Historia aktywności nie jest wysyłana do chmury Microsoft i blokowane są automatyczne promocje konsumenckie w systemie.",
        disable_impact_en: "User activity history is no longer uploaded to Microsoft cloud and automatic cloud consumer app promotions are blocked.",
    },
    RegistryDef {
        id: "reg_bing_search",
        aliases: &["bing_start_search"],
        display_name: "Start Menu Bing Web Search & Cloud Suggestions",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_BING_SEARCH,
        purpose_pl: "Wysyłanie każdego znaku wpisywanego w wyszukiwarkę Menu Start do serwerów Bing oraz pobieranie podpowiedzi internetowych.",
        purpose_en: "Sends Start Menu search queries to Bing servers and fetches live web search suggestions inside Windows Search.",
        disable_impact_pl: "Wyszukiwarka w Menu Start szuka wyłącznie lokalnych plików i programów (szybciej i bez ruchu sieciowego do Bing).",
        disable_impact_en: "Start Menu search becomes strictly local (files, settings, and apps only — faster and zero network requests to Bing).",
    },
    RegistryDef {
        id: "reg_copilot",
        aliases: &["windows_copilot"],
        display_name: "Windows Copilot (Built-in AI Sidebar)",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_COPILOT,
        purpose_pl: "Wbudowany w powłokę Windows 11 panel i integracja asystenta AI Microsoft Copilot (HKCU policy).",
        purpose_en: "Windows 11 shell-integrated Microsoft Copilot AI assistant sidebar policy (HKCU).",
        disable_impact_pl: "Przycisk i panel boczny Windows Copilot w pasku zadań zostaną ukryte (samodzielna strona/aplikacja webowa nadal działa w przeglądarce).",
        disable_impact_en: "Hides and disables the built-in Windows Copilot taskbar integration (web browser access remains unaffected).",
    },
    RegistryDef {
        id: "reg_widgets_news",
        aliases: &["widgets_news_interests"],
        display_name: "Taskbar Widgets & MSN News Feed",
        requires_admin: false,
        is_privacy_marketing: true,
        rules: RULES_WIDGETS_NEWS,
        purpose_pl: "Tablica Widżetów i strumień wiadomości MSN na pasku zadań (uruchamia w tle procesy WebView2 pobierające reklamy i wiadomości).",
        purpose_en: "Taskbar Widgets board and MSN news/ads feed (spawns background WebView2 processes fetching news and ad content).",
        disable_impact_pl: "Ikona Widżetów / pogody znika z paska zadań, oszczędzając RAM i eliminując pobieranie wiadomości MSN w tle.",
        disable_impact_en: "Hides the Widgets / weather button on the taskbar, saving RAM and stopping background MSN feed network traffic.",
    },
    RegistryDef {
        id: "reg_delivery_opt",
        aliases: &["delivery_optimization_p2p"],
        display_name: "Windows Update Delivery Optimization (P2P Upload)",
        requires_admin: true,
        is_privacy_marketing: false,
        rules: RULES_DELIVERY_OPT,
        purpose_pl: "Udostępnianie P2P pobranych paczek Windows Update innym komputerom w sieci lokalnej lub Internecie (potrafi wysycić łącze i dysk w idle).",
        purpose_en: "Peer-to-peer sharing of Windows Update packages with other PCs on LAN/Internet (can cause sudden idle upload and disk spikes).",
        disable_impact_pl: "Aktualizacje Windows Update nadal pobierają się normalnie z serwerów HTTP Microsoft, ale Twój PC nie wysyła ich w P2P innym komputerom.",
        disable_impact_en: "Windows Updates still download normally via HTTP from Microsoft servers, without P2P background uploading to other PCs.",
    },
    RegistryDef {
        id: "reg_bg_uwp",
        aliases: &["uwp_background_apps"],
        display_name: "Microsoft Store (UWP) Background App Execution",
        requires_admin: false,
        is_privacy_marketing: false,
        rules: RULES_BG_UWP,
        purpose_pl: "Globalne zezwolenie aplikacjom ze Sklepu Microsoft (UWP) na budzenie się, synchronizację i pracę w tle, gdy nie są otwarte.",
        purpose_en: "Global permission allowing Microsoft Store (UWP) apps to wake up, sync, and consume CPU/network in the background while closed.",
        disable_impact_pl: "Zamknięte aplikacje UWP (np. Poczta, Pogoda, Xbox) nie będą aktualizować kafelków ani wysyłać powiadomień push, dopóki ich nie otworzysz.",
        disable_impact_en: "Closed UWP Store apps (e.g. Mail, Weather, Xbox) won't refresh live tiles or deliver background push notifications until opened.",
    },
];

fn to_wide_z(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

#[inline]
fn map_start_mode(dw_start_type: u32) -> ServiceStartMode {
    match dw_start_type {
        SERVICE_AUTO_START => ServiceStartMode::Auto,
        SERVICE_DEMAND_START => ServiceStartMode::Manual,
        SERVICE_DISABLED => ServiceStartMode::Disabled,
        SERVICE_BOOT_START | SERVICE_SYSTEM_START => ServiceStartMode::BootOrSystem,
        _ => ServiceStartMode::Unknown,
    }
}

#[inline]
fn map_run_state(dw_current_state: u32) -> ServiceRunState {
    match dw_current_state {
        SERVICE_RUNNING => ServiceRunState::Running,
        SERVICE_STOPPED => ServiceRunState::Stopped,
        SERVICE_START_PENDING
        | SERVICE_STOP_PENDING
        | SERVICE_CONTINUE_PENDING
        | SERVICE_PAUSE_PENDING
        | SERVICE_PAUSED => ServiceRunState::Pending,
        _ => ServiceRunState::Unknown,
    }
}

#[inline]
fn classify_registry_matches(
    matched_disabled: usize,
    total_rules: usize,
) -> (ServiceStartMode, ServiceRunState, Option<bool>) {
    if total_rules > 0 && matched_disabled >= total_rules {
        (
            ServiceStartMode::Disabled,
            ServiceRunState::Stopped,
            Some(true),
        )
    } else if matched_disabled > 0 {
        (ServiceStartMode::Manual, ServiceRunState::Running, None)
    } else {
        (
            ServiceStartMode::Auto,
            ServiceRunState::Running,
            Some(false),
        )
    }
}

fn access_denied_message(lang: Lang) -> String {
    match lang {
        Lang::Pl => "Brak uprawnień Administratora — uruchom Idle Guardian jako Administrator (PPM -> Uruchom jako administrator), aby zmienić stan usługi lub polityki systemowej HKLM.".to_string(),
        Lang::En => "Administrator privileges required — run Idle Guardian as Administrator (right-click -> Run as administrator) to change Windows services or HKLM system policies.".to_string(),
    }
}

fn format_scm_error(
    service_name: &str,
    action_pl: &str,
    action_en: &str,
    err: u32,
    lang: Lang,
) -> String {
    if err == ERROR_ACCESS_DENIED {
        return access_denied_message(lang);
    }
    if err == ERROR_SERVICE_DOES_NOT_EXIST {
        return match lang {
            Lang::Pl => format!(
                "Usługa \"{}\" nie jest zainstalowana w tym systemie (kod 1060).",
                service_name
            ),
            Lang::En => format!(
                "Service \"{}\" is not installed on this system (code 1060).",
                service_name
            ),
        };
    }
    match lang {
        Lang::Pl => format!(
            "Nie udało się {} dla usługi \"{}\" (kod błędu Win32: {}).",
            action_pl, service_name, err
        ),
        Lang::En => format!(
            "Failed to {} for service \"{}\" (Win32 error code: {}).",
            action_en, service_name, err
        ),
    }
}

fn format_reg_error(item_name: &str, err: u32, lang: Lang) -> String {
    if err == ERROR_ACCESS_DENIED {
        return access_denied_message(lang);
    }
    match lang {
        Lang::Pl => format!(
            "Nie udało się zapisać ustawienia rejestru \"{}\" (kod błędu Win32: {}).",
            item_name, err
        ),
        Lang::En => format!(
            "Failed to update registry setting \"{}\" (Win32 error code: {}).",
            item_name, err
        ),
    }
}

fn read_raw_current_state(svc: *mut c_void) -> Option<u32> {
    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            &mut ssp as *mut SERVICE_STATUS_PROCESS as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok != 0 {
        Some(ssp.dw_current_state)
    } else {
        None
    }
}

fn read_raw_start_type(svc: *mut c_void) -> Option<u32> {
    let mut aligned_buf: Vec<u64> = vec![0u64; 128];
    let mut needed = 0u32;

    for _ in 0..4 {
        let byte_cap = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let ok = unsafe {
            QueryServiceConfigW(
                svc,
                aligned_buf.as_mut_ptr() as *mut c_void,
                byte_cap,
                &mut needed,
            )
        };
        if ok != 0 {
            if (byte_cap as usize) >= std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
                let cfg = unsafe {
                    std::ptr::read_unaligned(
                        aligned_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW
                    )
                };
                return Some(cfg.dw_start_type);
            }
            return None;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && needed > 0 {
            let u64_len = ((needed as usize) + 7) / 8 + 8;
            aligned_buf.resize(u64_len, 0);
            continue;
        }
        break;
    }
    None
}

fn query_service_status(service_name: &str) -> (ServiceStartMode, ServiceRunState) {
    if service_name.trim().is_empty() || service_name.contains('\0') {
        return (ServiceStartMode::Unknown, ServiceRunState::Unknown);
    }

    let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm_raw.is_null() {
        return (ServiceStartMode::Unknown, ServiceRunState::Unknown);
    }
    let _scm = ScHandle(scm_raw);

    let wide_name = to_wide_z(service_name);
    let svc_raw = unsafe {
        OpenServiceW(
            scm_raw,
            wide_name.as_ptr(),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        )
    };

    if !svc_raw.is_null() {
        let _svc = ScHandle(svc_raw);
        let run_state = read_raw_current_state(svc_raw)
            .map(map_run_state)
            .unwrap_or(ServiceRunState::Unknown);
        let start_mode = read_raw_start_type(svc_raw)
            .map(map_start_mode)
            .unwrap_or(ServiceStartMode::Unknown);
        return (start_mode, run_state);
    }

    let err = unsafe { GetLastError() };
    if err == ERROR_SERVICE_DOES_NOT_EXIST {
        return (ServiceStartMode::NotInstalled, ServiceRunState::NotInstalled);
    }

    let run_state = unsafe {
        let h = OpenServiceW(scm_raw, wide_name.as_ptr(), SERVICE_QUERY_STATUS);
        if h.is_null() {
            ServiceRunState::Unknown
        } else {
            let _g = ScHandle(h);
            read_raw_current_state(h)
                .map(map_run_state)
                .unwrap_or(ServiceRunState::Unknown)
        }
    };
    let start_mode = unsafe {
        let h = OpenServiceW(scm_raw, wide_name.as_ptr(), SERVICE_QUERY_CONFIG);
        if h.is_null() {
            ServiceStartMode::Unknown
        } else {
            let _g = ScHandle(h);
            read_raw_start_type(h)
                .map(map_start_mode)
                .unwrap_or(ServiceStartMode::Unknown)
        }
    };

    (start_mode, run_state)
}

fn read_reg_dword(rule: &RegRule) -> Option<u32> {
    let subkey_w = to_wide_z(rule.subkey);
    let mut hkey: *mut c_void = null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            rule.hive.raw_hkey(),
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let val_w = to_wide_z(rule.value_name);
    let mut reg_type = 0u32;
    let mut data = [0u8; 4];
    let mut cb_data = 4u32;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            data.as_mut_ptr(),
            &mut cb_data,
        )
    };
    if qrc == ERROR_SUCCESS && reg_type == REG_DWORD && cb_data == 4 {
        Some(u32::from_ne_bytes(data))
    } else {
        None
    }
}

fn query_registry_def_status(
    def: &RegistryDef,
) -> (ServiceStartMode, ServiceRunState, Option<bool>) {
    let mut matched = 0usize;
    for rule in def.rules {
        if read_reg_dword(rule) == Some(rule.disabled_val) {
            matched += 1;
        }
    }
    classify_registry_matches(matched, def.rules.len())
}

fn find_registry_def(item_id: &str) -> Option<&'static RegistryDef> {
    let trimmed = item_id.trim();
    REGISTRY_CATALOG.iter().find(|def| {
        def.id.eq_ignore_ascii_case(trimmed)
            || def
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(trimmed))
    })
}

fn write_reg_dword(rule: &RegRule, value: u32) -> Result<(), u32> {
    let subkey_w = to_wide_z(rule.subkey);
    let mut hkey: *mut c_void = null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            rule.hive.raw_hkey(),
            subkey_w.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }
    let _guard = RegKeyGuard(hkey);

    let val_w = to_wide_z(rule.value_name);
    let bytes = value.to_ne_bytes();
    let src = unsafe {
        RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if src != ERROR_SUCCESS {
        return Err(src);
    }
    Ok(())
}

fn delete_reg_value_if_present(rule: &RegRule) -> Result<(), u32> {
    if read_reg_dword(rule).is_none() {
        return Ok(());
    }
    let subkey_w = to_wide_z(rule.subkey);
    let mut hkey: *mut c_void = null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            rule.hive.raw_hkey(),
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }
    let _guard = RegKeyGuard(hkey);

    let val_w = to_wide_z(rule.value_name);
    let drc = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
    if drc == ERROR_SUCCESS || drc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(drc)
    }
}

fn set_registry_def_disabled(
    def: &RegistryDef,
    disable: bool,
    lang: Lang,
) -> Result<String, String> {
    for rule in def.rules {
        let res = if disable {
            write_reg_dword(rule, rule.disabled_val)
        } else {
            match rule.enabled_val {
                Some(v) => write_reg_dword(rule, v),
                None => delete_reg_value_if_present(rule),
            }
        };
        if let Err(err) = res {
            return Err(format_reg_error(def.display_name, err, lang));
        }
    }

    Ok(match (lang, disable) {
        (Lang::Pl, true) => format!(
            "Zablokowano / wyłączono pozycję rejestru: \"{}\" ({}).",
            def.display_name, def.id
        ),
        (Lang::Pl, false) => format!(
            "Przywrócono domyślne ustawienie rejestru: \"{}\" ({}).",
            def.display_name, def.id
        ),
        (Lang::En, true) => format!(
            "Disabled / opted out registry setting: \"{}\" ({}).",
            def.display_name, def.id
        ),
        (Lang::En, false) => format!(
            "Restored default registry setting: \"{}\" ({}).",
            def.display_name, def.id
        ),
    })
}

pub fn query_all_debloat_services() -> Vec<DebloatServiceEntry> {
    let mut entries = Vec::with_capacity(SERVICE_CATALOG.len() + REGISTRY_CATALOG.len());

    for def in SERVICE_CATALOG {
        let (start_mode, run_state) = query_service_status(def.service_name);
        entries.push(DebloatServiceEntry {
            service_name: def.service_name.to_string(),
            display_name: def.display_name.to_string(),
            kind: DebloatKind::Service,
            requires_admin: true,
            is_privacy_marketing: def.is_privacy_marketing,
            registry_disabled: None,
            start_mode,
            run_state,
            purpose_pl: def.purpose_pl.to_string(),
            purpose_en: def.purpose_en.to_string(),
            disable_impact_pl: def.disable_impact_pl.to_string(),
            disable_impact_en: def.disable_impact_en.to_string(),
        });
    }

    for reg in REGISTRY_CATALOG {
        let (start_mode, run_state, registry_disabled) = query_registry_def_status(reg);
        entries.push(DebloatServiceEntry {
            service_name: reg.id.to_string(),
            display_name: reg.display_name.to_string(),
            kind: DebloatKind::Registry,
            requires_admin: reg.requires_admin,
            is_privacy_marketing: reg.is_privacy_marketing,
            registry_disabled,
            start_mode,
            run_state,
            purpose_pl: reg.purpose_pl.to_string(),
            purpose_en: reg.purpose_en.to_string(),
            disable_impact_pl: reg.disable_impact_pl.to_string(),
            disable_impact_en: reg.disable_impact_en.to_string(),
        });
    }

    entries
}

pub fn refresh_debloat_services(ctx: &SharedContext) {
    let entries = query_all_debloat_services();
    let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
    st.debloat_services = entries;
}

pub fn set_service_disabled(item_id: &str, disable: bool, lang: Lang) -> Result<String, String> {
    let trimmed = item_id.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(match lang {
            Lang::Pl => "Nieprawidłowy identyfikator usługi lub klucza rejestru.".to_string(),
            Lang::En => "Invalid service or registry item identifier.".to_string(),
        });
    }

    if let Some(reg_def) = find_registry_def(trimmed) {
        return set_registry_def_disabled(reg_def, disable, lang);
    }

    set_windows_service_disabled(trimmed, disable, lang)
}

fn set_windows_service_disabled(
    trimmed: &str,
    disable: bool,
    lang: Lang,
) -> Result<String, String> {
    let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format_scm_error(
            trimmed,
            "połączyć z Menedżerem usług Windows (SCM)",
            "connect to Windows Service Control Manager (SCM)",
            err,
            lang,
        ));
    }
    let _scm = ScHandle(scm_raw);

    let wide_name = to_wide_z(trimmed);

    if disable {
        let desired = SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_CHANGE_CONFIG;
        let svc_raw = unsafe { OpenServiceW(scm_raw, wide_name.as_ptr(), desired) };
        if svc_raw.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format_scm_error(
                trimmed,
                "otworzyć usługi do zatrzymania i wyłączenia",
                "open service for stopping and disabling",
                err,
                lang,
            ));
        }
        let _svc = ScHandle(svc_raw);

        let initial_state = read_raw_current_state(svc_raw).unwrap_or(SERVICE_STOPPED);
        if initial_state != SERVICE_STOPPED {
            if initial_state != SERVICE_STOP_PENDING {
                let mut status = SERVICE_STATUS::default();
                let ok_stop = unsafe { ControlService(svc_raw, SERVICE_CONTROL_STOP, &mut status) };
                if ok_stop == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_ACCESS_DENIED {
                        return Err(access_denied_message(lang));
                    }
                    if err != ERROR_SERVICE_NOT_ACTIVE {
                        return Err(format_scm_error(
                            trimmed,
                            "zatrzymać uruchomionej usługi",
                            "stop running service",
                            err,
                            lang,
                        ));
                    }
                }
            }

            let deadline = Instant::now() + Duration::from_millis(2500);
            while Instant::now() < deadline {
                if read_raw_current_state(svc_raw) == Some(SERVICE_STOPPED) {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }

        let ok_cfg = unsafe {
            ChangeServiceConfigW(
                svc_raw,
                SERVICE_NO_CHANGE,
                SERVICE_DISABLED,
                SERVICE_NO_CHANGE,
                null(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        };
        if ok_cfg == 0 {
            let err = unsafe { GetLastError() };
            return Err(format_scm_error(
                trimmed,
                "ustawić trybu startowego Wyłączona (Disabled)",
                "set startup type to Disabled",
                err,
                lang,
            ));
        }

        let stopped_now = read_raw_current_state(svc_raw) == Some(SERVICE_STOPPED);
        Ok(match (lang, stopped_now) {
            (Lang::Pl, true) => format!(
                "Usługa \"{}\" została zatrzymana i trwale wyłączona (Disabled).",
                trimmed
            ),
            (Lang::Pl, false) => format!(
                "Usługa \"{}\" została wyłączona (Disabled) i kończy zatrzymywanie w tle.",
                trimmed
            ),
            (Lang::En, true) => format!(
                "Service \"{}\" has been stopped and permanently disabled.",
                trimmed
            ),
            (Lang::En, false) => format!(
                "Service \"{}\" has been set to Disabled and is finishing shutdown.",
                trimmed
            ),
        })
    } else {
        let desired = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_CHANGE_CONFIG;
        let svc_raw = unsafe { OpenServiceW(scm_raw, wide_name.as_ptr(), desired) };
        if svc_raw.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format_scm_error(
                trimmed,
                "otworzyć usługi do włączenia i uruchomienia",
                "open service for enabling and starting",
                err,
                lang,
            ));
        }
        let _svc = ScHandle(svc_raw);

        let ok_cfg = unsafe {
            ChangeServiceConfigW(
                svc_raw,
                SERVICE_NO_CHANGE,
                SERVICE_AUTO_START,
                SERVICE_NO_CHANGE,
                null(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        };
        if ok_cfg == 0 {
            let err = unsafe { GetLastError() };
            return Err(format_scm_error(
                trimmed,
                "ustawić automatycznego trybu uruchamiania",
                "set startup type to Automatic",
                err,
                lang,
            ));
        }

        let ok_start = unsafe { StartServiceW(svc_raw, 0, null()) };
        if ok_start == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(format_scm_error(
                    trimmed,
                    "uruchomić usługi po włączeniu",
                    "start service after enabling",
                    err,
                    lang,
                ));
            }
        } else {
            let deadline = Instant::now() + Duration::from_millis(800);
            while Instant::now() < deadline {
                if read_raw_current_state(svc_raw) == Some(SERVICE_RUNNING) {
                    break;
                }
                thread::sleep(Duration::from_millis(80));
            }
        }

        Ok(match lang {
            Lang::Pl => format!(
                "Usługa \"{}\" została ponownie włączona (Auto) i uruchomiona.",
                trimmed
            ),
            Lang::En => format!(
                "Service \"{}\" has been re-enabled (Automatic) and started.",
                trimmed
            ),
        })
    }
}

pub fn disable_all_privacy_marketing(lang: Lang) -> (usize, usize, String) {
    let mut succeeded = 0usize;
    let mut failed_or_admin_skipped = 0usize;

    // Apply per-user HKCU registry consents first so non-admin runs succeed immediately on all user items.
    for reg in REGISTRY_CATALOG.iter().filter(|r| r.is_privacy_marketing) {
        let (start_mode, _, _) = query_registry_def_status(reg);
        if start_mode == ServiceStartMode::Disabled {
            succeeded += 1;
            continue;
        }
        match set_registry_def_disabled(reg, true, lang) {
            Ok(_) => succeeded += 1,
            Err(_) => failed_or_admin_skipped += 1,
        }
    }

    for svc in SERVICE_CATALOG.iter().filter(|s| s.is_privacy_marketing) {
        let (start_mode, run_state) = query_service_status(svc.service_name);
        if start_mode == ServiceStartMode::NotInstalled
            || run_state == ServiceRunState::NotInstalled
        {
            continue;
        }
        if start_mode == ServiceStartMode::Disabled && run_state == ServiceRunState::Stopped {
            succeeded += 1;
            continue;
        }
        match set_windows_service_disabled(svc.service_name, true, lang) {
            Ok(_) => succeeded += 1,
            Err(_) => failed_or_admin_skipped += 1,
        }
    }

    let summary = match (lang, failed_or_admin_skipped == 0) {
        (Lang::Pl, true) => format!(
            "Wyłączono {} pozycji telemetrii, analityki i zgód marketingowych Microsoft.",
            succeeded
        ),
        (Lang::Pl, false) => format!(
            "Wyłączono {} pozycji (zgody użytkownika HKCU zablokowane). Pominięto {} usług/polityk systemowych HKLM — uruchom Idle Guardian jako Administrator, aby wyłączyć również usługi systemowe.",
            succeeded, failed_or_admin_skipped
        ),
        (Lang::En, true) => format!(
            "Disabled {} Microsoft telemetry, analytics, and marketing consent items.",
            succeeded
        ),
        (Lang::En, false) => format!(
            "Disabled {} items (HKCU user consents blocked). Skipped {} system services/HKLM policies — run Idle Guardian as Administrator to disable system-wide items too.",
            succeeded, failed_or_admin_skipped
        ),
    };

    (succeeded, failed_or_admin_skipped, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn test_scm_and_registry_ffi_layouts_x64() {
        assert_eq!(size_of::<usize>(), 8, "expected 64-bit Windows target");

        assert_eq!(HKEY_CURRENT_USER_BITS, 0xFFFF_FFFF_8000_0001usize);
        assert_eq!(HKEY_LOCAL_MACHINE_BITS, 0xFFFF_FFFF_8000_0002usize);

        assert_eq!(size_of::<SERVICE_STATUS>(), 28);
        assert_eq!(align_of::<SERVICE_STATUS>(), 4);
        assert_eq!(offset_of!(SERVICE_STATUS, dw_service_type), 0);
        assert_eq!(offset_of!(SERVICE_STATUS, dw_current_state), 4);
        assert_eq!(offset_of!(SERVICE_STATUS, dw_wait_hint), 24);

        assert_eq!(size_of::<SERVICE_STATUS_PROCESS>(), 36);
        assert_eq!(align_of::<SERVICE_STATUS_PROCESS>(), 4);
        assert_eq!(offset_of!(SERVICE_STATUS_PROCESS, dw_service_type), 0);
        assert_eq!(offset_of!(SERVICE_STATUS_PROCESS, dw_current_state), 4);
        assert_eq!(offset_of!(SERVICE_STATUS_PROCESS, dw_process_id), 28);
        assert_eq!(offset_of!(SERVICE_STATUS_PROCESS, dw_service_flags), 32);

        assert_eq!(size_of::<QUERY_SERVICE_CONFIGW>(), 64);
        assert_eq!(align_of::<QUERY_SERVICE_CONFIGW>(), 8);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, dw_service_type), 0x00);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, dw_start_type), 0x04);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, dw_error_control), 0x08);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, lp_binary_path_name), 0x10);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, lp_load_order_group), 0x18);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, dw_tag_id), 0x20);
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, lp_dependencies), 0x28);
        assert_eq!(
            offset_of!(QUERY_SERVICE_CONFIGW, lp_service_start_name),
            0x30
        );
        assert_eq!(offset_of!(QUERY_SERVICE_CONFIGW, lp_display_name), 0x38);
    }

    #[test]
    fn test_full_19_entry_catalog_and_status_classification() {
        assert_eq!(SERVICE_CATALOG.len(), 8);
        assert_eq!(REGISTRY_CATALOG.len(), 11);

        let mut unique_ids = HashSet::new();
        for s in SERVICE_CATALOG {
            assert!(unique_ids.insert(s.service_name));
            assert!(!s.display_name.is_empty());
            assert!(!s.purpose_pl.is_empty());
            assert!(!s.purpose_en.is_empty());
            assert!(!s.disable_impact_pl.is_empty());
            assert!(!s.disable_impact_en.is_empty());
        }
        for r in REGISTRY_CATALOG {
            assert!(unique_ids.insert(r.id));
            assert!(!r.display_name.is_empty());
            assert!(!r.rules.is_empty());
            assert!(!r.purpose_pl.is_empty());
            assert!(!r.purpose_en.is_empty());
            assert!(!r.disable_impact_pl.is_empty());
            assert!(!r.disable_impact_en.is_empty());
            let has_hklm = r.rules.iter().any(|rule| rule.hive == RegHive::Hklm);
            assert_eq!(
                r.requires_admin, has_hklm,
                "requires_admin mismatch on {}",
                r.id
            );
        }
        assert_eq!(unique_ids.len(), 19);

        // Verify alias lookup
        assert_eq!(find_registry_def("reg_telemetry").unwrap().id, "reg_telemetry");
        assert_eq!(find_registry_def("telemetry_level").unwrap().id, "reg_telemetry");
        assert_eq!(
            find_registry_def("delivery_optimization_p2p").unwrap().id,
            "reg_delivery_opt"
        );

        // Verify registry disabled / partial / enabled classification
        assert_eq!(
            classify_registry_matches(3, 3),
            (
                ServiceStartMode::Disabled,
                ServiceRunState::Stopped,
                Some(true)
            )
        );
        assert_eq!(
            classify_registry_matches(1, 3),
            (ServiceStartMode::Manual, ServiceRunState::Running, None)
        );
        assert_eq!(
            classify_registry_matches(0, 3),
            (
                ServiceStartMode::Auto,
                ServiceRunState::Running,
                Some(false)
            )
        );

        let err_pl = format_scm_error(
            "DiagTrack",
            "wyłączyć",
            "disable",
            ERROR_ACCESS_DENIED,
            Lang::Pl,
        );
        assert!(err_pl.contains("Brak uprawnień Administratora"));
        assert!(err_pl.contains("Idle Guardian"));

        let err_en = format_reg_error("AllowTelemetry", ERROR_ACCESS_DENIED, Lang::En);
        assert!(err_en.contains("Administrator privileges required"));
        assert!(err_en.contains("Idle Guardian"));
    }

    #[test]
    fn test_live_readonly_scm_and_registry_queries() {
        let entries = query_all_debloat_services();
        assert_eq!(entries.len(), 19);

        let svc_count = entries
            .iter()
            .filter(|e| e.kind == DebloatKind::Service)
            .count();
        let reg_count = entries
            .iter()
            .filter(|e| e.kind == DebloatKind::Registry)
            .count();
        assert_eq!(svc_count, 8);
        assert_eq!(reg_count, 11);

        let privacy_count = entries.iter().filter(|e| e.is_privacy_marketing).count();
        assert_eq!(privacy_count, 13);

        assert_eq!(entries[0].service_name, "DiagTrack");
        assert!(entries
            .iter()
            .any(|e| e.service_name == "WSearch" && e.kind == DebloatKind::Service));
        assert!(entries
            .iter()
            .any(|e| e.service_name == "reg_telemetry" && e.kind == DebloatKind::Registry));
        assert!(entries
            .iter()
            .any(|e| e.service_name == "reg_bg_uwp" && !e.requires_admin));

        let (missing_start, missing_run) =
            query_service_status("IdleGuardian_NonExistent_Service_Check_999");
        assert!(
            matches!(
                (missing_start, missing_run),
                (ServiceStartMode::NotInstalled, ServiceRunState::NotInstalled)
                    | (ServiceStartMode::Unknown, ServiceRunState::Unknown)
            ),
            "unexpected status for non-existent service: {:?} / {:?}",
            missing_start,
            missing_run
        );

        let ctx = SharedContext::new();
        refresh_debloat_services(&ctx);
        let st = ctx.state.lock().unwrap();
        assert_eq!(st.debloat_services.len(), 19);
    }
}
