# Idle Strażnik (`idle-guardian.exe`)

Ultralekki, natywny program diagnostyczny dla systemu Windows (napisany w czystym Rust + Win32 FFI, **zero zewnętrznych bibliotek**, znikome obciążenie CPU < 0,05% i 0 B/s zapisu na dysk w trakcie czuwania).

Stworzony specjalnie do wykrywania:
1. **Kto lub co klika / porusza kursorem w bezczynności** (szczególnie w dolnej części ekranu / na pasku zadań) — jednoznaczne rozróżnienie między **uszkodzonym ekranem dotykowym (Ghost Touch)**, **wstrzyknięciem programowym (`SendInput` / `mouse_event`)** a **fizyczną myszą HID**.
2. **Nagłych skoków obciążenia CPU, dysku oraz sieci** po kilku minutach bezczynności (wraz z dokładnym procesem `.exe`, PID oraz zdalnymi adresami `IP:Port`).

> **Gwarancja prywatności:** Program **nie posiada żadnych hooków klawiatury** i w żaden sposób nie odczytuje ani nie loguje wpisywanych znaków. Monitorowane są wyłącznie zdarzenia wskaźnika (mysz / digitizer dotykowy) oraz liczniki systemowe procesów.

---

## Pobieranie gotowego pliku `.exe` (bez instalacji Rusta)

Gotowy, skompilowany plik **`idle-guardian.exe`** dla Windows 10 / 11 (64-bit, `x86_64`) znajduje się w zakładce **[Releases](../../releases/latest)** tego repozytorium:
* Nie wymaga instalacji ani zewnętrznych bibliotek runtime — wystarczy pobrać `idle-guardian.exe` i uruchomić bezpośrednio na diagnozowanym komputerze.

---

## Jak przeprowadzić diagnozę krok po kroku

1. Uruchom **`idle-guardian.exe`** (najlepiej jako Administrator, jeśli podejrzewasz proces działający z podwyższonymi uprawnieniami lub usługę systemową).
2. Kliknij przycisk **`[Uzbrój / Wyczyść]`** tuż przed odejściem od komputera i **nie dotykaj myszy ani ekranu** przez kilka–kilkanaście minut (aż do momentu, w którym zwykle pojawiają się samoistne kliknięcia lub skoki użycia zasobów).
3. Po powrocie kliknij **`[Pauza / Wznów]`**, aby zamrozić stan logów na czas przeglądania, albo kliknij **`[Zapisz raport .txt]`**, aby wyeksportować pełny raport diagnostyczny.
4. Opcjonalnie zaznacz filtr **`[x] Tylko w Idle (>= 15s)`**, aby ukryć własne ruchy myszy sprzed odejścia od komputera.

---

## Jak interpretować wyniki

### 1. Zakładka „Kliknięcia i Mysz” — Dotyk vs Program vs Mysz HID

| Źródło w tabeli | Co oznacza technicznie | Diagnoza i rozwiązanie |
| :--- | :--- | :--- |
| **`DOTYK (Ekran)`** / `PIÓRO (Digitizer)` | Zdarzenie posiada sprzętową sygnaturę digitizera Windows (`MI_WP_SIGNATURE = 0xFF5157xx`) oraz pochodzi z urządzenia HID klasy Touch Digitizer (`UsagePage 0x0D`). | **Uszkodzony lub zakłócany ekran dotykowy (Ghost Touch)** — bardzo częsta usterka w panelach dotykowych (zwłaszcza przy dolnej krawędzi ekranu/ramce lub przy wahaniach napięcia zasilacza). Aby potwierdzić i wyeliminować problem: otwórz *Menedżer urządzeń → Urządzenia interfejsu HID → Ekran dotykowy zgodny z HID* i wybierz **Wyłącz urządzenie**. |
| **`PROGRAM (SendInput)`** | Zdarzenie posiada flagę systemową `LLMHF_INJECTED` / `LLMHF_LOWER_IL_INJECTED` lub zerowy uchwyt urządzenia `WM_INPUT` (`hDevice == 0`). | **Działanie programu w tle** (automatyzacja, nakładka, aktualizator, adware lub zdalny pulpit) sztucznie symulującego kliknięcia/ruchy. Sprawdź kolumnę **Szczegóły / Podejrzany proces**, która wskazuje procesy aktywne na CPU w ułamku sekundy wstrzyknięcia kliknięcia, oraz zakładkę skoków zasobów. |
| **`MYSZ (Sprzęt HID)`** | Sygnał przyszedł bezpośrednio ze sprzętowego kontrolera HID myszy lub touchpada (`UsagePage 0x01, Usage 0x02`). | **Fizyczny ruch/klik myszy lub touchpada** (np. drgania czujnika optycznego na błyszczącej powierzchni, uszkodzony mikroprzełącznik myszy lub zakłócany touchpad). Odłącz fizyczną mysz USB na czas testu, aby ją wykluczyć. |

* **Strefa `DÓŁ EKRANU`:** Zdarzenia w dolnych 18% wysokości ekranu (okolice paska zadań) są dodatkowo zliczane i podświetlane, aby od razu wyłapać samoistne kliknięcia przy dolnej krawędzi matrycy.

### 2. Zakładka „Nagłe Skoki: CPU / Dysk / Sieć”

Program na bieżąco oblicza bazowe tło aktywności (EMA) każdego procesu i rejestruje nagłe wybicia powyżej progu:
* **`CPU`** — proces nagle zwiększył zużycie procesora o co najmniej `6%` względem swojego tła (widoczna pełna ścieżka `.exe` oraz wartość skoku).
* **`DYSK`** — proces nagle rozpoczął intensywny odczyt lub zapis (`>= 512 KB/s`, min. 2× powyżej tła).
* **`SIEĆ`** — łączny ruch sieciowy skoczył (`>= 64 KB/s`), wraz z automatycznym przypisaniem do procesów utrzymujących aktywne połączenia zewnętrzne TCP/UDP (`IP:Port`).

---

## Kompilacja ze źródeł i autotest CLI

Wymagany kompilator Rust (`x86_64-pc-windows-msvc`), brak jakichkolwiek zależności z `crates.io` (`--offline`):

```powershell
cargo test --offline
cargo build --release --offline
```

Szybki test diagnostyczny z wiersza poleceń PowerShell (sprawdza działanie wątków telemetrii oraz hooków przez 2,5 s i zapisuje raport do pliku; `| Out-Default` sprawia, że PowerShell czeka na zakończenie aplikacji okienkowej):

```powershell
.\target\release\idle-guardian.exe --self-test raport-selftest.txt | Out-Default
```
