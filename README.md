# ◈ NETRUNNER // SUITE v3.0 (`async-scanner`)

```
  _   _ _____ _____ ____  _   _ _   _ _   _ _____ ____  
 | \ | | ____|_   _|  _ \| | | | \ | | \ | | ____|  _ \ 
 |  \| |  _|   | | | |_) | | | |  \| |  \| |  _| | |_) |
 | |\  | |___  | | |  _ <| |_| | |\  | |\  | |___|  _ < 
 |_| \_|_____| |_| |_| \_\\___/|_| \_|_| \_|_____|_| \_\
        // ASYNC LAN RECON, INVENTORY & TOPOLOGY //
```

> *„W sieci nie ma duchów — są tylko otwarte porty, niezabezpieczone demony i ślady w tablicy ARP.”*

Asynchroniczny skaner sieci lokalnej, silnik inwentaryzacji urządzeń oraz analizator topologii napisany w **Rust** (`tokio` + `ratatui` + `crossterm` + `serde`), zamknięty w interfejsie terminalowym **Cyberpunk / Netrunner HUD**.

---

## ⚡ MODUŁY SYSTEMOWE I MOŻLIWOŚCI

* **Skanowanie asynchroniczne (`02:SCAN` / `03:DUMP`):**
  * Automatyczne wykrywanie aktywnych podsieci IPv4 (`LAN_SUBNET` via `ip -4 -o addr show scope global`) lub precyzyjne skanowanie wskazanej listy adresów (`TARGET_IPS`, np. `192.168.1.1,192.168.1.50`).
  * Trzy tryby zakresu portów TCP: `FAST_SWEEP` (`1–1024`), `FULL_MATRIX` (`1–65535`) oraz `CUSTOM_LIST` (np. `22,80,443,8000-8080`).
  * Pełna kontrola współbieżności (`800` / `2000` / `4000` lub własna wartość gniazd) oraz timeoutu per port.
* **Rozpoznawanie urządzeń i usług:**
  * Rozwiązywanie nazw hostów przez **mDNS (`avahi-resolve-address`)** oraz **Reverse DNS (`getent hosts`)**.
  * Pobieranie i lokalne cache'owanie bazy producentów **MAC OUI** (źródła: GitHub/Nmap, IEEE, lokalne pliki systemowe) z podglądem statusu bazy bezpośrednio w HUD (`[U]` do ręcznej aktualizacji).
  * **Banner grabbing** na otwartych portach (m.in. SSH, nagłówki `Server:` HTTP), pomiar latencji (`RTT`) oraz mapowanie popularnych protokołów.
  * Interaktywna nawigacja w wynikach (`Tab` między listą `LIVE_NODES` a tabelą `EXPOSED_PORTS`, `[F]` filtrowanie portów dla wybranego hosta).
* **Raporty i archiwum (`04:LOGS`):**
  * Zapis wyników do dedykowanego katalogu (`./reports/` domyślnie, edytowalnego w konfiguracji) w formacie **JSON** (`[E]`) oraz **TXT** (`[T]`).
  * Wbudowana przeglądarka zapisanych raportów (`[L]`) z podglądem treści oraz usuwaniem zbędnych plików (`[D]` / `Delete`).
* **Inwentaryzacja, Topologia i Diff Audit (`05:INV` / `06:TOPO` / `07:DIFF`):**
  * **Inventory (`05:INV`):** agreguje historię wszystkich urządzeń po adresie **MAC** (lub IP) ze wszystkich raportów `scan_report_*.json`, zapisując własne nazwy (`[N]`), role sieciowe (`[R]`) i notatki (`[M]`) w trwałej bazie `reports/inventory_db.json`. Eksport całej ewidencji do **Markdown** (`[W]`) oraz **CSV** (`[V]`).
  * **Topology (`06:TOPO`):** generuje drzewo sieci z podziałem na **Rolę sieciową**, **Producenta (OUI)** lub **Podsieć `/24`** (`[G]`).
  * **Diff Audit (`07:DIFF`):** automatycznie porównuje najnowszy skan z poprzednim, wskazując nowe urządzenia, hosty offline oraz nowo otwarte i zamknięte porty.

---

## 🛠️ WYMAGANIA I KOMPILACJA

* **System:** Linux (wymagane narzędzia `ip` z `iproute2` oraz `ping` z `iputils`; opcjonalnie `avahi-resolve-address` z `avahi-utils` dla nazw `.local`)
* **Toolchain:** Rust (`cargo` / `rustc` 1.75+, edycja `2021`)

```bash
# Klonowanie i budowanie zoptymalizowanej wersji release
git clone https://github.com/procrastinating-pro/netrunner-async-scanner.git
cd async-scanner
cargo build --release

# Uruchomienie pakietu
./target/release/async-scanner
```

> **Wskazówka:** Przy ustawieniu wysokiej współbieżności (`MAX_CONCURRENT = 2000` lub `4000`) podnieś limit otwartych deskryptorów plików w powłoce przed uruchomieniem:
> ```bash
> ulimit -n 65535
> ```

---

## 🎮 STEROWANIE NEURALNYM INTERFEJSEM (TUI)

### Nawigacja globalna (poza aktywnym skanowaniem)

| Klawisz | Akcja |
| :--- | :--- |
| `F1` | Przejdź do `01:CFG` (Konfiguracja) |
| `F2` / `F3` | Przejdź do `02:SCAN` / `03:DUMP` (Wyniki ostatniego skanu) |
| `F4` | Przejdź do `04:LOGS` (Przeglądarka raportów) |
| `F5` | Przejdź do `05:INV` (Inwentaryzacja urządzeń) |
| `F6` | Przejdź do `06:TOPO` (Drzewo topologii sieci) |
| `F7` | Przejdź do `07:DIFF` (Porównanie zmian między skanami) |
| `Ctrl+C` | Natychmiastowe wyjście z programu |

### `01:CFG` — Konfiguracja decku

| Klawisz | Akcja |
| :--- | :--- |
| `↑` / `↓` lub `Tab` | Zmiana aktywnego pola konfiguracji |
| `←` / `→` | Zmiana trybu celu, podsieci, trybu portów lub presetu `MAX_CONCURRENT` |
| `0–9` / tekst / `Backspace` | Edycja pól (`TARGET_IPS`, `CUSTOM_PORTS`, `MAX_CONCURRENT`, `TIMEOUT`, `REPORTS_DIR`) |
| `U` | Pobierz / wymuś aktualizację bazy producentów MAC OUI |
| `S` lub `Enter` | Rozpocznij skanowanie sieci |
| `L` / `I` / `P` / `A` | Szybkie przejście do: Logów (`L`), Inventory (`I`), Topology (`P`), Diff (`A`) |
| `Q` | Wyjście z programu |

### `02:SCAN` & `03:DUMP` — Skanowanie i wyniki na żywo

| Klawisz | Akcja |
| :--- | :--- |
| `Tab` | Przełącz fokus między listą `LIVE_NODES` a tabelą `EXPOSED_PORTS` |
| `↑` / `↓` lub `J` / `K` | Wybór hosta (w `LIVE_NODES`) lub przewijanie portów (w `EXPOSED_PORTS`) |
| `F` *(lub `Enter` na hoście)* | Włącz / wyłącz filtrowanie portów tylko dla zaznaczonego hosta |
| `E` | Eksportuj raport do `.json` (automatycznie aktualizuje bazę Inventory) |
| `T` | Eksportuj raport do `.txt` |
| `Esc` lub `C` | Przerwij trwające skanowanie |
| `R` *(po zakończeniu)* | Powrót do konfiguracji |
| `Q` *(po zakończeniu)* | Wyjście z programu |

### `04:LOGS` — Przeglądarka raportów

| Klawisz | Akcja |
| :--- | :--- |
| `↑` / `↓` lub `J` / `K` | Wybór pliku raportu z listy |
| `←` / `→` lub `PgUp` / `PgDn` | Przewijanie podglądu treści raportu |
| `D` lub `Delete` | Usuń zaznaczony plik raportu z dysku |
| `Esc`, `B` lub `Q` | Powrót do konfiguracji |

### `05:INV`, `06:TOPO` & `07:DIFF` — Analiza sieci i ewidencja

| Klawisz | Akcja |
| :--- | :--- |
| `↑` / `↓` lub `J` / `K` | Nawigacja po liście urządzeń lub przewijanie widoku |
| `N` / `R` / `M` | Edytuj własną nazwę (`N`), rolę (`R`) lub notatkę (`M`) w `05:INV` |
| `O` | Filtruj tylko urządzenia `ONLINE` z ostatniego skanu |
| `/` | Wyszukiwarka urządzeń po IP, MAC, nazwie, producencie lub roli |
| `G` | Zmień grupowanie w `06:TOPO` (Rola sieciowa / Producent OUI / Podsieć `/24`) |
| `W` / `V` | Eksportuj pełną inwentaryzację do Markdown (`W`) lub CSV (`V`) |
| `U` | Przeładuj raporty z dysku |
| `Tab` | Przełączaj między `05:INV` $\rightarrow$ `06:TOPO` $\rightarrow$ `07:DIFF` |
| `B` lub `Esc` | Powrót do konfiguracji |
