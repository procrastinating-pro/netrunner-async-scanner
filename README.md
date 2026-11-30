# ◈ NETRUNNER // ASYNC-SCANNER v2.85

```text
  _   _ _____ _____ ____  _   _ _   _ _   _ _____ ____  
 | \ | | ____|_   _|  _ \| | | | \ | | \ | | ____|  _ \ 
 |  \| |  _|   | | | |_) | | | |  \| |  \| |  _| | |_) |
 | |\  | |___  | | |  _ <| |_| | |\  | |\  | |___|  _ < 
 |_| \_|_____| |_| |_| \_\\___/|_| \_|_| \_|_____|_| \_\
             // ASYNC LAN RECON & PORT PROBER //
```

> **[SYS_STATUS: ONLINE]** Asynchroniczny skaner sieci lokalnej napisany w **Rust** (`tokio`, `ratatui`, `crossterm`, `reqwest`) z interfejsem tekstowym (TUI) inspirowanym **Cyberpunk / Netrunner HUD**. Zaprojektowany do błyskawicznego rozpoznania węzłów w sieci LAN, identyfikacji sprzętu oraz analizy otwartych portów TCP w czasie rzeczywistym.

---

## ⚡ MODUŁY SYSTEMOWE (FUNKCJE)

* **`[AUTO_NET_DETECT]`** — Automatyczne wykrywanie aktywnych podsieci IPv4 na interfejsach sieciowych (`ip -4 -o addr show scope global`).
* **`[DUAL_TARGET_ENGINE]`** — Skanowanie całej podsieci LAN (`LAN_SUBNET`) lub precyzyjne uderzenie w wybrane adresy IP (`TARGET_IPS`, np. `192.168.1.1,192.168.1.50`).
* **`[HOST_RECON & mDNS]`** — Równoległe wykrywanie aktywnych hostów (`ping` sterowany przez `tokio::sync::Semaphore`) wraz z rozwiązywaniem nazw hostów (`avahi-resolve-address` / reverse DNS).
* **`[LIVE_OUI_DATABASE]`** — Pobieranie oraz lokalne cache'owanie bazy producentów kart sieciowych OUI (źródła: GitHub/Nmap, IEEE, lokalne pliki systemowe) z podglądem statusu bazy bezpośrednio w HUD i możliwością odświeżenia na żądanie (`[U]`). Wyświetla adres **MAC** oraz **producenta** każdego węzła.
* **`[CUSTOM_PORT_SPECTRUM]`** — Trzy tryby skanowania portów TCP:
  * `FAST_SWEEP` (`1–1024`)
  * `FULL_MATRIX` (`1–65535`)
  * `CUSTOM_LIST` (np. `22,80,443,8000-8080`)
* **`[BANNER_GRABBING]`** — Lekki odczyt banerów powitalnych TCP oraz nagłówków `Server:` HTTP dla wykrytych otwartych portów, połączony z identyfikacją popularnych usług i pomiarem latencji (`PING_RTT`).
* **`[INTERACTIVE_HUD]`** — Przełączanie fokusu klawiszem `Tab` między listą wykrytych hostów (`LIVE_NODES`) a pogrupowaną tabelą portów (`EXPOSED_PORTS`), z natychmiastowym filtrowaniem po wybranym hoście (`[F]` / `Enter`).
* **`[ARCHIVE_&_EXPORT]`** — Zapis raportów do dedykowanego katalogu (`./reports/` lub własna ścieżka) w formatach **JSON** (`[E]`) i **TXT** (`[T]`) oraz wbudowana przeglądarka raportów (`04 // REPORTS_LOG`) z podglądem treści i usuwaniem plików (`[D]` / `Delete`).

---

## 🛠️ WYMAGANIA SPRZĘTOWE I SYSTEMOWE

* **Rust** (edycja `2021`, `cargo`)
* **Linux** z pakietami:
  * `iproute2` (`ip`) — wykrywanie podsieci oraz odczyt tablicy sąsiadów ARP/MAC
  * `iputils` (`ping`) — odkrywanie aktywnych węzłów
  * *opcjonalnie:* `avahi-utils` (`avahi-resolve-address`) do rozwiązywania nazw `.local` (mDNS)
* Przy wysokich wartościach współbieżności (`MAX_CONCURRENT = 2000` lub `4000`) zalecane jest podniesienie limitu otwartych deskryptorów plików w powłoce:
  ```bash
  ulimit -n 65535
  ```

---

## 🚀 KOMPILACJA I URUCHOMIENIE

```bash
# Budowanie zoptymalizowanej wersji release
cargo build --release

# Uruchomienie skanera
./target/release/async-scanner
```

Lub bezpośrednio przez Cargo:

```bash
cargo run --release
```

---

## 🎮 STEROWANIE NEURALNYM INTERFEJSEM (TUI)

### `01 // CONFIG` — Konfiguracja decku
| Klawisz | Akcja |
| :--- | :--- |
| `↑` / `↓` lub `Tab` | Wybór aktywnego pola konfiguracyjnego |
| `←` / `→` | Zmiana trybu celu, podsieci, trybu portów lub presetu `MAX_CONCURRENT` |
| `0–9` / tekst / `Backspace` | Edycja listy IP, własnych portów, równoległości, timeoutu (`ms`) lub katalogu raportów |
| `U` | Pobranie / wymuszenie aktualizacji bazy producentów MAC (OUI) z sieci |
| `L` | Otwarcie przeglądarki zapisanych raportów (`04 // REPORTS_LOG`) |
| `S` lub `Enter` | Rozpoczęcie skanowania sieci |
| `Q` | Wyjście z programu |

### `02 // NET_SCAN` & `03 // DUMP_REPORT` — Skanowanie i wyniki na żywo
| Klawisz | Akcja |
| :--- | :--- |
| `Tab` | Przełączenie fokusu między panelem `LIVE_NODES` a tabelą `EXPOSED_PORTS` |
| `↑` / `↓` lub `J` / `K` | Wybór hosta na liście węzłów lub przewijanie tabeli otwartych portów |
| `F` *(lub `Enter` na hoście)* | Włączenie / wyłączenie filtrowania portów tylko dla zaznaczonego hosta |
| `E` | Eksport aktualnych wyników do pliku `.json` w katalogu raportów |
| `T` | Eksport aktualnych wyników do pliku `.txt` w katalogu raportów |
| `Esc` lub `C` | Przerwanie trwającego skanowania |
| `R` *(po zakończeniu)* | Powrót do ekranu konfiguracji |
| `Q` *(po zakończeniu)* | Wyjście z programu |

### `04 // REPORTS_LOG` — Archiwum raportów
| Klawisz | Akcja |
| :--- | :--- |
| `↑` / `↓` lub `J` / `K` | Wybór pliku raportu z listy |
| `←` / `→` lub `PgUp` / `PgDn` | Przewijanie podglądu zawartości raportu |
| `D` lub `Delete` | Usunięcie zaznaczonego pliku raportu z dysku |
| `Esc`, `B` lub `Q` | Powrót do ekranu konfiguracji |