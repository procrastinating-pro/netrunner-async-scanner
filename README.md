# netrunner-async-scanner

Asynchroniczny skaner sieci LAN napisany w **Rust** (`tokio`, `ratatui`, `crossterm`) z interfejsem tekstowym (TUI) w stylistyce **Cyberpunk / Netrunner HUD**[cite: 1].

## Funkcje

* **Automatyczne wykrywanie podsieci IPv4** na aktywnych interfejsach sieciowych (`ip -4 -o addr show scope global`)[cite: 2].
* **Równoległe odkrywanie hostów** za pomocą `ping` z kontrolą współbieżności przez `tokio::sync::Semaphore`[cite: 2].
* **Szybkie skanowanie portów TCP** (`1–1024` lub `1–65535`) z konfigurowalnym limitem `MAX_CONCURRENT`, timeoutem w `ms` oraz pomiarem latencji[cite: 2].
* **Czytelny widok wyników** pogrupowany po adresie IP hosta i posortowany rosnąco według numeru portu, z rozpoznawaniem popularnych usług (m.in. SSH, HTTP/HTTPS, SMB, RDP, bazy danych).
* **Telemetria na żywo** (pasek postępu, liczba przeskanowanych portów, czas trwania, średnia prędkość w `portów/s`) oraz możliwość przerwania skanowania w dowolnym momencie.
* **Eksport raportów** bezpośrednio z poziomu TUI do plików **JSON** (`e`) oraz **TXT** (`t`) ze znacznikiem czasu.

## Wymagania

* **Rust** (edycja `2021`, `cargo`)[cite: 1]
* Narzędzia systemowe w Linuxie: `ip` (z pakietu `iproute2`) oraz `ping` (`iputils`)[cite: 2]
* Przy wyższych wartościach `MAX_CONCURRENT` (np. `2000` lub `4000`) zalecane podniesienie limitu deskryptorów plików:
  ```bash
  ulimit -n 65535
  ```

## Budowanie i uruchomienie

```bash
cargo build --release
./target/release/async-scanner
```

Lub bezpośrednio przez Cargo:

```bash
cargo run --release
```

## Sterowanie w TUI

### Ekran konfiguracji (`01 // CONFIG`)
* `↑` / `↓` lub `Tab` / `Shift+Tab` — wybór pola konfiguracyjnego
* `←` / `→` — zmiana opcji (podsieć, zakres portów, presety równoległości)
* `0–9` / `Backspace` — edycja własnego `MAX_CONCURRENT` oraz timeoutu w `ms`
* `s` lub `Enter` — uruchomienie skanowania
* `q` — wyjście z programu

### Ekran skanowania i podsumowania (`02 // NET_SCAN` / `03 // DUMP_REPORT`)
* `↑` / `↓` lub `j` / `k` — przewijanie tabeli otwartych portów
* `e` — eksport wyników do pliku `scan_report_<timestamp>.json`
* `t` — eksport wyników do pliku `scan_report_<timestamp>.txt`
* `Esc` lub `c` — przerwanie trwającego skanowania
* `r` lub `Enter` (po zakończeniu) — powrót do ekranu konfiguracji
* `q` lub `Esc` (po zakończeniu) — wyjście z programu
