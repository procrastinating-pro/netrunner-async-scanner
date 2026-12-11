# ◈ NETRUNNER // SUITE v3.1 (`async-scanner`)

```
  _   _ _____ _____ ____  _   _ _   _ _   _ _____ ____
 | \ | | ____|_   _|  _ \| | | | \ | | \ | | ____|  _ \
 |  \| |  _|   | | | |_) | | | |  \| |  \| |  _| | |_) |
 | |\  | |___  | | |  _ <| |_| | |\  | |\  | |___|  _ <
 |_| \_|_____| |_| |_| \_\\___/|_| \_|_| \_|_____|_| \_\
        // ASYNC LAN RECON, INVENTORY & TOPOLOGY //
```

[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/procrastinating-pro)

## ⬇ Pobierz

| System | Instalator | Jak zainstalować |
| :--- | :--- | :--- |
| **Windows 10/11** | [**NETRUNNER-Windows-Setup.exe**](https://github.com/procrastinating-pro/netrunner-async-scanner/raw/main/NETRUNNER-Windows-Setup.exe) | kliknij dwukrotnie pobrany plik |
| **Debian / Ubuntu** | [**NETRUNNER-Linux.deb**](https://github.com/procrastinating-pro/netrunner-async-scanner/raw/main/NETRUNNER-Linux.deb) | kliknij dwukrotnie pobrany plik albo `sudo apt install ./NETRUNNER-Linux.deb` |
| **Raspberry Pi** (Pi 3/4/5, system 64-bit) | [**NETRUNNER-RaspberryPi.deb**](https://github.com/procrastinating-pro/netrunner-async-scanner/raw/main/NETRUNNER-RaspberryPi.deb) | `sudo apt install ./NETRUNNER-RaspberryPi.deb` |

> 💖 **Wsparcie projektu:** jeśli NETRUNNER Ci się przydaje, możesz wesprzeć rozwój przez [GitHub Sponsors](https://github.com/sponsors/procrastinating-pro).

Asynchroniczny skaner sieci lokalnej napisany w **Rust**: wykrywa urządzenia w LAN, skanuje porty TCP, rozpoznaje producentów (MAC/OUI) i usługi, ostrzega przed ryzykownymi usługami, prowadzi ewidencję urządzeń, rysuje mapę sieci i porównuje skany w czasie.

Dwa interfejsy, jeden silnik i wspólne raporty:

| Program | Interfejs | Kiedy używać |
| :--- | :--- | :--- |
| `async-scanner` | terminal (TUI, `ratatui`) | serwer, SSH, szybki skan |
| `netrunner-gui` | okno (GUI, `egui`) | mapa sieci, porównania, weryfikacja usług |

> **System:** Linux — **Debian 12+ / Ubuntu 22.04+** (testowane na Ubuntu 24.04 x86_64) oraz **Windows 10/11 x64** (wsparcie eksperymentalne).
> Program korzysta z narzędzi systemowych: na Linuksie `ip`, `ping` z iputils, `/proc/net/arp`; na Windows `ping`, `arp` i PowerShell (wbudowane w system).

### Zrzuty ekranu

**GUI — `netrunner-gui`**

![GUI — telemetria skanu](docs/screenshots/gui-telemetry.png)

| Dump — węzły i otwarte porty | Threats — ostrzeżenia bezpieczeństwa |
| :---: | :---: |
| ![GUI — dump](docs/screenshots/gui-dump.png) | ![GUI — threats](docs/screenshots/gui-threats.png) |

**TUI — `async-scanner`**

| F2 — telemetria skanu | F3 — wyniki |
| :---: | :---: |
| ![TUI — telemetria](docs/screenshots/tui-scan.png) | ![TUI — wyniki](docs/screenshots/tui-dump.png) |

<sub>Zrzuty na danych przykładowych — adresy, MAC-i i bannery są fikcyjne.</sub>

---

## Spis treści

1. [Funkcje](#funkcje)
2. [Gotowe pakiety (.deb / Windows)](#gotowe-pakiety-deb--windows)
3. [Instalacja ze źródeł (Debian / Ubuntu)](#instalacja-ze-źródeł-debian--ubuntu)
4. [Pierwsze uruchomienie](#pierwsze-uruchomienie)
5. [GUI — zakładki](#gui--zakładki)
6. [TUI — sterowanie](#tui--sterowanie)
7. [Bazy danych, ostrzeżenia i weryfikacja usług](#bazy-danych-ostrzeżenia-i-weryfikacja-usług)
8. [Pliki i katalogi](#pliki-i-katalogi)
9. [Rozwiązywanie problemów](#rozwiązywanie-problemów)
10. [Ograniczenia](#ograniczenia)
11. [Dla deweloperów](#dla-deweloperów)
12. [Aktualizacja i odinstalowanie](#aktualizacja-i-odinstalowanie)
13. [Uwaga prawna](#uwaga-prawna)

---

## Funkcje

- **Skanowanie** — automatyczne wykrycie podsieci lub lista adresów IP; porty `1–1024`, `1–65535` albo własna lista (`22,80,443,8000-8080`). Jedna globalna kolejka port × host, ustawialna równoległość (800 / 2000 / 4000 / własna) i **adaptacyjny timeout** liczony z RTT hosta.
- **Rozpoznawanie** — producent z adresu MAC (IEEE + Wireshark, ~59 tys. prefiksów, wykrywanie losowych/prywatnych MAC telefonów), nazwy hostów (mDNS + reverse DNS), bannery usług, opisy portów (IANA + nmap).
- **Ostrzeżenia bezpieczeństwa** — 5 poziomów (KRYTYCZNE → INFO) z uzasadnieniem i zaleceniem, m.in. Telnet, Docker API, ADB, Redis, VNC, RDP, SMB, X11, stare OpenSSH.
- **Głęboka weryfikacja usług (GUI)** — sprawdza, co naprawdę działa na porcie (banner, HTTP, TLS, handshake X11, `tcpwrapped`, `nmap -sV`, `openssl`), i ponownie ocenia ryzyko.
- **Inventory** — historia urządzeń ze wszystkich raportów, własne nazwy, role i notatki, **trwale zapisane wyniki weryfikacji usług**; eksport do Markdown/CSV.
- **Topologia** — drzewo (TUI) i interaktywna mapa sieci (GUI).
- **Diff** — porównanie dowolnych dwóch skanów lub skanu z całą historią: nowe/zniknięte urządzenia, otwarte/zamknięte porty, zmiany IP, nazw i wersji usług.
- **Raporty** — JSON i TXT; oba interfejsy czytają raporty drugiego.

---

## Gotowe pakiety (.deb / Windows)

Najnowsze instalatory leżą w katalogu głównym repozytorium (linki w sekcji [Pobierz](#-pobierz)); wszystkie wersje są w zakładce [Releases](https://github.com/procrastinating-pro/netrunner-async-scanner/releases). Nie trzeba instalować Rusta ani niczego kompilować.

**Debian / Ubuntu (`NETRUNNER-Linux.deb`)**

```bash
sudo apt install ./NETRUNNER-Linux.deb
```

Na Raspberry Pi (Raspberry Pi OS 64-bit lub Ubuntu, Pi 3/4/5) tak samo, z plikiem `NETRUNNER-RaspberryPi.deb`. Bez monitora uruchamiaj przez SSH wersję terminalową: `async-scanner`.

Instaluje `async-scanner` (TUI) i `netrunner-gui` (GUI) do `/usr/bin` oraz skrót **NETRUNNER // SUITE** w menu aplikacji (startuje w `~/netrunner`, tam trafiają raporty). `apt` sam doinstalowuje wszystko, czego program potrzebuje: `nmap`, `openssl`, `avahi-utils`, `iproute2`, `iputils-ping`, fonty i biblioteki GUI. Odinstalowanie: `sudo apt remove netrunner-suite`.

**Windows 10/11 x64 (`NETRUNNER-Windows-Setup.exe`)**

Kliknij dwukrotnie instalator — bez kreatora. Instaluje dla bieżącego użytkownika, tworzy skróty w menu Start (GUI i wersja terminalowa) i na pulpicie, dodaje `async-scanner` do `PATH` i od razu uruchamia GUI. Przy pierwszym uruchomieniu Windows SmartScreen może pokazać ostrzeżenie (instalator nie jest podpisany cyfrowo): *Więcej informacji → Uruchom mimo to*. Raporty trafiają do `Dokumenty\NETRUNNER\reports`. Odinstalowanie: *Ustawienia → Aplikacje*.

Jeśli w systemie nie ma [Nmap](https://nmap.org/), instalator pobiera jego oficjalny instalator z nmap.org i uruchamia go: Windows zapyta o zgodę (UAC), a w oknach instalatora Nmap i dołączonego sterownika Npcap kliknij *I Agree → Next → Install → Finish*. Licencja Nmap nie pozwala dołączyć go do innego instalatora ani zainstalować bez tych okien. OpenSSL na Windows nie jest potrzebny — certyfikaty TLS program odczytuje sam.

Na Windows nazwy hostów są rozwiązywane przez systemowy resolver (DNS, LLMNR, NetBIOS), a nie przez avahi.

**Budowanie pakietów samodzielnie**

```bash
packaging/deb/build-deb.sh                 # → dist/netrunner-suite_<wersja>_<arch>.deb (arch systemu)
```

Instalator Windows buduje workflow GitHub Actions [`Pakiety`](.github/workflows/packages.yml) (ręcznie: *Actions → Pakiety → Run workflow*; po wypchnięciu tagu `v*` wszystkie pakiety trafiają do Release i do katalogu głównego repo). Na Windows lokalnie: `cargo build --release`, potem `iscc /DAppVersion=<wersja> packaging\windows\netrunner.iss` (Inno Setup 6).

---

## Instalacja ze źródeł (Debian / Ubuntu)

### 1. Pakiety systemowe

```bash
sudo apt update

# Kompilator C (potrzebny przy budowaniu biblioteki kryptograficznej) i narzędzia
sudo apt install -y build-essential curl git

# Narzędzia, z których korzysta program
sudo apt install -y iproute2 iputils-ping avahi-utils nmap openssl fonts-dejavu-core

# Biblioteki okna i OpenGL dla GUI (na pulpicie zwykle są już zainstalowane)
sudo apt install -y libgl1 libegl1 libx11-6 libx11-xcb1 libxcursor1 libxrandr2 libxi6 \
                    libxkbcommon0 libxkbcommon-x11-0 libwayland-client0 libwayland-egl1
```

| Pakiet | Do czego |
| :--- | :--- |
| `iproute2` | wykrywanie podsieci (`ip addr`), tablica ARP (`ip neigh`) |
| `iputils-ping` | wykrywanie żywych hostów |
| `build-essential` | kompilacja |
| `avahi-utils` | nazwy `.local` (wymaga działającego `avahi-daemon`) |
| `nmap`, `openssl` | głęboka weryfikacja usług w GUI (wersje usług, skrypty `x11-access`/`ssl-cert`, certyfikaty TLS) |
| `fonts-dejavu-core` | symbole ✔ ✖ ⚡ w GUI |

### 2. Rust (przez rustup)

**Rust z `apt` jest za stary** (Ubuntu 24.04 ma 1.75, Debian 12 — 1.63). Wymagane wersje:
GUI — **Rust 1.95+**, sam TUI — **Rust 1.87+**.

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustc --version        # powinno pokazać 1.95 lub nowszą
```

Masz już rustup? Wystarczy `rustup update stable`.

### 3. Budowanie i instalacja

```bash
git clone https://github.com/procrastinating-pro/netrunner-async-scanner.git async-scanner
cd async-scanner

# Oba programy (TUI + GUI) do ~/.cargo/bin
cargo install --path . --locked
```

Pierwsza kompilacja trwa kilka minut. Po instalacji oba polecenia są dostępne w PATH:

```bash
async-scanner      # TUI
netrunner-gui      # GUI
```

**Serwer bez pulpitu** — tylko TUI, bez zależności graficznych (szybsza kompilacja):

```bash
cargo install --path . --locked --no-default-features --bin async-scanner
```

Bez instalacji (uruchamianie z katalogu projektu):

```bash
cargo build --release
./target/release/async-scanner
./target/release/netrunner-gui
```

### 4. (Opcjonalnie) Wysoka równoległość

Przy `MAX_CONCURRENT` 2000 lub 4000 program otwiera tyle gniazd naraz. Domyślny limit deskryptorów (często 1024) może wtedy nie wystarczyć. Podnieś go w powłoce przed uruchomieniem:

```bash
ulimit -n 65535
```

Dla ustawienia 800 (domyślne) nie jest to potrzebne.

### 5. (Opcjonalnie) Skrót w menu aplikacji

Raporty trafiają do katalogu `reports/` **względem katalogu roboczego**, dlatego skrót uruchamia GUI w stałym katalogu `~/netrunner`:

```bash
mkdir -p ~/netrunner ~/.local/share/applications
cat > ~/.local/share/applications/netrunner-gui.desktop <<EOF
[Desktop Entry]
Type=Application
Name=NETRUNNER // SUITE
Comment=Skaner sieci LAN
Exec=$HOME/.cargo/bin/netrunner-gui
Path=$HOME/netrunner
Icon=network-wired
Terminal=false
Categories=Network;Utility;
EOF
```

---

## Pierwsze uruchomienie

1. Uruchom program **z katalogu, w którym mają być raporty** (np. `cd ~/netrunner && netrunner-gui`).
2. Przy starcie program w tle pobiera bazy OUI i portów (~10 MB) do `~/.cache/async-scanner/`. Wymaga to internetu tylko raz — potem bazy odświeżają się co 30 dni, a bez sieci używana jest ostatnia kopia.
3. Wybierz cel:
   - **LAN_SUBNET** — cała podsieć interfejsu (wykryta automatycznie),
   - **TARGET_IPS** — konkretne adresy, np. `192.168.1.1,192.168.1.50`.
4. Wybierz zakres portów i uruchom skan: **JACK IN** (GUI) albo `S` / `Enter` (TUI).
5. Zapisz wynik: **EXPORT JSON** (GUI) albo `E` (TUI). **Tylko raporty JSON trafiają do Inventory, mapy i porównań.**

Program **nie wymaga roota** — korzysta ze zwykłych połączeń TCP i z systemowego `ping`, który na Debianie/Ubuntu działa bez uprawnień administratora.

Typowy czas: podsieć `/24` z ~15 urządzeniami, porty 1–1024, 800 gniazd — kilkanaście sekund do minuty, zależnie od liczby hostów filtrujących porty.

---

## GUI — zakładki

| Zakładka | Zawartość |
| :--- | :--- |
| `01 TELEMETRY` | Fazy skanu, postęp, przepustowość na żywo, ETA, log zdarzeń, zestawienie usług |
| `02 DUMP` | Karty urządzeń i tabela portów: usługa (opis po najechaniu), **RYZYKO**, **WERYFIKACJA** |
| `03 INVENTORY` | Wszystkie urządzenia z historii raportów; wyszukiwanie, filtry, szczegóły (historia IP, porty, pierwsze/ostatnie wykrycie); **rozpoznane usługi z weryfikacji** (kolumna z wynikiem, datą i ryzykiem, przycisk „Zweryfikuj” / „↻”); edycja nazwy, roli i notatki; eksport MD/CSV. Na liście urządzeń `7 ✔3` = 7 otwartych portów, 3 zweryfikowane |
| `04 TOPOLOGY` | Mapa sieci: gateway w centrum, grupy wg roli / producenta / podsieci; przeciąganie, zoom kółkiem, klik = szczegóły |
| `05 DIFF` | Porównanie dowolnych dwóch raportów lub raportu z całą historią; 7 kategorii zmian; eksport MD |
| `06 THREATS` | Audyt bezpieczeństwa bieżącego skanu lub raportu; filtr poziomu; zalecenia; eksport MD |

Panel konfiguracji (po lewej, w zakładkach TELEMETRY i DUMP) zawiera też **DEEP_VERIFY** — patrz [weryfikacja usług](#głęboka-weryfikacja-usług-gui).

---

## TUI — sterowanie

### Globalnie (także w trakcie skanu)

| Klawisz | Akcja |
| :--- | :--- |
| `F1` | `01:CFG` — konfiguracja |
| `F2` | `02:SCAN` — telemetria skanu na żywo |
| `F3` | `03:DUMP` — urządzenia i otwarte porty |
| `F4` | `04:LOGS` — przeglądarka raportów |
| `F5` / `F6` / `F7` | `05:INV` / `06:TOPO` / `07:DIFF` |
| `Ctrl+C` | wyjście (przerywa trwający skan) |

### `01:CFG` — konfiguracja

| Klawisz | Akcja |
| :--- | :--- |
| `↑` `↓` / `Tab` | zmiana pola |
| `←` `→` | zmiana opcji (tryb celu, podsieć, zakres portów, równoległość, `ADAPTIVE_TTL`) |
| znaki / `Backspace` | edycja pól tekstowych (`TARGET_IPS`, `CUSTOM_PORTS`, `MAX_CONCURRENT`, `TIMEOUT`, `REPORTS_DIR`) |
| `S` / `Enter` | start skanu |
| `U` | wymuś pobranie baz OUI i portów |
| `L` / `I` / `P` / `A` | raporty / Inventory / topologia / Diff |
| `Q` | wyjście |

### `02:SCAN` — telemetria

| Klawisz | Akcja |
| :--- | :--- |
| `Enter` / `D` | przejście do `03:DUMP` |
| `E` / `T` | zapis raportu JSON / TXT |
| `Esc` / `C` | przerwanie skanu |
| `S` | nowy skan *(po zakończeniu)* |
| `R` / `Esc` | powrót do konfiguracji *(po zakończeniu)* |
| `Q` | wyjście *(po zakończeniu)* |

### `03:DUMP` — wyniki

| Klawisz | Akcja |
| :--- | :--- |
| `Tab` | fokus: lista urządzeń ↔ tabela portów |
| `↑` `↓` / `J` `K` | wybór urządzenia / przewijanie portów |
| `F` (lub `Enter` na urządzeniu) | pokaż porty tylko zaznaczonego urządzenia |
| `E` / `T` | zapis raportu JSON / TXT |
| `Esc` / `C` | przerwanie skanu *(w trakcie)* · powrót do `02:SCAN` *(po zakończeniu)* |
| `R` | powrót do konfiguracji *(po zakończeniu)* |
| `L` / `I` / `P` / `A` | raporty / Inventory / topologia / Diff |
| `Q` | wyjście *(po zakończeniu)* |

W tabeli portów ryzykowne usługi mają oznaczenie, np. `SMB ⚠MED`, `Telnet ⚠CRIT`.

### `04:LOGS` — raporty

| Klawisz | Akcja |
| :--- | :--- |
| `↑` `↓` / `J` `K` | wybór pliku |
| `←` `→` / `PgUp` `PgDn` | przewijanie podglądu |
| `D` / `Delete` | **usuwa plik raportu z dysku** |
| `Esc` / `B` / `Q` | powrót |

### `05:INV`, `06:TOPO`, `07:DIFF`

| Klawisz | Akcja |
| :--- | :--- |
| `↑` `↓` / `J` `K` | nawigacja / przewijanie |
| `N` / `R` / `M` | własna nazwa / zmiana roli / notatka *(Inventory)* |
| `O` | tylko urządzenia ONLINE |
| `/` | wyszukiwanie |
| `G` | grupowanie topologii: rola / producent / podsieć |
| `W` / `V` | eksport Inventory do Markdown / CSV |
| `U` | przeładowanie raportów z dysku |
| `Tab` | INV → TOPO → DIFF |
| `B` / `Esc` | powrót do konfiguracji |
| `Q` | wyjście |

---

## Bazy danych, ostrzeżenia i weryfikacja usług

### Bazy referencyjne

Pobierane automatycznie do `~/.cache/async-scanner/`, odświeżane co 30 dni (`U` w TUI, **SYNC OUI** w GUI wymusza pobranie).

| Baza | Źródło | Zastosowanie |
| :--- | :--- | :--- |
| IEEE MA-L / MA-M / MA-S | `standards-oui.ieee.org` | oficjalne prefiksy MAC /24, /28, /36 |
| Wireshark `manuf` | `wireshark.org` | uzupełnienia i wpisy spoza IEEE |
| `nmap-services` | repozytorium nmap | nazwy usług i częstość występowania portów |
| IANA Port Registry | `iana.org` | oficjalne opisy portów |

Producent jest dobierany po **najdłuższym pasującym prefiksie** (/36 → /28 → /24). Adresy **lokalnie administrowane** (losowe MAC iPhone/Android, Docker `02:42…`, QEMU `52:54:00…`) są rozpoznawane i opisane — nie ma ich w żadnym rejestrze z definicji.

### Ostrzeżenia bezpieczeństwa

| Poziom | Przykłady |
| :--- | :--- |
| **KRYTYCZNE** | Telnet (23), Docker API bez TLS (2375), rsh/rlogin (512–514), vsFTPd 2.3.4 |
| **WYSOKIE** | FTP, RDP, VNC, możliwe ADB (5555), Redis, MongoDB, Elasticsearch, możliwy X11 (6000–6063), TR-069, stare OpenSSH |
| **ŚREDNIE** | SMB, NetBIOS, bazy danych w sieci, MQTT bez TLS, kamery RTSP, NFS, OpenSSH 8.5–9.7 (CVE-2024-6387) |
| **NISKIE** | HTTP bez TLS, panele na portach alternatywnych, UPnP, drukowanie surowe |
| **INFO** | SSH, DNS, iPhone (62078), banner ujawniający wersję |

Każde ostrzeżenie ma **„dlaczego”** i **„co zrobić”**. Widać je w logu skanu, telemetrii (`THREATS`), tabeli portów, zakładce GUI `06 THREATS` oraz w raportach (TXT: sekcja ostrzeżeń; JSON: pola `risk`, `findings`).

Ocena jest heurystyczna: numer portu nie gwarantuje usługi, a dystrybucje łatają podatności bez zmiany numeru wersji. Ostrzeżenie oznacza „sprawdź”, nie potwierdzoną podatność — do potwierdzenia służy weryfikacja poniżej.

### Głęboka weryfikacja usług (GUI)

Przycisk **„Zweryfikuj usługę”** przy porcie (`02 DUMP`, `06 THREATS`) sprawdza w tle, co naprawdę działa na porcie:

- **sondy wbudowane** (zawsze): banner, żądanie HTTP (`Server`, tytuł strony), wykrycie TLS, **handshake X11** (czy serwer X wpuszcza bez autoryzacji), wykrycie `tcpwrapped`;
- **`nmap -sV`** (dla 6000–6063 z `--script x11-access`, dla portów TLS z `ssl-cert`) — jeśli zainstalowany;
- **`openssl s_client`** — Subject, Issuer, ważność i wersja TLS certyfikatu — jeśli zainstalowany.

Wynik pojawia się przy porcie; kliknięcie otwiera szczegóły z surowymi wynikami. Ryzyko jest **oceniane ponownie dla rzeczywistej usługi**, np.:

| Przed | Wynik weryfikacji | Po |
| :--- | :--- | :--- |
| 6000 „możliwy X11” — WYSOKIE | `tcpwrapped` | NISKIE |
| 6000 „możliwy X11” — WYSOKIE | X11 przyjmuje połączenie bez autoryzacji | KRYTYCZNE |
| 6000 „możliwy X11” — WYSOKIE | to serwer HTTP | ocena jak dla HTTP |
| 8883 | MQTT po TLS 1.3, certyfikat producenta | INFO |

Panel **DEEP_VERIFY** (lewy panel GUI) ustala, co dzieje się po zakończeniu skanu:

| Ustawienie | Opcje |
| :--- | :--- |
| **po skanie** | **RĘCZNIE** — tylko przyciski · **PYTAJ** — okno z listą portów do zaznaczenia · **AUTOMATYCZNIE** — weryfikacja od razu |
| **zakres** | **WYSOKIE+** — tylko porty z oceną WYSOKIE/KRYTYCZNE · **WSZYSTKIE PORTY** — każdy wykryty otwarty port |
| **równolegle** | 1–8 weryfikacji naraz (domyślnie 3) |
| narzędzia | `nmap -sV`, `openssl s_client` (włączane osobno; bez nich działają tylko sondy wbudowane) |

Przyciski **ZWERYFIKUJ WSZYSTKIE (n)** / **TYLKO WYSOKIE+ (n)** uruchamiają weryfikację ręcznie dla portów jeszcze niesprawdzonych (po zakończeniu skanu). W tabeli portów stan to `◷ w kolejce` → `weryfikuję… Ns` → wynik; panel pokazuje licznik „w toku / w kolejce” z szacowanym czasem i przycisk **ANULUJ KOLEJKĘ** (przerywa też uruchomione procesy `nmap`/`openssl`). Nowy skan anuluje weryfikacje poprzedniego.

Czas: z `nmap` ok. 5–30 s na port, bez `nmap` 2–6 s — np. 45 portów przy 3 naraz to kilka minut. Okno PYTAJ pokazuje szacunek dla zaznaczonych portów. Raport JSON z GUI zawiera wynik weryfikacji (`verified`) i zaktualizowane ryzyko.

#### Zapis rozpoznanych usług w Inventory

Każdy wynik weryfikacji jest **od razu zapisywany** w `reports/inventory_db.json` (sekcja `services`) — bez konieczności eksportu raportu i niezależnie od zamknięcia programu:

- przypisanie do urządzenia po **adresie MAC** (lub po IP, gdy MAC nieznany), więc wynik zostaje przy urządzeniu także po zmianie IP;
- zapisywane są: podsumowanie, usługa, produkt/wersja, nagłówek `Server`, wynik X11, certyfikat TLS (Subject, Issuer, ważność), użyte narzędzia, data weryfikacji i **ponownie oceniona lista zagrożeń**;
- wynik nierozstrzygający („brak odpowiedzi”) **nie nadpisuje** wcześniejszego rozpoznania usługi — urządzenie mogło być chwilowo uśpione; nowa udana weryfikacja (`↻`) nadpisuje stary wynik;
- port zweryfikowany przed zapisaniem skanu i tak pojawi się w Inventory (stan `hist`), a urządzenie znane tylko z weryfikacji — jako osobny wpis „znane tylko z weryfikacji usług”.

Gdzie to widać:

| Miejsce | Co pokazuje |
| :--- | :--- |
| GUI `03 INVENTORY` — lista | licznik zweryfikowanych portów, np. `7 ✔3` |
| GUI `03 INVENTORY` — szczegóły urządzenia | kolumna weryfikacji: `✔ podsumowanie` + data; po najechaniu: usługa, produkt, TLS, X11, zagrożenia; ryzyko z weryfikacji zamiast oceny z numeru portu; przycisk „Zweryfikuj” (dla portów niesprawdzonych) / „↻” (ponowna weryfikacja — urządzenie musi być osiągalne) |
| TUI `05:INV` — tabela portów | `✔ podsumowanie ⚠POZIOM │ banner` w kolumnie „WERYFIKACJA lub RTT │ BANNER” |

TUI tylko wyświetla zapisane wyniki (weryfikację uruchamia się w GUI). Edycja nazw/ról/notatek w TUI zachowuje sekcję `services`. Starsze pliki `inventory_db.json` (bez tej sekcji) wczytują się bez zmian.

---

## Pliki i katalogi

| Ścieżka | Zawartość |
| :--- | :--- |
| `./reports/scan_report_<czas>.json` | raporty skanów (źródło Inventory, mapy i Diff) |
| `./reports/scan_report_<czas>.txt` | raporty tekstowe |
| `./reports/inventory_db.json` | Twoje nazwy, role i notatki urządzeń + zweryfikowane usługi (sekcja `services`) |
| `./reports/network_inventory.{md,csv}` | eksport Inventory |
| `./reports/diff_report_*.md`, `security_audit_*.md` | eksporty z GUI |
| `~/.cache/async-scanner/` (Windows: `%LOCALAPPDATA%\async-scanner\`) | pobrane bazy OUI i portów |

`./reports` jest względny wobec **katalogu, z którego uruchamiasz program**. Można go zmienić w polu `REPORTS_DIR` (także na ścieżkę bezwzględną, np. `/home/ja/netrunner/reports`).

---

## Rozwiązywanie problemów

| Objaw | Przyczyna i rozwiązanie |
| :--- | :--- |
| `[ERR // NO_LINK] Nie wykryto żadnych aktywnych podsieci IPv4` (TUI) | brak `iproute2` albo brak adresu IPv4 na interfejsie: `sudo apt install iproute2`, sprawdź `ip -4 addr` |
| Skan nie znajduje żadnych hostów | brak `iputils-ping` (`sudo apt install iputils-ping`) lub sieć blokuje ICMP — zob. [Ograniczenia](#ograniczenia) |
| `Too many open files` / brak wyników przy 2000–4000 gniazd | `ulimit -n 65535` przed uruchomieniem albo zmniejsz `MAX_CONCURRENT` |
| `OUI NONE` / producenci `UNKNOWN_OUI` | pierwsze uruchomienie bez internetu — połącz się i użyj `U` / **SYNC OUI** |
| Brak nazw `.local` | zainstaluj `avahi-utils` i upewnij się, że działa `avahi-daemon` (`systemctl status avahi-daemon`) |
| Kwadraty zamiast symboli w GUI | `sudo apt install fonts-dejavu-core` |
| GUI nie startuje przez SSH | GUI wymaga pulpitu (X11/Wayland); przez SSH użyj `async-scanner` (TUI) |
| GUI: błąd OpenGL/EGL lub Wayland | doinstaluj pakiety GUI z kroku 1; na Wayland spróbuj trybu X11: `WAYLAND_DISPLAY= netrunner-gui` |
| Weryfikacja pokazuje „nmap — brak w systemie” | `sudo apt install nmap openssl` i uruchom GUI ponownie |
| `cargo` zgłasza za starą wersję Rusta | `rustup update stable` (GUI wymaga 1.95+) |
| Inventory / mapa / Diff są puste | zapisz skan jako **JSON** i sprawdź, czy uruchamiasz program z tego samego katalogu (lub ustaw ten sam `REPORTS_DIR`) |
| Zweryfikowanej usługi nie widać w Inventory | wyniki trafiają do `inventory_db.json` w bieżącym `REPORTS_DIR` — sprawdź, czy GUI i TUI używają tego samego katalogu; w TUI naciśnij `U` (przeładuj) |
| Weryfikacja pokazuje stary wynik | „brak odpowiedzi” celowo nie nadpisuje rozpoznanej usługi — gdy urządzenie jest osiągalne, użyj `↻` |
| Po awarii terminal „zepsuty” | program przywraca terminal przy panice; gdyby nie — wpisz `reset` |

---

## Ograniczenia

- **Wykrywanie hostów działa przez ICMP (`ping`)** — także w trybie `TARGET_IPS`. Urządzenia, które nie odpowiadają na ping (np. Windows z domyślną zaporą), **nie zostaną przeskanowane**.
- Tylko **IPv4** i tylko **TCP** (bez UDP — np. SNMP, mDNS, SSDP nie są skanowane).
- Adres MAC i producent są dostępne tylko dla urządzeń w tym samym segmencie sieci (tablica ARP); za routerem widać tylko IP.
- Duże podsieci (np. `/16` = 65 tys. adresów) oznaczają tyle samo procesów `ping` — skanuj mniejsze zakresy.
- Ocena ryzyka jest heurystyczna — patrz [ostrzeżenia](#ostrzeżenia-bezpieczeństwa).

---

## Dla deweloperów

```bash
cargo test --release                      # testy jednostkowe (skaner, OUI, porty, ryzyko, weryfikacja, raporty, UI)
cargo clippy --release --all-targets

# Testy na żywych bazach (pobierają ~10 MB) i na Twoich raportach z ./reports
cargo test --release --test live_databases real -- --ignored --nocapture

# Głęboka weryfikacja wybranych portów z terminala
VERIFY_TARGETS="192.168.1.3:6000,192.168.1.3:8883" \
  cargo test --release --test live_databases verify -- --ignored --nocapture

# Zrzut ekranu GUI na danych przykładowych (nic nie skanuje); zakładki: dump, inventory, topology, diff, threats
NETRUNNER_SCREENSHOT=/tmp/gui.png NETRUNNER_SCREENSHOT_TAB=dump ./target/release/netrunner-gui
#   NETRUNNER_SCREENSHOT_SIZE=1440x1250  — rozmiar okna
#   NETRUNNER_SCREENSHOT_PROMPT=1 [NETRUNNER_SCREENSHOT_SCOPE=all]  — okno pytania DEEP_VERIFY
#   NETRUNNER_SCREENSHOT_DETAIL=1  — okno szczegółów weryfikacji
```

Struktura:

```
src/
├── lib.rs           # biblioteka wspólna dla TUI i GUI
├── engine.rs        # wykrywanie hostów, MAC, nazwy, skan portów, banner grabbing
├── oui.rs           # baza producentów MAC (IEEE + Wireshark), losowe MAC
├── portdb.rs        # baza portów (nmap-services + IANA)
├── dbcache.rs       # pobieranie i cache baz w ~/.cache/async-scanner
├── security.rs      # reguły ryzyka i ostrzeżenia
├── verify.rs        # głęboka weryfikacja usług (sondy, nmap, openssl)
├── inventory.rs     # Inventory, topologia, porównywanie raportów
├── report.rs        # raporty JSON / TXT
├── main.rs          # TUI (async-scanner)
├── bin/netrunner-gui.rs   # GUI (netrunner-gui)
└── gui/             # widoki GUI: analysis (INV/TOPO/DIFF), threats, verify_ui
tests/live_databases.rs    # testy sieciowe (#[ignore])
```

---

## Aktualizacja i odinstalowanie

```bash
# Aktualizacja
cd async-scanner && git pull
cargo install --path . --locked --force

# Odinstalowanie
cargo uninstall async-scanner
rm -rf ~/.cache/async-scanner
rm -f ~/.local/share/applications/netrunner-gui.desktop
# raporty (./reports) usuń ręcznie, jeśli nie są potrzebne
```

---

## Uwaga prawna

Skanuj **wyłącznie sieci i urządzenia, do których masz uprawnienia** — własną sieć domową lub sieć, na której skanowanie masz zgodę administratora. Skanowanie cudzych systemów bez zgody może naruszać prawo (w Polsce m.in. art. 267–269b Kodeksu karnego) oraz regulaminy dostawców internetu.
