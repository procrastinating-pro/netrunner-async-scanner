//! Ocena ryzyka otwartych portów i bannerów — ostrzeżenia dla operatora.
//!
//! Reguły są heurystyczne: numer portu nie gwarantuje usługi, a banner nie zawsze
//! odzwierciedla łatki dystrybucji (np. Debian/Ubuntu backportują poprawki bez zmiany
//! numeru wersji). Ostrzeżenie to sygnał „sprawdź”, nie wynik testu penetracyjnego.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL_DESC: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "KRYTYCZNE",
            Severity::High => "WYSOKIE",
            Severity::Medium => "ŚREDNIE",
            Severity::Low => "NISKIE",
            Severity::Info => "INFO",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL_DESC
            .into_iter()
            .find(|x| x.short() == s || x.label() == s)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub port: u16,
    pub title: String,
    pub why: String,
    pub advice: String,
}

struct Rule {
    ports: &'static [(u16, u16)],
    severity: Severity,
    title: &'static str,
    why: &'static str,
    advice: &'static str,
}

use Severity::*;

const RULES: &[Rule] = &[
    // --- KRYTYCZNE ---
    Rule { ports: &[(23, 23)], severity: Critical, title: "Telnet — logowanie jawnym tekstem",
        why: "Login, hasło i cała sesja idą przez sieć bez szyfrowania; każdy w LAN może je podsłuchać. Telnet na urządzeniach IoT to też klasyczny cel botnetów (Mirai).",
        advice: "Wyłącz Telnet i używaj SSH. Jeśli to urządzenie IoT bez opcji wyłączenia — odizoluj je w osobnym VLAN/sieci gości." },
    Rule { ports: &[(2375, 2375)], severity: Critical, title: "Docker API bez TLS",
        why: "Nieszyfrowane API Dockera bez uwierzytelnienia pozwala uruchomić dowolny kontener z dostępem do systemu plików hosta — w praktyce root na maszynie.",
        advice: "Wyłącz nasłuch TCP (zostaw socket unixowy) albo przejdź na 2376 z wzajemnym TLS." },
    Rule { ports: &[(512, 514)], severity: Critical, title: "Usługi r* (rexec/rlogin/rsh)",
        why: "Przestarzałe usługi zdalnego dostępu: uwierzytelnienie po adresie IP/pliku .rhosts i brak szyfrowania.",
        advice: "Wyłącz je całkowicie; zastąp SSH." },
    // --- WYSOKIE ---
    Rule { ports: &[(21, 21)], severity: High, title: "FTP — hasła jawnym tekstem",
        why: "FTP przesyła dane logowania bez szyfrowania; częste są też konta anonimowe z dostępem do plików.",
        advice: "Użyj SFTP/FTPS; wyłącz konto anonymous; ogranicz dostęp do zaufanych hostów." },
    Rule { ports: &[(3389, 3389)], severity: High, title: "RDP — zdalny pulpit Windows",
        why: "Popularny cel ataków na hasła; stare, niezałatane systemy były podatne na zdalne wykonanie kodu (np. BlueKeep).",
        advice: "Włącz NLA, aktualizacje i silne hasła; nie przekierowuj RDP na routerze do Internetu — użyj VPN." },
    Rule { ports: &[(5900, 5903)], severity: High, title: "VNC — zdalny ekran",
        why: "VNC bywa bez hasła lub z krótkim hasłem (protokół ogranicza je do 8 znaków) i zwykle nie szyfruje obrazu ani klawiatury.",
        advice: "Ustaw hasło, tuneluj przez SSH/VPN, ogranicz dostęp do zaufanych adresów." },
    Rule { ports: &[(5555, 5555)], severity: High, title: "Możliwe ADB (Android Debug Bridge)",
        why: "Jeśli to ADB przez sieć — daje powłokę na urządzeniu z Androidem (TV-box, telefon, projektor) bez żadnego hasła. Port bywa też używany przez inne aplikacje.",
        advice: "Sprawdź, co nasłuchuje. Jeśli ADB — wyłącz „debugowanie sieciowe” w opcjach programisty." },
    Rule { ports: &[(6379, 6379)], severity: High, title: "Redis dostępny w sieci",
        why: "Redis często działa bez hasła; dostęp pozwala czytać/modyfikować dane, a w złej konfiguracji zapisać pliki na dysku (wykonanie kodu).",
        advice: "Nasłuch tylko na 127.0.0.1, `requirepass`/ACL, `protected-mode yes`." },
    Rule { ports: &[(27017, 27019)], severity: High, title: "MongoDB dostępne w sieci",
        why: "Starsze lub źle skonfigurowane instancje działają bez uwierzytelnienia — masowo wykradane i szyfrowane przez ransomware.",
        advice: "Włącz uwierzytelnianie (`security.authorization`), bind do localhost lub zaufanej sieci." },
    Rule { ports: &[(9200, 9200), (9300, 9300)], severity: High, title: "Elasticsearch dostępny w sieci",
        why: "Wersje bez włączonych zabezpieczeń udostępniają wszystkie indeksy do odczytu i zapisu.",
        advice: "Włącz xpack security (uwierzytelnianie + TLS) i ogranicz nasłuch." },
    Rule { ports: &[(11211, 11211)], severity: High, title: "Memcached dostępny w sieci",
        why: "Brak uwierzytelnienia — odczyt i podmiana danych w cache; wystawiony na zewnątrz bywa wzmacniaczem ataków DDoS.",
        advice: "Nasłuch tylko na localhost (`-l 127.0.0.1`), wyłącz UDP." },
    Rule { ports: &[(5984, 5984)], severity: High, title: "CouchDB dostępne w sieci",
        why: "Panel/API bazy z historią poważnych podatności i instalacji bez hasła administratora.",
        advice: "Ustaw administratora, bind do localhost, aktualizacje." },
    Rule { ports: &[(2379, 2380), (10250, 10250)], severity: High, title: "etcd / kubelet dostępny w sieci",
        why: "Komponenty Kubernetesa — dostęp bez uwierzytelnienia ujawnia sekrety klastra lub pozwala uruchamiać polecenia w podach.",
        advice: "Wymagaj certyfikatów klienckich (mTLS), wyłącz anonimowy dostęp do kubeleta." },
    Rule { ports: &[(1099, 1099)], severity: High, title: "Java RMI",
        why: "Rejestr RMI bywa podatny na zdalne wykonanie kodu przez deserializację obiektów.",
        advice: "Nie wystawiaj RMI poza localhost; aktualizuj JVM i biblioteki." },
    Rule { ports: &[(10000, 10000)], severity: High, title: "Webmin / panel administracyjny",
        why: "Webmin daje kontrolę roota przez przeglądarkę; w przeszłości miał krytyczne podatności (w tym backdoor w wersjach 1.890–1.920).",
        advice: "Aktualizuj, ogranicz do zaufanych IP, włącz 2FA." },
    Rule { ports: &[(6000, 6063)], severity: High, title: "Możliwy serwer X11",
        why: "Jeśli to X11 bez kontroli dostępu — można podglądać ekran i wstrzykiwać naciśnięcia klawiszy. Ten zakres bywa też używany przez inne usługi.",
        advice: "Sprawdź usługę; dla X11 wyłącz nasłuch TCP (`-nolisten tcp`), używaj przekierowania X przez SSH." },
    Rule { ports: &[(7547, 7547)], severity: High, title: "TR-069 / CWMP (zdalne zarządzanie operatora)",
        why: "Interfejs zarządzania routerem przez ISP; był masowo atakowany (m.in. przez warianty Mirai).",
        advice: "Zaktualizuj firmware routera; jeśli nie zarządza nim operator — wyłącz TR-069." },
    Rule { ports: &[(4444, 4444), (31337, 31337), (1337, 1337)], severity: High, title: "Port typowy dla backdoorów",
        why: "Te porty są domyślne dla narzędzi typu reverse shell / Metasploit. Może to być niewinna aplikacja, ale warto to zweryfikować.",
        advice: "Sprawdź proces nasłuchujący (`ss -tlnp` na hoście) i jego pochodzenie." },
    // --- ŚREDNIE ---
    Rule { ports: &[(445, 445)], severity: Medium, title: "SMB — udziały Windows/Samba",
        why: "Udostępnione pliki w LAN; na niezałatanych systemach SMBv1 był wektorem robaków (EternalBlue/WannaCry).",
        advice: "Wyłącz SMBv1, sprawdź uprawnienia udziałów i dostęp gościa." },
    Rule { ports: &[(139, 139)], severity: Medium, title: "NetBIOS Session Service",
        why: "Starszy transport SMB; ujawnia nazwy i udziały, zwiększa powierzchnię ataku.",
        advice: "Wyłącz NetBIOS over TCP/IP, jeśli nie jest potrzebny." },
    Rule { ports: &[(1433, 1433), (3306, 3306), (5432, 5432), (1521, 1521), (9042, 9042), (8086, 8086)],
        severity: Medium, title: "Baza danych dostępna w sieci",
        why: "Silnik bazy przyjmuje połączenia z LAN — słabe/domyślne hasła dają dostęp do danych.",
        advice: "Nasłuch tylko na localhost lub zaufane hosty, silne hasła, TLS." },
    Rule { ports: &[(1883, 1883)], severity: Medium, title: "MQTT bez TLS",
        why: "Broker IoT bez szyfrowania; często bez uwierzytelnienia — można podsłuchiwać i sterować urządzeniami (np. Home Assistant, Zigbee2MQTT).",
        advice: "Włącz uwierzytelnianie i ACL; preferuj 8883 (MQTT over TLS)." },
    Rule { ports: &[(554, 554), (8554, 8554)], severity: Medium, title: "RTSP — strumień wideo",
        why: "Kamery IP często udostępniają podgląd bez hasła lub z domyślnymi danymi logowania.",
        advice: "Zmień domyślne hasło, zaktualizuj firmware, izoluj kamery w osobnej sieci." },
    Rule { ports: &[(111, 111), (2049, 2049)], severity: Medium, title: "RPC / NFS",
        why: "Eksporty NFS mogą być montowalne z każdego hosta w LAN, z zaufaniem do UID klienta.",
        advice: "Ogranicz eksporty do konkretnych adresów, używaj `root_squash`." },
    Rule { ports: &[(873, 873)], severity: Medium, title: "rsync daemon",
        why: "Moduły rsync bywają dostępne bez hasła — do odczytu, a czasem i zapisu.",
        advice: "Ustaw `auth users`/`secrets file`, `hosts allow`." },
    Rule { ports: &[(5985, 5986)], severity: Medium, title: "WinRM — zdalne zarządzanie Windows",
        why: "Zdalne wykonywanie PowerShella; cel ataków na hasła i ruchu lateralnego.",
        advice: "Ogranicz do sieci administracyjnej, używaj HTTPS (5986) i kont z minimalnymi uprawnieniami." },
    Rule { ports: &[(8291, 8291)], severity: Medium, title: "MikroTik Winbox",
        why: "Panel zarządzania RouterOS; starsze wersje miały krytyczne podatności (np. CVE-2018-14847).",
        advice: "Aktualizuj RouterOS, ogranicz Winbox do zaufanych adresów." },
    Rule { ports: &[(9000, 9000), (9443, 9443)], severity: Medium, title: "Możliwy panel Portainer/zarządzania",
        why: "Jeśli to Portainer — daje pełną kontrolę nad Dockerem przez przeglądarkę.",
        advice: "Silne hasło administratora, 2FA, dostęp tylko z zaufanej sieci." },
    Rule { ports: &[(6443, 6443)], severity: Medium, title: "Kubernetes API",
        why: "Serwer API klastra; błędy RBAC lub anonimowy dostęp ujawniają cały klaster.",
        advice: "Wyłącz anonymous-auth, zweryfikuj RBAC." },
    Rule { ports: &[(15672, 15672)], severity: Medium, title: "Panel RabbitMQ",
        why: "Domyślne konto guest/guest bywa niezmienione (w nowszych wersjach działa tylko z localhost).",
        advice: "Usuń konto guest, ustaw silne hasła." },
    Rule { ports: &[(1080, 1080), (3128, 3128)], severity: Medium, title: "Proxy (SOCKS/HTTP)",
        why: "Otwarte proxy pozwala ukryć ruch za Twoim adresem lub obejść filtry.",
        advice: "Wymagaj uwierzytelnienia, ogranicz do zaufanych klientów." },
    Rule { ports: &[(4369, 4369)], severity: Medium, title: "Erlang Port Mapper (epmd)",
        why: "Ujawnia węzły Erlanga (RabbitMQ, CouchDB); słabe ciasteczko węzła = zdalne wykonanie kodu.",
        advice: "Ogranicz dostęp firewallem, ustaw silne Erlang cookie." },
    Rule { ports: &[(135, 135)], severity: Medium, title: "MS-RPC Endpoint Mapper",
        why: "Ujawnia usługi RPC Windows; historycznie wektor robaków.",
        advice: "Nie wystawiaj poza LAN; aktualizuj system." },
    // --- NISKIE ---
    Rule { ports: &[(80, 80)], severity: Low, title: "HTTP bez szyfrowania",
        why: "Jeśli to panel logowania (router, NAS, drukarka) — hasło idzie jawnym tekstem.",
        advice: "Używaj HTTPS; zmień domyślne hasła paneli." },
    Rule { ports: &[(8000, 8000), (8008, 8008), (8080, 8081), (8888, 8888), (3000, 3000), (5000, 5000)],
        severity: Low, title: "Aplikacja/panel HTTP na porcie alternatywnym",
        why: "Częste miejsce paneli deweloperskich, Grafany, Jupytera czy UPnP — bywają bez hasła lub z domyślnym (np. admin/admin).",
        advice: "Sprawdź w przeglądarce, czy wymaga logowania; wyłącz, jeśli niepotrzebne." },
    Rule { ports: &[(1900, 1900), (2869, 2869)], severity: Low, title: "UPnP",
        why: "UPnP pozwala urządzeniom samodzielnie otwierać porty na routerze; błędy implementacji bywają wykorzystywane.",
        advice: "Rozważ wyłączenie UPnP na routerze." },
    Rule { ports: &[(9100, 9100), (515, 515)], severity: Low, title: "Drukowanie surowe (JetDirect/LPD)",
        why: "Każdy w LAN może wysłać zadanie druku, a czasem polecenia PJL do drukarki.",
        advice: "Ogranicz dostęp do drukarki z zaufanych hostów." },
    Rule { ports: &[(25, 25)], severity: Low, title: "SMTP",
        why: "Serwer poczty w LAN — sprawdź, czy nie jest otwartym przekaźnikiem (open relay).",
        advice: "Wymagaj uwierzytelnienia do wysyłki, ogranicz relay." },
    Rule { ports: &[(2222, 2222)], severity: Low, title: "SSH na porcie alternatywnym",
        why: "Najczęściej drugi serwer SSH (kontener, Gitea/GitLab, router).",
        advice: "Logowanie kluczem, wyłącz hasła." },
    Rule { ports: &[(2376, 2376)], severity: Low, title: "Docker API z TLS",
        why: "Zaszyfrowane API Dockera — bezpieczne tylko przy wymaganych certyfikatach klienckich.",
        advice: "Upewnij się, że `--tlsverify` jest włączone." },
    // --- INFO ---
    Rule { ports: &[(22, 22)], severity: Info, title: "SSH",
        why: "Szyfrowany zdalny dostęp — w porządku, o ile logowanie jest kluczem.",
        advice: "`PasswordAuthentication no`, `PermitRootLogin no`, aktualizacje." },
    Rule { ports: &[(53, 53)], severity: Info, title: "DNS",
        why: "Normalne na routerze/serwerze DNS. Na innych hostach sprawdź, czy to zamierzone.",
        advice: "Wyłącz rekursję dla klientów spoza sieci." },
    Rule { ports: &[(62078, 62078)], severity: Info, title: "Apple iOS lockdownd (iPhone/iPad)",
        why: "Usługa synchronizacji iOS przez Wi-Fi — wskazuje, że urządzenie to iPhone lub iPad.",
        advice: "Nic do zrobienia; pomocne przy identyfikacji urządzeń z losowym MAC." },
    Rule { ports: &[(631, 631)], severity: Info, title: "IPP / CUPS (drukowanie)",
        why: "Serwer druku; standardowe w sieci domowej.",
        advice: "Aktualizuj CUPS (w 2024 r. wykryto podatności w cups-browsed)." },
];

/// Wersja „X.Y” z bannera po prefiksie (np. `OpenSSH_9.2p1` → (9, 2)).
fn version_after(banner: &str, prefix: &str) -> Option<(u32, u32)> {
    let i = banner.find(prefix)? + prefix.len();
    let rest = &banner[i..];
    let mut it = rest.split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let minor = it.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

fn banner_findings(port: u16, banner: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let add = |out: &mut Vec<Finding>, severity, title: &str, why: String, advice: &str| {
        out.push(Finding {
            severity,
            port,
            title: title.to_string(),
            why,
            advice: advice.to_string(),
        })
    };
    let b = banner;
    if b.contains("vsFTPd 2.3.4") {
        add(
            &mut out,
            Critical,
            "vsFTPd 2.3.4 — wersja z backdoorem",
            "Ta wersja była dystrybuowana ze złośliwie wstawionym backdoorem (CVE-2011-2523), który otwiera powłokę roota.".into(),
            "Natychmiast zaktualizuj lub wyłącz serwer FTP.",
        );
    }
    if let Some((maj, min)) = version_after(b, "OpenSSH_") {
        if maj < 7 {
            add(
            &mut out,
                High,
                "Bardzo stara wersja OpenSSH",
                format!("Banner zgłasza OpenSSH {maj}.{min} — wersja sprzed wielu lat z licznymi znanymi podatnościami."),
                "Zaktualizuj system/serwer SSH.",
            );
        } else if (maj, min) >= (8, 5) && (maj, min) < (9, 8) {
            add(
            &mut out,
                Medium,
                "OpenSSH w zakresie podatnym na regreSSHion",
                format!("OpenSSH {maj}.{min} mieści się w zakresie 8.5–9.7 dotkniętym CVE-2024-6387 (zdalne wykonanie kodu na Linuksie z glibc). Dystrybucje często łatają to bez zmiany numeru wersji."),
                "Sprawdź, czy pakiet ma poprawkę dystrybucji (np. Debian `+deb12u3` lub nowszy) albo zaktualizuj do 9.8+.",
            );
        }
    }
    for (needle, label) in [
        ("Microsoft-IIS/5", "IIS 5"),
        ("Microsoft-IIS/6", "IIS 6"),
        ("Apache/2.0", "Apache 2.0"),
        ("Apache/2.2", "Apache 2.2"),
        ("Apache/1.", "Apache 1.x"),
        ("PHP/5", "PHP 5"),
    ] {
        if b.contains(needle) {
            add(
            &mut out,
                High,
                "Serwer bez wsparcia (EOL)",
                format!("Banner wskazuje {label} — wersję, która od lat nie dostaje poprawek bezpieczeństwa."),
                "Zaktualizuj oprogramowanie serwera.",
            );
        }
    }
    let reveals_version = b.chars().any(|c| c.is_ascii_digit())
        && ["/", "_", " v"].iter().any(|s| b.contains(s))
        && out.is_empty();
    if reveals_version {
        add(
            &mut out,
            Info,
            "Banner ujawnia wersję oprogramowania",
            format!("„{b}” — dokładna wersja ułatwia dobranie exploita."),
            "Rozważ ukrycie wersji (np. `server_tokens off` w nginx, `ServerTokens Prod` w Apache).",
        );
    }
    out
}

/// Wszystkie ustalenia dla jednego otwartego portu (od najpoważniejszych).
pub fn assess_port(port: u16, banner: Option<&str>) -> Vec<Finding> {
    let mut out: Vec<Finding> = RULES
        .iter()
        .filter(|r| r.ports.iter().any(|&(a, b)| port >= a && port <= b))
        .map(|r| Finding {
            severity: r.severity,
            port,
            title: r.title.to_string(),
            why: r.why.to_string(),
            advice: r.advice.to_string(),
        })
        .collect();
    if let Some(b) = banner {
        out.extend(banner_findings(port, b));
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

/// Najwyższy poziom ryzyka dla portu (None = brak reguł).
pub fn worst(port: u16, banner: Option<&str>) -> Option<Severity> {
    assess_port(port, banner).first().map(|f| f.severity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_and_banners() {
        assert_eq!(worst(23, None), Some(Critical));
        assert_eq!(worst(6001, None), Some(High));
        assert_eq!(
            worst(22, Some("SSH-2.0-OpenSSH_10.0p2 Debian-7")),
            Some(Info)
        );
        assert_eq!(
            worst(22, Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu")),
            Some(Medium)
        );
        assert_eq!(worst(22, Some("SSH-2.0-OpenSSH_5.3")), Some(High));
        assert_eq!(worst(21, Some("220 (vsFTPd 2.3.4)")), Some(Critical));
        assert_eq!(worst(54321, None), None);
        assert_eq!(Severity::parse("HIGH"), Some(High));
    }
}
