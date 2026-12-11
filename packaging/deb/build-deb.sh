#!/usr/bin/env bash
# Buduje pakiet .deb z oboma programami (TUI + GUI) do katalogu dist/.
#
#   packaging/deb/build-deb.sh               # kompiluje `cargo build --release`
#   BIN_DIR=ścieżka packaging/deb/build-deb.sh   # pakuje gotowe binarki z BIN_DIR
#   ARCH=arm64 BIN_DIR=… packaging/deb/build-deb.sh  # pakiet dla innej architektury (np. Raspberry Pi)
#
# Binarki wiążą się z glibc systemu, na którym powstały: pakiet zbudowany na Ubuntu 22.04
# działa na Debianie 12+ i Ubuntu 22.04+, zbudowany na nowszym systemie — tylko na nowszych.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

PKG=netrunner-suite
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
ARCH="${ARCH:-$(dpkg --print-architecture)}"

if [[ -z "${BIN_DIR:-}" ]]; then
    cargo build --release --locked
    BIN_DIR="$ROOT/target/release"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKGROOT="$STAGE/${PKG}_${VERSION}_${ARCH}"

install -Dm755 "$BIN_DIR/async-scanner" "$PKGROOT/usr/bin/async-scanner"
install -Dm755 "$BIN_DIR/netrunner-gui" "$PKGROOT/usr/bin/netrunner-gui"
install -Dm755 packaging/deb/netrunner-gui-launcher "$PKGROOT/usr/lib/$PKG/netrunner-gui-launcher"
install -Dm644 packaging/deb/netrunner-gui.desktop "$PKGROOT/usr/share/applications/netrunner-gui.desktop"
install -Dm644 LICENSE "$PKGROOT/usr/share/doc/$PKG/copyright"
install -Dm644 README.md "$PKGROOT/usr/share/doc/$PKG/README.md"

SIZE_KB="$(du -sk --exclude=DEBIAN "$PKGROOT" | cut -f1)"
mkdir -p "$PKGROOT/DEBIAN"
cat > "$PKGROOT/DEBIAN/control" <<CONTROL
Package: $PKG
Version: $VERSION
Architecture: $ARCH
Maintainer: procrastinating-pro <https://github.com/procrastinating-pro>
Installed-Size: $SIZE_KB
Section: net
Priority: optional
Homepage: https://github.com/procrastinating-pro/netrunner-async-scanner
Depends: libc6 (>= 2.35), libgcc-s1, iproute2, iputils-ping, avahi-utils, nmap, openssl, fonts-dejavu-core, libgl1, libegl1, libx11-6, libx11-xcb1, libxcursor1, libxrandr2, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1
Description: NETRUNNER // SUITE — asynchroniczny skaner sieci LAN
 Wykrywa urządzenia w sieci lokalnej, skanuje porty TCP, rozpoznaje producentów
 (MAC/OUI) i usługi, ostrzega przed ryzykownymi usługami, prowadzi ewidencję
 urządzeń, rysuje mapę sieci i porównuje skany w czasie.
 .
 Zawiera dwa programy: async-scanner (terminal, TUI) i netrunner-gui (okno, GUI).
CONTROL

mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/${PKG}_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKGROOT" "$OUT" >/dev/null
echo "$OUT"
