#!/usr/bin/env bash
# Builds a standalone Debian/Ubuntu package for `celo-ui` (separate from the
# CLI-only `celo` .deb) containing `/usr/bin/celo-ui`, the FreeDesktop
# launcher (`celo-ui.desktop`), hicolor SVG/PNG icons, and icon/desktop cache
# refresh hooks (`postinst` / `postrm`).
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <version> <arch> <binary_path> <out_dir>" >&2
  exit 2
fi

VERSION="${1#v}"
ARCH="$2"
BIN_PATH="$3"
OUT_DIR="$4"

if [[ ! -f "$BIN_PATH" ]]; then
  echo "error: binary not found: $BIN_PATH" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT
chmod 0755 "$STAGE_DIR"

mkdir -p \
  "$STAGE_DIR/DEBIAN" \
  "$STAGE_DIR/usr/bin" \
  "$STAGE_DIR/usr/share/applications" \
  "$STAGE_DIR/usr/share/doc/celo-ui" \
  "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps"

install -m 0755 "$BIN_PATH" "$STAGE_DIR/usr/bin/celo-ui"
install -m 0644 "$SCRIPT_DIR/celo-ui.desktop" "$STAGE_DIR/usr/share/applications/celo-ui.desktop"
install -m 0644 "$REPO_ROOT/assets/celo.svg" "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/celo.svg"

for size in 16 32 48 128 256 512; do
  icon_dir="$STAGE_DIR/usr/share/icons/hicolor/${size}x${size}/apps"
  mkdir -p "$icon_dir"
  install -m 0644 "$REPO_ROOT/assets/celo-${size}.png" "$icon_dir/celo.png"
done

install -m 0644 "$REPO_ROOT/LICENSE" "$STAGE_DIR/usr/share/doc/celo-ui/copyright"
install -m 0644 "$REPO_ROOT/README.md" "$STAGE_DIR/usr/share/doc/celo-ui/README.md"

INSTALLED_SIZE="$(du -sk "$STAGE_DIR/usr" | cut -f1)"

cat > "$STAGE_DIR/DEBIAN/control" <<EOF
Package: celo-ui
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: Ruben Rivera
Homepage: https://github.com/rrivera/celo
Depends: celo (>= ${VERSION}), libxcb1, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1, libvulkan1
Recommends: xdg-desktop-portal
Description: Desktop GUI for Celo file encryption and sparse obfuscation
 Cross-platform GPUI desktop interface for Celo (.celo and .celob),
 providing drag-and-drop encryption, decryption, obfuscation, keyfile
 generation, and progress tracking.
EOF

for hook in postinst postrm; do
  cat > "$STAGE_DIR/DEBIAN/$hook" <<'EOF'
#!/bin/sh
set -e
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
EOF
  chmod 0755 "$STAGE_DIR/DEBIAN/$hook"
done

chmod 0755 "$STAGE_DIR/DEBIAN"
find "$STAGE_DIR/usr" -type d -exec chmod 0755 {} +

mkdir -p "$OUT_DIR"
DEB_PATH="$OUT_DIR/celo-ui_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE_DIR" "$DEB_PATH" >/dev/null
echo "Built $DEB_PATH"
