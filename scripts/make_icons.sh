#!/usr/bin/env bash
# Build the desktop app's icon files from its Icon Composer document,
# ferrocrypt-desktop/assets/app-icon/FerroCrypt.icon.
#
# Runs on macOS with Xcode: actool compiles the macOS icon, and Icon Composer's
# renderer (ictool) draws the flat pictures in macOS 26's style, as the Dock and
# the Finder show the icon; sips and iconutil do the rest. The outputs are
# committed, so building the app never needs these tools. To change the
# artwork, edit the document's icon.json or redraw its layers with
# scripts/make_icon_layers.py, then run this.
#
#   scripts/make_icons.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="$ROOT/ferrocrypt-desktop/assets/app-icon"
DOC="$DIR/FerroCrypt.icon"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

[ "$(uname -s)" = Darwin ] || { echo "error: make_icons.sh runs on macOS only" >&2; exit 1; }
ICTOOL="$(xcode-select -p)/../Applications/Icon Composer.app/Contents/Executables/ictool"
[ -x "$ICTOOL" ] || ICTOOL="/Applications/Icon Composer.app/Contents/Executables/ictool"
[ -x "$ICTOOL" ] || { echo "error: Icon Composer's ictool not found (it comes with Xcode)" >&2; exit 1; }
xcrun --find actool >/dev/null 2>&1 || { echo "error: actool not found (it comes with Xcode)" >&2; exit 1; }

# The style the flat pictures take: macOS 26's (Icon Composer's design generation).
STYLE=26
# Apple's icon grid: the tile is this many of the grid's units wide.
TILE=824
GRID=1024
P3="/System/Library/ColorSync/Profiles/Display P3.icc"
# for pictures read by tools that assume sRGB
SRGB="/System/Library/ColorSync/Profiles/sRGB Profile.icc"
# The asset catalog's icon name: CFBundleIconName in Info.plist.ext beside the
# document. The deployment target: the app's own, from its Cargo.toml.
NAME=FerroCrypt
MACOS_MIN="$(sed -n 's/^osx_minimum_system_version = "\(.*\)"$/\1/p' "$ROOT/ferrocrypt-desktop/Cargo.toml")"
[ -n "$MACOS_MIN" ] || { echo "error: osx_minimum_system_version not found in ferrocrypt-desktop/Cargo.toml" >&2; exit 1; }
# Every file is made here first and moved into place only when all are made,
# so a step that fails leaves the committed files as they were.
OUT="$TMP/out"
mkdir -p "$OUT"

# render <look> <px> <out>: the tile edge to edge, as ictool draws it.
render() {
  "$ICTOOL" "$DOC" --export-image --output-file "$3" --platform macOS --rendition "$1" \
    --width "$2" --height "$2" --scale 1 --design-generation "$STYLE" >/dev/null
  [ -s "$3" ] || { echo "error: ictool drew no $3" >&2; exit 1; }
}
# body <look> <px> <out> <profile>: the tile in the profile's colours. The
# conversion comes last, as sips drops the colour space's tag from a file it
# changes otherwise.
body() {
  render "$1" "$2" "$3"
  sips --matchTo "$4" "$3" >/dev/null
}
# grid <look> <px> <out> <profile>: the icon on Apple's grid, as macOS shows it:
# the tile with transparent margins (an even tile width, so the margins are
# equal).
grid() {
  render "$1" $((($2 * TILE + GRID) / (2 * GRID) * 2)) "$3"
  sips --padToHeightWidth "$2" "$2" "$3" >/dev/null
  sips --matchTo "$4" "$3" >/dev/null
}

# The Linux package's and the snap's icon, and the README banner's: the tile
# alone, edge to edge, so the shield reads at small sizes. The dark one is a
# preview of that look.
body Default 512 "$OUT/ferrocrypt-light-512.png" "$SRGB"
body Dark 512 "$OUT/ferrocrypt-dark-512.png" "$SRGB"

# The window's icon, which the app sets itself (ui/app.slint): Windows shows it
# in the title bar and the taskbar, X11 desktops where they show one.
body Default 256 "$OUT/ferrocrypt-light-256.png" "$SRGB"

# The Windows icon (FerroCrypt.rc puts it in the .exe; the installer shows it
# too): every size Explorer draws at common display scales, each drawn at its
# own size and stored as a PNG.
ICO="$TMP/ico"
mkdir -p "$ICO"
ICO_PNGS=()
for s in 16 20 24 32 40 48 64 96 128 256; do
  body Default "$s" "$ICO/$s.png" "$SRGB"
  ICO_PNGS+=("$ICO/$s.png")
done
python3 - "$OUT/$NAME.ico" "${ICO_PNGS[@]}" <<'EOF'
import struct
import sys

HEADER, ENTRY = 6, 16
ICON_TYPE = 1
PLANES, BITS_PER_PIXEL = 1, 32
# An entry stores a width or height of 256 as 0.
MAX_STORED = 256
# Where a PNG's width and height are: in its first chunk, the header.
PNG_SIZE_AT = slice(16, 24)

out, pngs = sys.argv[1], [open(path, "rb").read() for path in sys.argv[2:]]
offset = HEADER + ENTRY * len(pngs)
entries, images = [], []
for png in pngs:
    width, height = struct.unpack(">II", png[PNG_SIZE_AT])
    entries.append(struct.pack("<BBBBHHII", width % MAX_STORED, height % MAX_STORED, 0, 0,
                               PLANES, BITS_PER_PIXEL, len(png), offset))
    images.append(png)
    offset += len(png)

with open(out, "wb") as f:
    f.write(struct.pack("<HHH", 0, ICON_TYPE, len(pngs)) + b"".join(entries) + b"".join(images))
EOF

# The macOS icon: Assets.car holds both looks (CFBundleIconName); FerroCrypt.icns
# is the light one (CFBundleIconFile), for systems that do not read the asset
# catalog. The release workflow copies both into the app.
SET="$TMP/$NAME.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  grid Default "$s" "$SET/icon_${s}x${s}.png" "$P3"
  grid Default $((s * 2)) "$SET/icon_${s}x${s}@2x.png" "$P3"
done
iconutil -c icns -o "$OUT/$NAME.icns" "$SET"
mkdir -p "$TMP/car"
xcrun actool "$DOC" --compile "$TMP/car" --platform macosx \
  --minimum-deployment-target "$MACOS_MIN" --app-icon "$NAME" \
  --output-partial-info-plist "$TMP/car/partial.plist" >/dev/null
[ -s "$TMP/car/Assets.car" ] || { echo "error: actool made no Assets.car" >&2; exit 1; }
mv "$TMP/car/Assets.car" "$OUT/Assets.car"

mv "$OUT"/* "$DIR/"
echo "Made the icon files in ${DIR#"$ROOT"/}"
