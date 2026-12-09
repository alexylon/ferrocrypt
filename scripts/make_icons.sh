#!/usr/bin/env bash
# Build the desktop app's macOS icon files from its Icon Composer document,
# ferrocrypt-desktop/assets/app-icon/FerroCrypt.icon.
#
# Runs on macOS with Xcode: actool compiles the macOS icon, and Icon Composer's
# renderer (ictool) draws the pictures in macOS 26's style, as the Dock and the
# Finder show the icon; sips and iconutil do the rest. The outputs are
# committed, so building the app never needs these tools. To change the
# artwork, edit the document's icon.json or redraw its layers with
# scripts/make_icon_layers.py, then run this and scripts/make_flat_icons.py,
# which draws the flat icon Linux and Windows show.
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

# A preview of the dark look, the tile alone, edge to edge, which nothing ships.
body Dark 512 "$OUT/ferrocrypt-dark-512.png" "$SRGB"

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
echo "Made the macOS icon files in ${DIR#"$ROOT"/}"
