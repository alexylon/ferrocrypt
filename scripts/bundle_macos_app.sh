#!/usr/bin/env bash
# Build the desktop app's macOS bundle, FerroCrypt.app, as a release ships it.
#
# cargo bundle makes the app with an icon drawn from the Linux package's PNG,
# which has no dark look. This script then copies in the macOS icon from
# ferrocrypt-desktop/assets/app-icon: Assets.car, which holds the light and the
# dark look, under the name CFBundleIconName gives it, and FerroCrypt.icns under
# cargo-bundle's CFBundleIconFile. It stops if either key no longer names its
# file. Last, it signs the app again. The release workflow runs it too.
#
# Runs on macOS and needs cargo-bundle, at the version README.md gives.
#
#   scripts/bundle_macos_app.sh [--target <triple>] [--install]
#
#   --target   build for this target, as the release workflow does; the app is
#              then under target/<triple>/release/bundle/osx
#   --install  also replace /Applications/FerroCrypt.app with the new app
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DESKTOP="$ROOT/ferrocrypt-desktop"
ICONS="$DESKTOP/assets/app-icon"
# The bundle's name, from [package.metadata.bundle] in ferrocrypt-desktop/Cargo.toml.
NAME=FerroCrypt
# The icon names the app's Info.plist must give: CFBundleIconName comes from
# assets/app-icon/Info.plist.ext, CFBundleIconFile from cargo-bundle.
ICON_NAME=FerroCrypt
ICNS=FerroCrypt.icns
INSTALL_DIR=/Applications
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

usage() {
  echo "usage: scripts/bundle_macos_app.sh [--target <triple>] [--install]" >&2
  exit 2
}

fail() {
  echo "error: $*" >&2
  exit 1
}

# plist <bundle> <key>: the value of a key in a bundle's Info.plist.
plist() {
  /usr/libexec/PlistBuddy -c "Print :$2" "$1/Contents/Info.plist"
}

target=""
install=false
while (( $# )); do
  case "$1" in
    --target) (( $# >= 2 )) || usage; target="$2"; shift 2 ;;
    --install) install=true; shift ;;
    *) usage ;;
  esac
done

[ "$(uname -s)" = Darwin ] || fail "bundle_macos_app.sh runs on macOS only"
cargo bundle --version >/dev/null 2>&1 || fail "cargo-bundle not found (README.md says which version to install)"

(cd "$DESKTOP" && cargo bundle --release --format osx ${target:+--target "$target"})
app="$DESKTOP/target/${target:+$target/}release/bundle/osx/$NAME.app"
[ -d "$app" ] || fail "cargo bundle made no ${app#"$ROOT"/}"

[ "$(plist "$app" CFBundleIconName)" = "$ICON_NAME" ] || fail "the app's CFBundleIconName is not $ICON_NAME"
[ "$(plist "$app" CFBundleIconFile)" = "$ICNS" ] || fail "the app's CFBundleIconFile is not $ICNS"
cp "$ICONS/Assets.car" "$ICONS/$ICNS" "$app/Contents/Resources/"

# cargo bundle leaves the app with a linker-injected ad-hoc signature whose
# CodeDirectory claims to seal the bundle's resources but does not, and the
# icon files changed them anyway, so macOS would refuse the app as "damaged"
# instead of showing the usual "unidentified developer" prompt. Sign it again,
# ad hoc, to seal the resources; users then get the standard Open Anyway flow
# in Privacy & Security. A Developer ID signature with notarization is the
# longer-term fix.
codesign --force --deep --sign - "$app"
echo "Made ${app#"$ROOT"/}"

if ! $install; then
  exit 0
fi

dest="$INSTALL_DIR/$NAME.app"
id="$(plist "$app" CFBundleIdentifier)"
# A copy that is running, from wherever macOS started it, would go on running
# the old binary.
if [ -n "$(lsappinfo find bundleid="$id")" ]; then
  fail "quit $NAME, then run this again"
fi

if [ -e "$dest" ]; then
  installed_id="$(plist "$dest" CFBundleIdentifier 2>/dev/null || true)"
  [ "$installed_id" = "$id" ] || fail "$dest is another app; it was left as it is"
fi

# Copied beside the installed app first, so a failed copy leaves that app as it is.
staged="$INSTALL_DIR/.$NAME.app.new"
rm -rf "$staged"
ditto "$app" "$staged"
rm -rf "$dest"
mv "$staged" "$dest"

# The Finder keeps an app's old icon until the app is registered again.
"$LSREGISTER" -f "$dest"
echo "Installed $dest"
