# FerroCrypt app icon

A **steel shield with a cyan keyhole on a navy tile**. The shield's top is the tile's own top,
scaled down to the shield's width, so its upper corners curve exactly as the tile's do. Its sides
run straight down, then curve in to a rounded point. The rim is one band of steel, light at the
top; inside it, a panel of darker navy than the tile makes the shield look set into it, and the
keyhole sits in that panel with a soft cyan glow behind it. On macOS the rim and the keyhole are
glass, solid, not see-through: the system lights their edges and gives them a shadow, neutral
under the rim and cyan under the keyhole, where it reads as a glow. In the dark look only the tile
changes, to a deeper navy. macOS shows the look that matches its icon style.

Linux and Windows show the icon flat, as icons there usually are: the light look's tile and the
same layers, drawn as they are, without the glass's light and shadows.

## Palette

| Colour | Value | Used for |
|---|---|---|
| Light tile | sRGB `#425B8A` at the top to `#202D49` at the bottom | the tile in the light look |
| Dark tile | sRGB `#293753` to `#141A27` | the tile in the dark look |
| Steel | sRGB `#F4F7FB` at the top of the shield to `#A2AEBF` at its point | the rim, in both looks |
| Panel | sRGB `#1B2840` to `#0A1221` | the inside of the shield, in both looks |
| Cyan | sRGB `#8DF1FF` at the top of the keyhole to `#10BDDA` at its foot | the keyhole, in both looks |
| Glow | sRGB `#22D3EE`, 34 % in the middle of the keyhole's head, 12 % at 135 units out, none at 300 | the light behind the keyhole, inside the panel only |

Icon Composer eases its gradients, so a quarter of the way down the light tile it draws `#3C537E`,
not a straight mix of the two ends. The rim's top stands 6.3:1 against the light tile and its
bottom 8.3:1 against the panel; the keyhole stands at least 6.5:1 against the panel.

## Geometry

The tile is 1024 units wide, macOS 26's own outline: `scripts/macos_26_tile_corner.csv` holds its
corner, measured from Icon Composer's renderer. Each layer covers the tile edge to edge, y
pointing down.

1. Scale the tile to 612 wide and set its top edge at 141, centred. Its top is the top of the
   shield: the upper corners are the tile's at 0.598 of their size.
2. Run the sides straight down to 495, at 206 and 818.
3. From there curve each side in to the point at (512, 904.5): one cubic curve, leaving the side
   straight down with a handle of 194.4 and reaching the point at 51.33° from the vertical with a
   handle of 152.2. Round the point with a radius of 30.
4. Offset the outline 80 inwards. The band between is the rim; inside it is the panel, its corners
   kept at least 14 round.
5. Set the keyhole in the panel: a head of radius 88.5 centred at (512, 405), and a slot 80 wide
   at 484 widening to 108 at 682, its sides straight. Round its lower corners by 12 and the joins
   with the head by 10.

The shield spans 206 to 818 across and 141 to 896.3 down. Its box is centred within 0.6 % of the
tile; its filled shape sits 4.2 % above the middle, where the eye puts the centre of a shape that
narrows to a point. `scripts/make_icon_layers.py` holds these values and draws the layers.

## Files

| File | What |
|---|---|
| `FerroCrypt.icon` | the master: the Icon Composer document every other file is built from. `icon.json` sets each look's tile and the glass of each group; `Assets/` holds the layers `rim.svg`, `panel.svg`, `glow.svg` and `keyhole.svg` |
| `Assets.car` | the macOS icon in both looks, compiled from `FerroCrypt.icon` |
| `FerroCrypt.icns` | the light look on Apple's icon grid, 16 to 1024 px, in Display P3, for systems that do not read `Assets.car` |
| `Info.plist.ext` | `CFBundleIconName`, which cargo-bundle adds to the app's `Info.plist` |
| `ferrocrypt-light-512.png` | the flat icon, the tile alone, edge to edge, in sRGB: the Linux package's icon, the snap's icon, and the icon on the README banner |
| `ferrocrypt-light-256.png` | the same at 256 px: the window's icon, which `ui/app.slint` sets, for the title bar and the taskbar on Windows and on X11 |
| `FerroCrypt.ico` | the flat icon at 16 to 256 px: the Windows icon |
| `ferrocrypt-dark-512.png` | the macOS icon's dark look, the tile alone, edge to edge: a preview, which nothing ships |
| `FerroCrypt.rc` | puts `FerroCrypt.ico` into the Windows executable; `build.rs` compiles it |

cargo-bundle makes the macOS app's icon from `ferrocrypt-light-512.png`;
`scripts/bundle_macos_app.sh`, which the release workflow runs, then copies `Assets.car` and
`FerroCrypt.icns` into `FerroCrypt.app/Contents/Resources`, the `.icns` over the one
cargo-bundle made. The Windows installer (`wix/main.wxs`) shows
`FerroCrypt.ico` in the list of installed apps. `src/app_icon.rs` checks these files, and that
the flat ones were drawn from the artwork as it is now.

## Regenerate

From the repository's root:

1. To change a tile, edit `FerroCrypt.icon/icon.json`, by hand or in Icon Composer. To change the
   shield, the keyhole or their colours, edit the values at the top of
   `scripts/make_icon_layers.py` and run it; it writes the whole document again, `icon.json`
   included: `uv run --no-project --with shapely python3 scripts/make_icon_layers.py`.
2. On macOS with Xcode, run `scripts/make_icons.sh`. It compiles `Assets.car` with `actool` and
   draws the `.icns` and the dark preview with Icon Composer's renderer in macOS 26's style, as
   the Dock and the Finder show the icon.
3. On any system, run `uv run --no-project --with pillow python3 scripts/make_flat_icons.py`. It
   draws the flat PNGs and the `.ico` from the same document.
4. Run `python3 scripts/make_banners.py`, which puts the new icon on the banners.

Original artwork made for FerroCrypt, licensed like the rest of the repository (GPL-3.0-only).
