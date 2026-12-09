//! Checks on the app icon's files in `assets/app-icon`, all made from the Icon
//! Composer document `FerroCrypt.icon`. `scripts/make_icons.sh` compiles the
//! glass icon the macOS bundle carries, `Assets.car` and `FerroCrypt.icns`.
//! `scripts/make_flat_icons.py` draws the flat icon Linux and Windows show:
//! `ferrocrypt-light-512.png`, which the Linux package and the snap carry,
//! `FerroCrypt.ico`, which the Windows executable and installer carry, and
//! `ferrocrypt-light-256.png`, which the window sets.

const ICNS: &[u8] = include_bytes!("../assets/app-icon/FerroCrypt.icns");
const CAR: &[u8] = include_bytes!("../assets/app-icon/Assets.car");
const DOCUMENT: &str = include_str!("../assets/app-icon/FerroCrypt.icon/icon.json");
const LAYERS: [&str; 4] = [
    include_str!("../assets/app-icon/FerroCrypt.icon/Assets/rim.svg"),
    include_str!("../assets/app-icon/FerroCrypt.icon/Assets/panel.svg"),
    include_str!("../assets/app-icon/FerroCrypt.icon/Assets/glow.svg"),
    include_str!("../assets/app-icon/FerroCrypt.icon/Assets/keyhole.svg"),
];
const PLIST_EXT: &str = include_str!("../assets/app-icon/Info.plist.ext");
const LINUX_PNG: &[u8] = include_bytes!("../assets/app-icon/ferrocrypt-light-512.png");
const WINDOW_PNG: &[u8] = include_bytes!("../assets/app-icon/ferrocrypt-light-256.png");
const ICO: &[u8] = include_bytes!("../assets/app-icon/FerroCrypt.ico");
const TILE_CORNER: &[u8] = include_bytes!("../../scripts/macos_26_tile_corner.csv");
/// The icon's name in the asset catalog: the document's, without `.icon`.
const ICON_NAME: &str = "FerroCrypt";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The `.icns` file: whole, with every size the Finder and the Dock ask for.
#[test]
fn the_icns_file_has_every_size() {
    const HEADER: usize = 8;

    assert_eq!(&ICNS[..4], b"icns");
    assert_eq!(
        u32_at(ICNS, 4) as usize,
        ICNS.len(),
        "the header gives the file's length"
    );

    let mut sizes = Vec::new();
    let mut at = HEADER;
    while at < ICNS.len() {
        let len = u32_at(ICNS, at + 4) as usize;
        assert!(
            len >= HEADER && at + len <= ICNS.len(),
            "an entry runs past the end at {at}"
        );
        let pixels = match &ICNS[at..at + 4] {
            b"ic04" | b"icp4" => 16,
            b"ic05" | b"icp5" | b"ic11" => 32,
            b"icp6" | b"ic12" => 64,
            b"ic07" => 128,
            b"ic08" | b"ic13" => 256,
            b"ic09" | b"ic14" => 512,
            b"ic10" => 1024,
            _ => 0,
        };
        sizes.push(pixels);
        at += len;
    }

    for want in [16, 32, 64, 128, 256, 512, 1024] {
        assert!(
            sizes.contains(&want),
            "FerroCrypt.icns lacks {want} px (has {sizes:?})"
        );
    }
}

/// The asset catalog: a compiled catalog with a dark look of its own (its own
/// tile), named as `CFBundleIconName` says, which cargo-bundle writes into the
/// app's `Info.plist` from `Info.plist.ext`. For a document without a dark
/// look, actool adds one the system makes, `system-dark`.
#[test]
fn the_asset_catalog_has_a_dark_look_under_the_bundles_icon_name() {
    assert_eq!(
        &CAR[..8],
        b"BOMStore",
        "Assets.car is a compiled asset catalog"
    );
    assert!(
        contains(CAR, b"NSAppearanceNameDarkAqua"),
        "a look for the dark appearance"
    );
    let system_dark = format!("{ICON_NAME}_Assets/system-dark");
    assert!(
        !contains(CAR, system_dark.as_bytes()),
        "a dark look of the icon's own, not the system's"
    );

    let key = format!("<key>CFBundleIconName</key>\n  <string>{ICON_NAME}</string>");
    assert!(PLIST_EXT.contains(&key), "Info.plist.ext names the icon");
    assert!(
        include_str!("../Cargo.toml")
            .contains(r#"osx_info_plist_exts = ["assets/app-icon/Info.plist.ext"]"#),
        "the bundle's Info.plist takes Info.plist.ext"
    );
}

/// The asset catalog holds every layer its Icon Composer document names, each
/// by its exact name (the catalog ends each with a zero byte), so a catalog not
/// rebuilt after a layer was added or renamed fails. A layer's content is not
/// compared.
#[test]
fn the_asset_catalog_is_compiled_from_its_document() {
    // the document's quoted strings that name a picture
    let layers: Vec<&str> = DOCUMENT
        .split('"')
        .skip(1)
        .step_by(2)
        .filter_map(|s| s.strip_suffix(".svg"))
        .collect();
    assert_eq!(layers.len(), LAYERS.len(), "the document names its layers");

    for layer in layers {
        let name = format!("{ICON_NAME}_Assets/{layer}\0");
        assert!(
            contains(CAR, name.as_bytes()),
            "Assets.car lacks the layer {layer}: run scripts/make_icons.sh"
        );
    }
}

/// Each layer is an SVG on the document's grid, which spans the tile edge to
/// edge, holding filled outlines. Never a stroke: Icon Composer's glass leaves
/// a stroke's inner edges unlit.
#[test]
fn the_layers_are_filled_outlines() {
    for svg in LAYERS {
        assert!(
            svg.starts_with("<svg") && svg.contains(r#"viewBox="0 0 1024 1024""#),
            "an SVG on the layer's grid"
        );
        assert!(
            svg.contains(r#"<path fill="url(#"#) && svg.contains(r#" d="M"#),
            "an outline filled with a gradient"
        );
        assert!(!svg.contains("stroke"), "not a stroke");
    }
}

/// The Linux package's and the snap's icon, and the window's: square PNGs of
/// their stated sizes.
#[test]
fn the_linux_and_window_icons_are_srgb_pngs_of_their_sizes() {
    assert_srgb_png(LINUX_PNG, 512, "ferrocrypt-light-512.png");
    assert_srgb_png(WINDOW_PNG, 256, "ferrocrypt-light-256.png");
}

/// The flat icons are drawn from the artwork as it is now: each PNG carries
/// the fingerprint `scripts/make_flat_icons.py` takes of the files it draws
/// from (FNV-1a, 64 bits, over `icon.json`, the layers in the order of
/// `LAYERS`, and the tile's corner), so artwork changed without drawing them
/// again fails here.
#[test]
fn the_flat_icons_are_drawn_from_the_current_artwork() {
    const KEY: &str = "FerroCrypt-artwork";
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let sources = [DOCUMENT.as_bytes()]
        .into_iter()
        .chain(LAYERS.iter().map(|layer| layer.as_bytes()))
        .chain([TILE_CORNER]);
    let hash = sources.flatten().fold(FNV_OFFSET, |h, &byte| {
        (h ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
    });
    let chunk = format!("tEXt{KEY}\0{hash:016x}");

    for (name, file) in [
        ("ferrocrypt-light-512.png", LINUX_PNG),
        ("ferrocrypt-light-256.png", WINDOW_PNG),
        ("FerroCrypt.ico", ICO),
    ] {
        assert!(
            contains(file, chunk.as_bytes()),
            "{name} was drawn from other artwork: run scripts/make_flat_icons.py"
        );
    }
}

/// The Windows icon: a whole `.ico` file whose images are sRGB PNGs, with the
/// sizes Explorer and the title bar draw at the usual display scales.
#[test]
fn the_ico_file_has_every_size() {
    const HEADER: usize = 6;
    const ENTRY: usize = 16;
    const ICON_TYPE: u16 = 1;
    const BITS_PER_PIXEL: u16 = 32;
    // An entry stores a width or height of 256 as 0.
    const STORED_AS_ZERO: u32 = 256;

    let u16_le = |at: usize| u16::from_le_bytes([ICO[at], ICO[at + 1]]);
    let u32_le = |at: usize| u32::from_le_bytes(ICO[at..at + 4].try_into().unwrap()) as usize;
    assert_eq!((u16_le(0), u16_le(2)), (0, ICON_TYPE), "an icon file");

    let count = usize::from(u16_le(4));
    let mut sizes = Vec::new();
    for entry in (0..count).map(|i| HEADER + ENTRY * i) {
        let side = |at: usize| match ICO[at] {
            0 => STORED_AS_ZERO,
            stored => u32::from(stored),
        };
        let (width, height) = (side(entry), side(entry + 1));
        assert_eq!(width, height, "a square image");
        assert_eq!(
            u16_le(entry + 6),
            BITS_PER_PIXEL,
            "{width} px: 32 bits a pixel"
        );

        let (len, offset) = (u32_le(entry + 8), u32_le(entry + 12));
        assert!(offset + len <= ICO.len(), "{width} px runs past the end");
        assert_srgb_png(&ICO[offset..offset + len], width, "FerroCrypt.ico");
        sizes.push(width);
    }

    for want in [16, 20, 24, 32, 40, 48, 64, 96, 128, 256] {
        assert!(
            sizes.contains(&want),
            "FerroCrypt.ico lacks {want} px (has {sizes:?})"
        );
    }
}

/// A square PNG `size` pixels wide, in sRGB, which is what Windows and the
/// desktops on Linux assume. A colour profile would go unread.
fn assert_srgb_png(png: &[u8], size: u32, name: &str) {
    const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
    const FIRST_CHUNK_TYPE_AT: usize = 12;
    const WIDTH_AT: usize = 16;
    const HEIGHT_AT: usize = 20;

    assert!(png.starts_with(SIGNATURE), "{name}: a PNG");
    assert_eq!(
        &png[FIRST_CHUNK_TYPE_AT..WIDTH_AT],
        b"IHDR",
        "{name}: the header comes first"
    );
    assert_eq!(u32_at(png, WIDTH_AT), size, "{name}: width");
    assert_eq!(u32_at(png, HEIGHT_AT), size, "{name}: height");
    assert!(contains(png, b"\0\0\0\x01sRGB"), "{name}: tagged as sRGB");
    assert!(!contains(png, b"iCCP"), "{name}: no other profile");
}
