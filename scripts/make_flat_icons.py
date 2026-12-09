#!/usr/bin/env python3
"""Draw the desktop app's flat icon files, which Linux and Windows show.

The flat icon is the artwork of the Icon Composer document
ferrocrypt-desktop/assets/app-icon/FerroCrypt.icon drawn as it is: the light
look's tile from icon.json, then the layers in Assets/, without the light and
the shadows macOS gives its glass. macOS shows the glass icon, which
scripts/make_icons.sh compiles from the same document.

Writes, in ferrocrypt-desktop/assets/app-icon, the tile alone, edge to edge, in
sRGB:

- ferrocrypt-light-512.png: the Linux package's and the snap's icon.
- ferrocrypt-light-256.png: the window's icon, which ui/app.slint sets.
- FerroCrypt.ico: the Windows icon, at every size Explorer draws at common
  display scales, each stored as a PNG.

Every picture is drawn at 2048 px and reduced to its size by averaging. Each
PNG carries a fingerprint of the files it was drawn from, which
src/app_icon.rs compares with the document, so a test fails when the artwork
changes and these files are not drawn again. Needs Pillow; runs on any system:

    uv run --no-project --with pillow python3 scripts/make_flat_icons.py
"""

import csv
import io
import json
import math
import re
import shutil
import struct
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw
from PIL.PngImagePlugin import PngInfo

ROOT = Path(__file__).resolve().parent.parent
CORNER = Path(__file__).resolve().parent / "macos_26_tile_corner.csv"
ICON_DIR = ROOT / "ferrocrypt-desktop" / "assets" / "app-icon"
DOCUMENT = ICON_DIR / "FerroCrypt.icon"
SETTINGS = DOCUMENT / "icon.json"
# The layers back to front, as icon.json stacks them.
DRAW_ORDER = ["panel.svg", "glow.svg", "rim.svg", "keyhole.svg"]
# The files the fingerprint covers, in the order src/app_icon.rs reads them.
FINGERPRINTED = [SETTINGS] + [DOCUMENT / "Assets" / name
                              for name in ("rim.svg", "panel.svg", "glow.svg", "keyhole.svg")] + [CORNER]
# The PNG text chunk's keyword for the fingerprint.
FINGERPRINT_KEY = "FerroCrypt-artwork"

# The document's grid: each layer covers the tile edge to edge.
MASTER = 1024
# The size every picture is drawn at before it is reduced.
CANVAS = 2048
# Outlines are drawn this many times finer than the canvas. Pillow fills every
# pixel an outline touches, so a shape comes out up to a pixel wider on one
# side; drawn finer, that is a sixteenth of a pixel at 512 px.
MASK_SCALE = 4
# The radial gradient is worked out at the grid's size, then scaled.
GRADIENT_GRID = MASTER
SVG = "{http://www.w3.org/2000/svg}"

LINUX = ("ferrocrypt-light-512.png", 512)
WINDOW = ("ferrocrypt-light-256.png", 256)
ICO = "FerroCrypt.ico"
ICO_SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]


def fingerprint():
    """FNV-1a, 64 bits, over the files the artwork comes from: enough to notice
    a change, which is all it is for."""
    h = 0xCBF29CE484222325
    for path in FINGERPRINTED:
        for byte in path.read_bytes():
            h = ((h ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF

    return f"{h:016x}"


def colour(text):
    """An sRGB colour, #RRGGBB or icon.json's srgb:r,g,b,a, as 8-bit values."""
    if text.startswith("#"):
        return tuple(int(text[i:i + 2], 16) for i in (1, 3, 5))
    r, g, b, _ = (float(v) for v in text.removeprefix("srgb:").split(","))

    return tuple(round(v * 255) for v in (r, g, b))


def mix(stops, t):
    """The gradient's RGBA colour at t, between stops of (offset, (r, g, b), opacity)."""
    t = min(max(t, stops[0][0]), stops[-1][0])
    for (t0, c0, a0), (t1, c1, a1) in zip(stops, stops[1:]):
        if t <= t1:
            f = 0.0 if t1 == t0 else (t - t0) / (t1 - t0)
            rgb = tuple(round(x + (y - x) * f) for x, y in zip(c0, c1))
            return rgb + (round((a0 + (a1 - a0) * f) * 255),)

    raise ValueError("unreachable: t is clamped to the last stop")


def vertical(stops, y1, y2):
    """A fill whose colour changes from y1 to y2, in grid units."""
    scale = CANVAS / MASTER
    column = Image.new("RGBA", (1, CANVAS))
    column.putdata([mix(stops, ((y + 0.5) / scale - y1) / (y2 - y1)) for y in range(CANVAS)])

    return column.resize((CANVAS, CANVAS), Image.Resampling.NEAREST)


def radial(stops, cx, cy, r):
    fill = Image.new("RGBA", (GRADIENT_GRID, GRADIENT_GRID))
    fill.putdata([mix(stops, math.hypot(x + 0.5 - cx, y + 0.5 - cy) / r)
                  for y in range(GRADIENT_GRID) for x in range(GRADIENT_GRID)])

    return fill.resize((CANVAS, CANVAS), Image.Resampling.BICUBIC)


def stops_of(gradient):
    return [(float(s.get("offset")), colour(s.get("stop-color")), float(s.get("stop-opacity", "1")))
            for s in gradient.iter(f"{SVG}stop")]


def mask(rings):
    """The area inside an odd number of rings, given in grid units, as the share
    of each canvas pixel it covers."""
    size = CANVAS * MASK_SCALE
    scale = size / MASTER
    area = Image.new("1", (size, size))
    for ring in rings:
        one = Image.new("1", (size, size))
        ImageDraw.Draw(one).polygon([(x * scale, y * scale) for x, y in ring], fill=1)
        area = ImageChops.logical_xor(area, one)

    return area.convert("L").resize((CANVAS, CANVAS), Image.Resampling.BOX)


def rings_of(path_data):
    """The rings of an outline as make_icon_layers.py writes it: M, L and Z only."""
    rings = []
    for part in re.findall(r"M([^MZ]*)Z", path_data):
        numbers = [float(v) for v in re.findall(r"-?\d+(?:\.\d+)?", part)]
        rings.append(list(zip(numbers[::2], numbers[1::2])))
    if not rings:
        raise ValueError("an outline without a ring")

    return rings


def painted(fill, area):
    alpha = ImageChops.multiply(fill.getchannel("A"), area)
    fill.putalpha(alpha)

    return fill


def tile():
    with CORNER.open() as f:
        corner = [(float(row["x"]), float(row["y"])) for row in csv.DictReader(f)]
    s = MASTER
    ring = ([(x, y) for x, y in reversed(corner)] + [(s - x, y) for x, y in corner]
            + [(s - x, s - y) for x, y in reversed(corner)] + [(x, s - y) for x, y in corner])

    settings = json.loads(SETTINGS.read_text())
    # the light look: the fill without an appearance
    (light,) = [f["value"] for f in settings["fill-specializations"] if "appearance" not in f]
    ends = [colour(c) for c in light["linear-gradient"]]
    orientation = light["orientation"]
    if orientation["start"]["x"] != orientation["stop"]["x"]:
        raise ValueError("the tile's gradient is not vertical")
    y1, y2 = orientation["start"]["y"] * MASTER, orientation["stop"]["y"] * MASTER

    return painted(vertical([(0.0, ends[0], 1.0), (1.0, ends[-1], 1.0)], y1, y2), mask([ring]))


def layer(name):
    root = ET.parse(DOCUMENT / "Assets" / name).getroot()
    gradients = {g.get("id"): g for g in root.iter() if g.tag in (f"{SVG}linearGradient", f"{SVG}radialGradient")}
    (path,) = list(root.iter(f"{SVG}path"))
    gradient = gradients[re.fullmatch(r"url\(#(\w+)\)", path.get("fill")).group(1)]
    if gradient.get("gradientUnits") != "userSpaceOnUse":
        raise ValueError(f"{name}: a gradient not on the grid")
    stops = stops_of(gradient)

    if gradient.tag == f"{SVG}linearGradient":
        if gradient.get("x1") != gradient.get("x2"):
            raise ValueError(f"{name}: a gradient that is not vertical")
        fill = vertical(stops, float(gradient.get("y1")), float(gradient.get("y2")))
    else:
        fill = radial(stops, *(float(gradient.get(k)) for k in ("cx", "cy", "r")))

    return painted(fill, mask(rings_of(path.get("d"))))


def artwork():
    picture = tile()
    for name in DRAW_ORDER:
        picture = Image.alpha_composite(picture, layer(name))

    return picture


def png(picture, size, mark):
    # resizing an RGBA picture averages with its colours weighted by their alpha
    small = picture.resize((size, size), Image.Resampling.BOX)
    info = PngInfo()
    info.add(b"sRGB", b"\x00")
    info.add_text(FINGERPRINT_KEY, mark)
    out = io.BytesIO()
    small.save(out, "PNG", pnginfo=info, optimize=True)

    return out.getvalue()


def ico(pngs):
    header, entry = 6, 16
    icon_type, planes, bits_per_pixel = 1, 1, 32
    # an entry stores a width or height of 256 as 0
    max_stored = 256
    offset = header + entry * len(pngs)
    entries, images = [], []
    for size, data in pngs:
        entries.append(struct.pack("<BBBBHHII", size % max_stored, size % max_stored, 0, 0,
                                   planes, bits_per_pixel, len(data), offset))
        images.append(data)
        offset += len(data)

    return struct.pack("<HHH", 0, icon_type, len(pngs)) + b"".join(entries) + b"".join(images)


def main():
    picture = artwork()
    mark = fingerprint()
    files = {name: png(picture, size, mark) for name, size in (LINUX, WINDOW)}
    files[ICO] = ico([(size, png(picture, size, mark)) for size in ICO_SIZES])

    # every file is made first, so a failure leaves the committed ones as they were
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in files.items():
            (Path(tmp) / name).write_bytes(data)
        for name in files:
            shutil.move(Path(tmp) / name, ICON_DIR / name)

    print(f"Made the flat icon files in {ICON_DIR.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
