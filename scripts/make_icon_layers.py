#!/usr/bin/env python3
"""Draw the layers of the desktop app's icon and write its Icon Composer document.

The icon is a steel shield with a cyan keyhole on a navy tile. The shield's top
is the tile's own top, scaled down to the shield's width, so its upper corners
curve exactly as the tile's do. Its sides run straight down, then each curves in
to the point, which is rounded. The rim is one band of steel, the outline offset
inwards; the keyhole sits in the dark panel inside it, with a cyan glow behind.

Writes ferrocrypt-desktop/assets/app-icon/FerroCrypt.icon: icon.json, which
sets each look's tile and the glass, and four layers in Assets/, each covering
the tile edge to edge on a 1024 grid, y pointing down:

- rim.svg: the steel band, light at the top.
- panel.svg: the inside of the shield, a darker navy than the tile.
- glow.svg: the cyan glow behind the keyhole, inside the panel only.
- keyhole.svg: the keyhole, cyan.

The tile's corner is macOS 26's own outline, measured from Icon Composer's
renderer (ictool) at 2048 px: macos_26_tile_corner.csv beside this script.
Needs shapely:

    uv run --no-project --with shapely python3 scripts/make_icon_layers.py

Then run scripts/make_icons.sh, which builds the macOS icon from the document,
and scripts/make_flat_icons.py, which draws the flat icon Linux and Windows show.
"""

import csv
import json
import math
import shutil
from pathlib import Path

from shapely import affinity
from shapely.geometry import Point, Polygon, box

ROOT = Path(__file__).resolve().parent.parent
CORNER = Path(__file__).resolve().parent / "macos_26_tile_corner.csv"
DOCUMENT = ROOT / "ferrocrypt-desktop" / "assets" / "app-icon" / "FerroCrypt.icon"

# The tile's width in units: each layer covers it edge to edge.
MASTER = 1024.0
# The width of the shield the curve's handles below were chosen for.
HANDLES_WIDTH = 612.0
# Segments per quarter circle when an outline is rounded.
ROUND_SEGMENTS = 64
KEYHOLE_HEAD_SEGMENTS = 128
KEYHOLE_SEGMENTS = 32
# Points along each lower curve of the shield.
CURVE_POINTS = 240
# How far a layer's outline may move when its points are thinned out.
PATH_TOLERANCE = 0.02

SPEC = {
    "shield_left": 206.0,  # the shield's sides; 612 wide, centred on the tile
    "shield_right": 818.0,
    "shield_top": 141.0,
    "side_end": 495.0,  # the sides run straight down to here, then curve in
    "point_y": 904.5,  # the point, before it is rounded
    "point_angle": 51.33,  # degrees from the vertical at which each side reaches the point
    "side_handle": 194.4,  # the curve's handle down the side ...
    "point_handle": 152.2,  # ... and back from the point, for a shield 612 wide
    "point_radius": 30.0,  # the point is rounded with this radius
    "rim": 80.0,  # the steel band, offset inwards from the outline
    "inner_corner_min": 14.0,  # keeps the panel's corners this round where the offset would pinch them
    "key_x": 512.0,  # the keyhole: a round head ...
    "key_y": 405.0,
    "key_radius": 88.5,
    "slot_top_y": 484.0,  # ... and a slot that widens downwards, its sides straight
    "slot_top_width": 80.0,
    "slot_bottom_y": 682.0,
    "slot_bottom_width": 108.0,
    "slot_corner": 12.0,  # the slot's lower corners
    "neck": 10.0,  # where the slot leaves the head
    "glow_radius": 300.0,  # the cyan glow behind the keyhole
}

COLOURS = {
    # The tile, as set in Icon Composer, top to bottom. Icon Composer eases its
    # gradients, so a quarter of the way down the light tile it draws #3C537E.
    "tile_light": ("#425B8A", "#202D49"),
    "tile_dark": ("#293753", "#141A27"),
    "rim": ("#F4F7FB", "#A2AEBF"),  # steel, light at the top
    "panel": ("#1B2840", "#0A1221"),  # darker than the tile, so the shield looks set into it
    "key": ("#8DF1FF", "#10BDDA"),
    "glow": "#22D3EE",
}
# The glow's opacity at its middle, at 45 % of the way out, and at its edge.
GLOW_STOPS = ((0, 0.34), (0.45, 0.12), (1, 0))
# The opacity of each group's shadow.
SHADOW_OPACITY = 0.5


def read_corner():
    """The tile's top-left corner, from where it leaves the top edge to where it
    meets the left edge, in units."""
    with CORNER.open() as f:
        return [(float(row["x"]), float(row["y"])) for row in csv.DictReader(f)]


def tile_outline(corner):
    s = MASTER
    top_left = [(x, y) for x, y in reversed(corner)]
    top_right = [(s - x, y) for x, y in corner]
    bottom_right = [(s - x, s - y) for x, y in reversed(corner)]
    bottom_left = [(x, s - y) for x, y in corner]

    return Polygon(top_left + top_right + bottom_right + bottom_left)


def cubic(p0, p1, p2, p3, n=CURVE_POINTS):
    points = []
    for i in range(n + 1):
        t = i / float(n)
        u = 1 - t
        points.append(tuple(u * u * u * a + 3 * u * u * t * b + 3 * u * t * t * c + t * t * t * d
                            for a, b, c, d in zip(p0, p1, p2, p3)))

    return points


def lower_curve(s):
    """The left side's curve, from the end of the straight side to the point. A
    narrower or wider shield stretches the handles across."""
    left, right = s["shield_left"], s["shield_right"]
    cx = (left + right) / 2.0
    stretch = (right - left) / HANDLES_WIDTH
    a = math.radians(s["point_angle"])
    p0 = (left, s["side_end"])
    p1 = (left, s["side_end"] + s["side_handle"])
    p3 = (cx, s["point_y"])
    p2 = (cx - s["point_handle"] * math.sin(a) * stretch, s["point_y"] - s["point_handle"] * math.cos(a))

    return [p0, p1, p2, p3]


def shield_outline(s, tile):
    left, right, top = s["shield_left"], s["shield_right"], s["shield_top"]
    k = (right - left) / MASTER
    # the tile, scaled to the shield's width and set on its top: the shield's corners are the tile's
    upper = affinity.translate(affinity.scale(tile, k, k, origin=(0, 0)), left, top)
    upper = upper.intersection(box(0, 0, MASTER, s["side_end"]))

    curve = cubic(*lower_curve(s))
    cx = (left + right) / 2.0
    mirrored = [(2 * cx - x, y) for x, y in reversed(curve)]
    lower = Polygon([(right, s["side_end"] - 5), (left, s["side_end"] - 5)] + curve + mirrored[1:])
    shape = upper.union(lower)

    # an opening rounds convex corners only, and the point is the one sharper than its radius
    r = s["point_radius"]

    return shape.buffer(-r, quad_segs=ROUND_SEGMENTS).buffer(r, quad_segs=ROUND_SEGMENTS)


def panel_outline(s, outline):
    inner = outline.buffer(-s["rim"], quad_segs=ROUND_SEGMENTS)
    r = s["inner_corner_min"]

    return inner.buffer(-r, quad_segs=ROUND_SEGMENTS).buffer(r, quad_segs=ROUND_SEGMENTS)


def keyhole_outline(s):
    cx, cy = s["key_x"], s["key_y"]
    head = Point(cx, cy).buffer(s["key_radius"], quad_segs=KEYHOLE_HEAD_SEGMENTS)

    # the slot's sides are straight; extend them up to the head's centre so slot and head overlap
    y1, w1, y2, w2 = s["slot_top_y"], s["slot_top_width"], s["slot_bottom_y"], s["slot_bottom_width"]
    wa = w1 + (w2 - w1) * (cy - y1) / (y2 - y1)
    slot = Polygon([(cx - wa / 2, cy), (cx + wa / 2, cy), (cx + w2 / 2, y2), (cx - w2 / 2, y2)])
    shape = head.union(slot)

    # an opening rounds the slot's lower corners; a closing, the two concave ones where it leaves the head
    corner, neck = s["slot_corner"], s["neck"]
    shape = shape.buffer(-corner, quad_segs=KEYHOLE_SEGMENTS).buffer(corner, quad_segs=KEYHOLE_SEGMENTS)

    return shape.buffer(neck, quad_segs=KEYHOLE_SEGMENTS).buffer(-neck, quad_segs=KEYHOLE_SEGMENTS)


def number(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


def path_data(geom):
    geom = geom.simplify(PATH_TOLERANCE)
    out = []
    for poly in getattr(geom, "geoms", [geom]):
        for ring in [poly.exterior] + list(poly.interiors):
            points = list(ring.coords)[:-1]
            out.append("M" + " L".join(f"{number(x)} {number(y)}" for x, y in points) + " Z")

    return " ".join(out)


def vertical(id_, y1, y2, colours):
    last = len(colours) - 1
    stops = "".join(f'<stop offset="{number(i / last)}" stop-color="{c}"/>' for i, c in enumerate(colours))

    return (f'<linearGradient id="{id_}" gradientUnits="userSpaceOnUse" x1="0" y1="{number(y1)}" '
            f'x2="0" y2="{number(y2)}">{stops}</linearGradient>')


def glow_gradient(s):
    c = COLOURS["glow"]
    stops = "".join(f'<stop offset="{number(at)}" stop-color="{c}" stop-opacity="{number(opacity)}"/>'
                    for at, opacity in GLOW_STOPS)

    return (f'<radialGradient id="glow" gradientUnits="userSpaceOnUse" cx="{number(s["key_x"])}" '
            f'cy="{number(s["key_y"])}" r="{number(s["glow_radius"])}">{stops}</radialGradient>')


def svg(body, defs):
    size = int(MASTER)

    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" '
            f'height="{size}">\n<defs>\n{defs}\n</defs>\n{body}\n</svg>\n')


def layers():
    s = SPEC
    shield = shield_outline(s, tile_outline(read_corner()))
    panel = panel_outline(s, shield)
    rim = shield.difference(panel)
    keyhole = keyhole_outline(s)
    top, bottom = shield.bounds[1], shield.bounds[3]
    key_top, key_bottom = keyhole.bounds[1], keyhole.bounds[3]

    return {
        "rim.svg": svg(f'<path fill="url(#rim)" fill-rule="evenodd" d="{path_data(rim)}"/>',
                       vertical("rim", top, bottom, COLOURS["rim"])),
        "panel.svg": svg(f'<path fill="url(#panel)" d="{path_data(panel)}"/>',
                         vertical("panel", top, bottom, COLOURS["panel"])),
        "keyhole.svg": svg(f'<path fill="url(#key)" d="{path_data(keyhole)}"/>',
                           vertical("key", key_top, key_bottom, COLOURS["key"])),
        "glow.svg": svg(f'<path fill="url(#glow)" d="{path_data(panel)}"/>', glow_gradient(s)),
    }


def srgb(hex_):
    r, g, b = (int(hex_[i:i + 2], 16) / 255.0 for i in (1, 3, 5))

    return f"srgb:{r:.5f},{g:.5f},{b:.5f},1.00000"


def tile(pair):
    return {"linear-gradient": [srgb(pair[0]), srgb(pair[1])],
            "orientation": {"start": {"x": 0.5, "y": 0}, "stop": {"x": 0.5, "y": 1}}}


def group(name, layer_names, glass, shadow):
    off = {"enabled": False, "value": 0}
    entry = {"name": name,
             "layers": [{"name": layer, "glass": glass, "image-name": f"{layer}.svg"} for layer in layer_names],
             "shadow": {"kind": shadow, "opacity": SHADOW_OPACITY}}

    if glass:
        entry["lighting"] = "individual"

    entry.update({"specular": glass, "translucency": off})

    return entry


def icon_json():
    """The document's settings: each look's tile, and each group, front to back.
    The keyhole and the rim are glass; the keyhole's shadow takes its own colour
    and reads as a glow, the rim's is neutral. The glow and the panel are flat."""
    return {
        "fill-specializations": [
            {"value": tile(COLOURS["tile_light"])},
            {"appearance": "dark", "value": tile(COLOURS["tile_dark"])},
        ],
        "groups": [
            group("keyhole", ["keyhole"], True, "layer-color"),
            group("shield", ["rim"], True, "neutral"),
            group("panel", ["glow", "panel"], False, "none"),
        ],
        "supported-platforms": {"squares": "shared"},
    }


def main():
    # everything is drawn first, so a failure leaves the old document as it is
    drawn = layers()
    settings = json.dumps(icon_json(), indent=2) + "\n"

    if DOCUMENT.exists():
        shutil.rmtree(DOCUMENT)

    assets = DOCUMENT / "Assets"
    assets.mkdir(parents=True)
    for name, text in drawn.items():
        (assets / name).write_text(text)

    (DOCUMENT / "icon.json").write_text(settings)
    print(f"Made {DOCUMENT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
