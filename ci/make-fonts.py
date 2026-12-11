#!/usr/bin/env python3
"""Builds the fonts the desktop app embeds (src/desktop/fonts/*.ttf).

The design uses IBM Plex Sans and Mono for the light look and Geist and
Geist Mono for the dark one. This takes the upstream files from
github.com/google/fonts (ofl/ibmplexsans, ofl/ibmplexmono, ofl/geist,
ofl/geistmono), fixes each at one weight, keeps Latin, punctuation and
arrows only (Chinese comes from the system's fonts) and renames the result:
the SIL Open Font License reserves the name "Plex" for unmodified copies.

Usage: make-fonts.py <dir with the upstream .ttf files> <output dir>
Needs fontTools (pip install fonttools).
"""
import os, sys
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools import subset

src, out = sys.argv[1], sys.argv[2]
UNICODES = (list(range(0x20, 0x7F)) + list(range(0xA0, 0x180)) + list(range(0x2010, 0x2040))
            + list(range(0x2190, 0x2194)) + [0x2212, 0x2264, 0x2265, 0x2715])

# (upstream file, weight, our family)
FONTS = [
    ("IBMPlexSans[wdth,wght].ttf", 400, "Zigproxy Sans"),
    ("IBMPlexSans[wdth,wght].ttf", 600, "Zigproxy Sans"),
    ("IBMPlexMono-Regular.ttf", 400, "Zigproxy Mono"),
    ("IBMPlexMono-Medium.ttf", 500, "Zigproxy Mono"),
    ("IBMPlexMono-SemiBold.ttf", 600, "Zigproxy Mono"),
    ("Geist[wght].ttf", 400, "Zigproxy Grotesk"),
    ("Geist[wght].ttf", 500, "Zigproxy Grotesk"),
    ("Geist[wght].ttf", 600, "Zigproxy Grotesk"),
    ("GeistMono[wght].ttf", 400, "Zigproxy Grotesk Mono"),
    ("GeistMono[wght].ttf", 500, "Zigproxy Grotesk Mono"),
]

for file, weight, family in FONTS:
    font = TTFont(os.path.join(src, file))
    if "fvar" in font:
        axes = {"wght": weight}
        if any(a.axisTag == "wdth" for a in font["fvar"].axes):
            axes["wdth"] = 100
        font = instancer.instantiateVariableFont(font, axes)
    opts = subset.Options()
    opts.layout_features = ["kern", "mark", "mkmk"]
    opts.name_IDs = ["*"]
    opts.notdef_outline = True
    sub = subset.Subsetter(opts)
    sub.populate(unicodes=UNICODES)
    sub.subset(font)
    # One family per weight, so Windows (GDI) and fontconfig both find each
    # by its name alone.
    name = f"{family} {weight}"
    ps = name.replace(" ", "")
    table = font["name"]
    for rec in list(table.names):
        if rec.nameID in (1, 2, 3, 4, 6, 16, 17, 21, 22, 25):
            table.removeNames(nameID=rec.nameID)
    for nid, text in ((1, name), (2, "Regular"), (3, f"zigproxy:{ps}"), (4, name), (6, ps)):
        table.setName(text, nid, 3, 1, 0x409)
        table.setName(text, nid, 1, 0, 0)
    font["OS/2"].usWeightClass = weight
    font["OS/2"].fsSelection = (font["OS/2"].fsSelection & ~0b1100001) | 0b1000000  # REGULAR
    font["head"].macStyle = 0
    if "STAT" in font:
        del font["STAT"]
    path = os.path.join(out, f"{ps}.ttf")
    font.save(path)
    print(path, os.path.getsize(path))
