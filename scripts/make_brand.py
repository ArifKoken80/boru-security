"""Generate the BÖRÜ brand SVGs: emblem, wordmarks and the animated README banner.

The emblem is a faceted, front-facing grey wolf head (the Turkish wolf of the Old Turkic
legends) on a red shield. Run ``uv run python scripts/make_brand.py`` after changing it.
"""

# ruff: noqa: E501  (SVG templates are kept on one line per element for readability)

from pathlib import Path

CX = 100

# (fill, right-half polygon). Each facet is mirrored around x = 100.
FACETS = [
    ("#f4f5f7", [(118, 58), (140, 20), (152, 72)]),  # ear outer
    ("#9fa3ab", [(124, 58), (139, 32), (144, 66)]),  # ear inner
    ("#ffffff", [(100, 60), (118, 58), (128, 88), (100, 98)]),  # forehead
    ("#e4e6ea", [(118, 58), (152, 72), (128, 88)]),  # temple
    ("#d2d5da", [(128, 88), (152, 72), (160, 94), (140, 116)]),  # cheek
    (
        "#b8bcc3",
        [(160, 94), (176, 112), (158, 116), (168, 136), (148, 140), (136, 142), (140, 116)],
    ),  # ruff
    ("#eceef1", [(100, 98), (128, 88), (140, 116), (116, 122), (100, 118)]),  # under eye
    ("#dcdfe3", [(100, 118), (116, 122), (140, 116), (136, 142), (114, 162), (100, 164)]),  # muzzle
    ("#aeb2b9", [(100, 164), (114, 162), (100, 188)]),  # chin
]
CENTER = [
    ("#ffffff", [(100, 96), (107, 118), (104, 152), (96, 152), (93, 118)]),  # bridge
    ("#16171a", [(90, 150), (110, 150), (104, 161), (96, 161)]),  # nose
]
EYE = ("#e30a17", [(110, 102), (131, 95), (119, 108)])
BROW = ("#2a2c31", [(106, 97), (134, 89), (132, 94), (108, 101)])

SHIELD = "M100 6 L178 30 V92 C178 141 143 173 100 194 C57 173 22 141 22 92 V30 Z"


def mirror(points):
    return [(2 * CX - x, y) for x, y in points]


def poly(fill, points):
    pts = " ".join(f"{x:g},{y:g}" for x, y in points)
    return f'<polygon fill="{fill}" points="{pts}"/>'


def wolf():
    out = []
    for fill, pts in [*FACETS, EYE, BROW]:
        out.append(poly(fill, pts))
        out.append(poly(fill, mirror(pts)))
    out += [poly(fill, pts) for fill, pts in CENTER]
    return "\n    ".join(out)


def emblem(transform=""):
    return f"""<path d="{SHIELD}" fill="#e30a17" stroke="#ffffff" stroke-width="6" stroke-linejoin="round"/>
  <path d="{SHIELD}" fill="none" stroke="#9e0711" stroke-width="2" transform="translate(100 100) scale(0.88) translate(-100 -100)"/>
  <g transform="translate(100 100) scale(0.82) translate(-100 -100)" stroke="#c3c6cc" stroke-width="0.5" stroke-linejoin="round">
    {wolf()}
  </g>"""


TITLE = (
    "BÖRÜ emblem: a faceted grey wolf head, the Turkish wolf of the Old Turkic legend, "
    "on a red shield"
)


def logo():
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" role="img" aria-label="BÖRÜ emblem">
  <title>{TITLE}</title>
  {emblem()}
</svg>
"""


def wordmark(tagline):
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 262 64" role="img" aria-label="BÖRÜ">
  <title>BÖRÜ</title>
  <g transform="translate(2 1) scale(0.31)">
  {emblem()}
  </g>
  <text x="70" y="38" font-family="Inter, 'Segoe UI', Arial, sans-serif" font-size="26" font-weight="800"
        letter-spacing="6" fill="#ffffff">BÖRÜ</text>
  <rect x="71" y="44" width="34" height="2" fill="#e30a17"/>
  <text x="71" y="57" font-family="Inter, 'Segoe UI', Arial, sans-serif" font-size="8.5"
        letter-spacing="1.9" fill="#a3a6ad">{tagline}</text>
</svg>
"""


def banner():
    bars = []
    for i in range(28):
        h = 14 + (i * 37) % 46
        delay = (i * 0.17) % 2.4
        bars.append(
            f'<rect class="bar" x="{760 + i * 15}" y="{250 - h}" width="8" height="{h}" rx="2" '
            f'style="animation-delay:{delay:.2f}s"/>'
        )
    bars_svg = "\n    ".join(bars)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 320" role="img" aria-label="BÖRÜ: Security Event Analytics and Detection Platform">
  <title>BÖRÜ: Security Event Analytics and Detection Platform</title>
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#14151a"/><stop offset="1" stop-color="#0b0c0e"/>
    </linearGradient>
    <radialGradient id="glow"><stop offset="0" stop-color="#e30a17" stop-opacity="0.55"/><stop offset="1" stop-color="#e30a17" stop-opacity="0"/></radialGradient>
    <linearGradient id="scan" x1="0" x2="1"><stop offset="0" stop-color="#e30a17" stop-opacity="0"/><stop offset="1" stop-color="#e30a17" stop-opacity="0.35"/></linearGradient>
    <clipPath id="panel"><rect x="740" y="60" width="430" height="200" rx="12"/></clipPath>
  </defs>
  <style>
    .glow {{ transform-origin: 160px 160px; animation: pulse 4s ease-in-out infinite; }}
    .eyes {{ animation: glint 5s ease-in-out infinite; }}
    .rule {{ transform-box: fill-box; transform-origin: left; animation: grow 3s ease-in-out infinite alternate; }}
    .bar {{ fill: #3a3d45; animation: beat 2.4s ease-in-out infinite; transform-box: fill-box; transform-origin: bottom; }}
    .bar:nth-child(7n) {{ fill: #e30a17; }}
    .sweep {{ animation: sweep 3.2s linear infinite; }}
    .dot {{ animation: blink 1.6s steps(1) infinite; }}
    @keyframes pulse {{ 0%,100% {{ opacity: .55; transform: scale(.92); }} 50% {{ opacity: 1; transform: scale(1.06); }} }}
    @keyframes glint {{ 0%,80%,100% {{ opacity: 0; }} 88% {{ opacity: .9; }} }}
    @keyframes grow {{ from {{ transform: scaleX(.35); }} to {{ transform: scaleX(1); }} }}
    @keyframes beat {{ 0%,100% {{ transform: scaleY(.45); }} 50% {{ transform: scaleY(1); }} }}
    @keyframes sweep {{ from {{ transform: translateX(-140px); }} to {{ transform: translateX(440px); }} }}
    @keyframes blink {{ 0%,100% {{ opacity: 1; }} 50% {{ opacity: .15; }} }}
    @media (prefers-reduced-motion: reduce) {{ * {{ animation: none !important; }} }}
  </style>
  <rect width="1200" height="320" fill="url(#bg)"/>
  <rect y="0" width="1200" height="4" fill="#e30a17"/>
  <circle class="glow" cx="160" cy="160" r="150" fill="url(#glow)"/>
  <g transform="translate(60 60)">
    {emblem()}
    <g class="eyes" fill="#ffffff" transform="translate(100 100) scale(0.82) translate(-100 -100)">
      <circle cx="123" cy="100" r="2.2"/><circle cx="77" cy="100" r="2.2"/>
    </g>
  </g>
  <g font-family="Inter, 'Segoe UI', Arial, sans-serif">
    <text x="300" y="150" font-size="84" font-weight="800" letter-spacing="14" fill="#ffffff">BÖRÜ</text>
    <rect class="rule" x="304" y="168" width="96" height="5" fill="#e30a17"/>
    <text x="302" y="208" font-size="22" fill="#d6d8dc">Security Event Analytics &amp; Detection</text>
    <text x="303" y="242" font-size="14" letter-spacing="4" fill="#8f939b">OBSERVE · DETECT · PROTECT</text>
  </g>
  <g>
    <rect x="740" y="60" width="430" height="200" rx="12" fill="#121317" stroke="#26282e"/>
    <circle class="dot" cx="764" cy="84" r="5" fill="#e30a17"/>
    <text x="778" y="89" font-family="Consolas, 'Courier New', monospace" font-size="13" fill="#a3a6ad">events → alerts → incidents → risk</text>
    <g clip-path="url(#panel)">
    {bars_svg}
    <rect class="sweep" x="740" y="100" width="140" height="160" fill="url(#scan)"/>
    </g>
  </g>
</svg>
"""


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    assets = root / "src" / "boru" / "dashboard" / "assets"
    images = root / "docs" / "images"
    files = {
        assets / "logo.svg": logo(),
        images / "logo.svg": logo(),
        assets / "wordmark_tr.svg": wordmark("GÖZLE · TESPİT ET · KORU"),
        assets / "wordmark_en.svg": wordmark("OBSERVE · DETECT · PROTECT"),
        images / "banner.svg": banner(),
    }
    for path, text in files.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(root)}")


if __name__ == "__main__":
    main()
