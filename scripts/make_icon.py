"""Generate the app icon (pure Python, no PIL): a green shield on a dark rounded square.

Writes ``ui/public/icon.png`` (512 px, used by the web UI) and the PNG sizes Tauri lists in
``tauri.conf.json``. ``.icns`` / ``.ico`` come from ``cargo tauri icon ui/public/icon.png``.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _png(width: int, height: int, rgba: bytes) -> bytes:
    raw = b"".join(b"\x00" + rgba[y * width * 4 : (y + 1) * width * 4] for y in range(height))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def _inside_rounded_square(x: float, y: float, size: float, r: float) -> bool:
    if x < 0 or y < 0 or x > size or y > size:
        return False
    cx = min(max(x, r), size - r)
    cy = min(max(y, r), size - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r or (r <= x <= size - r) or (r <= y <= size - r)


def _shield_polygon(size: float) -> list[tuple[float, float]]:
    cx = size / 2
    top = size * 0.17
    return [
        (cx, top),
        (cx + size * 0.30, top + size * 0.10),
        (cx + size * 0.30, top + size * 0.36),
        (cx + size * 0.22, top + size * 0.53),
        (cx, top + size * 0.66),
        (cx - size * 0.22, top + size * 0.53),
        (cx - size * 0.30, top + size * 0.36),
        (cx - size * 0.30, top + size * 0.10),
    ]


def _point_in_poly(x: float, y: float, poly: list[tuple[float, float]]) -> bool:
    inside = False
    j = len(poly) - 1
    for i in range(len(poly)):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / ((yj - yi) or 1e-9) + xi:
            inside = not inside
        j = i
    return inside


def render(size: int) -> bytes:
    s = float(size)
    poly = _shield_polygon(s)
    inner = [((x - s / 2) * 0.72 + s / 2, (y - s * 0.5) * 0.72 + s * 0.5) for x, y in poly]
    center = (s / 2, s * 0.47)
    out = bytearray(size * size * 4)
    for py in range(size):
        for px in range(size):
            i = (py * size + px) * 4
            if not _inside_rounded_square(px + 0.5, py + 0.5, s, s * 0.22):
                continue  # transparent
            # vertical gradient background
            t = py / size
            r, g, b = int(17 - 7 * t), int(26 - 11 * t), int(42 - 20 * t)
            if _point_in_poly(px + 0.5, py + 0.5, poly) and not _point_in_poly(px + 0.5, py + 0.5, inner):
                r, g, b = 52, 211, 153  # shield stroke
            d2 = (px + 0.5 - center[0]) ** 2 + (py + 0.5 - center[1]) ** 2
            if d2 <= (s * 0.065) ** 2:
                r, g, b = 52, 211, 153  # center dot
            elif _point_in_poly(px + 0.5, py + 0.5, inner) and (
                abs(px + 0.5 - center[0]) < s * 0.012 and center[1] < py + 0.5 < center[1] + s * 0.1
            ):
                r, g, b = 52, 211, 153  # small stem under the dot
            out[i : i + 4] = bytes((r, g, b, 255))
    return bytes(out)


def main() -> None:
    big = render(512)
    (ROOT / "ui" / "public").mkdir(parents=True, exist_ok=True)
    (ROOT / "ui" / "public" / "icon.png").write_bytes(_png(512, 512, big))
    icons = ROOT / "src-tauri" / "icons"
    icons.mkdir(parents=True, exist_ok=True)
    (icons / "icon.png").write_bytes(_png(512, 512, big))
    (icons / "128x128.png").write_bytes(_png(128, 128, render(128)))
    (icons / "128x128@2x.png").write_bytes(_png(256, 256, render(256)))
    (icons / "32x32.png").write_bytes(_png(32, 32, render(32)))
    print("icons written")


if __name__ == "__main__":
    main()
