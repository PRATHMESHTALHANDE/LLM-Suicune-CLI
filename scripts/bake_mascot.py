"""Offline dev helper: bake assets/suicune_mascot.png into quantized half-block literals.

Usage (requires Pillow, e.g. from `[multimodal]` extra):
    python scripts/bake_mascot.py --cols 32 --rows 10

Core runtime NEVER imports this script or Pillow.
"""

from __future__ import annotations

import argparse
from collections import deque
from pathlib import Path
from PIL import Image

_KEYS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _rgb_to_ansi256(r: int, g: int, b: int) -> int:
    if r == g == b:
        if r < 8:
            return 16
        if r > 248:
            return 231
        return round(((r - 8) / 247) * 24) + 232
    return 16 + (36 * round(r / 255 * 5)) + (6 * round(g / 255 * 5)) + round(b / 255 * 5)


def _corner_flood_mask(img: Image.Image, thresh: int = 26) -> list[list[bool]]:
    """Return True for background pixels reachable from the 4 corners."""
    w, h = img.size
    px = img.load()
    bg = [[False] * w for _ in range(h)]
    q: deque[tuple[int, int]] = deque()
    for sx, sy in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
        if not bg[sy][sx] and max(px[sx, sy]) < thresh:
            bg[sy][sx] = True
            q.append((sx, sy))
    while q:
        x, y = q.popleft()
        for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
            if 0 <= nx < w and 0 <= ny < h and not bg[ny][nx]:
                if max(px[nx, ny]) < thresh:
                    bg[ny][nx] = True
                    q.append((nx, ny))
    return bg


def bake(src: Path, cols: int = 32, rows: int = 10, colors: int = 16) -> tuple[list[str], dict[str, tuple[tuple[int, int, int], int]]]:
    im = Image.open(src).convert("RGB")
    w, h = im.size
    bg = _corner_flood_mask(im, thresh=26)
    xs = [x for y in range(h) for x in range(w) if not bg[y][x]]
    ys = [y for y in range(h) for x in range(w) if not bg[y][x]]
    min_x, max_x = max(0, min(xs) - 4), min(w, max(xs) + 5)
    min_y, max_y = max(0, min(ys) - 4), min(h, max(ys) + 5)

    # Convert to RGBA so transparent background stays excluded during LANCZOS resize
    rgba = im.convert("RGBA")
    r_px = rgba.load()
    for y in range(h):
        for x in range(w):
            if bg[y][x]:
                r_px[x, y] = (0, 0, 0, 0)
    cropped = rgba.crop((min_x, min_y, max_x, max_y))

    px_h = rows * 2
    cw, ch = cropped.size
    scale = min(cols / cw, px_h / ch)
    nw = max(1, round(cw * scale))
    nh = max(1, round(ch * scale))
    resized = cropped.resize((nw, nh), Image.Resampling.LANCZOS)

    canvas = Image.new("RGBA", (cols, px_h), (0, 0, 0, 0))
    canvas.paste(resized, ((cols - nw) // 2, (px_h - nh) // 2))

    # Quantize only opaque foreground pixels
    alpha = canvas.getchannel("A")
    rgb_only = canvas.convert("RGB")
    q_img = rgb_only.quantize(colors=colors, method=Image.Quantize.MEDIANCUT)
    q_pal = q_img.getpalette() or []

    palette_map: dict[str, tuple[tuple[int, int, int], int]] = {}
    idx_to_key: dict[int, str] = {}
    a_px = alpha.load()
    q_px = q_img.load()
    pixel_rows: list[str] = []
    for y in range(px_h):
        line_chars: list[str] = []
        for x in range(cols):
            if a_px[x, y] < 110:
                line_chars.append(".")
                continue
            p_idx = int(q_px[x, y])
            if p_idx not in idx_to_key:
                key = _KEYS[len(idx_to_key)]
                rgb = (int(q_pal[p_idx * 3]), int(q_pal[p_idx * 3 + 1]), int(q_pal[p_idx * 3 + 2]))
                palette_map[key] = (rgb, _rgb_to_ansi256(*rgb))
                idx_to_key[p_idx] = key
            line_chars.append(idx_to_key[p_idx])
        pixel_rows.append("".join(line_chars))
    return pixel_rows, palette_map


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", type=Path, default=Path("assets/suicune_mascot.png"))
    ap.add_argument("--cols", type=int, default=32)
    ap.add_argument("--rows", type=int, default=10)
    ap.add_argument("--colors", type=int, default=14)
    args = ap.parse_args()
    rows, pal = bake(args.src, cols=args.cols, rows=args.rows, colors=args.colors)
    print("_MASCOT_PIXELS = (")
    for r in rows:
        print(f'    "{r}",')
    print(")")
    print("_MASCOT_PALETTE = {")
    for k, (rgb, c256) in pal.items():
        print(f'    "{k}": ({rgb}, {c256}),')
    print("}")


if __name__ == "__main__":
    main()
