"""Zero-dependency TTY branding: animated 42x28 mascot, opt-in HD PNG (Kitty/iTerm2), and SUICUNE wordmark.

Pure stdlib (`dependencies = []`), strictly TTY-gated, respects `NO_COLOR`, `CI`,
`TERM=dumb`, `SUICUNE_NO_ANIM`, legacy Windows VT mode (64-bit safe `wintypes`),
`cp1252` (ASCII fallback), and narrow terminals. Dynamic slots are always
sanitized before embedding inside trusted static ANSI strings.

Environment variables:
  SUICUNE_NO_ANIM=1     Skip the ~0.45s slide-in animation (instant static banner)
  SUICUNE_IMAGE=kitty   Opt-in Kitty Graphics Protocol inline PNG (assets/suicune_mascot.png)
  SUICUNE_IMAGE=iterm2  Opt-in iTerm2 / WezTerm inline PNG (OSC 1337)
"""

from __future__ import annotations

import base64
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"

_MAX_PNG_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
_KITTY_CHUNK_SIZE = 4096

# 42x28 pixel mascot (rendered as 14 rows of Unicode half-blocks with real 24-bit RGB).
# Baked from assets/suicune_mascot.png using corner flood-fill masking & median-cut quantization.
_MASCOT_PIXELS = (
    ".........A................................",
    ".......BCD................................",
    "......EDFG.HHH............II..............",
    ".....CJDJKHHHHHH........HHIIIII...........",
    ".....JJJKIKKKKIIIIK....HHIIIIKKII.........",
    "....ADEJLMKKIIIIIIIHHHHIIIKK....KK........",
    "...NFFDEJJKKKKKIIIHHHHIIIKKK..............",
    "...FMMMEMMMAKKKKKIIIIIIIKKKK..............",
    "...MMEBNEEEEEEKKKKIIIIKKKK................",
    "..NBBOOOPMAEECCIKKKKKKKKK..OBNDECFNOOOP...",
    ".LOOOOOPNMECCECEMKKKKKK..OOL..SNLA........",
    "..PP..NPNEEECCEAAMJGG...OOS.SLP...A.......",
    ".......NBBEEEEEEEEMAEECOOAJANCECC.........",
    ".......NOOPEECCEEEEECNONMMEEEMACCCCE....OP",
    ".......POOBMNCEEEENNPNAMEEEECEJJMEECNOOOP.",
    ".......POOPENCEEEEEEAMEEAEEECCJ.JMMMAPBP..",
    "........POPNCCEEEEEEEEAJMEEEECJ..JJJMNN...",
    "........DPPNCEEAJAEECNNNMECEECM.....JJ....",
    "......MMJJLNEEEMLNPBPP.JJJCEEEEM..........",
    "....AMMJJJGNCEEMPPNN....GGGECEECEAD.......",
    "...EJGG...CCCEAJ.........JJJMAAEEEC.......",
    ".MMJ....CCCAMJJ...........JJGJGG..EE......",
    "JAJ....CCMJ...................JJ...EE.....",
    "......NCJ......................JJ...CE....",
    ".....NBD........................M...ACM...",
    "....ACA.........................JM........",
    ".....D...........................JJ.......",
    "..........................................",
)

_MASCOT_PALETTE: dict[str, tuple[tuple[int, int, int], int]] = {
    "A": ((93, 172, 212), 110),
    "B": ((173, 241, 245), 159),
    "C": ((115, 204, 232), 117),
    "D": ((75, 160, 177), 73),
    "E": ((96, 187, 221), 116),
    "F": ((80, 210, 232), 117),
    "G": ((65, 105, 157), 67),
    "H": ((174, 142, 217), 146),
    "I": ((136, 105, 193), 140),
    "J": ((59, 130, 175), 73),
    "K": ((95, 79, 161), 103),
    "L": ((126, 154, 189), 110),
    "M": ((78, 161, 212), 110),
    "N": ((141, 203, 224), 152),
    "O": ((236, 248, 249), 231),
    "P": ((178, 211, 223), 152),
    "S": ((62, 50, 110), 60),
}

# Shorter crisp Unicode block wordmark (34 cols) sitting beside the mascot
_SUICUNE_WORDMARK = (
    "█▀▀▀ █  █ ▀█▀ █▀▀▀ █  █ █▄  █ █▀▀▀",
    "▀▀▀█ █  █  █  █    █  █ █ █ █ █▀▀ ",
    "▀▀▀▀ ▀▀▀▀ ▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀  ▀▀ ▀▀▀▀",
)

_ASCII_WORDMARK = (
    " ___ _  _ ___ ___ _  _ _  _ ___ ",
    "/ __| || |_ _/ __| || | \\| | __|",
    "\\__ \\ \\/ /| | (__| \\/ | .` | _| ",
    "|___/\\__/|___\\___|\\__/|_|\\_|___|",
)

# Smooth horizontal ice-aurora gradient stops (teal -> sky -> indigo -> violet)
_GRADIENT_STOPS = (
    (45, 212, 191),   # teal-400
    (56, 189, 248),   # sky-400
    (96, 165, 250),   # blue-400
    (129, 140, 248),  # indigo-400
    (167, 139, 250),  # violet-400
)

_AURORA_256 = (44, 39, 75, 105, 141, 105)


def default_mascot_png_path() -> Path:
    return Path(__file__).resolve().parent.parent / "assets" / "suicune_mascot.png"


def _enable_windows_vt() -> bool:
    """Enable ENABLE_VIRTUAL_TERMINAL_PROCESSING on Windows stdout (64-bit safe wintypes)."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetStdHandle.argtypes = (wintypes.DWORD,)
        kernel32.GetStdHandle.restype = wintypes.HANDLE
        kernel32.GetConsoleMode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel32.GetConsoleMode.restype = wintypes.BOOL
        kernel32.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        kernel32.SetConsoleMode.restype = wintypes.BOOL

        handle = kernel32.GetStdHandle(wintypes.DWORD(-11))
        if not handle or handle == wintypes.HANDLE(-1).value:
            return False
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & 0x0004:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _probe_unicode(stream: Any) -> bool:
    enc = getattr(stream, "encoding", None) or "utf-8"
    try:
        "█▀▄─•›●".encode(enc, errors="strict")
        return True
    except (LookupError, UnicodeEncodeError):
        return False


def detect_terminal_style(
    *,
    stream: Any = None,
    env: Mapping[str, str] | None = None,
    term_width: int | None = None,
    can_unicode: bool | None = None,
    vt_enabled: bool | None = None,
    is_tty: bool | None = None,
) -> dict[str, Any]:
    """Return injectable terminal capability summary (`color_tier`, `unicode_ok`, `width`, `image_proto`)."""
    eff_stream = sys.stdout if stream is None else stream
    eff_env = os.environ if env is None else env
    tty = bool(getattr(eff_stream, "isatty", lambda: False)()) if is_tty is None else bool(is_tty)

    if term_width is None:
        try:
            width = shutil.get_terminal_size((100, 28)).columns
        except OSError:
            width = 100
    else:
        width = max(20, int(term_width))

    term_val = str(eff_env.get("TERM", "")).strip().lower()
    no_color = "NO_COLOR" in eff_env and str(eff_env.get("NO_COLOR", "")) != ""
    in_ci = str(eff_env.get("CI", "")).strip().lower() in {"1", "true", "yes"}
    modern_win = bool(eff_env.get("WT_SESSION") or eff_env.get("TERM_PROGRAM"))

    if not tty or no_color or in_ci or term_val == "dumb":
        return {"color_tier": "none", "unicode_ok": False, "width": width, "image_proto": None}

    vt_ok = (_enable_windows_vt() or modern_win) if vt_enabled is None else bool(vt_enabled)
    if not vt_ok:
        return {"color_tier": "none", "unicode_ok": False, "width": width, "image_proto": None}

    colorterm = str(eff_env.get("COLORTERM", "")).strip().lower()
    tier = "truecolor" if ("truecolor" in colorterm or "24bit" in colorterm) else "ansi256"
    uni = _probe_unicode(eff_stream) if can_unicode is None else bool(can_unicode)

    # Strictly opt-in inline image protocol (never active escape probing, skipped in tmux/screen)
    raw_img = str(eff_env.get("SUICUNE_IMAGE", "")).strip().lower()
    in_mux = bool(eff_env.get("TMUX") or eff_env.get("STY"))
    img_proto = raw_img if (raw_img in {"kitty", "iterm2"} and not in_mux) else None
    return {"color_tier": tier, "unicode_ok": uni, "width": width, "image_proto": img_proto}


def _load_safe_png_bytes(png_path: Path) -> bytes | None:
    """Read bounded non-symlink PNG bytes (magic-header checked)."""
    try:
        if png_path.is_symlink() or not png_path.is_file():
            return None
        if png_path.stat().st_size > _MAX_PNG_BYTES:
            return None
        data = png_path.read_bytes()
        if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        return data
    except OSError:
        return None


def _encode_inline_image(proto: str, png_bytes: bytes, *, cols: int = 24, rows: int = 10) -> str:
    b64 = base64.b64encode(png_bytes).decode("ascii")
    if proto == "iterm2":
        return f"\x1b]1337;File=inline=1;width={cols};height={rows};preserveAspectRatio=1;size={len(png_bytes)}:{b64}\x07"
    if proto == "kitty":
        chunks = [b64[i : i + _KITTY_CHUNK_SIZE] for i in range(0, len(b64), _KITTY_CHUNK_SIZE)] or [""]
        parts: list[str] = []
        last = len(chunks) - 1
        for idx, ch in enumerate(chunks):
            more = 0 if idx == last else 1
            if idx == 0:
                parts.append(f"\x1b_Gf=100,a=T,c={cols},r={rows},m={more};{ch}\x1b\\")
            else:
                parts.append(f"\x1b_Gm={more};{ch}\x1b\\")
        return "".join(parts)
    return ""


def _fg(rgb: tuple[int, int, int], c256: int, tier: str) -> str:
    if tier == "truecolor":
        return f"\x1b[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"
    if tier == "ansi256":
        return f"\x1b[38;5;{c256}m"
    return ""


def _bg(rgb: tuple[int, int, int], c256: int, tier: str) -> str:
    if tier == "truecolor":
        return f"\x1b[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"
    if tier == "ansi256":
        return f"\x1b[48;5;{c256}m"
    return ""


def _render_mascot_rows(tier: str) -> list[str]:
    """Render 42x28 pixel mascot into 14 lines of crisp Unicode half-blocks."""
    rows: list[str] = []
    for y in range(0, len(_MASCOT_PIXELS), 2):
        top_line = _MASCOT_PIXELS[y]
        bot_line = _MASCOT_PIXELS[y + 1]
        parts: list[str] = []
        for x in range(len(top_line)):
            t_ch, b_ch = top_line[x], bot_line[x]
            if t_ch == "." and b_ch == ".":
                parts.append(" ")
            elif b_ch == ".":
                rgb, c256 = _MASCOT_PALETTE[t_ch]
                parts.append(f"{_fg(rgb, c256, tier)}▀{_RESET}")
            elif t_ch == ".":
                rgb, c256 = _MASCOT_PALETTE[b_ch]
                parts.append(f"{_fg(rgb, c256, tier)}▄{_RESET}")
            else:
                trgb, tc256 = _MASCOT_PALETTE[t_ch]
                brgb, bc256 = _MASCOT_PALETTE[b_ch]
                parts.append(f"{_fg(trgb, tc256, tier)}{_bg(brgb, bc256, tier)}▀{_RESET}")
        rows.append("".join(parts))
    return rows


def _lerp_rgb(t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    segs = len(_GRADIENT_STOPS) - 1
    scaled = t * segs
    idx = min(segs - 1, int(scaled))
    frac = scaled - idx
    a, b = _GRADIENT_STOPS[idx], _GRADIENT_STOPS[idx + 1]
    return (
        int(a[0] + (b[0] - a[0]) * frac),
        int(a[1] + (b[1] - a[1]) * frac),
        int(a[2] + (b[2] - a[2]) * frac),
    )


def _colorize_line_gradient(line: str, tier: str, row_idx: int) -> str:
    if tier == "truecolor":
        n = max(1, len(line) - 1)
        out: list[str] = []
        for i, ch in enumerate(line):
            if ch == " ":
                out.append(" ")
            else:
                r, g, b = _lerp_rgb(i / n)
                out.append(f"\x1b[38;2;{r};{g};{b}m{ch}")
        return "".join(out) + _RESET
    return f"{_fg(_GRADIENT_STOPS[row_idx % len(_GRADIENT_STOPS)], _AURORA_256[row_idx % len(_AURORA_256)], tier)}{line}{_RESET}"


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def _footer_lines(safe_target: str, safe_mode: str, style: dict[str, Any]) -> list[str]:
    tier = str(style.get("color_tier", "none"))
    uni = bool(style.get("unicode_ok", False))
    width = max(20, int(style.get("width", 100)))
    accent = _fg((45, 212, 191), 44, tier)
    fg_col = _fg((226, 232, 240), 253, tier)
    dim = _DIM + _fg((148, 163, 184), 245, tier)
    dot = "•" if uni else "|"
    arrow = "›" if uni else ">"
    rule_ch = "─" if uni else "-"
    max_txt = max(24, min(68, width - 4))
    return [
        f"  {dim}{rule_ch * min(68, max_txt)}{_RESET}",
        f"  {dim}Target :{_RESET} {fg_col}{_truncate(safe_target, max_txt - 9)}{_RESET}",
        f"  {dim}Engine :{_RESET} {fg_col}{_truncate(safe_mode, max_txt - 9)}{_RESET}",
        "",
        f"  {accent}{arrow}{_RESET} {dim}Try: scan <path>  {dot}  what is safe?  {dot}  help  {dot}  quit{_RESET}",
    ]


def _right_wordmark_lines(tier: str, uni: bool) -> list[str]:
    fg_col = _fg((226, 232, 240), 253, tier)
    dim = _DIM + _fg((148, 163, 184), 245, tier)
    dot = "•" if uni else "|"
    return [
        _colorize_line_gradient(_SUICUNE_WORDMARK[0], tier, 0),
        _colorize_line_gradient(_SUICUNE_WORDMARK[1], tier, 1),
        _colorize_line_gradient(_SUICUNE_WORDMARK[2], tier, 2),
        "",
        f"{fg_col}Security scanner for AI apps{_RESET}",
        f"{dim}read-only  {dot}  zero-dep core{_RESET}",
    ]


def render_interactive_banner(
    *,
    target: str,
    mode_banner: str,
    sanitizer: Callable[[str], str],
    style: dict[str, Any],
    mascot_png_path: Path | None = None,
) -> str | None:
    """Render opt-in HD PNG (Kitty/iTerm2), default 42x28 wolf + SUICUNE wordmark, or safe fallback."""
    tier = str(style.get("color_tier", "none"))
    if tier == "none":
        return None
    uni = bool(style.get("unicode_ok", False))
    width = max(20, int(style.get("width", 100)))
    img_proto = style.get("image_proto")

    safe_target = sanitizer(target).replace("\n", " ").strip()
    safe_mode = sanitizer(mode_banner).replace("\n", " ").strip()
    fg_col = _fg((226, 232, 240), 253, tier)
    dim = _DIM + _fg((148, 163, 184), 245, tier)
    dot = "•" if uni else "|"

    lines: list[str] = [""]
    rendered_hd = False
    if img_proto in {"kitty", "iterm2"}:
        png_data = _load_safe_png_bytes(mascot_png_path or default_mascot_png_path())
        if png_data is not None:
            lines.append("  " + _encode_inline_image(img_proto, png_data, cols=24, rows=10))
            lines.append("")
            for i, row in enumerate(_SUICUNE_WORDMARK):
                lines.append("  " + _colorize_line_gradient(row, tier, i))
            lines.append(f"  {fg_col}Security scanner for AI apps{_RESET}  {dim}{dot}  read-only{_RESET}")
            rendered_hd = True

    if not rendered_hd:
        # 2 (margin) + 42 (mascot) + 2 (gap) + 34 (wordmark) = 80 cols minimum
        if uni and width >= 80:
            mascot = _render_mascot_rows(tier)
            right = _right_wordmark_lines(tier, uni)
            top_pad = max(0, (len(mascot) - len(right)) // 2)
            padded_right = [""] * top_pad + right + [""] * max(0, len(mascot) - top_pad - len(right))
            for m_row, r_row in zip(mascot, padded_right):
                lines.append(f"  {m_row}  {r_row}")
        elif uni and width >= 40:
            for i, row in enumerate(_SUICUNE_WORDMARK):
                lines.append("  " + _colorize_line_gradient(row, tier, i))
            lines.append(f"  {fg_col}Security scanner for AI apps{_RESET}  {dim}{dot}  read-only{_RESET}")
        elif width >= 40:
            for i, row in enumerate(_ASCII_WORDMARK):
                lines.append("  " + _colorize_line_gradient(row, tier, i))
            lines.append(f"  {fg_col}Security scanner for AI apps{_RESET}  {dim}{dot}  read-only{_RESET}")
        else:
            lines.append(f"  {_BOLD}{_fg((56, 189, 248), 39, tier)}SUICUNE{_RESET}")

    lines.extend(_footer_lines(safe_target, safe_mode, style))
    return "\n".join(lines)


def play_startup_animation(
    *,
    target: str,
    mode_banner: str,
    sanitizer: Callable[[str], str],
    style: dict[str, Any],
    env: Mapping[str, str] | None = None,
    write_fn: Callable[[str], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """Play a ~0.45s slide-in of the 42x28 mascot into its resting spot beside SUICUNE.

    Returns True if the animation ran, False if skipped (falls back to static banner).
    Always restores cursor visibility in `finally`.
    """
    eff_env = os.environ if env is None else env
    no_anim = str(eff_env.get("SUICUNE_NO_ANIM", "")).strip().lower() in {"1", "true", "yes"}
    tier = str(style.get("color_tier", "none"))
    uni = bool(style.get("unicode_ok", False))
    width = int(style.get("width", 0))
    if no_anim or tier == "none" or not uni or width < 80 or style.get("image_proto") in {"kitty", "iterm2"}:
        return False

    def _default_write(s: str) -> None:
        sys.stdout.write(s)
        sys.stdout.flush()

    writer = _default_write if write_fn is None else write_fn
    mascot = _render_mascot_rows(tier)
    safe_target = sanitizer(target).replace("\n", " ").strip()
    safe_mode = sanitizer(mode_banner).replace("\n", " ").strip()
    right = _right_wordmark_lines(tier, uni)
    top_pad = max(0, (len(mascot) - len(right)) // 2)
    padded_right = [""] * top_pad + right + [""] * max(0, len(mascot) - top_pad - len(right))

    # Smooth right-to-left bounding offsets settling at col 2
    max_shift = max(0, min(18, width - 80))
    offsets = [max_shift, int(max_shift * 0.6), int(max_shift * 0.3), max(1, int(max_shift * 0.1)), 0] if max_shift >= 4 else [6, 4, 2, 1, 0]
    height = len(mascot)

    writer("\x1b[?25l\n")  # hide cursor
    try:
        for idx, shift in enumerate(offsets):
            if idx > 0:
                writer(f"\x1b[{height}F")
            pad = " " * (2 + shift)
            for row in mascot:
                writer(f"\x1b[2K{pad}{row}\n")
            if shift > 0:
                sleep_fn(0.055)
        # Final resting composite: 42x28 mascot + centered SUICUNE wordmark + footer
        writer(f"\x1b[{height}F")
        for m_row, r_row in zip(mascot, padded_right):
            writer(f"\x1b[2K  {m_row}  {r_row}\n")
        for fl in _footer_lines(safe_target, safe_mode, style):
            writer(fl + "\n")
    finally:
        writer("\x1b[?25h")  # always restore cursor
    return True


def format_styled_block(
    *,
    heading: str,
    body: str,
    kind: str,
    style: dict[str, Any],
) -> str:
    """Format a spacious, color-coded terminal response block (TTY-only, zero deps)."""
    tier = str(style.get("color_tier", "none"))
    uni = bool(style.get("unicode_ok", False))
    dot = "●" if uni else "*"
    accent = _fg((56, 189, 248), 39, tier)
    teal = _fg((45, 212, 191), 44, tier)
    red = _fg((251, 113, 133), 204, tier)
    amber = _fg((251, 191, 36), 215, tier)
    green = _fg((52, 211, 153), 78, tier)
    dim = _DIM + _fg((148, 163, 184), 245, tier)
    body_fg = _fg((226, 232, 240), 253, tier)

    head_col = {
        "scan": accent,
        "target": teal,
        "advisory": _fg((167, 139, 250), 141, tier),
        "error": red,
        "ok": green,
        "warn": amber,
    }.get(kind, accent)

    out = [f"\n{head_col}{dot} {_BOLD}{heading}{_RESET}"]
    for raw_ln in (body or "").splitlines():
        ln = raw_ln.rstrip()
        if not ln:
            out.append("")
            continue
        if ln.startswith(("CRITICAL", "[CRITICAL]")) or "[CRITICAL]" in ln:
            out.append(f"  {red}{_BOLD}{ln}{_RESET}")
        elif "[HIGH]" in ln:
            out.append(f"  {amber}{_BOLD}{ln}{_RESET}")
        elif ln.startswith(("Score:", "Latest scan:", "Diff:", "In-session")):
            out.append(f"  {_BOLD}{body_fg}{ln}{_RESET}")
        elif ln.startswith(("Scope note:", "Dashboard:", "Previous in-session")):
            out.append(f"  {dim}{ln}{_RESET}")
        elif ln.startswith("  Fix:") or ln.startswith("- ") or ln.startswith("  - "):
            out.append(f"  {teal}{ln}{_RESET}")
        else:
            out.append(f"  {body_fg}{ln}{_RESET}")
    return "\n".join(out)


def styled_prompt(style: dict[str, Any]) -> str:
    """Return a clean, spaced interactive prompt string."""
    tier = str(style.get("color_tier", "none"))
    if tier == "none":
        return "suicune> "
    uni = bool(style.get("unicode_ok", False))
    arrow = "›" if uni else ">"
    accent = _fg((45, 212, 191), 44, tier)
    dim = _DIM + _fg((148, 163, 184), 245, tier)
    width = max(32, min(68, int(style.get("width", 72)) - 4))
    rule = ("─" if uni else "-") * width
    return f"\n{dim}  {rule}{_RESET}\n  {accent}{_BOLD}suicune {arrow}{_RESET} "
