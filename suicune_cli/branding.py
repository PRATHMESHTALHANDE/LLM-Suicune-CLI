"""Zero-dependency TTY branding: opt-in HD PNG (Kitty/iTerm2) + crisp gradient SUICUNE wordmark.

Pure stdlib (`dependencies = []`), strictly TTY-gated, respects `NO_COLOR`, `CI`,
`TERM=dumb`, legacy Windows VT mode, `cp1252` (ASCII fallback), and narrow
terminals. Dynamic slots are always sanitized before embedding inside trusted
static ANSI strings.

Opt-in inline HD image rendering:
  SUICUNE_IMAGE=kitty   -> Kitty Graphics Protocol (raw PNG bytes via base64)
  SUICUNE_IMAGE=iterm2  -> iTerm2 / WezTerm inline image protocol (OSC 1337)
Falls back automatically to the crisp 6-line gradient SUICUNE wordmark when
unset, inside tmux/screen, or when the asset is missing/oversized/symlinked.
"""

from __future__ import annotations

import base64
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Callable, Mapping

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"

_MAX_PNG_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
_KITTY_CHUNK_SIZE = 4096

# Crisp 6-line Unicode block wordmark (57 cols) with horizontal ice-aurora gradient
_SUICUNE_WORDMARK = (
    "███████╗██╗   ██╗██╗ ██████╗██╗   ██╗███╗   ██╗███████╗",
    "██╔════╝██║   ██║██║██╔════╝██║   ██║████╗  ██║██╔════╝",
    "███████╗██║   ██║██║██║     ██║   ██║██╔██╗ ██║█████╗  ",
    "╚════██║██║   ██║██║██║     ██║   ██║██║╚██╗██║██╔══╝  ",
    "███████║╚██████╔╝██║╚██████╗╚██████╔╝██║ ╚████║███████╗",
    "╚══════╝ ╚═════╝ ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝",
)

_ASCII_WORDMARK = (
    " ____  _   _ ___ ____ _   _ _   _ _____ ",
    "/ ___|| | | |_ _/ ___| | | | \\ | | ____|",
    "\\___ \\| | | || | |   | | | |  \\| |  _|  ",
    " ___) | |_| || | |___| |_| | |\\  | |___ ",
    "|____/ \\___/|___\\____|\\___/|_| \\_|_____|",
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
    """Attempt to enable ENABLE_VIRTUAL_TERMINAL_PROCESSING on Windows stdout."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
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
        "█╔╗╚╝═║─•›●".encode(enc, errors="strict")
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


def render_interactive_banner(
    *,
    target: str,
    mode_banner: str,
    sanitizer: Callable[[str], str],
    style: dict[str, Any],
    mascot_png_path: Path | None = None,
) -> str | None:
    """Render opt-in HD PNG (Kitty/iTerm2) + crisp gradient SUICUNE wordmark fallback."""
    tier = str(style.get("color_tier", "none"))
    if tier == "none":
        return None
    uni = bool(style.get("unicode_ok", False))
    width = max(20, int(style.get("width", 100)))
    img_proto = style.get("image_proto")

    safe_target = sanitizer(target).replace("\n", " ").strip()
    safe_mode = sanitizer(mode_banner).replace("\n", " ").strip()

    accent = _fg((45, 212, 191), 44, tier)
    fg_col = _fg((226, 232, 240), 253, tier)
    dim = _DIM + _fg((148, 163, 184), 245, tier)
    dot = "•" if uni else "|"
    arrow = "›" if uni else ">"
    rule_ch = "─" if uni else "-"

    lines: list[str] = [""]

    # Opt-in HD PNG rendering for Kitty / WezTerm / iTerm2
    if img_proto in {"kitty", "iterm2"}:
        png_data = _load_safe_png_bytes(mascot_png_path or default_mascot_png_path())
        if png_data is not None:
            lines.append("  " + _encode_inline_image(img_proto, png_data, cols=24, rows=10))
            lines.append("")

    # Option 2 clean default: crisp 6-line gradient SUICUNE wordmark (zero pixel blocks)
    if uni and width >= 60:
        for i, row in enumerate(_SUICUNE_WORDMARK):
            lines.append("  " + _colorize_line_gradient(row, tier, i))
    elif width >= 44:
        for i, row in enumerate(_ASCII_WORDMARK):
            lines.append("  " + _colorize_line_gradient(row, tier, i))
    else:
        lines.append(f"  {_BOLD}{_fg((56, 189, 248), 39, tier)}SUICUNE{_RESET}")

    max_txt = max(24, min(62, width - 4))
    lines.extend(
        [
            "",
            f"  {fg_col}Security scanner for AI apps{_RESET}  {dim}{dot}  read-only  {dot}  zero-dep core{_RESET}",
            f"  {dim}{rule_ch * min(55, max_txt)}{_RESET}",
            f"  {dim}Target :{_RESET} {fg_col}{_truncate(safe_target, max_txt - 9)}{_RESET}",
            f"  {dim}Engine :{_RESET} {fg_col}{_truncate(safe_mode, max_txt - 9)}{_RESET}",
            "",
            f"  {accent}{arrow}{_RESET} {dim}Try: scan <path>  {dot}  what is safe?  {dot}  help  {dot}  quit{_RESET}",
        ]
    )
    return "\n".join(lines)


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
    width = max(32, min(56, int(style.get("width", 72)) - 4))
    rule = ("─" if uni else "-") * width
    return f"\n{dim}  {rule}{_RESET}\n  {accent}{_BOLD}suicune {arrow}{_RESET} "
