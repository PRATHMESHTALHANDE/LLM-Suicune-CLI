"""Zero-dependency TTY branding: original ice-aurora guardian emblem & header card.

Pure stdlib (`dependencies = []`), strictly TTY-gated, respects `NO_COLOR`, `CI`,
`TERM=dumb`, Windows `cp1252` (ASCII fallback), legacy Windows VT mode, and
narrow terminals. Dynamic slots are always sanitized before embedding inside
trusted static ANSI borders.
"""

from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Callable, Mapping

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"

# Original faceted geometric crystalline guardian emblem (7 lines, 15 cols max).
_UNICODE_EMBLEM = (
    "    ◆   ◆    ",
    "   ◢█◣ ◢█◣   ",
    "  ◢███████◣  ",
    "  ▀██◈█◈██▀  ",
    "   ▀█████▀   ",
    "    ▀███▀    ",
    "      ▀      ",
)

_ASCII_EMBLEM = (
    "    ^   ^    ",
    "   /|\\ /|\\   ",
    "  /#######\\  ",
    "  \\#*#o#*#/  ",
    "   \\#####/   ",
    "    \\###/    ",
    "      v      ",
)

# Ice-aurora gradient: cyan -> sky -> indigo -> teal (RGB tuples)
_AURORA_RGB = (
    (45, 212, 191),   # teal-400
    (56, 189, 248),   # sky-400
    (96, 165, 250),   # blue-400
    (129, 140, 248),  # indigo-400
    (167, 139, 250),  # violet-400
    (56, 189, 248),   # sky-400
    (45, 212, 191),   # teal-400
)

# Safe 256-color equivalents matching the same aurora sweep
_AURORA_256 = (44, 39, 75, 105, 141, 39, 44)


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
    sample = "╭─╮│╰╯◆◢◣█▀◈•"
    try:
        sample.encode(enc, errors="strict")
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
    """Return injectable terminal capability summary (`color_tier`, `unicode_ok`, `width`)."""
    eff_stream = sys.stdout if stream is None else stream
    eff_env = os.environ if env is None else env
    tty = bool(getattr(eff_stream, "isatty", lambda: False)()) if is_tty is None else bool(is_tty)

    if term_width is None:
        try:
            width = shutil.get_terminal_size((80, 24)).columns
        except OSError:
            width = 80
    else:
        width = max(20, int(term_width))

    term_val = str(eff_env.get("TERM", "")).strip().lower()
    no_color = "NO_COLOR" in eff_env and str(eff_env.get("NO_COLOR", "")) != ""
    in_ci = str(eff_env.get("CI", "")).strip().lower() in {"1", "true", "yes"}
    modern_win = bool(eff_env.get("WT_SESSION") or eff_env.get("TERM_PROGRAM"))

    if not tty or no_color or in_ci or term_val == "dumb":
        return {"color_tier": "none", "unicode_ok": False, "width": width}

    vt_ok = (_enable_windows_vt() or modern_win) if vt_enabled is None else bool(vt_enabled)
    if not vt_ok:
        return {"color_tier": "none", "unicode_ok": False, "width": width}

    colorterm = str(eff_env.get("COLORTERM", "")).strip().lower()
    tier = "truecolor" if ("truecolor" in colorterm or "24bit" in colorterm) else "ansi256"
    uni = _probe_unicode(eff_stream) if can_unicode is None else bool(can_unicode)
    return {"color_tier": tier, "unicode_ok": uni, "width": width}


def _fg(rgb: tuple[int, int, int], c256: int, tier: str) -> str:
    if tier == "truecolor":
        return f"\x1b[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"
    if tier == "ansi256":
        return f"\x1b[38;5;{c256}m"
    return ""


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
) -> str | None:
    """Render styled ice-aurora emblem + rounded header card, or None when style is `none`.

    Dynamic fields (`target`, `mode_banner`) are sanitized via `sanitizer` before
    being embedded into trusted static ANSI border strings.
    """
    tier = str(style.get("color_tier", "none"))
    if tier == "none":
        return None
    uni = bool(style.get("unicode_ok", False))
    width = max(40, int(style.get("width", 80)))

    safe_target = sanitizer(target).replace("\n", " ").strip()
    safe_mode = sanitizer(mode_banner).replace("\n", " ").strip()

    tl, tr, bl, br, hz, vt = ("╭", "╮", "╰", "╯", "─", "│") if uni else ("+", "+", "+", "+", "-", "|")
    bullet = "•" if uni else "|"
    emblem = _UNICODE_EMBLEM if uni else _ASCII_EMBLEM

    border_col = _fg((96, 165, 250), 75, tier)
    title_col = _BOLD + _fg((56, 189, 248), 39, tier)
    accent_col = _fg((45, 212, 191), 44, tier)
    dim_col = _DIM + _fg((148, 163, 184), 246, tier)

    side_by_side = width >= 76
    card_inner = min(62, width - (20 if side_by_side else 4))
    card_inner = max(34, card_inner)

    def _row(plain: str, styled: str) -> str:
        pad = max(0, card_inner - len(plain))
        return f"{border_col}{vt}{_RESET} {styled}{' ' * pad} {border_col}{vt}{_RESET}"

    t_plain = "LLM-Suicune-CLI  [READ-ONLY]"
    t_styled = f"{title_col}LLM-Suicune-CLI{_RESET}  {accent_col}[READ-ONLY]{_RESET}"

    sub_plain = f"Interactive Security Console {bullet} Zero-Dep Core"
    if len(sub_plain) > card_inner:
        sub_plain = "Interactive Security Console"
    sub_styled = f"{dim_col}{sub_plain}{_RESET}"

    tgt_val = _truncate(safe_target, max(10, card_inner - 9))
    tgt_plain = f"Target : {tgt_val}"
    tgt_styled = f"{accent_col}Target :{_RESET} {tgt_val}"

    mode_val = _truncate(safe_mode, max(10, card_inner - 9))
    mode_plain = f"Engine : {mode_val}"
    mode_styled = f"{accent_col}Engine :{_RESET} {mode_val}"

    hint_plain = _truncate("Try: scan <path>  |  what is safe?  |  help  |  quit", card_inner)
    hint_styled = f"{dim_col}{hint_plain}{_RESET}"

    card_lines = [
        f"{border_col}{tl}{hz * (card_inner + 2)}{tr}{_RESET}",
        _row(t_plain, t_styled),
        _row(sub_plain, sub_styled),
        f"{border_col}{vt}{' ' * (card_inner + 2)}{vt}{_RESET}",
        _row(tgt_plain, tgt_styled),
        _row(mode_plain, mode_styled),
        _row(hint_plain, hint_styled),
        f"{border_col}{bl}{hz * (card_inner + 2)}{br}{_RESET}",
    ]

    if not side_by_side:
        return "\n".join(card_lines)

    out_lines: list[str] = []
    for idx in range(len(card_lines)):
        if idx < len(emblem):
            e_col = _fg(_AURORA_RGB[idx], _AURORA_256[idx], tier)
            prefix = f"{e_col}{emblem[idx]}{_RESET}  "
        else:
            prefix = " " * 15
        out_lines.append(prefix + card_lines[idx])
    return "\n".join(out_lines)
