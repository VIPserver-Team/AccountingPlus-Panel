"""How the bot's messages look, in one place: tap-to-copy values, usage bars, Persian dates and numbers.

Text stays plain (no parse_mode): a name or a ticket typed by a person can never break or inject formatting. A value wrapped with `code()` becomes a Telegram `code` entity, which the
person copies with one tap."""
from datetime import timedelta, timezone

from ng.timeutil import aware

LINE = "━━━━━━━━━━━━━━"
OPEN, CLOSE = "\x02", "\x03"
TEHRAN = timezone(timedelta(hours=3, minutes=30))
HOME = {"text": "🏠 منوی اصلی", "callback_data": "nav:"}


def code(value) -> str:
    return f"{OPEN}{value}{CLOSE}"


def entities(text: str) -> tuple[str, list[dict]]:
    """The clean text and its `code` entities (Telegram counts offsets in UTF-16 units)."""
    out, found, start, units = [], [], None, 0
    for char in text:
        if char == OPEN:
            start = units
        elif char == CLOSE:
            if start is not None and units > start:
                found.append({"type": "code", "offset": start, "length": units - start})
            start = None
        else:
            out.append(char)
            units += 2 if ord(char) > 0xFFFF else 1
    return "".join(out), found


def size(value) -> str:
    value = float(value or 0)
    for unit in ("بایت", "کیلوبایت", "مگابایت", "گیگابایت"):
        if value < 1024 or unit == "گیگابایت":
            return f"{value:.1f}".rstrip("0").rstrip(".") + " " + unit
        value /= 1024
    return ""


def bar(used, total, width=10) -> str:
    share = min(1.0, max(0.0, used / total)) if total else 0.0
    full = round(share * width)
    return "▰" * full + "▱" * (width - full) + f" {share * 100:.0f}٪"


def jalali(moment) -> str:
    """The Solar Hijri date in Tehran, e.g. 1405/09/28 (the standard 33-year-cycle arithmetic, valid far beyond this product's dates)."""
    day = aware(moment).astimezone(TEHRAN)
    gy, gm, gd = day.year, day.month, day.day
    before = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
    gy2 = gy + 1 if gm > 2 else gy
    days = 355666 + 365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400 + gd + before[gm - 1]
    jy, days = -1595 + 33 * (days // 12053), days % 12053
    jy, days = jy + 4 * (days // 1461), days % 1461
    if days > 365:
        jy, days = jy + (days - 1) // 365, (days - 1) % 365
    jm, jd = (1 + days // 31, 1 + days % 31) if days < 186 else (7 + (days - 186) // 30, 1 + (days - 186) % 30)
    return f"{jy}/{jm:02d}/{jd:02d}"


def remaining(expires, now) -> str:
    left = aware(expires) - now
    if left.total_seconds() <= 0:
        return "تمام شده"
    return f"{left.days} روز" if left.days else f"{max(1, left.seconds // 3600)} ساعت"


def connections(cap) -> str:
    return "نامحدود" if cap == -1 else f"{cap} دستگاه"
