"""Item 5 (Owner, 2026-12-14): the date picker follows the administrator's calendar. The Jalali conversion behind it is checked against the platform's own Persian
calendar (Intl) day by day for 70 years and back again, and every date field of the panel goes through DateInput (the stored value stays Gregorian). Needs node."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULE = (ROOT / "frontend/src/jalali.js").as_uri()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_jalali_conversion_matches_the_platform_calendar_both_ways():
    program = f'''import * as j from "{MODULE}";
const fmt = new Intl.DateTimeFormat("en-u-ca-persian-nu-latn", {{ timeZone: "UTC", year: "numeric", month: "numeric", day: "numeric" }});
let bad = 0, n = 0;
for (let t = Date.UTC(1990, 0, 1); t < Date.UTC(2060, 0, 1); t += 86400000) {{
  const d = new Date(t); n++;
  const p = Object.fromEntries(fmt.formatToParts(d).filter((x) => x.type !== "literal").map((x) => [x.type, parseInt(x.value)]));
  const m = j.toJalali(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate());
  const b = j.toGregorian(m.jy, m.jm, m.jd);
  if (m.jy !== p.year || m.jm !== p.month || m.jd !== p.day || b.gy !== d.getUTCFullYear() || b.gm !== d.getUTCMonth() + 1 || b.gd !== d.getUTCDate()) bad++;
}}
console.log(JSON.stringify({{ n, bad, shown: j.formatJalali(j.isoToJalali("2026-12-14")), typed: j.parseJalali("۱۴۰۵/۹/۲۳"), wrong: j.parseJalali("1404/12/30"), leap: j.parseJalali("1403/12/30"), weekday: j.weekdayOf(1405, 9, 23) }}));'''
    out = subprocess.run(["node", "--input-type=module", "-e", program], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    got = json.loads(out.stdout)
    assert got["n"] > 25000 and got["bad"] == 0
    assert got["shown"] == "1405/09/23" and got["typed"] == "2026-12-14" and got["weekday"] == 2          # a Monday: Saturday is the first column
    assert got["wrong"] == "" and got["leap"] == "2025-03-20"                                              # 1404 has 29 days in Esfand, 1403 has 30


def test_every_date_field_of_the_panel_goes_through_the_calendar_aware_input():
    src = ROOT / "frontend/src"
    native = [str(p.relative_to(src)) for p in src.rglob("*.vue") if p.name != "DateInput.vue" and re.search(r'type="(date|datetime-local)"', p.read_text().split("<template", 1)[-1].split("<style", 1)[0])]
    assert native == []
