# AccountingPlus brand (Owner brand kit, 2026-11-21)

Product name **AccountingPlus**, subtitle **ISP Accounting**, credit **Created by VIPServerTeam** (exact capitalization, never translated, always left to right).
Palette: midnight navy `#070c1c` / `#0e1b46`, electric cyan `#22d3ee`, violet `#8b5cf6`, silver-white `#ffffff` to `#a6b4ff` for the letters. The detailed cosmic artwork is for the sign-in emblem, splash and promotion; ordinary management pages stay restrained.

The Owner's kit (`AccountingPlus-Brand-Kit.zip`: master, horizontal logo, square icon) is made of rendered references, not production assets. They are **not** committed; everything below is derived by script.

| Where | Asset | Source |
|---|---|---|
| Sidebar, portal header | `frontend/public/brand/ap-mark.svg` (vector, 28-30 px) + the name as live text | `tools/brand/ap_mark.py` (one geometry: the A, the P, the orbit passing in front of the A's foot, the plus) |
| Sign-in | `frontend/public/brand/emblem-280.png` (the artwork's globe emblem, feathered circle) + live text | `tools/brand/make_assets.py` |
| Favicon, touch icons | `favicon.svg`, `favicon-32.png`, `favicon-48.png`, `apple-touch-icon.png`, `icon-192.png`, `icon-512.png` | the vector mark on the navy tile |
| Android launcher | adaptive icon: navy background, the mark scaled into the 66 dp safe zone, a themed monochrome layer | `tools/brand/make_android.py` |
| Android splash (12+) | the same mark on `#070c1c` (`values-v31/themes.xml`) | |
| Android sign-in and About | the emblem (>= 72 dp) or the vector tile (small) | |

Why two forms of the symbol: the artwork has a globe, a server, people and starfield; at 16-48 px that is noise. Small sizes show the AP+ symbol only (README of the kit: "don't place detailed text in tiny icons"). Large sizes use the artwork.

## "Created by VIPServerTeam": exact places
Website: the footer of every administrator page (left), the sign-in page (bottom), the customer portal (footer). Android: the Settings / About screen (below the version card) and the sign-in screen (below the form). Component: `frontend/src/components/CreatorCredit.vue`; Android: `CreatorCredit()` in `ui/components/Common.kt`, string `creator_credit`.

## Regenerate
```
python -I tools/brand/make_assets.py  --kit <AccountingPlus-Brand-Kit folder> --out frontend/public
python -I tools/brand/make_android.py --kit <AccountingPlus-Brand-Kit folder> --res <android>/app/src/main/res
```
