# PatchProof Design System (`DESIGN.md`)

## 1. Context & Direction
- **Artifact:** Working technical compliance tool + direct B2B SaaS conversion for MSPs (`FortiOS`, `Cisco ASA / FTD / IOS-XE`).
- **Adjectives:** Deterministic, verifiable, unhurried, hardware-grade, quiet.
- **Aesthetic Posture:** Technical ledger / network compliance instrument. Crisp cool-mineral paper surface, high-contrast ink typography, deep cobalt interactive accents, explicit semantic status signals paired with text and icons.
- **Signature Mark:** *Perimeter Gate* — two interlocking `4px`-grid architectural brackets enclosing a verified central core (`#0F172A` + `#0B4F8A`).

## 2. Color Tokens
Authored for WCAG AA/AAA readability in light mode without purple/indigo AI tropes:

| Role | Token | Value | Notes |
|---|---|---|---|
| Canvas | `--bg` | `#F3F5F7` (`oklch(0.967 0.004 240)`) | Cool mineral ground |
| Surface | `--surface` | `#FFFFFF` | Primary cards and inputs |
| Surface Subtle | `--surface-subtle` | `#F8FAFC` | Secondary rows, CVE items |
| Ink Primary | `--text` | `#0F172A` | Headings, body strong ink |
| Ink Secondary | `--text-secondary` | `#475569` | Lead text, descriptions |
| Ink Muted | `--text-muted` | `#64748B` | Captions, metadata |
| Border | `--border` | `#E2E8F0` | Structural card & table dividers |
| Border Strong | `--border-strong` | `#CBD5E1` | Controls, interactive borders |
| Primary Brand | `--primary` | `#0B4F8A` (`oklch(0.415 0.115 247)`) | Links, active states, actions (8.3:1 on `#FFF`) |
| Primary Hover | `--primary-hover` | `#083D6B` | Hover contrast state |
| Primary Tint | `--primary-light` | `#EDF4FC` | Subtle active highlight / KPI action card |
| Primary Border | `--primary-border` | `#BFDBFE` | Active outline border |
| Primary Ink Dark | `--primary-ink` | `#07335A` | Text on `--primary-light` |
| Focus Ring | `--primary-ring` | `rgba(11, 79, 138, 0.16)` | 3px focus ring shadow |
| Danger | `--red` / `--red-light` / `--red-border` | `#DC2626` / `#FEF2F2` / `#FECACA` | CISA KEV / Exposed services |
| Warning | `--amber` / `--amber-light` / `--amber-border` | `#B45309` / `#FFFBEB` / `#FDE68A` | Update recommended (≥ 4.5:1) |
| Success | `--green` / `--green-light` / `--green-border` | `#15803D` / `#F0FDF4` / `#BBF7D0` | Up to date / Pro active |

## 3. Typography
- **UI & Headings (`--sans`):** `'IBM Plex Sans', -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`
- **Firmware / CVEs / Configs (`--mono`):** `'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`
- **Alignment & Numerals:** `font-variant-numeric: tabular-nums` on all KPI counters, catalog counts, prices, and table columns. `text-wrap: balance` on headings; `text-wrap: pretty` on body copy.

## 4. Geometry, Spacing & Elevation
- **Concentric Border Radius (`outer = inner + padding`):**
  - Outer `.card`: `14px` (with `24px` padding)
  - Nested `.drop-zone`: `10px` (with `14px` padding)
  - Inner controls (`input`, `select`, `textarea`, `.btn`): `6px`–`7px`
  - `.device-card`: `12px` (`20px` padding) → inner `.cve-item`: `8px`
  - Full pills (`999px`): strictly reserved for compact status badges (`.status-label`, `.pro-user-pill`).
- **Touch Targets:** Buttons `40px` desktop (`44px` mobile); small actions `34px` desktop (`40px` mobile); `.modal-close` `36×36px` visual with `44px` comfortable target.
- **Borders vs. Shadows:** Structural `1px` crisp borders on static cards; layered soft shadows reserved strictly for overlays/modals (`.modal-card`). No side-tab left stripes (`border-left: 4px`) on cards.

## 5. Motion & Interaction Rules
- **No `transition: all`:** Only animate explicit properties (`transform`, `background-color`, `border-color`, `box-shadow`, `color`, `opacity`).
- **Tactile Press Feedback:** `transform: scale(0.96)` on `:active:not(:disabled)` over `90ms cubic-bezier(0.2, 0, 0, 1)`.
- **Reduced Motion:** `@media (prefers-reduced-motion: reduce)` eliminates transform scaling/translation and preserves instant color/opacity cues.
- **No Slop Tells:** Zero tracked-caps eyebrow badges above headings, zero decorative pulsing dots, zero glued `→` arrows in CTA labels, zero middle-dot template strings (`A · B · C`).
