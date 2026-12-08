---
name: Callhome
description: Swiss Telecom Patchbay & Signal-Routing Spec Sheet for callhome.dev
colors:
  vermilion: "#d9381e"
  vermilion-hover: "#b82d16"
  vermilion-tint: "#faeae7"
  cobalt: "#1a4fd6"
  cobalt-tint: "#e8effc"
  emerald: "#136f42"
  emerald-tint: "#e4f3eb"
  ground: "#f3f4f1"
  surface: "#ffffff"
  surface-muted: "#eaede8"
  ink: "#111315"
  ink-secondary: "#43484f"
  ink-muted: "#5d646d"
  rule: "#c8cdc6"
  rule-strong: "#111315"
typography:
  display:
    fontFamily: "Schibsted Grotesk, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "clamp(2.5rem, 4.7vw, 3.85rem)"
    fontWeight: 800
    lineHeight: 0.98
    letterSpacing: "-0.035em"
  headline:
    fontFamily: "Schibsted Grotesk, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1.45rem"
    fontWeight: 800
    lineHeight: 1.15
    letterSpacing: "-0.025em"
  body:
    fontFamily: "Schibsted Grotesk, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.55
  label:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.76rem"
    fontWeight: 600
    letterSpacing: "0.06em"
  mono:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.84rem"
    fontWeight: 400
    lineHeight: 1.55
rounded:
  xs: "2px"
  sm: "4px"
  pill: "999px"
spacing:
  xs: "6px"
  sm: "12px"
  md: "16px"
  lg: "28px"
  xl: "48px"
  section: "64px"
components:
  button-primary:
    backgroundColor: "{colors.vermilion}"
    textColor: "#ffffff"
    rounded: "{rounded.xs}"
    padding: "13px 20px"
  button-primary-hover:
    backgroundColor: "{colors.vermilion-hover}"
    textColor: "#ffffff"
  button-copy:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.xs}"
    padding: "7px 13px"
  pill-http:
    backgroundColor: "{colors.ink}"
    textColor: "#ffffff"
    rounded: "{rounded.pill}"
    padding: "3px 9px"
  pill-dns:
    backgroundColor: "{colors.cobalt}"
    textColor: "#ffffff"
    rounded: "{rounded.pill}"
    padding: "3px 9px"
---

# Design System: Callhome

## Overview

**Creative North Star: "Swiss Telecom Patchbay & Signal-Routing Spec Sheet"**

Callhome is an unauthenticated, MCP-first out-of-band callback and webhook testing service. Its visual language is modeled on printed European telecom test-bench schematics and precision hardware datasheets: cool off-white drafting paper, crisp 1px black hairlines, monospaced signal telemetry, and sparse vermilion and cobalt indicators reserved strictly for live state and DNS routing.

The system avoids neon hacker clichés, glowing gradients, floating SaaS cards, and marketing fluff. Both light mode (cool drafting paper) and dark mode (matte anodized charcoal bench instrumentation, honoring `prefers-color-scheme: dark` with a manual topbar toggle) stay strictly flat and high-contrast. Every box on the page exists to route or inspect a signal: copy an MCP install command, mint a live inbox, trace an HTTP/HTTPS/DNS callback arriving over SSE, or read the wire headers and tool catalog.

**Key Characteristics:**
- High-contrast cool archival paper ground (`#f3f4f1`) paired with pure white spec sheets (`#ffffff`) and `1px solid #111315` structural borders.
- Strictly flat elevation: hierarchy comes from hairline rules, muted strip headers (`#eaede8`), and typographic weight, never drop shadows.
- Restrained semantic color: vermilion (`#d9381e`) marks primary live action and active callback pulses; cobalt (`#1a4fd6`) marks authoritative DNS records and mock response rules; emerald (`#136f42`) marks connected SSE transport.
- Tabular monospace (`JetBrains Mono`) for every URL, JA4 hash, header, DNS qname, timestamp, and spec label, anchored by tight bold Neo-Grotesque (`Schibsted Grotesk`) headlines.

## Colors

The palette pairs cool drafting-paper neutrals with two precision instrumentation accents.

### Primary
- **Signal Vermilion** (`#d9381e`): Primary CTA ("Create live inbox"), brand signal dot, LIVE row indicators, and active signal-bus pulse nodes. Hover state deepens to `#b82d16`; subtle flash/tag tint uses `#faeae7`.

### Secondary
- **Wire Cobalt** (`#1a4fd6`): Authoritative DNS protocol pills and deterministic mock-rule tags, paired with tint `#e8effc`.

### Tertiary
- **Carrier Emerald** (`#136f42`): Live SSE connected dot and active Streamable HTTP MCP transport indicator, paired with tint `#e4f3eb`.

### Neutral
- **Drafting Ground** (`#f3f4f1`): Page background across `/` and `/docs`.
- **Spec Surface** (`#ffffff`): Panels, trace table, tool catalog, code plates, and install box.
- **Strip Header** (`#eaede8`): Toolbar headers, inactive tab bars, and code-panel title strips.
- **Carbon Ink** (`#111315`): Primary text, strong borders (`--rule-strong`), HTTP/HTTPS protocol pills, and active filter chips.
- **Graphite Secondary** (`#43484f`): Body copy, descriptions, and uppercase spec labels.
- **Slate Muted** (`#5d646d`): Secondary telemetry, timestamps, and endpoint hints.
- **Hairline Rule** (`#c8cdc6`): Internal table row dividers and cell borders.

### Named Rules
**The Signal Accent Rule.** Reserve Signal Vermilion (`#d9381e`) for live state, primary inbox creation, and active signal-bus pulses. Do not decorate static section headings, links, or secondary panels with vermilion.

## Typography

**Display Font:** `Schibsted Grotesk` (fallback: `-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`)
**Body Font:** `Schibsted Grotesk` (same sans stack)
**Label/Mono Font:** `JetBrains Mono` (fallback: `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace`)

**Character:** Tight, assertive Neo-Grotesque headlines set against crisp tabular monospace telemetry.

### Hierarchy
- **Display** (`800`, `clamp(2.5rem, 4.7vw, 3.85rem)`, `0.98` line-height, `-0.035em` tracking): Hero `h1` only.
- **Headline** (`800`, `1.45rem`, `1.15` line-height, `-0.025em` tracking, uppercase on landing sections): Section headers (`MCP TOOL CATALOG`, `ADDRESSING AND CAPABILITY PRIVACY`, `REST PARITY AND SELF-HOSTING`).
- **Body** (`400`, `1rem`, `1.55` line-height, max `60ch-72ch`): Subheadlines, documentation paragraphs, and guardrail rules.
- **Label** (`600`, `0.76rem`, `0.06em` tracking, uppercase `JetBrains Mono`): Table column headers, panel title strips, and field labels.
- **Mono Telemetry** (`400-600`, `0.82rem-0.86rem`, `1.5-1.58` line-height, `font-variant-numeric: tabular-nums`): Install snippets, trace rows, URLs, JA4 hashes, headers, and curl examples.

### Named Rules
**The Tabular Wire Rule.** Every timestamp, byte count, sequence number, URL, and protocol identifier renders in `JetBrains Mono` with `tabular-nums` so streaming rows never jitter horizontally.

## Layout

- **Container:** Single centered `.page-shell` capped at `1240px` (`padding: 0 32px 80px` on desktop, `0 20px 64px` below `960px`).
- **Hero Grid:** Two-column asymmetric split (`minmax(0, 1.08fr) minmax(0, 0.92fr)`, `48px` gap) pairing the headline and transport metadata on the left with the tabbed MCP install box and full-width vermilion CTA on the right.
- **Signal Bus + Trace Panel:** Full-width 3-stage horizontal routing schematic (`OUTBOUND PROBE -> CAPTURE EDGE -> MCP WAITER`) wired with hairline vertical tap lines directly into the top border of the live/sample trace table.
- **Specification Sections:** `64px` top spacing separated by `1.5px solid #111315` rules; two-column equal-height `.split-spec` grids (`1.1fr / 0.9fr`, `32px` gap) below the catalog.
- **Responsive Breakpoints:** At `<= 960px`, multi-column grids collapse to `minmax(0, 1fr)` and the horizontal bus wires hide so stages stack cleanly. At `<= 680px`, `.topbar` stacks brand over a single-row link strip, key-value rows stack vertically with `overflow-wrap: anywhere`, and data tables scroll horizontally inside `.table-scroll` (`min-width: 620px`).

## Elevation & Depth

This system uses zero drop shadows. Depth and containment come strictly from 1px black structural frames (`#111315`), 1px internal hairline dividers (`#c8cdc6`), and tonal surface contrast between Drafting Ground (`#f3f4f1`), Strip Header (`#eaede8`), and Spec Surface (`#ffffff`).

### Named Rules
**The Flat Datasheet Rule.** Never apply `box-shadow` or blur backdrops to panels, buttons, or modals. Separate regions with 1px structural rules and surface contrast.

## Shapes

- **Structural Containers:** Crisp `2px` (`--radius-xs`) corners across boxes, tables, code plates, and buttons.
- **Protocol Badges:** Full pill (`999px`) reserved exclusively for protocol markers (`HTTP`, `HTTPS`, `DNS`) so they scan immediately inside dense trace tables.
- **Bus Nodes:** Circular `28px` numbered stations (`1`, `2`, `3`) connected by 1px horizontal vectors and square tap junctions.

## Components

### Buttons
- **Shape:** Sharp technical rectangle (`2px` radius).
- **Primary:** Full-width `#d9381e` fill, `#ffffff` text (`600`, `0.95rem`), `13px 20px` padding, `1px solid #d9381e`. Hover shifts to `#b82d16`.
- **Copy / Secondary Action:** `#ffffff` background, `1px solid #111315` border, `7px 13px` padding (`0.82rem`, `600`). Hover inverts to `#111315` background with `#ffffff` text.

### Chips and Pills
- **Protocol Pills:** `min-width: 58px`, `999px` radius, uppercase `0.72rem` bold monospace. `HTTP` and `HTTPS` use `#111315` fill; `DNS` uses `#1a4fd6` fill.
- **Filter Chips:** `2px` radius, `1px solid #c8cdc6` border on `#ffffff`; selected (`aria-pressed="true"`) inverts to `#111315` background with `#ffffff` text.
- **Mode Tags:** Rectangular `2px` tags in the MCP Tool Catalog (`Instant`, `Correlated`, `Blocking 25s`, `Mock Rule`).

### Cards and Containers
- **Corner Style:** `2px` radius.
- **Background:** `#ffffff` body with `#eaede8` header strip separated by `1px solid #111315` or `#c8cdc6`.
- **Border:** `1px solid #111315`.
- **Internal Padding:** `11px 16px` strips, `14px 16px` code and detail blocks.

### Navigation
- **Top Bar:** Single-row header on desktop (`callhome.dev` with vermilion signal dot left; `Docs`, `Tools`, `REST API`, `/llms.txt` right) above a `1.5px solid #111315` bottom rule. Stacks cleanly into two rows on mobile (`<= 680px`).
- **Docs Sidebar:** Sticky `220px` framed table of contents on desktop; static full-width block above content on mobile (`<= 960px`).

### Signature Component: Horizontal Signal Bus + Live Trace Table
- Three numbered stations (`1 OUTBOUND PROBE`, `2 CAPTURE EDGE`, `3 MCP WAITER`) linked by horizontal vectors with square tap nodes dropping vertical hairlines into the trace table border.
- When a live SSE callback arrives, stations and wires pulse vermilion sequentially (`90ms` stagger), the new row flashes `--vermilion-tint`, and clicking any row fetches and expands raw wire headers and body telemetry inline.

## Do's and Don'ts

### Do:
- **Do** keep `1px solid #111315` outer frames and `1px solid #c8cdc6` internal dividers on every spec table and code plate.
- **Do** render every URL, JA4 fingerprint, header, and timestamp in `JetBrains Mono` with `tabular-nums`.
- **Do** keep copy plain, concrete, and engineering-focused with zero em dashes or marketing superlatives.
- **Do** enforce `min-width: 0` on CSS Grid children that contain `<pre>` or `<table>` elements so mobile viewports never overflow horizontally.

### Dark Instrument Mode (`data-theme="dark"` / `prefers-color-scheme: dark`)
- **Chassis Ground** (`#101211`), **Instrument Surface** (`#171a18`), **Strip Header** (`#1e2220`).
- **Silkscreen Ink** (`#ecefe9`), **Secondary** (`#adb4ac`), **Muted** (`#848c84`), **Hairline Rule** (`#2d332f`), **Structural Frame** (`#68726a`).
- **Calibrated Semantic Accents**: Vermilion fill `#d9381e` / text `#ff6e56` / tint `#2b1815`; Cobalt fill `#2962e8` / text `#7eaaff` / tint `#152138`; Emerald fill `#1b8753` / text `#4ad08d` / tint `#13281e`.

### Don't:
- **Don't** introduce neon glow effects, drop shadows, pure `#000000` black grounds, or decorative gradients.
- **Don't** add synthetic customer logos, fake testimonials, or unverified benchmark numbers.
- **Don't** use Signal Vermilion (`#d9381e`) on static decorative elements outside live state, primary CTA, and active pulses.
