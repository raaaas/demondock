---
name: FreeBSD Enterprise Console
colors:
  surface: '#0f131c'
  surface-dim: '#0f131c'
  surface-bright: '#353942'
  surface-container-lowest: '#0a0e16'
  surface-container-low: '#181c24'
  surface-container: '#1c2028'
  surface-container-high: '#262a33'
  surface-container-highest: '#31353e'
  on-surface: '#dfe2ee'
  on-surface-variant: '#e5bdbe'
  inverse-surface: '#dfe2ee'
  inverse-on-surface: '#2c3039'
  outline: '#ac8889'
  outline-variant: '#5c3f40'
  surface-tint: '#ffb3b6'
  primary: '#ffb3b6'
  on-primary: '#68001a'
  primary-container: '#e11d48'
  on-primary-container: '#fffaf9'
  inverse-primary: '#be0037'
  secondary: '#89ceff'
  on-secondary: '#00344d'
  secondary-container: '#00a2e6'
  on-secondary-container: '#00344e'
  tertiary: '#4edea3'
  on-tertiary: '#003824'
  tertiary-container: '#00845a'
  on-tertiary-container: '#eefff3'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#ffdada'
  primary-fixed-dim: '#ffb3b6'
  on-primary-fixed: '#40000c'
  on-primary-fixed-variant: '#920028'
  secondary-fixed: '#c9e6ff'
  secondary-fixed-dim: '#89ceff'
  on-secondary-fixed: '#001e2f'
  on-secondary-fixed-variant: '#004c6e'
  tertiary-fixed: '#6ffbbe'
  tertiary-fixed-dim: '#4edea3'
  on-tertiary-fixed: '#002113'
  on-tertiary-fixed-variant: '#005236'
  background: '#0f131c'
  on-background: '#dfe2ee'
  surface-variant: '#31353e'
typography:
  headline-lg:
    fontFamily: Inter
    fontSize: 1.75rem
    fontWeight: '700'
    lineHeight: 2.25rem
    letterSpacing: -0.025em
  headline-lg-mobile:
    fontFamily: Inter
    fontSize: 1.375rem
    fontWeight: '700'
    lineHeight: 1.75rem
    letterSpacing: -0.02em
  headline-md:
    fontFamily: Inter
    fontSize: 1.25rem
    fontWeight: '600'
    lineHeight: 1.75rem
    letterSpacing: -0.015em
  headline-sm:
    fontFamily: Inter
    fontSize: 1rem
    fontWeight: '600'
    lineHeight: 1.5rem
    letterSpacing: -0.01em
  body-lg:
    fontFamily: Inter
    fontSize: 0.9375rem
    fontWeight: '400'
    lineHeight: 1.375rem
  body-md:
    fontFamily: Inter
    fontSize: 0.8125rem
    fontWeight: '400'
    lineHeight: 1.25rem
  body-sm:
    fontFamily: Inter
    fontSize: 0.75rem
    fontWeight: '400'
    lineHeight: 1rem
  label-md:
    fontFamily: Inter
    fontSize: 0.75rem
    fontWeight: '600'
    lineHeight: 1rem
    letterSpacing: 0.05em
  label-sm:
    fontFamily: Inter
    fontSize: 0.6875rem
    fontWeight: '600'
    lineHeight: 0.875rem
    letterSpacing: 0.06em
  code-md:
    fontFamily: monospace
    fontSize: 0.8125rem
    fontWeight: '500'
    lineHeight: 1.25rem
  code-sm:
    fontFamily: monospace
    fontSize: 0.6875rem
    fontWeight: '500'
    lineHeight: 1rem
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 0.75rem
  gutter-tablet: 1rem
  gutter-desktop: 1rem
  margin: 0.75rem
  margin-tablet: 1.25rem
  margin-desktop: 1.5rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1rem
  space-xl: 1.5rem
---

## Brand & Style

This design system targets systems engineers, infrastructure architects, and FreeBSD site reliability operators managing bare-metal hypervisors, ZFS storage arrays, and high-density Jail virtualization environments. The visual tone is authoritative, precise, and rigorously functional—prioritizing raw operational clarity and situational awareness over decorative flair. 

The aesthetic blends high-contrast technical minimalism with an architectural control-plane structure. It rejects extraneous surface gradients and pillowy ornamentation in favor of crisp division lines, dense telemetry arrays, micro-radii, and utilitarian metric visualization. The interface inspires confidence during critical operations (kernel updates, ZPool scrubs, network re-routing, and jail migrations) by presenting information with razor-sharp tabular predictability and unmistakable status signaling.

## Colors

The palette is engineered for prolonged operational focus in low-light environments, using dark slate and deep charcoal surfaces as the substrate for high-contrast indicators.

- **Primary (`#E11D48` - Crimson)**: The core operational accent derived from the FreeBSD visual identity. Reserved for active process highlights, critical alert states, destructive modal confirmations (kill signals, pool destructions), and high-priority action buttons.
- **Secondary (`#0EA5E9` - Console Cyan)**: Dedicated to active network throughput, I/O bandwidth readouts, Jail network interfaces, and link states.
- **Tertiary (`#10B981` - Terminal Emerald)**: Standard indicator for healthy daemon statuses (`rc.d` active), online ZFS vdevs, intact checksum validation, and normal hardware operating temperatures.
- **Surface & Neutral Architecture**:
  - `Canvas / Root Base`: `#0B0F17` (Deep Obsidian Slate)
  - `Surface Tier 1 (Panels, Navbars, Sidebars)`: `#111827`
  - `Surface Tier 2 (Cards, Inset Tables, Terminal Wells)`: `#1E293B`
  - `Borders & Separators`: `#334155` (Crisp Slate Wireframe)
  - `Muted Borders`: `#1E293B`
- **Text & Foreground Tokens**:
  - `Text High-Contrast`: `#F8FAFC` (Headers, active metrics, primary labels)
  - `Text Medium-Contrast`: `#94A3B8` (Descriptions, passive telemetry labels, table column titles)
  - `Text Muted / Code Comment`: `#64748B` (Timestamps, inactive UUIDs, disabled flags)
- **Warning & Alert Additions**:
  - `Amber / Degraded`: `#F59E0B` (ZPool scrub warnings, memory saturation thresholds, jail restarts pending)

## Typography

The typography strategy leverages `Inter` across all structural UI hierarchies to ensure tabular alignment and legibility under high information densities. 

- **Numerical & Tabular Metrics**: All metrics, byte counts, process IDs, and memory counters must enforce tabular figures (`font-variant-numeric: tabular-nums`) to prevent jitter during live updates.
- **Section Headers & Metric Identifiers**: Small labels (`label-md`, `label-sm`) utilize uppercase styling with subtle letter-spacing for rack unit positions, vnet identifiers, and IP routing blocks.
- **Monospace Integration**: Paths (`/etc/rc.conf`, `/zroot/jails`), MAC addresses, kernel flags, git hashes, and terminal stdout use monospace formatting (`JetBrains Mono` or fallback system monospace) configured to match the x-height of Inter.

## Layout & Spacing

This design system uses a strict data-dense grid model engineered for multi-monitor workstation dashboards (1440px to 4K displays), scaling down gracefully to emergency mobile viewports.

- **Grid System**: A 24-column flexible grid system on desktop (`min-width: 1280px`), transitioning to 12-column on tablet (`768px - 1279px`) and 4-column on mobile.
- **Layout Architecture**:
  - `Master Global Shell`: Left-anchored persistent slim rail navigation (64px collapsed, 240px expanded).
  - `Top Operational Bar`: 44px fixed height containing host health summary, CPU load averages (1m, 5m, 15m), and active context picker.
  - `Main Telemetry Canvas`: Multi-pane layouts driven by CSS subgrid to maintain alignment between data tables, jail inspectors, and resource charts.
- **Density Scaling**: Component padding conforms to a compact 4px base cadence (`space-xs`: 4px, `space-sm`: 8px, `space-md`: 12px, `space-lg`: 16px, `space-xl`: 24px) to maximize visible metrics above the fold without requiring excessive vertical scrolling.

## Elevation & Depth

Visual hierarchy is communicated through structural layering, border boundaries, and tonal contrast rather than diffused ambient drop shadows.

- **Surface Tiers**:
  - `Level 0 (Canvas)`: `#0B0F17` for the absolute application background.
  - `Level 1 (Structural Shell)`: `#111827` for toolbars, sidebars, and inactive tab containers. Separated from Canvas via 1px solid `#334155`.
  - `Level 2 (Active Cards & Tables)`: `#1E293B` for data tables, metric tiles, and terminal windows. Outlined with 1px solid `#334155`.
  - `Level 3 (Flyouts, Command Palettes, Modals)`: `#0F172A` with a distinct 1px border of `#475569` and a localized sharp shadow: `0 8px 16px -4px rgba(0, 0, 0, 0.6)`.
- **Focus & State Illumination**: Interactive elements do not receive soft blurred glow halos. Instead, selection is shown via high-contrast inset or outset 1px wireframes:
  - Active jail focus: 1px border in `#0EA5E9` (Cyan) or `#E11D48` (Crimson).
  - Hover states: Background luminosity increases by 4% to 6% with no geometry shift.

## Shapes

The interface embraces a micro-radius approach (`roundedness: 1`), providing crisp corners that align with enterprise sysadmin dashboards.

- **Base Radius (0.25rem / 4px)**: Applied to table cells, input fields, metric cards, status tags, and action buttons.
- **Large Radius (0.5rem / 8px)**: Applied exclusively to major containment viewports, terminal emulators, and modal dialogs.
- **Extreme Precision**: Telemetry sparklines, raw byte graphs, and status dot indicators use geometric squares or 0px radii within sub-indicators to reinforce technical rigor.

## Components

### Buttons & Interactive Triggers
- **Primary Action (Crimson)**: Background `#E11D48`, text `#FFFFFF`, border 1px solid transparent, border-radius 4px. Hover: `#BE123C`. Focus: 2px ring `#E11D48` offset 2px `#0B0F17`.
- **Secondary / Technical Action**: Background `#1E293B`, text `#F8FAFC`, border 1px solid `#334155`, border-radius 4px. Hover: Background `#334155`, border `#475569`.
- **Destructive Trigger (Emergency Power / Destroy Jail)**: Background transparent, border 1px solid `#E11D48`, text `#F43F5E`. Hover: Background `#E11D48`, text `#FFFFFF`.
- **Sizing**: Default height 32px (`space-sm` padding inline), compact table button 24px height (`space-xs` inline).

### Status Badges & Telemetry Chips
- **Daemon Active / Healthy (`rc.d`)**: Background `rgba(16, 185, 129, 0.12)`, text `#34D399`, border 1px solid `rgba(16, 185, 129, 0.3)`. Left-anchored 6px solid emerald indicator dot.
- **Warning / Scrub Degraded**: Background `rgba(245, 158, 11, 0.12)`, text `#FBBF24`, border 1px solid `rgba(245, 158, 11, 0.3)`.
- **Stopped / Jail Inactive**: Background `rgba(100, 116, 139, 0.12)`, text `#94A3B8`, border 1px solid `rgba(100, 116, 139, 0.25)`.
- **Critical / Fault**: Background `rgba(225, 29, 72, 0.15)`, text `#FB7185`, border 1px solid `rgba(225, 29, 72, 0.4)`.

### Data Tables & Metric Grids
- **Header Cells**: Height 32px, background `#111827`, border-bottom 1px solid `#334155`, text `label-sm` in `#94A3B8`, uppercase, non-selectable.
- **Row Styling**: Alternating zebra striping disabled; each row features a 1px border-bottom of `#1E293B`. Row height is clamped to 36px for dense presentation. Hover: Background `#1E293B/60%`.
- **Tabular Figures**: Numeric cells (Memory, CPU %, IOPS, Net RX/TX) are right-aligned and render with `tabular-nums`.

### Form Controls & Console Inputs
- **Text Inputs & Filter Bars**: Height 32px, background `#0B0F17`, border 1px solid `#334155`, text `#F8FAFC`, radius 4px, font `code-md`. Focus: Border `#0EA5E9` with 1px inner glow.
- **Checkboxes & Radios**: 14px x 14px square, radius 2px. Background `#0B0F17`, border 1px solid `#475569`. Checked: Background `#E11D48`, border `#E11D48` with a sharp 1.5px white checkmark icon.

### Dedicated FreeBSD Jail & Virtualization Controllers
- **Jail Master Card**: Header includes jail JID (monospace), persistent VNET IP tag, active kernel release flag, and quick-action menu (Console, Restart, Snapshot).
- **Dockerfile-to-Jail Indicator**: A specialized conversion badge showing Dockerfile syntax compilation to native FreeBSD `iocage`/`bastille` script templates. Border style: 1px dashed `#0EA5E9`, background `rgba(14, 165, 233, 0.08)`.
- **Hardware Telemetry Sparkline Insets**: Height 24px, embedded directly into table columns and overview cards. Vector polyline colored `#0EA5E9` (bandwidth) or `#E11D48` (CPU peak) over a static muted baseline `#334155`.