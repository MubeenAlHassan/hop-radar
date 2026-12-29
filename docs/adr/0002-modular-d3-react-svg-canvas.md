# Modular D3.js with React-owned SVG for the dual-mode radar canvas

HopRadar renders its dual-mode topology canvas (Hop-Count concentric rings and Latency-Scaled Radar) as a single pure-vector React JSX `<svg>`, using only `d3-scale`, `d3-force`, `d3-zoom`, and `d3-selection` (dropping `d3-transition`). `d3-scale` and `d3-force` serve strictly as pure coordinate computation, `d3-zoom` mutates only the transform on a single viewport `<g>`, and mode-toggle animations use a lightweight `requestAnimationFrame` interpolator rather than D3 DOM transitions so React retains unambiguous ownership of all node and edge elements.

## Considered Options

- **Cytoscape.js (Canvas / experimental WebGL):** Strong headroom past 1,000+ nodes and automatic parallel-edge separation, but lacks built-in concentric ring layers, ships no native SVG export (`kinimesi/cytoscape-svg` is **GPL-3.0**, `@tone-row/cytoscape-svg` has been stale since Nov 2021), ignores Tailwind/CSS, and exposes no DOM nodes for native accessibility.
- **React Flow (`@xyflow/react` v13):** Great React/Tailwind node DX and built-in viewport chrome, but fights 360° radial geometry (fixed handles, no built-in layout transitions in MIT core), drags edges behind CSS-transitioned nodes, and relies on `html-to-image` wrapping HTML in `<foreignObject>` rather than emitting true vector SVG.
- **Full `d3` meta-package with D3-managed DOM / `d3-transition`:** Larger bundle and splits DOM ownership across React and D3, complicating StrictMode lifecycles and concurrent React updates.

## Consequences

- Single pure-vector `<svg>` scene graph exports cleanly via `XMLSerializer` and untainted `data:image/svg+xml` → offscreen `<canvas>` PNG without `<foreignObject>` pitfalls, provided semantic CSS tokens are resolved/inlined as concrete colors and exportable layers avoid SVG `<filter>` effects.
- Cross-browser colored arrowheads require one `<marker>` definition per latency/highlight color rather than relying on SVG 2 `context-stroke`.
- Parallel/overlapping edges, Origin-avoidance bowing, arrowhead boundary trimming, priority-ordered label culling, and lockstep rAF interpolation are small, explicit local modules rather than library black boxes.
- `d3.scaleLog()` requires pinning **Origin** outside the scale with a positive floor (`0.1 ms`, `.clamp(true)`) and minimum domain ceiling (`Math.max(maxRtt, 10)`).
