#!/usr/bin/env python3
"""Generate Light/Dark Integrity Harness SVG showcase assets for integrity-platform.

Zero external dependencies (Python stdlib only). Produces valid, accessible XML SVGs
adhering to the BlackBadHope Integrity Harness Signature Design System.
"""

from __future__ import annotations

from pathlib import Path
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

OUT_DIR = Path(__file__).resolve().parent

SANS = "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, 'Cascadia Code', 'JetBrains Mono', 'Fira Code', SFMono-Regular, Menlo, Consolas, monospace"

THEMES = {
    "dark": {
        "bg0": "#090D13",
        "bg1": "#0D1726",
        "bg2": "#0B1A2E",
        "surface": "#10141C",
        "surface_alt": "#131822",
        "term_bg": "#0B0E14",
        "term_bar": "#131924",
        "dot": "#1E293B",
        "dot_op": "0.65",
        "frame": "#263042",
        "border": "#222A38",
        "border_hi": "#323E52",
        "text": "#E6EDF5",
        "title": "#F8FAFC",
        "muted": "#8B97A8",
        "dim": "#5C6778",
        "pill_bg": "#111A28",
        "pill_stroke": "#26354B",
        "accent": "#58A6FF",
        "accent2": "#2DD4A8",
        "amber": "#F0B429",
        "violet": "#A78BFA",
        "accent_soft": "#132944",
        "accent2_soft": "#0D2B26",
        "arrow": "#58A6FF",
        "term_text": "#E6EDF5",
        "term_muted": "#8B97A8",
        "term_prompt": "#58A6FF",
        "term_ok": "#2DD4A8",
        "term_gold": "#F0B429",
    },
    "light": {
        "bg0": "#FFFFFF",
        "bg1": "#F6F9FC",
        "bg2": "#EBF4FF",
        "surface": "#FFFFFF",
        "surface_alt": "#F8FAFC",
        "term_bg": "#0F172A",
        "term_bar": "#1E293B",
        "dot": "#CBD5E1",
        "dot_op": "0.55",
        "frame": "#D0D7DE",
        "border": "#D8E0EA",
        "border_hi": "#B6C4D6",
        "text": "#0F172A",
        "title": "#0F172A",
        "muted": "#475569",
        "dim": "#64748B",
        "pill_bg": "#F1F5F9",
        "pill_stroke": "#CBD5E1",
        "accent": "#0969DA",
        "accent2": "#0D9488",
        "amber": "#B45309",
        "violet": "#7C3AED",
        "accent_soft": "#E6F0FD",
        "accent2_soft": "#E6F7F5",
        "arrow": "#0969DA",
        "term_text": "#E2E8F0",
        "term_muted": "#94A3B8",
        "term_prompt": "#58A6FF",
        "term_ok": "#2DD4A8",
        "term_gold": "#F0B429",
    },
}


def est_w(text: str, size: float, mono: bool = False) -> float:
    return len(text) * size * (0.62 if mono else 0.56)


def pill(
    x: float,
    y: float,
    text: str,
    *,
    bg: str,
    stroke: str,
    fg: str,
    font_size: float = 12,
    height: float = 28,
    mono: bool = True,
    dot_color: str | None = None,
) -> tuple[str, float]:
    pad_x = 14
    dot_w = 14 if dot_color else 0
    w = max(84, round(est_w(text, font_size, mono=mono) + pad_x * 2 + dot_w))
    ff = MONO if mono else SANS
    tx = x + pad_x + dot_w
    ty = y + height / 2 + font_size * 0.35
    parts = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{height}" rx="{height / 2:.1f}" '
        f'fill="{bg}" stroke="{stroke}" stroke-width="1"/>'
    ]
    if dot_color:
        parts.append(f'<circle cx="{x + pad_x + 4}" cy="{y + height / 2:.1f}" r="3.5" fill="{dot_color}"/>')
    parts.append(
        f'<text x="{tx}" y="{ty:.1f}" fill="{fg}" font-family="{ff}" '
        f'font-size="{font_size}" font-weight="600">{escape(text)}</text>'
    )
    return "\n  ".join(parts), w


def build_banner(mode: str) -> str:
    t = THEMES[mode]
    glow_op = "0.26" if mode == "dark" else "0.14"

    # Build bottom telemetry pills dynamically with zero overflow
    stats = [
        ("Go 1.23 + Node 24 · 0 deps", t["accent"]),
        ("34 tests (21 Go · 13 Node)", t["accent2"]),
        ("Ed25519 JWKS Offline", t["accent"]),
        ("Linux · macOS · Win", t["amber"]),
    ]
    pill_nodes: list[str] = []
    px = 290.0
    for label, dot in stats:
        svg_p, pw = pill(
            px,
            258,
            label,
            bg=t["pill_bg"],
            stroke=t["pill_stroke"],
            fg=t["text"],
            font_size=11.5,
            height=30,
            mono=True,
            dot_color=dot,
        )
        pill_nodes.append(svg_p)
        px += pw + 10

    eyebrow_svg, _ = pill(
        290,
        54,
        "INTEGRITY HARNESS · EXECUTION FIREWALL & CONTROL PLANE",
        bg=t["accent_soft"],
        stroke=t["accent"],
        fg=t["accent"],
        font_size=11.5,
        height=26,
        mono=True,
    )
    ver_svg, _ = pill(
        742,
        104,
        "v2.0 · ACID",
        bg=t["accent2_soft"],
        stroke=t["accent2"],
        fg=t["accent2"],
        font_size=12,
        height=28,
        mono=True,
    )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 340" width="1280" height="340" role="img" aria-labelledby="title desc">
  <title id="title">Integrity Platform 2.0 — Local Execution Firewall &amp; Ed25519 Witness Control Plane</title>
  <desc id="desc">Signature Integrity Harness banner for integrity-platform featuring the 4-Arc Integrity Crest, multi-plane execution firewall centerpiece, and verified runtime metrics.</desc>
  <defs>
    <linearGradient id="hero" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg0"]}"/>
      <stop offset="55%" stop-color="{t["bg1"]}"/>
      <stop offset="100%" stop-color="{t["bg2"]}"/>
    </linearGradient>
    <radialGradient id="crestGlow" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="{t["accent"]}" stop-opacity="{glow_op}"/>
      <stop offset="100%" stop-color="{t["accent"]}" stop-opacity="0"/>
    </radialGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot"]}" opacity="{t["dot_op"]}"/>
    </pattern>
  </defs>

  <rect x="1" y="1" width="1278" height="338" rx="18" fill="url(#hero)" stroke="{t["frame"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="336" rx="17" fill="url(#dots)"/>

  <!-- 4-Arc Integrity Crest (cx=146, cy=170) -->
  <circle cx="146" cy="170" r="112" fill="url(#crestGlow)"/>
  <circle cx="146" cy="170" r="80" fill="none" stroke="{t["border_hi"]}" stroke-width="1.4" stroke-dasharray="3 5"/>

  <!-- 4 rounded quarter-arcs (r=68) -->
  <!-- Top-Right: Cobalt (highlighted) -->
  <path d="M 157.8 103.0 A 68 68 0 0 1 213.0 158.2" fill="none" stroke="#58A6FF" stroke-width="13" stroke-linecap="round"/>
  <!-- Bottom-Right: Amber-Gold -->
  <path d="M 213.0 181.8 A 68 68 0 0 1 157.8 237.0" fill="none" stroke="#F0B429" stroke-width="11" stroke-linecap="round" opacity="0.88"/>
  <!-- Bottom-Left: Violet -->
  <path d="M 134.2 237.0 A 68 68 0 0 1 79.0 181.8" fill="none" stroke="#A78BFA" stroke-width="11" stroke-linecap="round" opacity="0.88"/>
  <!-- Top-Left: Phosphor-Mint -->
  <path d="M 79.0 158.2 A 68 68 0 0 1 134.2 103.0" fill="none" stroke="#2DD4A8" stroke-width="12" stroke-linecap="round"/>

  <!-- Centerpiece: Multi-plane execution firewall + Ed25519 witness nodes -->
  <circle cx="146" cy="170" r="46" fill="{t["surface"]}" stroke="{t["border_hi"]}" stroke-width="1.2"/>
  <!-- Layered firewall shield planes -->
  <path d="M 146 134 L 173 145 L 173 171 C 173 189 161 200 146 207 C 131 200 119 189 119 171 L 119 145 Z"
        fill="{t["accent_soft"]}" stroke="{t["accent"]}" stroke-width="2.2" stroke-linejoin="round"/>
  <!-- Inner firewall gate lines -->
  <line x1="129" y1="162" x2="163" y2="162" stroke="{t["accent"]}" stroke-width="1.6" stroke-linecap="round" opacity="0.7"/>
  <line x1="129" y1="178" x2="163" y2="178" stroke="{t["accent2"]}" stroke-width="1.6" stroke-linecap="round" opacity="0.85"/>
  <!-- Ed25519 witness triad nodes -->
  <line x1="146" y1="150" x2="134" y2="174" stroke="{t["accent2"]}" stroke-width="1.5"/>
  <line x1="146" y1="150" x2="158" y2="174" stroke="{t["accent2"]}" stroke-width="1.5"/>
  <line x1="134" y1="174" x2="158" y2="174" stroke="{t["accent"]}" stroke-width="1.5"/>
  <circle cx="146" cy="150" r="4.5" fill="{t["accent2"]}"/>
  <circle cx="134" cy="174" r="4.2" fill="{t["accent"]}"/>
  <circle cx="158" cy="174" r="4.2" fill="{t["accent"]}"/>
  <circle cx="146" cy="191" r="3.2" fill="#F0B429"/>

  <!-- Right content column -->
  {eyebrow_svg}
  <text x="290" y="136" fill="{t["title"]}" font-family="{SANS}" font-size="46" font-weight="800" letter-spacing="-0.8">integrity-platform</text>
  {ver_svg}

  <text x="290" y="182" fill="{t["muted"]}" font-family="{SANS}" font-size="18" font-weight="500">Local &lt;2ms execution firewall, single-use Ed25519 JIT GO-Tokens, and linearizable</text>
  <text x="290" y="210" fill="{t["muted"]}" font-family="{SANS}" font-size="18" font-weight="500">Cloudflare SQLite Durable Objects witness notarization with offline third-party audit.</text>

  <!-- Subtle divider -->
  <line x1="290" y1="238" x2="1220" y2="238" stroke="{t["border"]}" stroke-width="1"/>

  <!-- Bottom telemetry stat pills -->
  {"".join(pill_nodes)}
</svg>
'''


def build_architecture(mode: str) -> str:
    t = THEMES[mode]
    # 5 stages across 1280x440
    # Left margin 34, 5 boxes of width 218, gap 30 -> 34 + 5*218 + 4*30 = 1244
    boxes = [
        {
            "step": "01 · AGENT HOST",
            "title": "Coding Agent",
            "accent": t["accent"],
            "lines": [
                "Claude · Cursor · Codex",
                "Gemini · Antigravity",
                "stdin/stdout JSON",
                "PreToolUse hook shim",
            ],
            "footer": "integrity hook",
        },
        {
            "step": "02 · ENDPOINT DAEMON",
            "title": "Local Go integrityd",
            "accent": t["accent2"],
            "lines": [
                "<2ms local IPC policy",
                "Unix socket / auth-loopback",
                "Canonical secret redaction",
                "Unified JSON Schema",
            ],
            "footer": "Go 1.23 · 0 deps",
        },
        {
            "step": "03 · CRYPTO GATES",
            "title": "JIT GO & Evidence",
            "accent": t["amber"],
            "lines": [
                "Single-use Ed25519 JWS",
                "IGOT+jwt (30-900s TTL)",
                ".git/index + HEAD SHA-256",
                "Replay-proof nonce guard",
            ],
            "footer": "Offline Ed25519 verify",
        },
        {
            "step": "04 · EDGE ACID PLANE",
            "title": "CF Durable Object",
            "accent": t["accent"],
            "lines": [
                "Per-tenant TenantDO SQLite",
                "Atomic quotas & CAS kill",
                "Monotonic Witness seq",
                "OCSF v1.3 NDJSON export",
            ],
            "footer": "Zero vendor backdoor",
        },
        {
            "step": "05 · ZERO-TRUST AUDIT",
            "title": "Offline Witness",
            "accent": t["accent2"],
            "lines": [
                "/.well-known/jwks.json",
                "kid rotation & chain link",
                "integrity-verify.mjs CLI",
                "No API keys or secrets",
            ],
            "footer": "3rd-party verifiable",
        },
    ]

    box_w = 218
    gap = 30
    start_x = 34
    box_y = 92
    box_h = 248

    cards_svg: list[str] = []
    arrows_svg: list[str] = []

    for i, b in enumerate(boxes):
        x = start_x + i * (box_w + gap)
        # Card background
        cards_svg.append(
            f'<rect x="{x}" y="{box_y}" width="{box_w}" height="{box_h}" rx="12" '
            f'fill="{t["surface"]}" stroke="{t["border_hi"]}" stroke-width="1.2"/>'
        )
        # Top accent bar
        cards_svg.append(
            f'<rect x="{x + 14}" y="{box_y + 12}" width="{box_w - 28}" height="3" rx="1.5" fill="{b["accent"]}"/>'
        )
        # Step eyebrow
        cards_svg.append(
            f'<text x="{x + 18}" y="{box_y + 38}" fill="{b["accent"]}" font-family="{MONO}" '
            f'font-size="11" font-weight="700">{escape(b["step"])}</text>'
        )
        # Title
        cards_svg.append(
            f'<text x="{x + 18}" y="{box_y + 64}" fill="{t["title"]}" font-family="{SANS}" '
            f'font-size="17" font-weight="700">{escape(b["title"])}</text>'
        )
        # Divider
        cards_svg.append(
            f'<line x1="{x + 18}" y1="{box_y + 78}" x2="{x + box_w - 18}" y2="{box_y + 78}" '
            f'stroke="{t["border"]}" stroke-width="1"/>'
        )
        # Bullet lines
        ly = box_y + 104
        for line in b["lines"]:
            cards_svg.append(
                f'<text x="{x + 18}" y="{ly}" fill="{t["muted"]}" font-family="{SANS}" '
                f'font-size="12.5">{escape(line)}</text>'
            )
            ly += 25
        # Footer pill
        cards_svg.append(
            f'<rect x="{x + 14}" y="{box_y + box_h - 40}" width="{box_w - 28}" height="26" rx="6" '
            f'fill="{t["pill_bg"]}" stroke="{t["border"]}" stroke-width="1"/>'
        )
        cards_svg.append(
            f'<text x="{x + box_w / 2:.1f}" y="{box_y + box_h - 23}" text-anchor="middle" '
            f'fill="{t["text"]}" font-family="{MONO}" font-size="11" font-weight="600">{escape(b["footer"])}</text>'
        )

        # Arrow to next box
        if i < len(boxes) - 1:
            ax1 = x + box_w + 2
            ax2 = x + box_w + gap - 4
            ay = box_y + box_h / 2
            arrows_svg.append(
                f'<line x1="{ax1}" y1="{ay:.1f}" x2="{ax2}" y2="{ay:.1f}" '
                f'stroke="{t["arrow"]}" stroke-width="2" marker-end="url(#arrowhead)"/>'
            )

    invariants = [
        ("500/500 heartbeats · 0% loss", t["accent2"]),
        ("0 TOCTOU quota bypass (3/20)", t["accent"]),
        ("Tighten-only kill · 0 backdoor", t["amber"]),
        ("50/50 monotonic Ed25519 chain", t["accent2"]),
    ]
    inv_nodes: list[str] = []
    ix = 34.0
    for text, dot in invariants:
        p_svg, pw = pill(
            ix,
            372,
            text,
            bg=t["pill_bg"],
            stroke=t["pill_stroke"],
            fg=t["text"],
            font_size=11,
            height=28,
            mono=True,
            dot_color=dot,
        )
        inv_nodes.append(p_svg)
        ix += pw + 10

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 440" width="1280" height="440" role="img" aria-labelledby="title desc">
  <title id="title">Integrity Platform 2.0 Execution &amp; Witness Architecture</title>
  <desc id="desc">Five-stage architecture flow from Coding Agent through local Go integrityd, Ed25519 JIT GO-Token and Git-Index Evidence-Gate, Cloudflare Durable Object SQLite control plane, to public JWKS offline witness verification.</desc>
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg0"]}"/>
      <stop offset="55%" stop-color="{t["bg1"]}"/>
      <stop offset="100%" stop-color="{t["bg2"]}"/>
    </linearGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot"]}" opacity="{t["dot_op"]}"/>
    </pattern>
    <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="8" refY="3.5" orient="auto">
      <polygon points="0 0, 10 3.5, 0 7" fill="{t["arrow"]}"/>
    </marker>
  </defs>

  <rect x="1" y="1" width="1278" height="438" rx="18" fill="url(#bg)" stroke="{t["frame"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="436" rx="17" fill="url(#dots)"/>

  <text x="36" y="44" fill="{t["accent"]}" font-family="{MONO}" font-size="12" font-weight="700" letter-spacing="1.4">EXECUTION &amp; CRYPTOGRAPHIC WITNESS PIPELINE</text>
  <text x="36" y="72" fill="{t["title"]}" font-family="{SANS}" font-size="22" font-weight="700">Sub-2ms Local Policy Hot Path + Linearizable Edge Control Plane</text>

  {"".join(cards_svg)}
  {"".join(arrows_svg)}

  <line x1="34" y1="356" x2="1246" y2="356" stroke="{t["border"]}" stroke-width="1"/>
  {"".join(inv_nodes)}
</svg>
'''


def build_demo(mode: str) -> str:
    t = THEMES[mode]
    lines = [
        ("$ ", "node --test control-plane/tests/test_tenant_do.mjs", t["term_prompt"], t["term_text"]),
        ("  ", "[BENCHMARK] 500 concurrent host heartbeats: 500/500 persisted (0 lost) in 30.71 ms", t["term_muted"], t["term_gold"]),
        ("  ", "[BENCHMARK] 20 concurrent Pro-plan hosts (maxHosts=3): 3 accepted, 17 rejected (0 TOCTOU) in 1.55 ms", t["term_muted"], t["term_gold"]),
        ("  ", "[BENCHMARK] 50 concurrent Ed25519 Witness notarizations: seq 1..50 unbroken, 0 forks, offline JWKS PASS", t["term_muted"], t["term_gold"]),
        ("  ", "PASS  12/12 TenantDO + Worker + JWKS + GO-Token tests (479 ms, 0 external deps)", t["term_ok"], t["term_ok"]),
        ("", "", t["term_muted"], t["term_muted"]),
        ("$ ", "cd daemon-go && go test -count=1 ./...", t["term_prompt"], t["term_text"]),
        ("  ", "ok  github.com/BlackBadHope/integrity-platform/daemon-go/cmd/integrity      (21/21 Go tests PASS)", t["term_ok"], t["term_ok"]),
        ("  ", "ok  .../cmd/integrityd · .../internal/{evidence,gotoken,hooks,ipc,policy}   (Go 1.23, 0 external deps)", t["term_ok"], t["term_muted"]),
        ("", "", t["term_muted"], t["term_muted"]),
        ("$ ", "node --test control-plane/tests/test_cross_language_go_e2e.mjs", t["term_prompt"], t["term_text"]),
        ("  ", "PASS  Cross-Language E2E: compiled Go integrity + integrityd <-> worker.mjs + TenantDO + Ed25519 JWKS", t["term_ok"], t["term_ok"]),
    ]

    term_rows: list[str] = []
    y = 114
    for prefix, body, c_pre, c_body in lines:
        if not prefix and not body:
            y += 12
            continue
        term_rows.append(
            f'<text x="58" y="{y}" font-family="{MONO}" font-size="13.5">'
            f'<tspan fill="{c_pre}" font-weight="700">{escape(prefix)}</tspan>'
            f'<tspan fill="{c_body}">{escape(body)}</tspan></text>'
        )
        y += 23

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 380" width="1280" height="380" role="img" aria-labelledby="title desc">
  <title id="title">Integrity Platform 2.0 Verified Stress &amp; Cross-Language E2E Output</title>
  <desc id="desc">Terminal output showing verified Node 24 TenantDO stress benchmarks, 21 Go daemon tests, and cross-language Go-to-Worker Ed25519 E2E verification.</desc>
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg0"]}"/>
      <stop offset="55%" stop-color="{t["bg1"]}"/>
      <stop offset="100%" stop-color="{t["bg2"]}"/>
    </linearGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot"]}" opacity="{t["dot_op"]}"/>
    </pattern>
  </defs>

  <rect x="1" y="1" width="1278" height="378" rx="18" fill="url(#bg)" stroke="{t["frame"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="376" rx="17" fill="url(#dots)"/>

  <!-- Terminal Window -->
  <rect x="34" y="26" width="1212" height="328" rx="12" fill="{t["term_bg"]}" stroke="{t["border_hi"]}" stroke-width="1.2"/>
  <path d="M 34 38 A 12 12 0 0 1 46 26 L 1234 26 A 12 12 0 0 1 1246 38 L 1246 66 L 34 66 Z" fill="{t["term_bar"]}"/>
  <line x1="34" y1="66" x2="1246" y2="66" stroke="#263042" stroke-width="1"/>

  <!-- Traffic lights -->
  <circle cx="58" cy="46" r="5.5" fill="#EF4444"/>
  <circle cx="78" cy="46" r="5.5" fill="#F0B429"/>
  <circle cx="98" cy="46" r="5.5" fill="#2DD4A8"/>

  <text x="640" y="50" text-anchor="middle" fill="#94A3B8" font-family="{MONO}" font-size="12" font-weight="600">integrity-platform — verified hermetic stress &amp; cross-language E2E suite (Node 24 + Go 1.23)</text>

  {"".join(term_rows)}
</svg>
'''


def build_badge(label: str, value: str, color: str) -> str:
    lw = round(est_w(label, 11.5, mono=False) + 18)
    vw = round(est_w(value, 11.5, mono=False) + 20)
    total = lw + vw
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="22" viewBox="0 0 {total} 22" role="img" aria-labelledby="title desc">
  <title id="title">{escape(label)}: {escape(value)}</title>
  <desc id="desc">Status badge showing {escape(label)} is {escape(value)}.</desc>
  <clipPath id="r"><rect width="{total}" height="22" rx="5" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{lw}" height="22" fill="#1E293B"/>
    <rect x="{lw}" width="{vw}" height="22" fill="{color}"/>
  </g>
  <g font-family="{SANS}" font-size="11.5" font-weight="600" text-anchor="middle">
    <text x="{lw / 2:.1f}" y="15" fill="#E2E8F0">{escape(label)}</text>
    <text x="{lw + vw / 2:.1f}" y="15" fill="#0B0F17">{escape(value)}</text>
  </g>
</svg>
'''


def main() -> None:
    files = {
        "banner-dark.svg": build_banner("dark"),
        "banner-light.svg": build_banner("light"),
        "architecture-dark.svg": build_architecture("dark"),
        "architecture-light.svg": build_architecture("light"),
        "demo-dark.svg": build_demo("dark"),
        "demo-light.svg": build_demo("light"),
        "badge-runtime.svg": build_badge("runtime", "Go 1.23 + Node 24", "#58A6FF"),
        "badge-deps.svg": build_badge("deps", "0 runtime deps", "#2DD4A8"),
        "badge-tests.svg": build_badge("tests", "34 passing (Go + Node E2E)", "#2DD4A8"),
        "badge-crypto.svg": build_badge("witness", "Ed25519 JWKS Offline", "#58A6FF"),
        "badge-platforms.svg": build_badge("platforms", "Linux · macOS · Windows", "#94A3B8"),
    }
    for name, content in files.items():
        path = OUT_DIR / name
        path.write_text(content, encoding="utf-8", newline="\n")
        ET.parse(path)
        print(f"OK {path.name} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
