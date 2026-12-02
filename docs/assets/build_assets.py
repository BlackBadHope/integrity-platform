#!/usr/bin/env python3
"""Deterministic stdlib SVG asset generator for Integrity Platform 2.0.

Follows the Integrity Technical Monograph design system:
- Exact GitHub-native surfaces (#0d1117 Dark / #ffffff Light)
- Single signature accent: Cobalt (#58a6ff Dark / #0969da Light)
- Semantic PASS/BLOCK colors only where semantically required
- Concentric border radii (16 -> 12 -> 6)
- Zero eyebrows, zero one-sided accent bars, zero macOS dots, zero external fonts
"""

from __future__ import annotations

from html import escape
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"

THEMES = {
    "dark": {
        "bg_canvas": "#0d1117",
        "bg_surface": "#161b22",
        "bg_elevated": "#1c2128",
        "bg_inset": "#0d1117",
        "border": "#30363d",
        "border_strong": "#484f58",
        "text_primary": "#f0f6fc",
        "text_secondary": "#9198a1",
        "text_muted": "#6e7681",
        "grid_dot": "#21262d",
        "grid_opacity": "0.45",
        "accent": "#58a6ff",
        "accent_fill": "rgba(88,166,255,0.12)",
        "accent_border": "rgba(88,166,255,0.38)",
        "pass_text": "#3fb950",
        "pass_fill": "rgba(63,185,80,0.12)",
        "pass_border": "rgba(63,185,80,0.35)",
        "block_text": "#f85149",
        "block_fill": "rgba(248,81,73,0.12)",
        "block_border": "rgba(248,81,73,0.35)",
    },
    "light": {
        "bg_canvas": "#ffffff",
        "bg_surface": "#f6f8fa",
        "bg_elevated": "#ffffff",
        "bg_inset": "#f6f8fa",
        "border": "#d0d7de",
        "border_strong": "#afb8c1",
        "text_primary": "#1f2328",
        "text_secondary": "#59636e",
        "text_muted": "#6e7781",
        "grid_dot": "#e6ebf1",
        "grid_opacity": "0.65",
        "accent": "#0969da",
        "accent_fill": "#ddf4ff",
        "accent_border": "#80ccff",
        "pass_text": "#1a7f37",
        "pass_fill": "#dafbe1",
        "pass_border": "#82e596",
        "block_text": "#cf222e",
        "block_fill": "#ffebe9",
        "block_border": "#ffaba8",
    },
}


def shield_ledger_mark(x: int, y: int, t: dict[str, str], size: int = 42) -> str:
    """Clean 1.5px-stroke geometric shield + ledger mark."""
    cx = x + size / 2
    return (
        f'<rect x="{x}" y="{y}" width="{size}" height="{size}" rx="10" '
        f'fill="{t["accent_fill"]}" stroke="{t["accent_border"]}" stroke-width="1"/>'
        f'<path d="M {cx:.1f} {y + 8:.1f} L {x + size - 9:.1f} {y + 13:.1f} '
        f'V {y + 23:.1f} C {x + size - 9:.1f} {y + 29.5:.1f} {cx:.1f} {y + 33.5:.1f} {cx:.1f} {y + 33.5:.1f} '
        f'C {cx:.1f} {y + 33.5:.1f} {x + 9:.1f} {y + 29.5:.1f} {x + 9:.1f} {y + 23:.1f} '
        f'V {y + 13:.1f} Z" fill="none" stroke="{t["accent"]}" stroke-width="1.6" stroke-linejoin="round"/>'
        f'<line x1="{cx - 5:.1f}" y1="{y + 18:.1f}" x2="{cx + 5:.1f}" y2="{y + 18:.1f}" stroke="{t["accent"]}" stroke-width="1.5" stroke-linecap="round"/>'
        f'<line x1="{cx - 5:.1f}" y1="{y + 22.5:.1f}" x2="{cx + 3:.1f}" y2="{y + 22.5:.1f}" stroke="{t["accent"]}" stroke-width="1.5" stroke-linecap="round"/>'
    )


def pill(
    x: int,
    y: int,
    text: str,
    t: dict[str, str],
    *,
    variant: str = "neutral",
    width: int | None = None,
    height: int = 24,
    font_size: float = 11.5,
) -> tuple[str, int]:
    w = width if width is not None else max(54, int(len(text) * (font_size * 0.62) + 20))
    if variant == "accent":
        fill, stroke, fg = t["accent_fill"], t["accent_border"], t["accent"]
    elif variant == "pass":
        fill, stroke, fg = t["pass_fill"], t["pass_border"], t["pass_text"]
    elif variant == "block":
        fill, stroke, fg = t["block_fill"], t["block_border"], t["block_text"]
    else:
        fill, stroke, fg = t["bg_inset"], t["border"], t["text_secondary"]
    svg = (
        f'<rect x="{x}" y="{y}" width="{w}" height="{height}" rx="6" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="1"/>'
        f'<text x="{x + w / 2:.1f}" y="{y + height / 2 + font_size * 0.35:.1f}" '
        f'text-anchor="middle" font-family="{MONO}" font-size="{font_size}" '
        f'font-weight="600" fill="{fg}">{escape(text)}</text>'
    )
    return svg, w


def build_hero(theme_name: str) -> str:
    t = THEMES[theme_name]
    p1, w1 = pill(44, 212, "Go 1.23 + Node 24", t, variant="accent", width=148)
    p2, w2 = pill(44 + w1 + 10, 212, "0 runtime deps", t, width=124)
    p3, _ = pill(44 + w1 + 10 + w2 + 10, 212, "34 tests passing", t, variant="pass", width=136)

    p_ipc, _ = pill(1012, 48, "IPC <2ms", t, variant="accent", width=84, height=22, font_size=11.0)
    p_block, _ = pill(572, 134, "BLOCK", t, variant="block", width=62, height=22, font_size=11.0)
    p_pass, _ = pill(572, 272, "PASS", t, variant="pass", width=56, height=22, font_size=11.0)

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 400" role="img" aria-label="Integrity Platform 2.0 — Local Go Execution Firewall and Offline Ed25519 JWKS Witness">
  <defs>
    <pattern id="ip-grid-{theme_name}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="1" fill="{t["grid_dot"]}" opacity="{t["grid_opacity"]}"/>
    </pattern>
  </defs>

  <rect width="1160" height="400" fill="{t["bg_canvas"]}"/>
  <rect x="16" y="16" width="1128" height="368" rx="16" fill="{t["bg_surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="17" y="17" width="1126" height="366" rx="15" fill="url(#ip-grid-{theme_name})"/>

  <!-- Left Editorial Column -->
  {shield_ledger_mark(44, 48, t, 42)}
  <text x="102" y="66" font-family="{SANS}" font-size="24" font-weight="700" letter-spacing="-0.02em" fill="{t["text_primary"]}">Integrity Platform 2.0</text>
  <text x="102" y="88" font-family="{SANS}" font-size="14.5" font-weight="600" fill="{t["accent"]}">Execution Firewall · TenantDO SQLite · Ed25519 Witness</text>

  <text x="44" y="132" font-family="{SANS}" font-size="14" fill="{t["text_secondary"]}">Sub-2ms local Go execution firewall (integrityd), single-use</text>
  <text x="44" y="154" font-family="{SANS}" font-size="14" fill="{t["text_secondary"]}">Ed25519 JIT GO-Tokens, and linearizable Durable Object state.</text>
  <text x="44" y="182" font-family="{SANS}" font-size="13" fill="{t["text_muted"]}">Zero vendor backdoor · 500/500 heartbeats · Offline JWKS audit</text>

  {p1}
  {p2}
  {p3}

  <!-- Quick Verify Command Box -->
  <rect x="44" y="256" width="484" height="104" rx="12" fill="{t["bg_inset"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="62" y="280" font-family="{MONO}" font-size="11.5" fill="{t["text_muted"]}"># Verify 34 hermetic tests (21 Go + 13 Node 24)</text>
  <text x="62" y="302" font-family="{MONO}" font-size="12" fill="{t["accent"]}">$</text>
  <text x="76" y="302" font-family="{MONO}" font-size="12" fill="{t["text_primary"]}">node --test control-plane/tests/test_tenant_do.mjs</text>
  <text x="62" y="324" font-family="{MONO}" font-size="12" fill="{t["accent"]}">$</text>
  <text x="76" y="324" font-family="{MONO}" font-size="12" fill="{t["text_primary"]}">(cd daemon-go &amp;&amp; go test -v ./...)</text>
  <text x="62" y="346" font-family="{MONO}" font-size="12" fill="{t["accent"]}">$</text>
  <text x="76" y="346" font-family="{MONO}" font-size="12" fill="{t["text_primary"]}">node --test control-plane/tests/test_cross_language_go_e2e.mjs</text>

  <!-- Right Structured Policy Gate + Witness Proof -->
  <rect x="552" y="40" width="564" height="320" rx="12" fill="{t["bg_elevated"]}" stroke="{t["border"]}" stroke-width="1"/>
  <line x1="552" y1="78" x2="1116" y2="78" stroke="{t["border"]}" stroke-width="1"/>
  <text x="572" y="63" font-family="{MONO}" font-size="12" font-weight="600" fill="{t["text_secondary"]}">integrityd · policy gate &amp; offline witness</text>
  {p_ipc}

  <!-- Block Proof -->
  <text x="572" y="106" font-family="{SANS}" font-size="13" font-weight="600" fill="{t["text_primary"]}">PreToolUse Execution Firewall</text>
  <text x="572" y="124" font-family="{MONO}" font-size="11.5" fill="{t["text_muted"]}">$ echo &apos;{{"command":"terraform apply plan.out"}}&apos; | integrity hook</text>
  {p_block}
  <text x="646" y="149" font-family="{MONO}" font-size="12" fill="{t["text_primary"]}">Requires Ed25519 JIT GO-Token (IGOT+jwt)</text>
  <text x="572" y="176" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Killswitch CAS: tighten-only (OPEN -&gt; KILL); vendor override 403.</text>
  <text x="572" y="196" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Single-use nonce guard persists across DO restarts (409 replay).</text>

  <line x1="572" y1="214" x2="1096" y2="214" stroke="{t["border"]}" stroke-width="1"/>

  <!-- Offline Verify Proof -->
  <text x="572" y="240" font-family="{SANS}" font-size="13" font-weight="600" fill="{t["text_primary"]}">Offline Third-Party Ed25519 JWKS Witness</text>
  <text x="572" y="258" font-family="{MONO}" font-size="11.5" fill="{t["text_muted"]}">$ node control-plane/cli/integrity-verify.mjs --chain host.json</text>
  {p_pass}
  <text x="640" y="287" font-family="{MONO}" font-size="12" fill="{t["text_primary"]}">50/50 monotonic receipts · 0 forks · offline JWKS</text>
  <text x="572" y="314" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">TenantDO SQLite: 500/500 concurrent heartbeats, 0% loss.</text>
  <text x="572" y="334" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">1-byte tamper detection fails immediately with exit 1.</text>
</svg>
'''


def build_architecture(theme_name: str) -> str:
    t = THEMES[theme_name]

    c1_chip, _ = pill(314, 120, "5 IDEs", t, width=56, height=22, font_size=11.0)
    c1_meta, _ = pill(60, 232, "UDS (POSIX) · loopback (Win)", t, width=308, height=24, font_size=11.5)

    c2_chip, _ = pill(676, 120, "<2ms", t, variant="accent", width=56, height=22, font_size=11.0)
    c2_meta, _ = pill(426, 232, "Go 1.23 · 21 tests · 0 deps", t, width=308, height=24, font_size=11.5)

    c3_chip, _ = pill(1026, 120, "Ed25519", t, variant="accent", width=74, height=22, font_size=11.0)
    c3_meta, _ = pill(792, 232, "POST /api/v2/go/verify-nonce", t, width=308, height=24, font_size=11.5)

    c4_chip, _ = pill(424, 336, "ACID Control Plane", t, variant="accent", width=130, height=22, font_size=11.0)
    c4_meta, _ = pill(60, 448, "500/500 heartbeats · 0% loss · OCSF v1.3 NDJSON", t, width=494, height=24, font_size=11.5)

    c5_chip, _ = pill(986, 336, "3rd-Party Audit", t, variant="pass", width=114, height=22, font_size=11.0)
    c5_meta, _ = pill(606, 448, "node control-plane/cli/integrity-verify.mjs", t, width=494, height=24, font_size=11.5)

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 524" role="img" aria-label="Integrity Platform 2.0 Architecture — Local Go Firewall, JIT GO-Tokens, TenantDO SQLite, and Offline Ed25519 Witness">
  <defs>
    <pattern id="arch-grid-{theme_name}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="1" fill="{t["grid_dot"]}" opacity="{t["grid_opacity"]}"/>
    </pattern>
    <marker id="arch-arrow-{theme_name}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="{t["accent"]}"/>
    </marker>
  </defs>

  <rect width="1160" height="524" fill="{t["bg_canvas"]}"/>
  <rect x="16" y="16" width="1128" height="492" rx="16" fill="{t["bg_surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="17" y="17" width="1126" height="490" rx="15" fill="url(#arch-grid-{theme_name})"/>

  <!-- Header -->
  <text x="44" y="54" font-family="{SANS}" font-size="22" font-weight="700" letter-spacing="-0.02em" fill="{t["text_primary"]}">Platform 2.0 Execution Firewall &amp; Witness Architecture</text>
  <text x="44" y="76" font-family="{SANS}" font-size="13.5" fill="{t["text_secondary"]}">Two-row architecture separating sub-2ms local enforcement from linearizable Durable Object SQLite state and offline verification.</text>

  <!-- Row 1: Local Enforcement Plane (3 spacious cards, w=340 each) -->
  <text x="44" y="100" font-family="{MONO}" font-size="12" font-weight="600" fill="{t["accent"]}">Row 1 · Endpoint Enforcement Plane (Local Host)</text>

  <!-- Card 1 -->
  <rect x="44" y="108" width="340" height="164" rx="12" fill="{t["bg_elevated"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="60" y="136" font-family="{SANS}" font-size="14.5" font-weight="700" fill="{t["text_primary"]}">1. Agent Host &amp; IDE Hooks</text>
  {c1_chip}
  <text x="60" y="164" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Claude Code, Cursor, Codex, Gemini,</text>
  <text x="60" y="185" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">and Antigravity PreToolUse shims.</text>
  <text x="60" y="206" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Streams tool payloads over local IPC.</text>
  {c1_meta}

  <line x1="384" y1="190" x2="406" y2="190" stroke="{t["accent"]}" stroke-width="1.6" marker-end="url(#arch-arrow-{theme_name})"/>

  <!-- Card 2 -->
  <rect x="410" y="108" width="340" height="164" rx="12" fill="{t["bg_elevated"]}" stroke="{t["accent_border"]}" stroke-width="1"/>
  <text x="426" y="136" font-family="{SANS}" font-size="14.5" font-weight="700" fill="{t["text_primary"]}">2. Local Go integrityd</text>
  {c2_chip}
  <text x="426" y="164" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Zero-dependency Go 1.23 firewall.</text>
  <text x="426" y="185" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Evaluates unified policy &amp; redaction.</text>
  <text x="426" y="206" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Checks .git/index SHA-256 evidence.</text>
  {c2_meta}

  <line x1="750" y1="190" x2="772" y2="190" stroke="{t["accent"]}" stroke-width="1.6" marker-end="url(#arch-arrow-{theme_name})"/>

  <!-- Card 3 -->
  <rect x="776" y="108" width="340" height="164" rx="12" fill="{t["bg_elevated"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="792" y="136" font-family="{SANS}" font-size="14.5" font-weight="700" fill="{t["text_primary"]}">3. JIT GO-Token &amp; CAS</text>
  {c3_chip}
  <text x="792" y="164" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Verifies single-use IGOT+jwt tokens.</text>
  <text x="792" y="185" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Consumes nonce once (409 replay).</text>
  <text x="792" y="206" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Enforces tighten-only killswitch CAS.</text>
  {c3_meta}

  <!-- Connector Row 1 -> Row 2 -->
  <path d="M 946 272 V 296 H 460 V 320" fill="none" stroke="{t["accent"]}" stroke-width="1.6" marker-end="url(#arch-arrow-{theme_name})"/>
  <text x="703" y="290" text-anchor="middle" font-family="{MONO}" font-size="11.5" fill="{t["text_muted"]}">HTTPS v2 · heartbeats, nonce consume &amp; witness notarization</text>

  <!-- Row 2: Control Plane & Offline Witness (2 wide cards, w=526 each) -->
  <text x="44" y="316" font-family="{MONO}" font-size="12" font-weight="600" fill="{t["accent"]}">Row 2 · Linearizable Control Plane &amp; Offline Audit</text>

  <!-- Card 4 -->
  <rect x="44" y="324" width="526" height="164" rx="12" fill="{t["bg_elevated"]}" stroke="{t["accent_border"]}" stroke-width="1"/>
  <text x="60" y="352" font-family="{SANS}" font-size="14.5" font-weight="700" fill="{t["text_primary"]}">4. Cloudflare TenantDO SQLite</text>
  {c4_chip}
  <text x="60" y="380" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Per-tenant linearizable Durable Object with atomic transactionSync.</text>
  <text x="60" y="401" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Enforces host quotas (403), billing provisioning &amp; allowlisted CORS.</text>
  <text x="60" y="422" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Blocks vendor overrides (403 VENDOR_BACKDOOR_FORBIDDEN).</text>
  {c4_meta}

  <line x1="570" y1="406" x2="586" y2="406" stroke="{t["accent"]}" stroke-width="1.6" marker-end="url(#arch-arrow-{theme_name})"/>

  <!-- Card 5 -->
  <rect x="590" y="324" width="526" height="164" rx="12" fill="{t["bg_elevated"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="606" y="352" font-family="{SANS}" font-size="14.5" font-weight="700" fill="{t["text_primary"]}">5. Offline Ed25519 JWKS Witness</text>
  {c5_chip}
  <text x="606" y="380" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">Public /.well-known/jwks.json key rotation + monotonic seq 1..N chain.</text>
  <text x="606" y="401" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">External auditors verify receipts with zero API keys or network calls.</text>
  <text x="606" y="422" font-family="{SANS}" font-size="12.5" fill="{t["text_secondary"]}">1-byte tamper detection fails immediately with non-zero exit code.</text>
  {c5_meta}
</svg>
'''


def build_demo(theme_name: str) -> str:
    t = THEMES[theme_name]
    p_status, _ = pill(930, 29, "Go 1.23 + Node 24 · 34/34 PASS", t, variant="pass", width=196, height=24, font_size=11.0)

    lines = [
        ("cmd", "$ node --test control-plane/tests/test_tenant_do.mjs"),
        ("ok",  "ok 1 - 500 concurrent heartbeats (500/500 persisted, 0% loss)"),
        ("ok",  "ok 2 - 20 Pro-plan hosts (3 accepted, 17 -> 403 QUOTA)"),
        ("ok",  "ok 3 - 50 concurrent witness receipts (seq 1..50, 0 forks)"),
        ("ok",  "ok 4 - Ed25519 JWKS rotation + 1-byte tamper fail (exit 1)"),
        ("ok",  "ok 5 - JIT GO-Token nonce replay guard (200 -> 409 REPLAY)"),
        ("ok",  "ok 6 - Killswitch CAS + 403 VENDOR_BACKDOOR_FORBIDDEN"),
        ("dim", "# tests 12 | pass 12 | fail 0"),
        ("cmd", "$ (cd daemon-go && go test -v ./...)"),
        ("ok",  "PASS  internal/ipc, gotoken, policy, evidence, hooks (21 tests)"),
        ("cmd", "$ node --test control-plane/tests/test_cross_language_go_e2e.mjs"),
        ("ok",  "ok 1 - Go binary <-> worker.mjs + TenantDO Ed25519 E2E PASS"),
    ]

    term_svg: list[str] = []
    for i, (kind, text) in enumerate(lines):
        ly = 104 + i * 22
        if kind == "cmd":
            color, weight = t["accent"], "600"
        elif kind == "ok":
            color, weight = t["pass_text"], "500"
        else:
            color, weight = t["text_muted"], "500"
        term_svg.append(
            f'<text x="54" y="{ly}" font-family="{MONO}" font-size="12.5" '
            f'font-weight="{weight}" fill="{color}">{escape(text)}</text>'
        )

    summary_rows = [
        ("Control Plane (Node 24)", "12/12 PASS · node:sqlite + Web Crypto"),
        ("Endpoint Daemon (Go 1.23)", "21/21 PASS · 0 external deps"),
        ("Cross-Language E2E", "1/1 PASS · Go binary <-> Worker"),
        ("Security Invariants", "0 TOCTOU · 0 forks · 403 backdoor ban"),
    ]
    rows_svg: list[str] = []
    for idx, (head, detail) in enumerate(summary_rows):
        ry = 122 + idx * 60
        rows_svg.append(
            f'<rect x="796" y="{ry}" width="310" height="50" rx="6" fill="{t["bg_inset"]}" stroke="{t["border"]}" stroke-width="1"/>'
            f'<text x="810" y="{ry + 21}" font-family="{SANS}" font-size="12.5" font-weight="600" fill="{t["text_primary"]}">{escape(head)}</text>'
            f'<text x="810" y="{ry + 39}" font-family="{MONO}" font-size="11.5" fill="{t["text_secondary"]}">{escape(detail)}</text>'
        )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 400" role="img" aria-label="Integrity Platform 2.0 Verified Live Test Suite Output">
  <rect width="1160" height="400" fill="{t["bg_canvas"]}"/>
  <rect x="16" y="16" width="1128" height="368" rx="16" fill="{t["bg_surface"]}" stroke="{t["border"]}" stroke-width="1"/>

  <!-- Clean Swiss Terminal Rail (Zero macOS dots) -->
  <line x1="16" y1="62" x2="1144" y2="62" stroke="{t["border"]}" stroke-width="1"/>
  <text x="36" y="45" font-family="{MONO}" font-size="12.5" font-weight="600" fill="{t["text_secondary"]}">integrity-platform · verified hermetic stress &amp; E2E suite</text>
  {p_status}

  <!-- Left Terminal Stream -->
  <rect x="36" y="78" width="724" height="288" rx="12" fill="{t["bg_inset"]}" stroke="{t["border"]}" stroke-width="1"/>
  {''.join(term_svg)}

  <!-- Right Structured Summary Panel -->
  <rect x="778" y="78" width="346" height="288" rx="12" fill="{t["bg_elevated"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="796" y="106" font-family="{SANS}" font-size="14" font-weight="700" fill="{t["text_primary"]}">Verified Suite Guarantees</text>
  {''.join(rows_svg)}
</svg>
'''


def build_banner(theme_name: str) -> str:
    t = THEMES[theme_name]
    p_right, _ = pill(816, 78, "Go 1.23 + Node 24 · 34 tests PASS", t, variant="accent", width=296, height=28, font_size=12.0)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 180" role="img" aria-label="Integrity Platform 2.0">
  <defs>
    <pattern id="ip-ban-{theme_name}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="1" fill="{t["grid_dot"]}" opacity="{t["grid_opacity"]}"/>
    </pattern>
  </defs>
  <rect width="1160" height="180" fill="{t["bg_canvas"]}"/>
  <rect x="16" y="16" width="1128" height="148" rx="16" fill="{t["bg_surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="17" y="17" width="1126" height="146" rx="15" fill="url(#ip-ban-{theme_name})"/>
  {shield_ledger_mark(48, 69, t, 42)}
  <text x="108" y="86" font-family="{SANS}" font-size="24" font-weight="700" letter-spacing="-0.02em" fill="{t["text_primary"]}">Integrity Platform 2.0</text>
  <text x="108" y="112" font-family="{SANS}" font-size="14" fill="{t["text_secondary"]}">Local &lt;2ms Go execution firewall, Cloudflare TenantDO SQLite &amp; offline Ed25519 JWKS witness.</text>
  {p_right}
</svg>
'''


def build_badge(label: str, value: str, *, tone: str = "neutral") -> str:
    lw = max(56, int(len(label) * 6.9 + 20))
    rw = max(46, int(len(value) * 6.9 + 20))
    total = lw + rw
    if tone == "accent":
        val_color = "#58a6ff"
    elif tone == "pass":
        val_color = "#3fb950"
    else:
        val_color = "#e6edf3"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="24" viewBox="0 0 {total} 24" role="img" aria-label="{escape(label)}: {escape(value)}">
  <rect x="0.5" y="0.5" width="{total - 1}" height="23" rx="6" fill="#161b22" stroke="#30363d" stroke-width="1"/>
  <rect x="{lw}" y="1" width="{rw - 1}" height="22" rx="5" fill="#0d1117"/>
  <rect x="{lw}" y="1" width="6" height="22" fill="#0d1117"/>
  <line x1="{lw}" y1="1" x2="{lw}" y2="23" stroke="#30363d" stroke-width="1"/>
  <text x="{lw / 2:.1f}" y="16" text-anchor="middle" font-family="{SANS}" font-size="11.5" font-weight="500" fill="#9198a1">{escape(label)}</text>
  <text x="{lw + rw / 2:.1f}" y="16" text-anchor="middle" font-family="{MONO}" font-size="11.5" font-weight="600" fill="{val_color}">{escape(value)}</text>
</svg>
'''


def main() -> None:
    for theme in ("dark", "light"):
        (OUT_DIR / f"hero-{theme}.svg").write_text(build_hero(theme), encoding="utf-8")
        (OUT_DIR / f"architecture-{theme}.svg").write_text(build_architecture(theme), encoding="utf-8")
        (OUT_DIR / f"demo-{theme}.svg").write_text(build_demo(theme), encoding="utf-8")
        (OUT_DIR / f"banner-{theme}.svg").write_text(build_banner(theme), encoding="utf-8")

    badges = {
        "badge-runtime.svg": ("Runtime", "Go 1.23 + Node 24", "accent"),
        "badge-deps.svg": ("Dependencies", "0 runtime deps", "neutral"),
        "badge-tests.svg": ("Tests", "34 passing (Go + Node)", "pass"),
        "badge-crypto.svg": ("Witness", "Ed25519 JWKS Offline", "accent"),
        "badge-platforms.svg": ("Platforms", "Linux · macOS · Windows", "neutral"),
    }
    for filename, (k, v, tone) in badges.items():
        (OUT_DIR / filename).write_text(build_badge(k, v, tone=tone), encoding="utf-8")

    print(f"Generated {len(badges) + 8} SVGs in {OUT_DIR}")


if __name__ == "__main__":
    main()
