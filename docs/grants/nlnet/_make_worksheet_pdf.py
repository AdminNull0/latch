"""Generate NLnet worksheet PDF: full Latch context + blank form fields."""
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Table,
    TableStyle,
)

out = Path(__file__).with_name("NLnet_Latch_Worksheet.pdf")

doc = SimpleDocTemplate(
    str(out),
    pagesize=A4,
    leftMargin=14 * mm,
    rightMargin=14 * mm,
    topMargin=12 * mm,
    bottomMargin=12 * mm,
)

styles = getSampleStyleSheet()
h1 = ParagraphStyle("h1x", parent=styles["Heading1"], fontSize=15, spaceAfter=6, spaceBefore=0)
h2 = ParagraphStyle(
    "h2x", parent=styles["Heading2"], fontSize=11, spaceBefore=9, spaceAfter=3
)
h3 = ParagraphStyle(
    "h3x", parent=styles["Heading3"], fontSize=10, spaceBefore=6, spaceAfter=2
)
body = ParagraphStyle("bodyx", parent=styles["Normal"], fontSize=8.5, leading=11, spaceAfter=3)
hint = ParagraphStyle(
    "hint",
    parent=styles["Normal"],
    fontSize=7.5,
    leading=9.5,
    textColor=colors.HexColor("#444444"),
    spaceAfter=2,
)
bullet = ParagraphStyle(
    "bullet", parent=styles["Normal"], fontSize=8.5, leading=11, leftIndent=8, spaceAfter=1
)
blank = ParagraphStyle("blank", parent=styles["Normal"], fontSize=8.5, leading=13, spaceAfter=1)
pre = ParagraphStyle("pre", fontName="Courier", fontSize=7.5, leading=9.5)
warn = ParagraphStyle(
    "warn",
    parent=styles["Normal"],
    fontSize=8,
    leading=10,
    textColor=colors.HexColor("#7a1f1f"),
    spaceAfter=4,
)


def lines(n=5):
    return [Paragraph("_" * 100, blank) for _ in range(n)]


def hr():
    return HRFlowable(width="100%", thickness=0.4, color=colors.grey, spaceBefore=4, spaceAfter=6)


def status_table():
    data = [
        [Paragraph("<b>Piece</b>", body), Paragraph("<b>State</b>", body)],
        [
            Paragraph("Identity Ed25519 + signed invites + framing", body),
            Paragraph("Implemented (Python + Node) + tests", body),
        ],
        [
            Paragraph("Local two-peer TCP handoff demo", body),
            Paragraph("Implemented (examples/two-peer)", body),
        ],
        [
            Paragraph("TLS 1.3 channel (peer_id in cert CN)", body),
            Paragraph("Implemented (Python + Node) + tests", body),
        ],
        [
            Paragraph("Cross-lang invite vectors (Python ↔ Node)", body),
            Paragraph("Implemented (scripts/cross_lang_invite.mjs → CROSS_LANG_OK)", body),
        ],
        [
            Paragraph("Two-container protocol test (Docker)", body),
            Paragraph("Compose ready — L1, NOT NAT proof (CONTAINER_E2E_OK)", body),
        ],
        [
            Paragraph("Noise XX / QUIC / real NAT-DHT", body),
            Paragraph("Not yet", body),
        ],
    ]
    t = Table(data, colWidths=[95 * mm, 85 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return t


def tier_table():
    data = [
        [
            Paragraph("<b>Tier</b>", body),
            Paragraph("<b>Setup</b>", body),
            Paragraph("<b>What you may claim</b>", body),
        ],
        [
            Paragraph("L0", body),
            Paragraph("Two processes on localhost", body),
            Paragraph("Local demo / unit+integration", body),
        ],
        [
            Paragraph("L1", body),
            Paragraph("Two containers, one host", body),
            Paragraph("Isolated peers; protocol across containers", body),
        ],
        [
            Paragraph("L2", body),
            Paragraph("Two hosts/VPS, UDP open", body),
            Paragraph("Real DHT/STUN/hole-punch measurements", body),
        ],
    ]
    t = Table(data, colWidths=[18 * mm, 70 * mm, 92 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return t


def budget_table():
    data = [
        [
            Paragraph("<b>Task (example only)</b>", body),
            Paragraph("<b>Days</b>", body),
            Paragraph("<b>Notes</b>", body),
        ],
        [
            Paragraph("Threat model + invite hardening", body),
            Paragraph("15", body),
            Paragraph("anti-replay, scope enforcement", body),
        ],
        [
            Paragraph("Two-host NAT measurement harness + docs", body),
            Paragraph("20", body),
            Paragraph("L2 evidence; relay fallback notes", body),
        ],
        [
            Paragraph("Cross-lang conformance expansion + CI", body),
            Paragraph("10", body),
            Paragraph("vectors, packaging prep", body),
        ],
        [
            Paragraph("Docs + five-minute install", body),
            Paragraph("8", body),
            Paragraph("PyPI/npm when ready", body),
        ],
        [
            Paragraph("Contingency / expenses", body),
            Paragraph("—", body),
            Paragraph("e.g. 2× VPS €20–40/mo", body),
        ],
    ]
    t = Table(data, colWidths=[85 * mm, 18 * mm, 77 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return t


story = []

# --- Cover ---
story.append(Paragraph("Latch × NLnet Restack — context pack + fill-in worksheet", h1))
story.append(
    Paragraph(
        "<b>Official form (submit here):</b> https://nlnet.nl/propose/ · "
        "<b>Deadline:</b> 2027-01-03 12:00 CET · <b>Fund:</b> Restack Fund · "
        "<b>Token:</b> email token-request@nlnet.nl",
        body,
    )
)
story.append(
    Paragraph(
        "This PDF is a worksheet + project context. It is <b>not</b> the official application. "
        "Write answers in <b>English, in your own words</b>, then copy into the website. "
        "NLnet forbids AI-authored proposals — blanks below stay empty on purpose.",
        warn,
    )
)
story.append(hr())

# --- Project identity ---
story.append(Paragraph("1. Project identity", h2))
for line in [
    "<b>Name:</b> Latch — open agent-to-agent P2P communication infrastructure",
    "<b>One-liner:</b> Direct channel between agents on different machines via a signed invite — no central server required",
    "<b>Repo:</b> https://github.com/AdminNull0/latch",
    "<b>Licenses:</b> dual MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE)",
    "<b>Applicant:</b> Victor Alonso Altamirano Izquierdo · Individual · Mexico · GitHub AdminNull0",
    "<b>Track branch:</b> grant/nlnet-restack",
    "<b>Invite scheme (planned):</b> latch://join/&lt;token&gt;",
]:
    story.append(Paragraph(f"• {line}", bullet))

story.append(Paragraph("Layers", h3))
story.append(
    Paragraph(
        "<b>Layer 1 (this repo / NLnet scope):</b> public SDK + daemon + protocol — grants/sponsors. "
        "<b>Layer 2 (out of scope for NLnet):</b> private premium fleet/bridges/hosted relay.",
        body,
    )
)

story.append(Paragraph("Repo layout", h3))
story.append(
    Preformatted(
        "packages/python/   Python SDK + CLI\n"
        "packages/node/     Node SDK mirror (@latch/sdk)\n"
        "examples/two-peer/ Local demos (Python + Node)\n"
        "scripts/           Cross-lang invite vectors\n"
        "docker/            L1 container test\n"
        "spec/              Protocol notes / vectors\n"
        "docs/              Testing + getting started + grants",
        pre,
    )
)

# --- Status ---
story.append(Paragraph("2. Honest status (what exists today)", h2))
story.append(status_table())
story.append(Spacer := Paragraph("", body))  # noqa - keep simple
story.append(
    Paragraph(
        "Demo expectation: ending <b>OK</b> with task.result done=3, pending=2, files_edited=2, errors=1. "
        "TLS demo = real TLS 1.3; cleartext v1 = local/lab-only.",
        hint,
    )
)

story.append(Paragraph("Quick commands (for your own verification)", h3))
story.append(
    Preformatted(
        "cd packages/python && pip install -e \".[dev]\" && pytest -q\n"
        "python ../../examples/two-peer/run_demo.py\n"
        "python ../../examples/two-peer/run_demo_tls.py\n"
        "cd packages/node && npm install && npm test\n"
        "node ../../examples/two-peer/run_demo_node.mjs\n"
        "node scripts/cross_lang_invite.mjs   # expect CROSS_LANG_OK\n"
        "docker compose -f docker/docker-compose.yml up --build --abort-on-container-exit",
        pre,
    )
)

story.append(PageBreak())

# --- Testing honesty ---
story.append(Paragraph("3. Testing honesty (L0 / L1 / L2)", h2))
story.append(tier_table())
story.append(
    Paragraph(
        "CI and Day-1 demos = <b>L0 + L1 only</b>. Docker bridge shares one host outbound IP — "
        "never claim hole-punch / two-network NAT from container tests. Label those results "
        "<b>container-bridge</b>, not <b>two-machine internet</b>.",
        body,
    )
)

# --- Exists / not ---
story.append(Paragraph("4. Verified facts you may cite", h2))
story.append(Paragraph("Exists (runnable)", h3))
for x in [
    "Python: Ed25519 identity, signed scoped expiring invites, length-prefixed JSON framing, TCP peers, TLS 1.3 with cert CN = peer_id",
    "Node (@latch/sdk): same protocol surface; local demos + tests",
    "Cross-language invite conformance → CROSS_LANG_OK",
    "Docker Compose L1 same-host → CONTAINER_E2E_OK (not two-network NAT)",
    "Docs: docs/testing.md, docs/reproducibility.md, SECURITY.md",
    "CI: .github/workflows/ci.yml (Python + Node + cross-lang)",
]:
    story.append(Paragraph(f"• {x}", bullet))

story.append(Paragraph("Does NOT exist yet — do not claim", h3))
for x in [
    "Measured STUN/hole-punch/DHT success rates on two real networks (L2)",
    "Noise XX / QUIC transport",
    "Store-and-forward mailbox",
    "Mutual TLS defaults / production cert pinning",
    "Published PyPI / npm packages with stranger install path",
    "External production users or pilots",
    "Completed security audit",
]:
    story.append(Paragraph(f"• {x}", bullet))

story.append(Paragraph("Suggested Restack-funded technical work (pick a finishable subset)", h3))
for i, x in enumerate(
    [
        "Harden identity/invite path (anti-replay notes, scope enforcement, threat model v1)",
        "Real two-host NAT measurements + relay fallback documentation",
        "Optional Noise or QUIC path with Python↔Node conformance",
        "Packaging (PyPI/npm) + five-minute install docs",
        "Mailbox MVP with ≥1 backend",
    ],
    1,
):
    story.append(Paragraph(f"{i}. {x}", bullet))

# --- Framing ---
story.append(Paragraph("5. Restack framing rules", h2))
story.append(
    Paragraph(
        "<b>Use:</b> open internet stack, P2P, local-first, peer identity, capability invites, "
        "encrypted transport, interoperable open standards, dual open licenses.",
        body,
    )
)
story.append(
    Paragraph(
        "<b>Avoid as primary pitch:</b> “AI product”, “agent platform SaaS”, “LLM app”. "
        "NLnet wants open-internet technical development, not an AI app pitch.",
        body,
    )
)
story.append(
    Paragraph(
        "<b>Hard constraints:</b> (1) frame as open internet/P2P infra · "
        "(2) humans write the proposal · "
        "(3) declare AI assistance in the existing codebase · "
        "(4) check European dimension / Horizon Europe eligibility from Mexico before submit.",
        body,
    )
)

story.append(PageBreak())

# --- Comparators ---
story.append(Paragraph("6. Related efforts (research list — you write the comparison prose)", h2))
story.append(Paragraph("Peer / transport", h3))
for x in [
    "<b>libp2p</b> — modular P2P (IPFS); heavy surface; not invite-scoped agent handoffs by default",
    "<b>Noise Protocol Framework</b> — handshake patterns; Latch uses TLS today, Noise optional later",
    "<b>WireGuard / Noise_IK tunnels</b> — host VPN, not agent capability invites",
    "<b>WebRTC datachannels</b> — browser NAT traversal; different threat model",
    "<b>Tor / onion services</b> — censorship resistance; higher latency; different UX",
]:
    story.append(Paragraph(f"• {x}", bullet))
story.append(Paragraph("Messaging / collab", h3))
for x in [
    "<b>Matrix / XMPP</b> — federated messaging; server-centric by default",
    "<b>Secure Scuttlebutt / Nostr</b> — gossip / relays; different consistency model",
]:
    story.append(Paragraph(f"• {x}", bullet))
story.append(Paragraph("Agent tooling (adjacent, not replacements)", h3))
for x in [
    "<b>MCP</b> — tool protocol to a host; does not replace peer identity + direct channel",
    "<b>A2A / vendor agent buses</b> — often centralised; Latch Layer 1 is server-optional",
]:
    story.append(Paragraph(f"• {x}", bullet))
story.append(Paragraph("What Latch may claim as different (only if true)", h3))
for x in [
    "Signed capability invites (scopes + expiry) as the join primitive",
    "Dual-language conformance (Python ↔ Node) from day one",
    "Explicit L0/L1/L2 testing honesty in docs",
    "Dual MIT/Apache commons Layer 1",
]:
    story.append(Paragraph(f"• {x}", bullet))

# --- Budget sketch ---
story.append(Paragraph("7. Budget sketch (OPTIONAL — rewrite every number yourself)", h2))
story.append(
    Paragraph(
        "Example request band: <b>€35,000</b> (first grant €5k–€50k). NLnet asks for tasks, effort, and <b>your</b> rate.",
        body,
    )
)
story.append(budget_table())
story.append(
    Paragraph(
        "Pick a daily/hourly rate you can defend. Do not copy an invented rate without thinking.",
        hint,
    )
)

# --- Other funding / AI / contact hints ---
story.append(Paragraph("8. Other funding / AI / contact (facts for the form)", h2))
story.append(
    Paragraph(
        "<b>Other funding (honest):</b> Mozilla Fellowship LOI submitted Dec 2026; "
        "Catalyst Exploratory draft in progress; no Latch funding received yet. "
        "NLnet funds only public Layer 1 technical work.",
        body,
    )
)
story.append(
    Paragraph(
        "<b>AI writing this proposal?</b> → No (if you typed it). "
        "<b>Codebase has AI-generated code?</b> → Yes — coding assistants helped; you review/test; conformance tests gate merges.",
        body,
    )
)
story.append(
    Paragraph(
        "<b>Contact (prefilled where known):</b> Name Victor Alonso Altamirano Izquierdo · "
        "Email admin.null0@proton.me (same address used for the security token) · "
        "Type Individual · Country Mexico · Phone + Security token = fill below / on the website.",
        body,
    )
)

story.append(PageBreak())

# --- FILL-IN SECTION ---
story.append(Paragraph("9. Fill-in section — copy these answers into nlnet.nl/propose", h1))
story.append(
    Paragraph(
        "Write in English. Stay within character limits. Use sections 1–8 as source material — do not invent users/NAT/PyPI.",
        warn,
    )
)

story.append(Paragraph("A. Fund", h2))
story.append(Paragraph("Restack Fund  (pre-selected)", body))

story.append(Paragraph("B. Proposal title", h2))
story.append(Paragraph("Short English title.", hint))
story.extend(lines(2))

story.append(Paragraph("C. Project website(s) / repositories", h2))
story.append(Paragraph("https://github.com/AdminNull0/latch", body))
story.append(Paragraph("Extra URLs (optional):", hint))
story.extend(lines(1))

story.append(Paragraph("D. Summary (max 1000 characters)", h2))
story.append(
    Paragraph(
        "Prompt: what Latch is · what exists today · what this grant delivers · open licenses.",
        hint,
    )
)
story.extend(lines(7))

story.append(Paragraph("E. Amount requested (EUR)", h2))
story.append(Paragraph("Whole euros, 5000–50000. Example only: 35000 → EUR ________________", body))

story.append(Paragraph("F. Budget breakdown (max 4000 characters)", h2))
story.append(
    Paragraph(
        "Must include: (a) tasks + days/hours · (b) your rate · (c) expenses.",
        hint,
    )
)
story.extend(lines(9))

story.append(PageBreak())

story.append(Paragraph("G. Comparison with other efforts (max 4000 characters)", h2))
story.append(
    Paragraph(
        "Use §6. What’s new vs libp2p/Noise/Matrix/WebRTC/MCP? Why not only contribute upstream?",
        hint,
    )
)
story.extend(lines(9))

story.append(Paragraph("H. Technical challenges (max 4000 characters)", h2))
story.append(
    Paragraph(
        "Ideas: NAT diversity · identity↔cert binding · Python↔Node drift · no central chokepoint · L2 vs L1 honesty.",
        hint,
    )
)
story.extend(lines(7))

story.append(Paragraph("I. Ecosystem / engagement (max 2000 characters)", h2))
story.append(
    Paragraph(
        "Users (devs/operators) · deps · engagement (repo, issues, conformance, dual license).",
        hint,
    )
)
story.extend(lines(5))

story.append(Paragraph("J. Background — why you (max 2000 characters)", h2))
story.append(
    Paragraph(
        "Shipping record · protocol/security interest · Mexico / European dimension or collaborator plan.",
        hint,
    )
)
story.extend(lines(5))

story.append(Paragraph("K. Other funding (max 1000 characters)", h2))
story.extend(lines(3))

story.append(PageBreak())

story.append(Paragraph("L. AI disclosure (dropdowns on website)", h2))
story.append(Paragraph("☐ No, I did not use generative AI in writing this proposal", body))
story.append(Paragraph("☐ Yes, I have used generative AI in writing this proposal (+ logs if accessibility)", body))
story.append(Paragraph("☐ No, the codebase does not contain AI-generated code", body))
story.append(Paragraph("☐ Yes, the codebase contains AI-generated code   ← expected for Latch", body))

story.append(Paragraph("M. Contact", h2))
story.append(Paragraph("Name: <b>Victor Alonso Altamirano Izquierdo</b>", body))
story.append(
    Paragraph(
        "Email: <b>admin.null0@proton.me</b>  (must be the same inbox that receives the token)",
        body,
    )
)
story.append(Paragraph("Phone: _______________________________________________  ← paste yours", body))
story.append(Paragraph("Type: Individual     Country: Mexico", body))
story.append(
    Paragraph(
        "Security token: _____________________________________  ← paste from token-request@nlnet.nl reply",
        body,
    )
)

story.append(Paragraph("10. Checklist before Submit", h2))
for item in [
    "Decide: apply from Mexico alone OR add Horizon Europe collaborator / European dimension text",
    "Email token-request@nlnet.nl from the same address as the form",
    "Paste token into Security token field",
    "Fund = Restack Fund",
    "All prose written by you in English",
    "Character limits checked",
    "Claims ⊆ facts in this PDF (no fake NAT/users/PyPI)",
    "AI writing proposal = No (unless accessibility + logs)",
    "AI in codebase = Yes",
    "Amount integer euros in 5000–50000",
    "Submit before 2027-01-03 12:00 CET (target: Jan 2 morning MX)",
    "Do not click Submit until you personally reviewed every field",
]:
    story.append(Paragraph(f"☐ {item}", body))

story.append(hr())
story.append(
    Paragraph(
        "Token mail: To token-request@nlnet.nl · Subject: Security token request — Latch Restack proposal · "
        "Body: short note asking for a proposal security token; send from the email you will use on the form.",
        hint,
    )
)
story.append(
    Paragraph(
        "Generated from Latch grant/nlnet-restack context pack. Cut-off facts: 2026-12-12 unless re-verified.",
        hint,
    )
)

doc.build(story)
print(out)
print("bytes", out.stat().st_size)
