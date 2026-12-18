"""Build Catalyst narrative PDF (≤5 pages) with reportlab."""
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "Catalyst_Latch_Narrative.pdf"

styles = getSampleStyleSheet()
title = ParagraphStyle(
    "Title2",
    parent=styles["Heading1"],
    fontSize=13,
    leading=16,
    spaceAfter=8,
)
h2 = ParagraphStyle(
    "H2",
    parent=styles["Heading2"],
    fontSize=11,
    leading=14,
    spaceBefore=10,
    spaceAfter=4,
)
body = ParagraphStyle(
    "Body2",
    parent=styles["Normal"],
    fontSize=9.5,
    leading=12,
    spaceAfter=4,
)
meta = ParagraphStyle(
    "Meta",
    parent=styles["Normal"],
    fontSize=9,
    leading=11,
    spaceAfter=2,
)

doc = SimpleDocTemplate(
    str(OUT),
    pagesize=letter,
    leftMargin=0.75 * inch,
    rightMargin=0.75 * inch,
    topMargin=0.65 * inch,
    bottomMargin=0.65 * inch,
)

story = []
story.append(Paragraph(
    "Latch Conformance: open verification scaffolding for agent-to-agent research handoffs",
    title,
))
story.append(Paragraph(
    "<b>Applicant:</b> Victor Alonso Altamirano Izquierdo (individual, Mexico) · "
    "admin.null0@proton.me · GitHub AdminNull0<br/>"
    "<b>Repository:</b> https://github.com/AdminNull0/latch<br/>"
    "<b>Duration:</b> 6 months (Apr–Sep 2027) · <b>Request:</b> USD 48,000",
    meta,
))
story.append(Spacer(1, 6))

sections = [
    (
        "1. What problem or opportunity are you trying to address?",
        """
AI-assisted research software increasingly uses agents that claim work is done
(“tests passed”, “files edited”). When those claims move between tools and machines,
trust often collapses to screenshots or copy-paste. If both the agent and its tests
are AI-generated, validation can become circular.<br/><br/>
<b>Problem:</b> research teams lack a small, open, checkable channel that answers:
who is speaking, what capability they were granted, and whether two implementations
agree on the bytes.<br/><br/>
<b>What we will create:</b> Latch Conformance — a published vector pack, CI gate,
verification CLI, maintainer threat note, and short curriculum/video so labs can
verify agent handoff <i>channels</i> (invites, scopes, identity binding), not model
scientific correctness.<br/><br/>
<b>Who it helps:</b> research software engineers, lab PIs adopting agents, educators
teaching trustworthy AI-assisted workflows. <b>Contribution:</b> open infrastructure
others can run without talking to us (OSI dual MIT/Apache-2.0; docs CC BY).
""",
    ),
    (
        "2. How is the community addressing this today, and where are the gaps?",
        """
Today teams rely on informal screenshots, chat paste, proprietary SaaS agent accounts,
or ad-hoc scripts with no shared conformance suite across languages. Gaps include:
(a) no portable signed capability invite with dual-SDK checks; (b) circular AI-to-AI
assurance; (c) unclear L0/L1/L2 testing tiers for handoffs; (d) weak documentation of
invite misuse and TLS identity risks for maintainers. Latch already ships a dual SDK
and living threat model; this grant closes the gap of <b>research-ready conformance
packaging, CLI, and curriculum</b>, not inventing P2P from scratch.
""",
    ),
    (
        "3. What is your proposed approach? Why expect it to succeed?",
        """
<b>Outputs:</b> (1) conformance vector pack + CI; (2) verification CLI
(<font face="Courier">latch verify-invite</font> / cross-lang); (3) threat note for
research maintainers; (4) curriculum page + 3–5 min repro video.<br/><br/>
<b>Distinctive insight:</b> verify the channel and invite, not the model — complements
existing testing tools. <b>Prior work:</b> Latch 0.2.0 — Ed25519 invites, scopes on
client and server, PeerSession, TLS CN=peer_id, CROSS_LANG_OK, Docker L1 tests,
docs/threat-model.md. Solo maintainer shipping end-to-end open systems under AdminNull0.
Early adopters via public issues/PRs; Layer-1 stays protocol-small as agent stacks evolve.
<br/><br/><b>Out of scope:</b> production NAT/DHT, for-profit fleets, claiming AI outputs
are scientifically correct.
""",
    ),
    (
        "4. Who will use or benefit, and what difference will it make?",
        """
Primary users: RSEs and labs that already run agents for software tasks and need
reproducible handoff checks. Beneficiaries beyond the applicant: any lab that can clone
the vector pack and run CI without contacting us. Demand aligns with Catalyst priorities
on agentic verification tooling. Difference: a reusable open method and artifacts instead
of one-off lab scripts.
""",
    ),
    (
        "5. Risks, limitations, and potential unintended consequences",
        """
Overclaiming “AI correctness” → explicit scope: channel/invite verification only.
Solo delivery → six-month scope capped; unpaid reviewers welcome. NAT not proven →
honest L0/L1/L2 labels; NAT out of grant scope. Dual-SDK divergence → vector pack + CI
first. <b>Limitations we will not address:</b> making generative models produce correct
science; production censorship circumvention; commercial SLA hosting.
""",
    ),
    (
        "6. Major activities and timeline (6 months)",
        """
Month 1: vector pack + CI badges. Months 2–3: verification CLI + cross-lang expansion.
Month 4: threat note + curriculum draft. Months 5–6: video, polish, public research tag.
All designed to finish inside six months (ideally by end of September 2027).
""",
    ),
    (
        "7. How will you know whether the project has succeeded?",
        """
Vector pack runs in CI on every commit; CLI verifies a sample invite in ≤ one command
from docs; threat note + curriculum published with video linked from README; at least one
external RSE/lab reproduces the cross-lang check (issue or short note); all software
OSI-licensed and docs CC BY.
""",
    ),
]

for heading, text in sections:
    story.append(Paragraph(heading, h2))
    story.append(Paragraph(text.strip().replace("\n", " "), body))

doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
