# Open-Source Security / Supply-Chain Grants for Latch (research as of 2026-12-17)

**Subject:** Latch — MIT/Apache dual-licensed P2P SDK (Ed25519 peer identity + signed scoped expiring capability invites; Python+Node). Mexico-based solo founder AdminNull0; prefer no company; English apps; early-stage OK if program allows.

**Already applying / planned (exclude from “new targets”):** Mozilla Fellowship, Catalyst Exploratory, NLnet Restack, OTF IFF Concept Note, BlueDot Seed, Spiral open-intelligence, Alpha-Omega planned Jan 1 2027.

**Excluded platforms:** Devpost, Hackster, ETHGlobal, Superteam Earn.

---

## What OpenSSF / Alpha-Omega adjacent or similar funds exist besides Alpha-Omega Jan 2027?

### Takeaway
Outside Alpha-Omega’s seasonal public grants, OpenSSF/Linux Foundation money is mostly **internal** (existing OpenSSF TIs) or **channelled back into Alpha-Omega**—there is no separate public “OpenSSF cash grant” for an independent early SDK like Latch. Adjacent options are in-kind (Chainguard) or AI-security framed (OpenAI Cybersecurity Grant).

### Cited Findings
- **Alpha-Omega seasonal grants (context for adjacency):** Q1 2027 intake **Jan 1–31 2027**; then Apr / Jul / Oct windows. Eligible: standalone projects, foundations, core ecosystem services with OSI-approved license. Typical third-party listings cite **~$50k–$100k USD**; official page emphasizes security impact + co-designed SOW in Month 2, decision Month 3. Q4 2026 intake closed; “new season starts in January 2027.” — [Official how-to-apply](https://alpha-omega.dev/grants/how-to-apply/); [seasonal program announcement](https://alpha-omega.dev/blog/announcing-the-new-alpha-omega-seasonal-grant-program/); [DevGrants Daily listing checked ~2026-12-16](https://devgrantsdaily.com/items/2026-11-13-alpha-omega-january-2027-grant-round/)
- **OpenSSF Technical Initiative Funding:** Funds audits, technical writers, interns—but **only for existing OpenSSF technical initiatives** with a lifecycle phase (sandbox / incubating / graduated). TAC reviews bi-monthly; not a path for an external Latch repo unless Latch first becomes an OpenSSF TI (high bar, slow). — [OpenSSF TI funding](https://openssf.org/about/tac/technical-initiative-funding/)
- **Linux Foundation $12.5M open-source security grants (Mar 2026):** From Anthropic, AWS, GitHub, Google, Google DeepMind, Microsoft, OpenAI—**managed by Alpha-Omega and OpenSSF**, not a new open call with its own form. — [OpenSSF press release](https://openssf.org/press-release/2026/03/17/linux-foundation-announces-12-5-million-in-grant-funding-from-leading-organizations-to-advance-open-source-security/); [Google blog](https://blog.google/innovation-and-ai/technology/safety-security/ai-powered-open-source-security/)
- **Chainguard for Open Source Maintainers (launched 2026-12-17):** Free Chainguard Team plan (~$500/mo value): hardened CI runners, workspaces, containers, libraries, Actions. Requirements: OSI license, public repo, **non-commercial** (donations OK), maintainer/core committer. Apply at chainguard.dev/open-source-maintainers; review target **5 business days**. This is **in-kind security infrastructure**, not cash. — [Chainguard announcement](https://www.chainguard.dev/unchained/introducing-chainguard-for-open-source-maintainers)
- **OpenAI Cybersecurity Grant Program:** Listed as **rolling**; research grants or API credits for AI ∩ security work with public-benefit intent. Secondary aggregators (advance.to) claim global individuals/companies/academia; **amount per proposal**. Fit for Latch only if framed as AI-agent sandboxing / capability-token security for agents—not pure P2P SDK. — [Aggregator listing](https://advance.to/o/openai-cybersecurity-grant-program/) (last verified claim 2026-12-14); official OpenAI page URL not re-fetched this session

### Inferences
- For Latch’s **security-hardening angle**, Alpha-Omega remains the primary OpenSSF-adjacent cash path; treat Chainguard as parallel free tooling while building adoption evidence for Alpha-Omega / GitHub Secure Fund.
- OpenSSF TI funding is a **dead end unless** Latch joins OpenSSF as a TI—do not plan around it for 2027 cash.

### Gaps
- Exact Alpha-Omega award bands are not stated as a fixed schedule on the official how-to-apply page; $50k–$100k comes from secondary listings that claim they checked the organizer page—treat as typical, not guaranteed.
- OpenAI Cybersecurity Grant: primary openai.com page content not independently re-fetched in this session (fetch blocked); verify official eligibility/amounts before applying.
- No separate “Alpha-Omega-like” public fund under OpenSSF found for 2027 beyond TI funding + Alpha-Omega itself.

---

## GitHub Secure Open Source Fund current status and how to apply?

### Takeaway
**Open now, rolling applications**, ~**$10,000 USD per project** + 3-week security education + Azure credits—but Latch’s **zero-user / no-traction** status is a hard eligibility risk. Mexico is in GitHub Sponsors regions (program requires Sponsors-supported location).

### Cited Findings
- **Official program:** [github.com/open-source/github-secure-open-source-fund](https://github.com/open-source/github-secure-open-source-fund) (also referenced historically at resources.github.com). Status as of Dec 2026 aggregators: **open all year / no fixed deadline**. — [Official FAQ page](https://github.com/open-source/github-secure-open-source-fund); [grants.watch](https://grants.watch/programs/github-secure-open-source-fund) (verified ~2026-12-06); [GrantPerks](https://grantperks.com/grants/github-secure-open-source-fund.md) (checked official page 2026-12-05)
- **Amount & structure:** **$10,000** to invited maintainers: **$6,000** during program, **$2,000** at 6-month check-in, **$2,000** at 12-month check-in. Also: ~**$10,000 Azure credits**; Microsoft for Startups pathway mentioned up to **$150,000** Azure for eligible projects. — [Official FAQ](https://github.com/open-source/github-secure-open-source-fund)
- **Program shape:** 3-week security education (~15 hours; PST scheduling), Security Lab office hours, bi-annual health checks, incident-response guidance, Secure OSS community. Check-ins: 2.5 hours at 6 and 12 months (~20 hours total). — [Official FAQ](https://github.com/open-source/github-secure-open-source-fund)
- **Who can apply:** Current maintainer (or team **max 2** per project—updated Oct 2026 from 3→2 per DevGrants Daily change note); age 18+; active GitHub profile; **in a GitHub Sponsors–supported region**; not a GitHub employee; clear OSS license; **demonstrated community traction and adoption**; clear governance before kickoff; willingness to improve security; CoC/privacy agreement. — [Official FAQ](https://github.com/open-source/github-secure-open-source-fund); [DevGrants Daily](https://devgrantsdaily.com/items/2026-09-06-github-secure-open-source-fund/)
- **How to apply:** Submit application form linked from the fund page (“Submit an application”). Aggregators cite Microsoft Forms URL `https://forms.office.com/r/YN3MWEKQ5m`—**confirm link still live on the official page** before use. Rolling review → virtual interview if selected. Funders can refer; GitHub also invites important/fast-growing projects. — [GrantPerks apply link](https://grantperks.com/grants/github-secure-open-source-fund.md); [Official FAQ](https://github.com/open-source/github-secure-open-source-fund)
- **MX / residency:** Criterion is “regions supported by GitHub Sponsors,” not US/EU citizenship. Mexico is a standard Sponsors country; **no company required**—payments go to maintainers via Sponsors. — [Official FAQ](https://github.com/open-source/github-secure-open-source-fund)

### Inferences
- **Fit for Latch security hardening:** Strong thematic fit (education + milestones + health checks) if accepted.
- **Red flags:** (1) **Traction/adoption required**—honest zero-user Latch likely fails filter. (2) PST meeting schedule for MX founder (timezone load). (3) Governance structure must exist before kickoff. (4) Competitive; funders + GitHub invite preferred projects.
- **Tactic:** Apply only after real adoption signals (dependents, downloads, security adopters)—or treat as stretch while documenting governance + security roadmap for Alpha-Omega.

### Gaps
- Current session number (post–Session 5, mid-2026) and acceptance rates not published on the FAQ page.
- Forms.office URL cited by aggregators not re-confirmed live in this session—always click through from the official GitHub page.

---

## Sovereign Tech Fund, Open Technology Fund security tracks beyond IFF Concept Note, ISRG, OWASP, Linux Foundation funds?

### Takeaway
**STF / Resilience / ISRG** want **established, prevalent critical infrastructure**—poor fit for early Latch. **OTF** beyond IFF CN: Technology Development (prototype→deploy) and **Security Lab audits** remain the usable tracks if Latch is framed as internet-freedom / privacy tooling. **OWASP** grants are for **OWASP projects only**. LF cash for independents ≈ Alpha-Omega.

### Cited Findings

#### Sovereign Tech Agency (Germany)
- **Sovereign Tech Fund (core commissions):** Rolling applications via online platform (DE or EN). **Minimum proposed work > €50,000**. FOSS/OSI (or FSF) licenses; applicant must have legal authority to contract (solo possible if you can sign). **Red flag — Established technology only:** “The proposed work is not a prototype… Speculative or recently launched projects are not eligible.” Must name dependent OSS technologies (ecosystem impact). Criteria: prevalence, relevance, vulnerability, public interest. ~**10 weeks** to initial yes/no; ~**6 months** submission→contract start (historical guidance). — [STF program page](https://www.sovereign.tech/programs/fund); [2024 process update](https://www.sovereign.tech/news/new-proposals-criteria-process-timeline); [grants.watch](https://grants.watch/programs/sovereign-tech-fund)
- **Sovereign Tech Resilience (ex–Bug Resilience):** Free services (not cash salary): technical debt help, **security audits**, supply-chain security, memory-safety transition, post-quantum prep, CRA compliance, bug/fix bounties (YesWeHack). Apply via portal / invitation / provider recommendation. Eligibility **harmonized with STF**—still needs foundational FOSS under resource threat. Status note **Sep 2026:** bounty platform backlog—“not accepting new reports or launching new bounty programs” until process concludes (expected fall 2026); other Resilience services relaunched with applications open. — [Resilience program](https://www.sovereign.tech/programs/resilience); [criteria](https://www.sovereign.tech/programs/resilience/criteria); [Sep 2026 relaunch note](https://www.sovereign.tech/news/resilience)
- **Other STA programs (context):** Fellowship (paid maintainer time; selective cohorts), Standards (IETF/W3C/ISO participation pay), Challenge (structured competitions). Fellowship/Standards are **not open rolling cash for any small SDK**—capacity-limited cohorts. — [STA programs overview / secondary synthesis](https://safeguard.sh/resources/blog/sovereign-tech-agency-explained-how-public-funding-supports-open-source-maintenance-and-security); [STA news on Agency](https://www.sovereign.tech/news/stf-part-of-new-sovereign-tech-agency)
- **MX / non-EU:** STF funds work on global FOSS base tech; applications in English OK. Contracting as Mexico-based individual is possible in principle if you can sign a German public-commission-style contract—**red flag:** bureaucracy + €50k+ minimum + established-project bar often harder than residency.

#### Open Technology Fund (beyond IFF Concept Note already filed)
- **Internet Freedom Fund — Technology Development track:** Explicitly supports **prototype → deployment**, improving security/usability of internet-freedom tech, next-gen tools, core infra QA. Rolling two-stage process; awards **$10,000–$900,000** (up to 24 months); ideal **$50k–$200k**, 6–12 months. Contracts (deliverable-based), not lump-sum grants. — [IFF fund page](https://www.opentech.fund/funds/internet-freedom-fund/)
- **Improving the Digital Security Ecosystem track:** Systemic network/ecosystem improvements (coordination, threat intel infrastructure)—**not** one-off tool builds or training-of-trainers. Latch-as-SDK is a weaker fit here than Tech Development. — [IFF fund page](https://www.opentech.fund/funds/internet-freedom-fund/); [OTF guidebook](https://docs.opentech.fund/otf-application-guidebook/llms-full.txt)
- **Security Lab:** Independent audits for OTF-supported projects and other internet-freedom-relevant tools; early design reviews / crypto reviews / code review encouraged. Suggest projects via `security_lab@opentech.fund`. Rolling. Separate **vendor RFP** for auditors (e.g. Mar 2026 deadline for lab providers)—that RFP is for audit vendors, not Latch applying as a project. — [Guidebook Security Lab](https://docs.opentech.fund/otf-application-guidebook/llms-full.txt); [Security Lab RFP news](https://www.opentech.fund/news/request-for-proposals-security-lab/); [apply portal](https://apply.opentech.fund/)
- **MX / English / no company:** OTF routinely funds individuals globally; English applications; performance-based contracts in USD. **Red flag:** US foreign-assistance compliance, OFAC, and internet-freedom mission framing required—Latch must map to at-risk-user / censorship / surveillance resistance, not generic Web3 identity.

#### ISRG / Prossimo
- **No public open call** for random OSS SDKs. Prossimo **scouts** high-risk C/C++ internet boundary components for memory-safe rewrites (Rustls, curl, sudo-rs, etc.), then raises funder money. Contact path is funder-oriented (`donate@abetterinternet.org`), not a Latch grant form. — [Prossimo about](https://www.memorysafety.org/about/); [become a funder](https://www.memorysafety.org/become-a-funder/); [ISRG criteria post](https://www.isrg.org/post/prossimo-criteria/)
- **Red flag for Latch:** Python/Node dual SDK + new capability-invite design ≠ Prossimo’s “replace critical C/C++” thesis.

#### OWASP
- Grants policy supports mission deliverables for **OWASP Members / Chapters / Projects / Committees / Events**—milestone grants ≤12 months; Projects & Technology Director review ~30 days. Funding often tied to identifying sponsors / OWASP Grants Fund. — [Grants Policy](https://owasp.org/policy/grants); [how to request](https://support.docs.owasp.org/wiki/spaces/OSD/pages/478085123/How+to+get+pre-approval+or+a+grant)
- **Red flag:** Latch would need to **become an OWASP project** first; not an external open call for independent repos.

#### Linux Foundation / OpenSSF (again)
- Independent public path ≈ **Alpha-Omega**; TI funding is internal. $12.5M pool is not a separate application portal. — sources above

### Inferences
- **Best beyond-IFF OTF angle for Latch:** Security Lab audit request + (if CN path continues) Tech Development work packages that harden invite crypto, threat model, and reference implementations for privacy-preserving P2P.
- **STF / Resilience:** Park until Latch has dependents and prevalence evidence; applying now wastes cycle time given explicit anti-prototype rule.
- **ISRG / OWASP:** Not near-term cash paths without strategic pivot (Rust rewrite of critical infra / join OWASP).

### Gaps
- Exact STF contract vehicle for non-EU sole proprietors (tax, invoicing) not detailed on the English eligibility page—would need FAQ/legal review if ever eligible.
- Whether Latch’s already-submitted OTF IFF CN blocks parallel Security Lab-only requests: guidebook allows non-OTF-funded IF-relevant projects to seek audits, but practice should be confirmed with OTF PM.

---

## Any rolling security/audit/maintainership grants for small OSS with real code but no users yet?

### Takeaway
**Almost none** of the pure “secure critical OSS” funds honestly fund **zero-user** projects—they fund risk reduction for software already in the dependency graph. Realistic near-term options for Latch: **OTF-shaped** early tech/audit paths, **in-kind** programs (Chainguard), and **general seed** tracks already in progress—not STF/GitHub Secure/Alpha-Omega “criticality” narratives without adoption.

### Cited Findings
- **GitHub Secure Open Source Fund:** Rolling, but **requires demonstrated traction/adoption**. — [Official FAQ](https://github.com/open-source/github-secure-open-source-fund)
- **Alpha-Omega:** Seasonal (next Jan 2027); evaluates **criticality / security impact** on the ecosystem—weak without dependents, though standalone projects are formally eligible. — [How to apply](https://alpha-omega.dev/grants/how-to-apply/)
- **Sovereign Tech Fund / Resilience:** Rolling, but **explicitly rejects prototypes / recently launched** projects. — [STF eligibility](https://www.sovereign.tech/programs/fund)
- **OSTIF (Open Source Technology Improvement Fund):** Helps define scope and **raise sponsor money for professional audits** (~$30k–$200k typical initial audits cited); relationship + public report model. Contact-driven (`amir@ostif.org` / sponsorship contacts)—**audit facilitation**, not a maintainership stipend. Better once there is something auditors and sponsors care about. — [Get an audit](https://ostif.org/get-an-audit/); [reasons why / contact](https://ostif.org/reasons-why/)
- **OTF Security Lab + Tech Development:** Among the rare tracks that **invite early-stage** design/crypto reviews and prototype development **if** internet-freedom relevance holds. — [OTF guidebook](https://docs.opentech.fund/otf-application-guidebook/llms-full.txt); [IFF](https://www.opentech.fund/funds/internet-freedom-fund/)
- **Chainguard OSS Maintainers:** Rolling in-kind hardening stack; **no user-count stated** in launch post—only OSI + public + non-commercial + maintainer. Strong “no fake traction” fit for tooling. — [Announcement](https://www.chainguard.dev/unchained/introducing-chainguard-for-open-source-maintainers)
- **Tor Community Fellowship 2027:** $500/mo × 6 months remote; deadline **2026-12-17**; English. **Mexico not in eligible country list** this cohort (LatAm listed: Bolivia, Colombia, Cuba*, Guatemala). — [Opportunity Station summary](https://www.opportunitystation.com/opportunities/tor-community-fellowship-2027) (verify on torproject.org if pursuing)
- **OpenAI Cybersecurity Grant:** Rolling per aggregators; early projects possible if AI-security framing is real—not a general OSS maintainership grant. — [advance.to](https://advance.to/o/openai-cybersecurity-grant-program/)

### Inferences
- Honesty constraint (“no fake traction”) **rules out** pitching GitHub Secure / STF as if Latch were critical infrastructure today.
- Highest-integrity stack for 2027 while early: **(1)** Alpha-Omega Jan intake with a candid early-stage + high-leverage security-outcomes narrative (capability invites / supply-chain identity), **(2)** OTF Security Lab if IF framing holds, **(3)** Chainguard + OSTIF later for audit packaging, **(4)** keep NLnet/Mozilla/Catalyst/Spiral/BlueDot paths already in flight.
- “Rolling maintainership cash for tiny pre-adoption security SDKs” is largely a **market gap**, not a missed URL.

### Gaps
- No primary-source rolling stipend specifically for “security SDK, real code, zero users, MX solo, no company” found in this research pass.
- Tor fellowship official torproject.org page not fetched; country list taken from a secondary listing dated Nov 2026.
- ISRG/OSTIF do not publish fixed open deadlines or award tables for cold applicants.

---

## Quick triage matrix (for report writer)

| Program | Status (as of ~2026-12-17) | Amount | MX / remote / no company | Early / no users OK? | Latch fit | Main red flag |
|---|---|---|---|---|---|---|
| Alpha-Omega Q1 2027 | Opens Jan 1–31 2027 | Typically ~$50–100k (secondary) | Worldwide; org or project | Formally yes; impact weighted | High (security hardening) | Must show ecosystem security impact |
| GitHub Secure OSS Fund | Rolling open | $10k + credits | Sponsors regions (MX OK); individuals | **No** (traction required) | Medium thematic | Traction + PST load |
| STF Fund | Rolling | Work > €50k | EN OK; contract heavy | **No** (no prototypes) | Low now | Established + prevalence |
| STF Resilience | Rolling (bounties paused Sep 2026) | In-kind services | Same bar as STF | **No** | Low now | Same eligibility as STF |
| OTF Tech Dev / Security Lab | Rolling | $10k–$900k / free audits | Individuals OK; EN | **Yes** if IF-framed | High if privacy/IF angle | Mission + US compliance framing |
| ISRG Prossimo | Invite / scout | Variable / coordinated | N/A open call | No | Very low | Memory-safe C/C++ infra only |
| OWASP grants | Ongoing for OWASP projects | Varies / sponsored | N/A until OWASP project | N/A | Low | Must be inside OWASP |
| OpenSSF TI funding | Bi-monthly for TIs | Varies | N/A | N/A | None now | Must already be OpenSSF TI |
| Chainguard OSS Maintainers | Open (Dec 2026 launch) | In-kind (~$500/mo plan) | Remote; individuals | Likely yes | Medium (supply-chain tooling) | Not cash |
| OSTIF audits | Contact / sponsor-driven | Audit costs ~$30–200k raised | Global projects | Weak without interest | Medium later | Not a stipend |
| Tor Community Fellowship 2027 | Deadline **today** | $500×6 mo | **MX not listed** | Small project OK | Low | Country list |

---

## Sources hub (primary preferred)

- https://alpha-omega.dev/grants/how-to-apply/
- https://alpha-omega.dev/blog/announcing-the-new-alpha-omega-seasonal-grant-program/
- https://openssf.org/about/tac/technical-initiative-funding/
- https://openssf.org/press-release/2026/03/17/linux-foundation-announces-12-5-million-in-grant-funding-from-leading-organizations-to-advance-open-source-security/
- https://github.com/open-source/github-secure-open-source-fund
- https://www.sovereign.tech/programs/fund
- https://www.sovereign.tech/programs/resilience
- https://www.sovereign.tech/programs/resilience/criteria
- https://www.opentech.fund/funds/internet-freedom-fund/
- https://docs.opentech.fund/otf-application-guidebook/llms-full.txt
- https://apply.opentech.fund/
- https://www.memorysafety.org/about/
- https://owasp.org/policy/grants
- https://ostif.org/get-an-audit/
- https://www.chainguard.dev/unchained/introducing-chainguard-for-open-source-maintainers
