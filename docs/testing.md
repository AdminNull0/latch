# What counts as a valid Latch test

## Two containers with internet only (same Docker host)

**Valid for (protocol / integration):**

- Two processes that do not share a filesystem or PID namespace
- Invite create → verify → TCP connect → task.request → task.result
- Regression of identity / framing / handshake logic
- Optional: outbound HTTPS from each container (dependency installs, STUN *client* probes)

**Not valid for (Fase 2 / “internet real” claims):**

- Hole-punching success rates
- Distinct NATs / CGNAT behavior
- “Two machines on different networks”

On a typical Docker bridge, both containers share the **same host outbound IP**. STUN often returns the same public address for both. Hairpin NAT and UDP behavior are synthetic. Label results as **`container-bridge`**, never as **`two-machine internet`**.

## Valid progression

| Tier | Setup | What you may claim |
|---|---|---|
| L0 | Two processes on localhost | Local demo / unit+integration |
| L1 | Two containers, one host, bridge/network | Isolated peers, protocol works across containers |
| L2 | Two hosts/VPS (or laptop + VPS), UDP open | Real DHT/STUN/hole-punching measurements |

Latch CI and Day-1 demos target **L0 + L1**. Fase 2 acceptance requires **L2**.
