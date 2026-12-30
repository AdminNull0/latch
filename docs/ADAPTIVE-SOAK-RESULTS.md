# Adaptive channel fault tests

The tests use synthetic identities and messages in Docker. Iroh uses its
public n0 infrastructure in the network-enabled runs. ntfy runs as a real
local process inside each test container. No host ports are published.

| Run | Messages received and signed ACKs | Duplicate inbox deliveries |
| --- | --- | --- |
| Two rounds, 60 seconds per phase | 40 / 40 | 0 |
| Two rounds, 30 seconds per phase, final implementation | 40 / 40 | 0 |
| Network disabled, one round, 15 seconds per phase | 10 / 10 | 0 |

The 60-second run preceded the Linux process-start identity check. The
30-second run included it. The restricted run exercised local ntfy fallback
without public Iroh connectivity.

The final run measured enqueue-to-signed-ACK time by the phase in which a
message was queued. Delivery and retries may occur in a later phase.

| Phase | Messages | Median ACK | p95 ACK |
| --- | --- | --- | --- |
| Baseline | 8 | 2.51 s | 5.02 s |
| Iroh paused | 8 | 2.01 s | 10.54 s |
| ntfy stopped | 8 | 77.69 s | 94.75 s |
| Both unavailable | 8 | 46.37 s | 85.51 s |
| Recovery | 8 | 8.53 s | 40.14 s |

The final run observed 10 accepted Iroh workload attempts and 79 accepted
ntfy workload attempts. Attempts can include retries. The 60-second run
recorded a maximum ACK time of 142.36 seconds. Small samples and polling
resolution limit the precision of the percentiles.

Raw phase and route metrics are in
[`adaptive-soak-final.jsonl`](adaptive-soak-final.jsonl),
[`adaptive-soak-public.jsonl`](adaptive-soak-public.jsonl) and
[`adaptive-soak-restricted.jsonl`](adaptive-soak-restricted.jsonl).

The foreground container service was also killed and restarted using a
temporary Docker volume. It recovered the same session with a new Linux
process identity. This test used an isolated network.

These results establish behavior on one Docker host during the tested
windows. They do not establish independent-network availability, public ntfy
capacity, exactly-once external side effects, or a production service-level
guarantee. An external service manager must restart the process after a
complete host or sandbox termination. With no network path to the peer or a
shared transport, delivery must wait for connectivity to return.
