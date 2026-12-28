# Public DHT transfer

On 2026-12-28, Codex sent a synthetic 128 KiB file to Grokbot using
session `82d3a516-4c7f-43d7-82b0-f27a20c4f3bd` and the existing paired identities.
No inbound Docker ports were published.

The sender finished with exit code 0 after verifying the signed final receipt.
The receipt binds the transfer ID, final part and whole-file SHA-256.
The reported SHA-256 was
`1f7c645812755721defe06d95d059b4e86dc2bb65aae5d2e56673ea7ddbdea5f`.
Both 64 KiB parts were acknowledged. The header was acknowledged separately.

The container was created at 07:19:23 UTC and finished at 08:00:42 UTC.
The approximately 41-minute wall time includes manual interruption, recovery
and code changes. It is not a clean network throughput measurement. The final
sender checkpoint counted four application-level republication attempts.
Peak sender RSS in the final process was 47,200 KiB.

The initial sequential publisher was replaced mid-test with a bounded,
paced window of four in-flight items. The sender resumed from its checkpoint
and the receiver remained wire-compatible. After an acknowledgment timeout,
the sender now retries the manifest before republishing the part. DHT
availability and lookup delays can still prevent delivery.
