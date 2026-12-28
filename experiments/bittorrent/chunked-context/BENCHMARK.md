# Chunked Context benchmark

One Docker Desktop run used libtorrent 2.0.11, isolated loopback DHT nodes,
relaxed lab rate limits and no public-network pacing. Times include CLI startup
and bootstrap. They are not public-network performance estimates.

| File | DHT items | Send | Receive | Receipt check |
| --- | ---: | ---: | ---: | ---: |
| 1 KiB | 4 | 1.79 s | 16.70 s | 1.39 s |
| 16 KiB | 27 | 49.30 s | 17.21 s | 1.36 s |
| 64 KiB | 100 | 56.47 s | 19.12 s | 1.37 s |

The 64 KiB sender was interrupted after at least two checkpoint entries, then
retried. Its send time measures the retry only. Two of four storage nodes were
removed before the receive. All files matched and all receipts verified. A
lookup for a nonexistent chunk failed closed. Timings vary with DHT routing.

In a separate public-DHT trial, a 4 KiB publication failed after 216.08 seconds.
One retry took 222.70 seconds and published eight items plus the manifest.
This measured publication only. Public retrieval and a signed receipt remain
unverified for this file. Earlier cross-agent delivery succeeded at 1 KiB.
