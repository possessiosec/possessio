# A/B: edge without and with the possessio-l7 limits

`compare.sh` with `L7_DURATION=20s L7_MODES="normal paranoia" L7_ATTACKS="none flood-one"`, three interleaved rounds.
`before-N` runs with `L7_BLOCKS_ONLY="hcm early-routes"`: the edge keeps only the blocks the installed edge used to
carry (no token buckets, breakers, overload manager or posture layer). `after-N` runs with every block. Legitimate
traffic: 10 addresses, 20 req/s in total. Attack: one address, 50 connections. Colima VM, 3 vCPU, 4 GiB; the host was
busy (load 31 to 51), so the spread between rounds is wide.

The lab runs the reference layout (`envoy-l7.yaml`), not the production edge, which needs device certificates and the
gate over mTLS. The blocks are the same rendered profiles in both files.

| Attack | Mode | Before: legit p50 / p99 ms | After: legit p50 / p99 ms | Before: attack 200 / 429 | After: attack 200 / 429 | Legacy CPU % before / after |
|---|---|---|---|---|---|---|
| none | normal | 3-4 / 17-99 | 4 / 9-11 | - | - | 0 / 0 |
| flood-one | normal | 89-96 / 203-221 | 9-22 / 92-321 | 9330-10308 / 0 | 2190-2193 / 292478-544586 | 53-56 / 12-21 |
| none | paranoia | 3-4 / 14-65 | 4-6 / 10-37 | - | - | 0 / 0 |
| flood-one | paranoia | 73-86 / 165-218 | 10-34 / 72-733 | 9305-11053 / 0 | 631-658 / 169476-322057 | 50-51 / 7-29 |

Legitimate failures: before 0-1 %, after 0-4 % (504 and 503 when Envoy, capped at 1 CPU, is saturated answering 429s).
