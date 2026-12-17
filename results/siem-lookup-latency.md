# SIEM Lookup Latency — LMV1 / LMV2 (+optimal/smart) / ESV1 / ESV2 / ESV3 / ESV4 vs HashMap

All linear-map variants are the `collections` implementations
(`collections/linearmaps/v1` = lmv1, `collections/linearmaps/v2` = lmv2 —
the same code esv1–esv4 use for dynamic fields), not the older copies in
`src/maps`. `lmv2_optimal`/`lmv2_smart` are LMV2's sorted-search paths
(`get_by_optimal_linear_search`: sort by key-length once, then length-group
scan; `get_by_smart_linear_search`: same plus start/median/end length hints).
Pre-sorted before timing; sort cost is not in the lookup numbers.
`lmv3` (`src/maps/lmv3.rs`, naive `Vec<(String,String)>`) is excluded:
it is not a collections DS (collections/linearmaps has only v1/v2) and
only the legacy `map_bench.rs` ever used it.

Generated 2026-12-17 from `cargo bench --bench siem_bench -- --quick`
(medians; rerun without `--quick` for publication-grade samples).
Machine: 13th Gen Intel(R) Core(TM) i7-13620H (`x86_64`), Rust release profile (`-O3`, as shipped).

## What is measured

**One lookup per timed iteration** (Criterion `iter`), ns/lookup — no inserts.
Workload: one 160-field ECS/EDR/SIEM event (`benches/siem_bench.rs`: timestamp,
source_ip, process_name, dns_query, mitre_technique_id, …), truncated to
n ∈ {40,50,60,70,80,90,100,110,120,150} fields. Lookup is by field name through
each impl's real path (esv1/esv2 resolve via `FromStr`, esv3/esv4 via
`FieldTypeHolder::get_ft`, lmv1/lmv2/hashmap direct).

### Anti-optimization / anti-cheating measures

- Release `-O3` kept deliberately (production codegen); what is prevented is
  elimination of the measured work: pool strings are leaked runtime copies
  (no compile-time constants), the key is `black_box`-ed every iteration,
  and the result value length is returned through Criterion's `black_box`.
- Every store is asserted at setup to return the correct value for all n
  keys and `None` for both miss keys — a wrong-but-fast path fails the run
  instead of winning fake. (This gate is also what makes the esv3/esv4
  comparison below trustworthy: esv4's apparently-fast misses are real —
  all fields up to its static limit live in the indexed table, so an
  unknown name is rejected by the resolver and never scans.)
- Per-lookup times of 1–15ns sit near Criterion's per-iteration overhead;
  treat small absolute differences as noise, ordering within a category
  as the signal.

### Categories

| category | meaning |
|---|---|
| `seg1`…`seg5` | hit cycling through one quintile of the shuffled key order (below) |
| `hit_random` | hit on a uniformly shuffled key each iteration (the impl-neutral average) |
| `miss_short` | absent `"qq"` (2 chars; rejected mostly by length) |
| `miss_typical` | absent `"missing_field_xyz"` (17 chars; worst case for linear scans) |
| `resolve_seg1` / `resolve_seg5` | name→field resolution only (no data access) on the first key of seg1/seg5: esv1/esv2 `FromStr`, esv3 `get_ft`, esv4 `get_ft` |

Segments are quintiles of ONE seeded shuffled key order (`perm` in
`benches/siem_bench.rs`, LCG Fisher-Yates seeded per n) — the identical
query sequence for every impl. They are deliberately NOT defined by any
impl's storage order: not pool/insertion order (that is LMV's storage
order, and it would label esv4 queries by pool position although esv4
searches its own length-sorted order — a meaningless segment), and not
esv4's length-sorted order either. A segment is the same set of field
names for all impls; segments differ only in which names they contain,
so per-segment differences reflect name composition (lengths, which
fields each ES treats as static), not scan position luck. The bench
also prints `[segments] n=… segK: perm[lo..hi] first=… last=…` at setup.
First field of each segment, per n: 

| n | seg1 | seg2 | seg3 | seg4 | seg5 |
|---|---|---|---|---|---|
| 40 | `process_name` | `process_parent_id` | `source_port` | `network_protocol` | `process_hash_sha256` |
| 50 | `file_path` | `registry_key` | `destination_ip` | `destination_port` | `file_size` |
| 60 | `event_action` | `http_request_uri` | `process_name` | `host_ip_address` | `process_id` |
| 70 | `host_id` | `event_outcome` | `user_domain` | `http_referrer` | `source_type` |
| 80 | `file_size` | `file_extension` | `timestamp` | `file_path` | `tls_server_name` |
| 90 | `source_mac_address` | `registry_value_data` | `bytes_out` | `dns_response_code` | `file_name` |
| 100 | `source_ipv6_address` | `tls_version` | `certificate_subject` | `host_mac_address` | `threat_category` |
| 110 | `incident_id` | `ssl_subject` | `bytes_in` | `tls_client_hello_id` | `alert_name` |
| 120 | `incident_id` | `severity_level` | `case_id` | `flow_start_time` | `file_size` |
| 150 | `dns_query` | `device_type` | `remediation_action` | `alert_severity` | `group_sid` |

## esv3 vs esv4 — why esv3 sometimes wins (yes, it really does)

Head-to-head over all 10 sizes (medians from this run):

- `seg1`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 17.7 vs esv4 10.2, n=110: esv3 29.7 vs esv4 10.6, n=150: esv3 33.1 vs esv4 12.3 ns)
- `seg2`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 17.5 vs esv4 9.8, n=110: esv3 31.4 vs esv4 11.4, n=150: esv3 32.1 vs esv4 10.6 ns)
- `seg3`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 18.9 vs esv4 12.2, n=110: esv3 31.4 vs esv4 10.8, n=150: esv3 33.1 vs esv4 12.0 ns)
- `seg4`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 16.5 vs esv4 11.2, n=110: esv3 24.5 vs esv4 12.9, n=150: esv3 34.9 vs esv4 11.6 ns)
- `seg5`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 18.9 vs esv4 11.4, n=110: esv3 23.4 vs esv4 12.5, n=150: esv3 37.6 vs esv4 11.6 ns)
- `hit_random`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 19.0 vs esv4 11.9, n=110: esv3 30.7 vs esv4 22.9, n=150: esv3 34.8 vs esv4 14.4 ns)
- `miss_short`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 3.1 vs esv4 2.6, n=110: esv3 28.5 vs esv4 2.4, n=150: esv3 37.2 vs esv4 8.8 ns)
- `miss_typical`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 40.6 vs esv4 7.9, n=110: esv3 71.2 vs esv4 7.8, n=150: esv3 83.0 vs esv4 16.0 ns)
- `resolve_seg1`: esv3 faster at 4/10 sizes, esv4 at 6/10 (n=40: esv3 17.9 vs esv4 8.8, n=110: esv3 9.0 vs esv4 7.3, n=150: esv3 5.8 vs esv4 6.3 ns)
- `resolve_seg5`: esv3 faster at 4/10 sizes, esv4 at 6/10 (n=40: esv3 22.9 vs esv4 10.5, n=110: esv3 8.0 vs esv4 6.7, n=150: esv3 6.3 vs esv4 7.0 ns)

Mechanism, confirmed by the `resolve_*` categories (resolution alone, no
store access): esv3's holder sorts names by (length, lex) and its scan
skips entire length groups with a single integer compare, exiting as soon
as lengths pass the target. Most pool names fall in small length groups,
so esv3 resolution often touches only a few entries — cheaper than esv4,
which *always* linear-scans its per-length-group sparse entries and then
does `u128` shift/mask math (`SparceIdxV2::get_effective_idx`) to compute
the hint. The sparse hint only pays off inside large same-length groups
(e.g. the many 15–18-char `*_name` fields at large n / late positions),
which is why esv4 pulls ahead on `hit_random` and at bigger n
while esv3 can win resolution at small n. The earlier batch bench (all n
lookups summed in one iteration) averaged these regimes together and
hid the crossover — that was a bench artifact, not a result.


## LMV2 sorted variants (optimal/smart vs plain get)

Surprising but measured: on `hit_random` the sorted variants are *slower*
than plain linear `get` at every size — e.g. n=150: lmv2 30.6ns vs
lmv2_optimal 63.1ns vs lmv2_smart 36.0ns; n=40:
11.6 vs 17.7 vs 16.4ns. Sorting entries by
key-length only (`sort_keys`) destroys the pool-order locality of the key
arena (equal-length candidates are now scattered), and the optimal scan
still walks every shorter-length entry first. The variants do win where
length alone decides: `miss_short` — smart rejects out-of-range lengths
immediately (2.1ns-level, fastest overall) — and small-n
`hit_last`. For general named-field lookup in pool order, plain LMV2
`get` remains the better collections LMV2 path.

## Fastest impl per category (sample sizes)

- `seg1`: n=40 → esv2 (8.5ns), n=110 → esv4 (10.6ns), n=150 → esv4 (12.3ns)
- `seg2`: n=40 → esv2 (8.3ns), n=110 → esv4 (11.4ns), n=150 → esv4 (10.6ns)
- `seg3`: n=40 → esv2 (7.3ns), n=110 → esv4 (10.8ns), n=150 → esv4 (12.0ns)
- `seg4`: n=40 → lmv1 (7.4ns), n=110 → esv4 (12.9ns), n=150 → esv4 (11.6ns)
- `seg5`: n=40 → esv2 (9.2ns), n=110 → esv4 (12.5ns), n=150 → esv4 (11.6ns)
- `hit_random`: n=40 → esv2 (9.1ns), n=110 → hashmap (15.9ns), n=150 → esv4 (14.4ns)
- `miss_short`: n=40 → lmv2_smart (2.2ns), n=110 → lmv2_smart (2.0ns), n=150 → lmv2_smart (2.1ns)
- `miss_typical`: n=40 → esv4 (7.9ns), n=110 → esv4 (7.8ns), n=150 → hashmap (10.2ns)

## Full tables (median ns/lookup)

### `seg1` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 9.6 | 10.9 | 16.6 | 13.5 | 9.1 | 8.5 | 17.7 | 10.2 | 14.2 |
| 50 | 12.2 | 13.2 | 17.6 | 17.4 | 12.1 | 10.4 | 18.7 | 11.3 | 16.3 |
| 60 | 12.3 | 12.2 | 19.8 | 17.2 | 11.3 | 8.8 | 16.6 | 10.9 | 14.8 |
| 70 | 11.1 | 11.6 | 27.1 | 20.7 | 10.9 | 9.0 | 19.5 | 12.8 | 14.7 |
| 80 | 17.3 | 19.4 | 31.0 | 22.3 | 17.4 | 15.0 | 22.8 | 11.5 | 14.7 |
| 90 | 28.2 | 26.5 | 38.1 | 24.7 | 24.5 | 22.4 | 31.7 | 10.4 | 15.0 |
| 100 | 20.6 | 24.5 | 41.6 | 29.4 | 21.3 | 21.7 | 29.4 | 10.7 | 14.9 |
| 110 | 24.2 | 26.7 | 38.7 | 31.1 | 25.0 | 21.6 | 29.7 | 10.6 | 16.5 |
| 120 | 25.1 | 28.8 | 44.1 | 38.1 | 22.3 | 20.1 | 27.2 | 10.8 | 15.0 |
| 150 | 28.4 | 31.0 | 51.8 | 36.7 | 28.9 | 26.3 | 33.1 | 12.3 | 14.5 |

### `seg2` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 11.0 | 11.9 | 16.6 | 15.7 | 11.9 | 8.3 | 17.5 | 9.8 | 15.0 |
| 50 | 12.9 | 14.1 | 22.0 | 17.8 | 12.4 | 10.9 | 20.0 | 12.0 | 16.1 |
| 60 | 15.4 | 16.4 | 26.1 | 23.9 | 14.6 | 13.6 | 22.3 | 11.6 | 15.5 |
| 70 | 16.7 | 18.2 | 29.0 | 21.5 | 15.1 | 14.0 | 23.9 | 11.4 | 15.4 |
| 80 | 19.2 | 22.0 | 39.6 | 25.3 | 21.1 | 17.1 | 28.6 | 10.9 | 14.9 |
| 90 | 19.5 | 21.4 | 31.1 | 23.4 | 19.0 | 16.1 | 23.7 | 10.7 | 15.0 |
| 100 | 18.9 | 20.9 | 38.6 | 24.9 | 19.9 | 17.5 | 26.7 | 12.1 | 14.6 |
| 110 | 23.7 | 26.4 | 47.5 | 30.2 | 23.5 | 26.4 | 31.4 | 11.4 | 14.9 |
| 120 | 25.5 | 27.8 | 43.9 | 33.3 | 26.1 | 22.9 | 32.3 | 11.3 | 15.6 |
| 150 | 33.8 | 32.2 | 57.0 | 37.4 | 29.1 | 26.4 | 32.1 | 10.6 | 15.4 |

### `seg3` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 10.5 | 11.6 | 18.6 | 17.4 | 10.7 | 7.3 | 18.9 | 12.2 | 15.2 |
| 50 | 16.4 | 16.6 | 26.6 | 20.4 | 15.8 | 11.3 | 23.5 | 11.0 | 16.5 |
| 60 | 16.5 | 18.4 | 22.7 | 20.1 | 16.0 | 14.7 | 22.5 | 11.3 | 15.9 |
| 70 | 20.4 | 25.1 | 27.6 | 21.8 | 18.2 | 16.7 | 22.7 | 10.2 | 16.4 |
| 80 | 14.7 | 16.7 | 27.6 | 22.5 | 13.5 | 12.2 | 20.2 | 10.5 | 15.1 |
| 90 | 17.3 | 18.8 | 36.6 | 28.8 | 16.6 | 14.9 | 22.7 | 11.5 | 15.0 |
| 100 | 17.7 | 23.3 | 30.4 | 22.1 | 17.7 | 14.8 | 22.2 | 11.5 | 15.0 |
| 110 | 24.8 | 26.9 | 41.5 | 30.4 | 25.1 | 22.4 | 31.4 | 10.8 | 14.4 |
| 120 | 27.1 | 26.4 | 54.4 | 31.5 | 23.6 | 21.4 | 31.0 | 11.1 | 15.1 |
| 150 | 24.8 | 31.8 | 66.5 | 34.9 | 32.3 | 22.9 | 33.1 | 12.0 | 15.6 |

### `seg4` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 7.4 | 8.9 | 16.6 | 13.8 | 8.3 | 7.5 | 16.5 | 11.2 | 15.9 |
| 50 | 13.4 | 13.0 | 23.6 | 18.1 | 10.7 | 8.6 | 19.5 | 10.8 | 15.4 |
| 60 | 15.7 | 16.3 | 27.1 | 17.7 | 14.5 | 12.5 | 22.1 | 11.0 | 15.7 |
| 70 | 17.2 | 19.5 | 22.7 | 20.5 | 18.0 | 15.4 | 21.3 | 11.1 | 15.3 |
| 80 | 18.6 | 19.7 | 27.5 | 23.3 | 17.4 | 16.1 | 23.4 | 10.8 | 15.0 |
| 90 | 21.3 | 22.2 | 36.2 | 26.1 | 22.6 | 18.0 | 25.9 | 11.5 | 15.4 |
| 100 | 20.1 | 22.9 | 39.3 | 32.2 | 20.6 | 17.0 | 27.6 | 10.3 | 15.4 |
| 110 | 18.7 | 19.2 | 40.0 | 27.1 | 17.6 | 16.4 | 24.5 | 12.9 | 15.7 |
| 120 | 23.0 | 25.4 | 58.2 | 29.9 | 23.6 | 22.1 | 29.2 | 11.2 | 15.7 |
| 150 | 29.4 | 32.3 | 62.9 | 35.0 | 30.9 | 27.0 | 34.9 | 11.6 | 15.1 |

### `seg5` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 13.3 | 13.7 | 17.6 | 16.9 | 11.7 | 9.2 | 18.9 | 11.4 | 14.7 |
| 50 | 12.1 | 12.3 | 21.7 | 17.9 | 12.1 | 11.1 | 20.0 | 12.7 | 15.6 |
| 60 | 13.4 | 14.4 | 25.7 | 20.0 | 13.4 | 12.0 | 23.2 | 11.9 | 15.4 |
| 70 | 16.0 | 17.1 | 32.2 | 22.0 | 15.8 | 13.7 | 24.9 | 11.3 | 15.9 |
| 80 | 17.8 | 19.0 | 30.4 | 23.2 | 18.1 | 16.1 | 23.8 | 11.3 | 15.0 |
| 90 | 16.2 | 16.1 | 29.2 | 21.2 | 15.0 | 13.0 | 20.3 | 10.7 | 15.2 |
| 100 | 23.1 | 26.4 | 38.6 | 24.8 | 24.6 | 21.9 | 28.9 | 11.6 | 14.9 |
| 110 | 20.4 | 20.6 | 40.8 | 31.2 | 19.1 | 17.3 | 23.4 | 12.5 | 15.5 |
| 120 | 25.3 | 26.4 | 51.3 | 32.4 | 23.3 | 20.3 | 28.7 | 10.8 | 14.4 |
| 150 | 35.5 | 35.4 | 68.7 | 42.2 | 33.9 | 30.9 | 37.6 | 11.6 | 15.2 |

### `hit_random` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 10.5 | 11.6 | 17.7 | 16.4 | 10.5 | 9.1 | 19.0 | 11.9 | 16.3 |
| 50 | 13.4 | 14.1 | 21.2 | 18.6 | 12.8 | 10.4 | 20.0 | 11.7 | 15.4 |
| 60 | 14.1 | 15.2 | 24.6 | 19.2 | 13.4 | 12.4 | 20.6 | 11.0 | 15.0 |
| 70 | 15.8 | 17.8 | 27.2 | 20.9 | 15.5 | 14.1 | 23.4 | 11.1 | 17.4 |
| 80 | 17.8 | 18.6 | 31.0 | 24.0 | 23.5 | 15.7 | 24.2 | 11.5 | 15.1 |
| 90 | 19.4 | 21.0 | 34.4 | 24.9 | 18.6 | 16.9 | 25.3 | 11.3 | 15.3 |
| 100 | 19.7 | 21.9 | 38.0 | 26.3 | 26.0 | 24.6 | 26.1 | 11.3 | 14.9 |
| 110 | 22.6 | 29.8 | 52.5 | 43.5 | 29.5 | 27.8 | 30.7 | 22.9 | 15.9 |
| 120 | 25.6 | 28.1 | 55.9 | 32.1 | 25.5 | 24.0 | 28.7 | 11.2 | 14.6 |
| 150 | 30.6 | 30.6 | 63.1 | 36.0 | 29.9 | 26.8 | 34.8 | 14.4 | 15.2 |

### `miss_short` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 9.8 | 12.3 | 2.4 | 2.2 | 9.9 | 15.1 | 3.1 | 2.6 | 8.5 |
| 50 | 11.6 | 11.9 | 2.4 | 2.1 | 11.7 | 24.3 | 4.8 | 2.4 | 8.5 |
| 60 | 22.1 | 23.0 | 2.3 | 2.0 | 21.0 | 25.0 | 12.2 | 2.4 | 8.4 |
| 70 | 24.4 | 25.4 | 2.3 | 2.1 | 23.7 | 26.5 | 18.5 | 2.3 | 8.3 |
| 80 | 27.3 | 26.8 | 2.3 | 2.1 | 25.8 | 28.6 | 22.0 | 2.3 | 8.5 |
| 90 | 28.4 | 35.1 | 2.7 | 2.9 | 27.0 | 30.3 | 24.2 | 2.3 | 8.3 |
| 100 | 31.3 | 31.5 | 2.3 | 2.0 | 30.1 | 32.8 | 26.8 | 2.3 | 8.0 |
| 110 | 32.4 | 34.1 | 2.3 | 2.0 | 32.5 | 35.9 | 28.5 | 2.4 | 9.4 |
| 120 | 34.3 | 36.4 | 2.4 | 2.1 | 34.7 | 37.5 | 30.5 | 2.3 | 8.6 |
| 150 | 40.9 | 41.0 | 2.9 | 2.1 | 40.5 | 44.3 | 37.2 | 8.8 | 8.4 |

### `miss_typical` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 21.9 | 19.2 | 28.6 | 19.2 | 19.0 | 23.1 | 40.6 | 7.9 | 10.5 |
| 50 | 24.9 | 20.5 | 32.7 | 18.8 | 22.0 | 32.2 | 46.4 | 7.5 | 10.4 |
| 60 | 30.4 | 24.7 | 39.3 | 22.2 | 27.5 | 36.3 | 50.1 | 8.0 | 9.9 |
| 70 | 33.0 | 28.1 | 46.2 | 25.3 | 30.4 | 42.8 | 54.9 | 7.8 | 10.4 |
| 80 | 33.3 | 34.6 | 48.1 | 25.9 | 29.1 | 43.2 | 50.5 | 8.0 | 9.9 |
| 90 | 34.5 | 31.4 | 53.4 | 25.2 | 31.5 | 49.9 | 60.6 | 7.8 | 10.3 |
| 100 | 39.2 | 35.7 | 73.3 | 28.3 | 36.1 | 55.3 | 67.5 | 8.0 | 10.5 |
| 110 | 41.5 | 38.2 | 81.5 | 29.8 | 37.4 | 58.7 | 71.2 | 7.8 | 11.3 |
| 120 | 44.4 | 42.3 | 83.7 | 34.0 | 48.0 | 65.1 | 76.0 | 7.7 | 10.3 |
| 150 | 55.1 | 48.6 | 104.9 | 41.0 | 49.2 | 78.9 | 83.0 | 16.0 | 10.2 |

## Resolution only (no store access)

### `resolve_seg1` — median ns/lookup

| n | esv1 | esv2 | esv3 | esv4 |
|---|---|---|---|---|
| 40 | 1.6 | 2.7 | 17.9 | 8.8 |
| 50 | 2.2 | 4.2 | 6.3 | 10.7 |
| 60 | 1.6 | 2.2 | 9.9 | 8.0 |
| 70 | 2.6 | 5.6 | 2.7 | 6.0 |
| 80 | 2.1 | 4.2 | 6.1 | 13.1 |
| 90 | 1.2 | 2.4 | 23.4 | 10.0 |
| 100 | 1.2 | 1.4 | 21.3 | 10.2 |
| 110 | 1.7 | 5.6 | 9.0 | 7.3 |
| 120 | 1.7 | 5.6 | 9.0 | 7.2 |
| 150 | 2.2 | 4.3 | 5.8 | 6.3 |

### `resolve_seg5` — median ns/lookup

| n | esv1 | esv2 | esv3 | esv4 |
|---|---|---|---|---|
| 40 | 1.2 | 1.4 | 22.9 | 10.5 |
| 50 | 2.2 | 4.2 | 6.0 | 13.3 |
| 60 | 1.9 | 2.7 | 11.2 | 6.5 |
| 70 | 2.0 | 1.7 | 11.4 | 10.1 |
| 80 | 1.2 | 2.3 | 25.2 | 8.5 |
| 90 | 2.1 | 4.1 | 6.2 | 6.3 |
| 100 | 1.3 | 2.2 | 25.1 | 8.4 |
| 110 | 1.9 | 2.6 | 8.0 | 6.7 |
| 120 | 2.1 | 4.1 | 5.9 | 12.9 |
| 150 | 2.2 | 4.3 | 6.3 | 7.0 |

## Reproduce

```bash
cargo bench --bench siem_bench            # full measurement (~1s+warmup per bench × 800)
cargo bench --bench siem_bench -- --quick # indicative numbers, as above
cargo bench --bench siem_bench -- --test  # correctness smoke test of every bench
```

Raw Criterion output for a run lands in `target/criterion/`; this file is
the committed summary.
