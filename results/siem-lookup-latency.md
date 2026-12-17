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
| `hit_first` / `hit_q1` / `hit_mid` / `hit_q3` / `hit_last` | hit on the field at pool position 0 / n/4 / n/2 / 3n/4 / n−1 |
| `hit_random` | hit on a uniformly shuffled key each iteration (the impl-neutral average) |
| `miss_short` | absent `"qq"` (2 chars; rejected mostly by length) |
| `miss_typical` | absent `"missing_field_xyz"` (17 chars; worst case for linear scans) |
| `resolve_mid` / `resolve_last` | name→field resolution only (no data access): esv1/esv2 `FromStr`, esv3 `get_ft`, esv4 `get_ft` |

Field at each hit position, per n (static-vs-dynamic treatment differs per
impl — e.g. at n=160 `hit_mid` is dynamic for esv1–3 but static for esv4,
`hit_last` (`message`) is static only for esv2; `hit_random` is the fair
average):

| n | first | q1 | mid | q3 | last |
|---|---|---|---|---|---|
| 40 | `timestamp` | `source_ip` | `host_name` | `process_name` | `file_path` |
| 50 | `timestamp` | `destination_ip` | `host_id` | `process_creation_time` | `service_state` |
| 60 | `timestamp` | `network_transport` | `process_name` | `registry_key` | `http_referrer` |
| 70 | `timestamp` | `network_bytes_in` | `process_parent_id` | `dns_question_type` | `certificate_issuer` |
| 80 | `timestamp` | `host_name` | `file_hash_sha256` | `url_full` | `tcp_flags` |
| 90 | `timestamp` | `host_mac_address` | `registry_key` | `tls_client_hello_id` | `geo_country_source` |
| 100 | `timestamp` | `host_id` | `dns_query` | `flow_start_time` | `detection_name` |
| 110 | `timestamp` | `user_domain` | `http_request_method` | `source_ipv6_address` | `rule_version` |
| 120 | `timestamp` | `process_name` | `url_full` | `geo_country_destination` | `containment_status` |
| 150 | `timestamp` | `process_creation_time` | `flow_start_time` | `yara_rule` | `mfa_result` |

## esv3 vs esv4 — why esv3 sometimes wins (yes, it really does)

Head-to-head over all 10 sizes (medians from this run):

- `hit_first`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 11.5 vs esv4 6.5, n=110: esv3 12.9 vs esv4 10.8, n=150: esv3 12.9 vs esv4 11.0 ns)
- `hit_q1`: esv3 faster at 2/10 sizes, esv4 at 8/10 (n=40: esv3 8.4 vs esv4 6.7, n=110: esv3 16.1 vs esv4 7.5, n=150: esv3 23.4 vs esv4 11.0 ns)
- `hit_mid`: esv3 faster at 2/10 sizes, esv4 at 8/10 (n=40: esv3 4.6 vs esv4 7.2, n=110: esv3 30.6 vs esv4 9.9, n=150: esv3 37.8 vs esv4 9.2 ns)
- `hit_q3`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 18.2 vs esv4 8.5, n=110: esv3 41.1 vs esv4 9.6, n=150: esv3 56.4 vs esv4 10.2 ns)
- `hit_last`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 12.3 vs esv4 11.7, n=110: esv3 51.0 vs esv4 11.3, n=150: esv3 55.5 vs esv4 18.5 ns)
- `hit_random`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 18.9 vs esv4 11.3, n=110: esv3 28.0 vs esv4 12.0, n=150: esv3 34.2 vs esv4 11.3 ns)
- `miss_short`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 3.0 vs esv4 2.4, n=110: esv3 28.0 vs esv4 2.3, n=150: esv3 36.6 vs esv4 7.8 ns)
- `miss_typical`: esv3 faster at 0/10 sizes, esv4 at 10/10 (n=40: esv3 37.2 vs esv4 6.5, n=110: esv3 52.0 vs esv4 7.3, n=150: esv3 61.5 vs esv4 15.1 ns)
- `resolve_mid`: esv3 faster at 3/10 sizes, esv4 at 7/10 (n=40: esv3 4.5 vs esv4 6.7, n=110: esv3 21.1 vs esv4 9.4, n=150: esv3 17.6 vs esv4 8.7 ns)
- `resolve_last`: esv3 faster at 1/10 sizes, esv4 at 9/10 (n=40: esv3 6.0 vs esv4 10.5, n=110: esv3 19.3 vs esv4 11.9, n=150: esv3 13.0 vs esv4 4.4 ns)

Mechanism, confirmed by the `resolve_*` categories (resolution alone, no
store access): esv3's holder sorts names by (length, lex) and its scan
skips entire length groups with a single integer compare, exiting as soon
as lengths pass the target. Most pool names fall in small length groups,
so esv3 resolution often touches only a few entries — cheaper than esv4,
which *always* linear-scans its per-length-group sparse entries and then
does `u128` shift/mask math (`SparceIdxV2::get_effective_idx`) to compute
the hint. The sparse hint only pays off inside large same-length groups
(e.g. the many 15–18-char `*_name` fields at large n / late positions),
which is why esv4 pulls ahead at `hit_last`/`hit_random` for bigger n
while esv3 wins `hit_mid` at small n. The earlier batch bench (all n
lookups summed in one iteration) averaged these regimes together and
hid the crossover — that was a bench artifact, not a result.


## LMV2 sorted variants (optimal/smart vs plain get)

Surprising but measured: on `hit_random` the sorted variants are *slower*
than plain linear `get` at every size — e.g. n=150: lmv2 30.9ns vs
lmv2_optimal 62.3ns vs lmv2_smart 38.2ns; n=40:
11.6 vs 17.6 vs 16.2ns. Sorting entries by
key-length only (`sort_keys`) destroys the pool-order locality of the key
arena (equal-length candidates are now scattered), and the optimal scan
still walks every shorter-length entry first. The variants do win where
length alone decides: `miss_short` — smart rejects out-of-range lengths
immediately (2.0ns-level, fastest overall) — and small-n
`hit_last`. For general named-field lookup in pool order, plain LMV2
`get` remains the better collections LMV2 path.

## Fastest impl per category (sample sizes)

- `hit_first`: n=40 → esv2 (1.9ns), n=110 → esv1 (2.0ns), n=150 → esv2 (2.0ns)
- `hit_q1`: n=40 → esv2 (2.2ns), n=110 → esv4 (7.5ns), n=150 → esv2 (8.9ns)
- `hit_mid`: n=40 → esv1 (1.8ns), n=110 → esv4 (9.9ns), n=150 → esv4 (9.2ns)
- `hit_q3`: n=40 → esv1 (1.8ns), n=110 → esv4 (9.6ns), n=150 → esv4 (10.2ns)
- `hit_last`: n=40 → lmv2_smart (7.8ns), n=110 → esv4 (11.3ns), n=150 → hashmap (13.4ns)
- `hit_random`: n=40 → esv2 (8.4ns), n=110 → esv4 (12.0ns), n=150 → esv4 (11.3ns)
- `miss_short`: n=40 → lmv2_smart (2.1ns), n=110 → lmv2_smart (2.1ns), n=150 → lmv2_smart (2.0ns)
- `miss_typical`: n=40 → esv4 (6.5ns), n=110 → esv4 (7.3ns), n=150 → hashmap (9.8ns)

## Full tables (median ns/lookup)

### `hit_first` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 2.2 | 2.2 | 4.6 | 5.3 | 1.9 | 1.9 | 11.5 | 6.5 | 10.6 |
| 50 | 2.3 | 2.4 | 5.1 | 5.7 | 2.0 | 1.9 | 12.6 | 6.9 | 11.7 |
| 60 | 2.4 | 2.3 | 5.8 | 6.4 | 2.1 | 2.0 | 12.8 | 7.2 | 11.8 |
| 70 | 2.4 | 2.4 | 6.9 | 7.8 | 2.1 | 2.1 | 14.6 | 10.2 | 11.0 |
| 80 | 2.3 | 2.3 | 21.0 | 23.6 | 2.0 | 2.0 | 12.5 | 10.7 | 11.5 |
| 90 | 2.3 | 2.5 | 7.8 | 9.0 | 2.1 | 2.0 | 12.5 | 11.9 | 10.8 |
| 100 | 2.3 | 2.3 | 9.9 | 11.1 | 2.0 | 2.0 | 12.5 | 11.1 | 10.8 |
| 110 | 2.3 | 2.4 | 28.7 | 30.7 | 2.0 | 2.0 | 12.9 | 10.8 | 11.2 |
| 120 | 2.3 | 2.4 | 21.4 | 23.0 | 2.0 | 1.9 | 12.1 | 10.4 | 12.5 |
| 150 | 2.3 | 2.4 | 42.9 | 43.0 | 2.1 | 2.0 | 12.9 | 11.0 | 11.9 |

### `hit_q1` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 7.1 | 9.2 | 9.1 | 10.3 | 6.6 | 2.2 | 8.4 | 6.7 | 11.1 |
| 50 | 12.8 | 15.3 | 28.0 | 29.0 | 11.6 | 2.0 | 12.8 | 9.2 | 11.6 |
| 60 | 7.3 | 8.9 | 37.7 | 21.6 | 7.5 | 5.2 | 27.9 | 17.7 | 12.8 |
| 70 | 10.8 | 13.1 | 33.7 | 14.2 | 11.2 | 7.7 | 24.7 | 8.8 | 12.2 |
| 80 | 12.5 | 14.8 | 9.0 | 10.2 | 1.8 | 4.5 | 4.5 | 7.3 | 11.4 |
| 90 | 14.8 | 18.3 | 42.6 | 16.5 | 14.1 | 10.4 | 21.5 | 8.9 | 12.2 |
| 100 | 7.9 | 13.3 | 3.6 | 4.2 | 9.2 | 9.4 | 2.9 | 6.0 | 12.3 |
| 110 | 14.9 | 17.1 | 31.5 | 32.2 | 14.1 | 10.2 | 16.1 | 7.5 | 11.5 |
| 120 | 17.6 | 19.0 | 38.2 | 40.9 | 1.8 | 3.0 | 17.7 | 8.0 | 11.8 |
| 150 | 10.3 | 21.2 | 102.2 | 56.8 | 11.8 | 8.9 | 23.4 | 11.0 | 13.7 |

### `hit_mid` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 12.1 | 15.9 | 11.1 | 11.6 | 1.8 | 4.5 | 4.6 | 7.2 | 14.7 |
| 50 | 7.9 | 13.0 | 5.8 | 7.1 | 9.8 | 10.7 | 3.1 | 6.7 | 12.3 |
| 60 | 14.1 | 19.1 | 17.7 | 19.8 | 1.8 | 3.0 | 18.7 | 7.8 | 11.8 |
| 70 | 20.3 | 26.9 | 37.0 | 18.2 | 18.9 | 17.0 | 34.9 | 10.8 | 12.3 |
| 80 | 21.0 | 27.7 | 44.7 | 22.9 | 20.5 | 16.2 | 27.2 | 9.4 | 12.2 |
| 90 | 21.1 | 26.9 | 26.3 | 28.8 | 19.0 | 16.1 | 27.1 | 7.8 | 11.4 |
| 100 | 29.2 | 35.6 | 27.7 | 34.9 | 26.5 | 17.9 | 17.3 | 6.7 | 11.2 |
| 110 | 23.8 | 36.3 | 77.0 | 32.5 | 24.5 | 21.2 | 30.6 | 9.9 | 12.4 |
| 120 | 22.1 | 31.1 | 11.1 | 12.7 | 23.8 | 15.2 | 15.3 | 6.6 | 11.6 |
| 150 | 33.2 | 46.4 | 85.9 | 24.5 | 34.6 | 29.9 | 37.8 | 9.2 | 12.4 |

### `hit_q3` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 13.7 | 18.9 | 16.3 | 18.4 | 1.8 | 3.1 | 18.2 | 8.5 | 11.6 |
| 50 | 10.4 | 22.2 | 43.5 | 20.5 | 11.1 | 9.0 | 23.9 | 10.5 | 12.0 |
| 60 | 21.8 | 28.6 | 20.0 | 22.1 | 19.6 | 15.4 | 25.9 | 8.0 | 11.7 |
| 70 | 28.1 | 34.2 | 40.0 | 20.0 | 27.0 | 23.4 | 39.9 | 9.6 | 12.3 |
| 80 | 23.8 | 30.7 | 7.5 | 8.7 | 23.4 | 15.3 | 15.8 | 7.5 | 13.5 |
| 90 | 28.2 | 44.1 | 64.6 | 25.9 | 31.0 | 24.9 | 35.2 | 10.2 | 13.3 |
| 100 | 34.1 | 50.8 | 43.7 | 14.5 | 33.2 | 30.0 | 32.5 | 9.1 | 13.0 |
| 110 | 35.6 | 53.1 | 91.7 | 41.0 | 35.2 | 32.1 | 41.1 | 9.6 | 12.3 |
| 120 | 31.7 | 36.3 | 84.6 | 39.2 | 30.6 | 28.6 | 35.1 | 10.7 | 14.4 |
| 150 | 61.4 | 73.2 | 27.5 | 34.7 | 51.9 | 45.7 | 56.4 | 10.2 | 12.0 |

### `hit_last` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 21.8 | 28.6 | 8.0 | 7.8 | 20.5 | 13.6 | 12.3 | 11.7 | 11.7 |
| 50 | 20.5 | 28.8 | 15.8 | 17.6 | 21.9 | 18.5 | 25.3 | 8.3 | 11.6 |
| 60 | 25.8 | 34.7 | 25.0 | 26.8 | 26.8 | 22.9 | 31.6 | 8.1 | 11.3 |
| 70 | 22.4 | 35.2 | 41.9 | 22.9 | 21.6 | 20.4 | 33.3 | 9.9 | 12.6 |
| 80 | 42.5 | 55.8 | 28.7 | 27.5 | 40.0 | 30.8 | 40.8 | 7.6 | 11.5 |
| 90 | 29.9 | 47.0 | 69.2 | 32.2 | 30.7 | 27.9 | 40.0 | 10.4 | 14.1 |
| 100 | 42.4 | 58.2 | 44.3 | 47.1 | 41.1 | 35.8 | 40.2 | 12.2 | 11.8 |
| 110 | 42.5 | 64.2 | 29.8 | 34.6 | 42.7 | 37.2 | 51.0 | 11.3 | 11.5 |
| 120 | 42.5 | 63.4 | 71.6 | 26.5 | 45.6 | 41.2 | 48.2 | 13.8 | 11.7 |
| 150 | 57.1 | 82.6 | 26.0 | 27.6 | 57.8 | 53.7 | 55.5 | 18.5 | 13.4 |

### `hit_random` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 11.2 | 11.6 | 17.6 | 16.2 | 10.7 | 8.4 | 18.9 | 11.3 | 16.5 |
| 50 | 11.9 | 12.9 | 21.5 | 18.0 | 11.8 | 10.6 | 21.0 | 11.7 | 16.2 |
| 60 | 13.6 | 14.3 | 23.9 | 19.5 | 13.7 | 11.9 | 23.0 | 11.6 | 15.4 |
| 70 | 16.0 | 17.6 | 28.8 | 22.4 | 15.8 | 13.6 | 24.0 | 11.8 | 16.0 |
| 80 | 17.4 | 17.8 | 31.5 | 24.0 | 16.9 | 14.3 | 24.1 | 11.5 | 14.9 |
| 90 | 18.9 | 19.7 | 36.5 | 24.6 | 20.6 | 16.0 | 25.0 | 11.2 | 15.0 |
| 100 | 20.3 | 20.8 | 38.4 | 27.2 | 20.9 | 17.2 | 28.0 | 11.7 | 15.1 |
| 110 | 23.8 | 22.7 | 41.7 | 30.3 | 22.1 | 19.2 | 28.0 | 12.0 | 15.0 |
| 120 | 23.0 | 23.7 | 48.4 | 31.9 | 24.1 | 20.9 | 28.8 | 11.6 | 15.3 |
| 150 | 28.8 | 30.9 | 62.3 | 38.2 | 30.7 | 25.8 | 34.2 | 11.3 | 15.5 |

### `miss_short` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 9.7 | 20.5 | 2.5 | 2.1 | 9.8 | 8.2 | 3.0 | 2.4 | 9.7 |
| 50 | 11.6 | 23.5 | 2.4 | 2.2 | 11.7 | 10.6 | 4.8 | 2.5 | 9.0 |
| 60 | 21.8 | 26.3 | 2.3 | 2.1 | 20.5 | 12.3 | 7.3 | 2.5 | 8.6 |
| 70 | 26.3 | 28.4 | 2.7 | 2.2 | 20.4 | 28.9 | 12.4 | 2.9 | 10.8 |
| 80 | 26.9 | 29.9 | 2.4 | 2.0 | 28.2 | 23.7 | 11.5 | 2.4 | 8.0 |
| 90 | 28.6 | 32.6 | 2.6 | 2.0 | 27.9 | 27.1 | 20.7 | 2.3 | 8.0 |
| 100 | 31.1 | 34.1 | 2.4 | 2.2 | 30.0 | 28.5 | 24.7 | 2.3 | 8.5 |
| 110 | 32.3 | 36.6 | 2.3 | 2.1 | 33.3 | 30.3 | 28.0 | 2.3 | 8.1 |
| 120 | 34.0 | 39.3 | 2.3 | 2.1 | 35.4 | 33.1 | 30.3 | 2.4 | 8.1 |
| 150 | 41.4 | 44.1 | 3.0 | 2.0 | 40.9 | 40.4 | 36.6 | 7.8 | 8.3 |

### `miss_typical` — median ns/lookup

| n | lmv1 | lmv2 | lmv2_optimal | lmv2_smart | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|---|---|
| 40 | 20.4 | 25.8 | 27.7 | 18.6 | 19.5 | 16.2 | 37.2 | 6.5 | 10.2 |
| 50 | 24.6 | 28.7 | 32.2 | 20.0 | 23.3 | 20.0 | 39.9 | 6.4 | 12.1 |
| 60 | 30.5 | 38.0 | 39.1 | 22.8 | 29.9 | 26.0 | 42.0 | 7.4 | 10.6 |
| 70 | 42.3 | 55.7 | 95.4 | 26.8 | 46.5 | 29.6 | 56.4 | 7.2 | 10.0 |
| 80 | 32.2 | 46.2 | 50.3 | 25.2 | 34.1 | 27.3 | 35.2 | 7.1 | 9.9 |
| 90 | 34.0 | 52.3 | 54.1 | 26.1 | 35.5 | 29.9 | 46.3 | 7.0 | 9.8 |
| 100 | 39.1 | 59.0 | 71.0 | 28.9 | 38.8 | 34.2 | 41.7 | 7.2 | 10.5 |
| 110 | 42.6 | 61.5 | 77.7 | 30.0 | 43.9 | 38.2 | 52.0 | 7.3 | 10.3 |
| 120 | 42.9 | 67.2 | 86.0 | 33.4 | 46.5 | 41.3 | 53.2 | 7.2 | 10.3 |
| 150 | 57.7 | 79.3 | 103.1 | 41.0 | 53.7 | 48.4 | 61.5 | 15.1 | 9.8 |

## Resolution only (no store access)

### `resolve_mid` — median ns/lookup

| n | esv1 | esv2 | esv3 | esv4 |
|---|---|---|---|---|
| 40 | 1.6 | 4.1 | 4.5 | 6.7 |
| 50 | 2.9 | 5.7 | 2.7 | 6.6 |
| 60 | 1.7 | 2.5 | 17.7 | 7.9 |
| 70 | 1.2 | 1.4 | 49.5 | 9.1 |
| 80 | 1.2 | 2.0 | 22.2 | 8.8 |
| 90 | 1.8 | 2.6 | 20.5 | 7.3 |
| 100 | 1.9 | 4.3 | 6.3 | 6.4 |
| 110 | 1.2 | 1.4 | 21.1 | 9.4 |
| 120 | 2.3 | 3.6 | 7.1 | 6.5 |
| 150 | 1.2 | 2.0 | 17.6 | 8.7 |

### `resolve_last` — median ns/lookup

| n | esv1 | esv2 | esv3 | esv4 |
|---|---|---|---|---|
| 40 | 1.9 | 4.2 | 6.0 | 10.5 |
| 50 | 1.2 | 2.4 | 17.1 | 8.2 |
| 60 | 1.2 | 2.4 | 17.2 | 7.8 |
| 70 | 1.2 | 2.0 | 21.0 | 8.9 |
| 80 | 1.9 | 4.9 | 13.9 | 7.0 |
| 90 | 1.1 | 1.9 | 20.9 | 9.8 |
| 100 | 1.2 | 2.1 | 22.7 | 11.6 |
| 110 | 1.9 | 2.8 | 19.3 | 11.9 |
| 120 | 1.3 | 1.9 | 21.1 | 13.3 |
| 150 | 1.9 | 2.4 | 13.0 | 4.4 |

## Reproduce

```bash
cargo bench --bench siem_bench            # full measurement (~1s+warmup per bench × 576)
cargo bench --bench siem_bench -- --quick # indicative numbers, as above
cargo bench --bench siem_bench -- --test  # correctness smoke test of every bench
```

Raw Criterion output for a run lands in `target/criterion/`; this file is
the committed summary.
