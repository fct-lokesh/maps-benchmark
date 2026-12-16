# SIEM Lookup Latency — LMV1 / LMV2 / ESV1 / ESV2 / ESV3 / ESV4 vs HashMap

Generated 2026-12-16 from `cargo bench --bench siem_bench -- --quick`
(medians; rerun without `--quick` for publication-grade samples).
Machine: 13th Gen Intel(R) Core(TM) i7-13620H (`x86_64`), Rust release profile (`-O3`, as shipped).

## What is measured

**One lookup per timed iteration** (Criterion `iter`), ns/lookup — no inserts.
Workload: one 160-field ECS/EDR/SIEM event (`benches/siem_bench.rs`: timestamp,
source_ip, process_name, dns_query, mitre_technique_id, …), truncated to
n ∈ {40,50,60,70,80,90,100,120,160} fields. Lookup is by field name through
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
| 120 | `timestamp` | `process_name` | `url_full` | `geo_country_destination` | `containment_status` |
| 160 | `timestamp` | `file_hash_sha256` | `icmp_type` | `agent_id` | `message` |

## esv3 vs esv4 — why esv3 sometimes wins (yes, it really does)

Head-to-head over all 9 sizes (medians from this run):

- `hit_first`: esv3 faster at 0/9 sizes, esv4 at 9/9 (n=40: esv3 12.4 vs esv4 6.8, n=100: esv3 13.9 vs esv4 10.3, n=160: esv3 12.0 vs esv4 10.8 ns)
- `hit_q1`: esv3 faster at 2/9 sizes, esv4 at 7/9 (n=40: esv3 8.5 vs esv4 6.5, n=100: esv3 2.9 vs esv4 6.6, n=160: esv3 25.5 vs esv4 9.3 ns)
- `hit_mid`: esv3 faster at 2/9 sizes, esv4 at 7/9 (n=40: esv3 4.8 vs esv4 6.9, n=100: esv3 17.5 vs esv4 6.5, n=160: esv3 40.8 vs esv4 6.9 ns)
- `hit_q3`: esv3 faster at 0/9 sizes, esv4 at 9/9 (n=40: esv3 18.0 vs esv4 8.5, n=100: esv3 31.9 vs esv4 8.9, n=160: esv3 34.3 vs esv4 6.4 ns)
- `hit_last`: esv3 faster at 0/9 sizes, esv4 at 9/9 (n=40: esv3 12.4 vs esv4 11.2, n=100: esv3 39.5 vs esv4 12.4, n=160: esv3 48.8 vs esv4 11.8 ns)
- `hit_random`: esv3 faster at 0/9 sizes, esv4 at 9/9 (n=40: esv3 18.5 vs esv4 11.7, n=100: esv3 27.5 vs esv4 11.2, n=160: esv3 36.9 vs esv4 12.4 ns)
- `miss_short`: esv3 faster at 0/9 sizes, esv4 at 9/9 (n=40: esv3 3.2 vs esv4 2.5, n=100: esv3 24.5 vs esv4 2.3, n=160: esv3 38.3 vs esv4 9.7 ns)
- `miss_typical`: esv3 faster at 0/9 sizes, esv4 at 9/9 (n=40: esv3 34.5 vs esv4 7.8, n=100: esv3 45.6 vs esv4 7.8, n=160: esv3 70.1 vs esv4 21.0 ns)
- `resolve_mid`: esv3 faster at 2/9 sizes, esv4 at 7/9 (n=40: esv3 4.2 vs esv4 6.7, n=100: esv3 6.2 vs esv4 6.1, n=160: esv3 10.4 vs esv4 6.5 ns)
- `resolve_last`: esv3 faster at 1/9 sizes, esv4 at 8/9 (n=40: esv3 6.6 vs esv4 11.1, n=100: esv3 18.8 vs esv4 12.1, n=160: esv3 9.0 vs esv4 3.6 ns)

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

## Fastest impl per category (sample sizes)

- `hit_first`: n=40 → esv2 (1.8ns), n=100 → esv1 (2.0ns), n=160 → esv2 (1.9ns)
- `hit_q1`: n=40 → esv2 (2.2ns), n=100 → esv3 (2.9ns), n=160 → esv4 (9.3ns)
- `hit_mid`: n=40 → esv1 (1.9ns), n=100 → esv4 (6.5ns), n=160 → esv4 (6.9ns)
- `hit_q3`: n=40 → esv1 (1.6ns), n=100 → esv4 (8.9ns), n=160 → esv4 (6.4ns)
- `hit_last`: n=40 → esv4 (11.2ns), n=100 → esv4 (12.4ns), n=160 → esv2 (2.1ns)
- `hit_random`: n=40 → esv1 (10.3ns), n=100 → esv4 (11.2ns), n=160 → esv4 (12.4ns)
- `miss_short`: n=40 → esv4 (2.5ns), n=100 → esv4 (2.3ns), n=160 → hashmap (8.0ns)
- `miss_typical`: n=40 → esv4 (7.8ns), n=100 → esv4 (7.8ns), n=160 → hashmap (10.0ns)

## Full tables (median ns/lookup)

### `hit_first` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 2.2 | 2.1 | 2.0 | 1.8 | 12.4 | 6.8 | 11.0 |
| 50 | 2.3 | 2.5 | 2.2 | 2.0 | 12.7 | 7.3 | 12.5 |
| 60 | 2.5 | 2.4 | 2.0 | 2.0 | 13.0 | 6.8 | 11.7 |
| 70 | 2.4 | 2.3 | 2.0 | 1.9 | 12.2 | 6.5 | 11.2 |
| 80 | 2.4 | 2.3 | 2.0 | 1.8 | 14.0 | 13.6 | 11.6 |
| 90 | 2.3 | 2.3 | 2.0 | 1.9 | 12.7 | 10.0 | 11.1 |
| 100 | 2.2 | 2.3 | 2.0 | 2.0 | 13.9 | 10.3 | 11.6 |
| 120 | 2.4 | 2.3 | 2.0 | 1.9 | 12.9 | 10.7 | 11.4 |
| 160 | 2.3 | 2.8 | 2.0 | 1.9 | 12.0 | 10.8 | 11.0 |

### `hit_q1` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 9.1 | 9.8 | 6.0 | 2.2 | 8.5 | 6.5 | 11.3 |
| 50 | 15.9 | 16.0 | 14.7 | 2.1 | 13.4 | 9.2 | 11.6 |
| 60 | 8.8 | 8.7 | 7.0 | 5.1 | 28.3 | 17.3 | 12.6 |
| 70 | 13.1 | 13.7 | 11.3 | 8.3 | 25.5 | 9.1 | 11.8 |
| 80 | 17.0 | 16.0 | 1.9 | 4.8 | 4.5 | 6.7 | 12.0 |
| 90 | 18.2 | 18.9 | 15.8 | 10.9 | 22.0 | 9.4 | 11.8 |
| 100 | 13.0 | 12.9 | 9.6 | 9.8 | 2.9 | 6.6 | 11.3 |
| 120 | 20.1 | 19.9 | 1.6 | 3.0 | 17.9 | 7.7 | 10.9 |
| 160 | 27.4 | 27.3 | 20.3 | 15.7 | 25.5 | 9.3 | 11.6 |

### `hit_mid` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 14.9 | 15.9 | 1.9 | 4.3 | 4.8 | 6.9 | 11.2 |
| 50 | 12.9 | 13.0 | 9.3 | 10.1 | 3.1 | 6.4 | 11.9 |
| 60 | 18.6 | 18.6 | 1.6 | 3.1 | 17.5 | 8.1 | 11.2 |
| 70 | 22.9 | 22.9 | 18.8 | 15.1 | 33.5 | 10.1 | 12.9 |
| 80 | 27.6 | 27.4 | 21.0 | 15.5 | 26.7 | 9.0 | 11.6 |
| 90 | 26.7 | 27.6 | 18.1 | 16.9 | 27.2 | 8.3 | 11.1 |
| 100 | 38.8 | 37.8 | 33.3 | 18.4 | 17.5 | 6.5 | 12.1 |
| 120 | 30.7 | 30.9 | 22.1 | 15.9 | 15.4 | 6.7 | 11.6 |
| 160 | 58.0 | 58.2 | 44.1 | 34.3 | 40.8 | 6.9 | 10.8 |

### `hit_q3` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 19.2 | 19.1 | 1.6 | 3.0 | 18.0 | 8.5 | 11.4 |
| 50 | 22.5 | 22.0 | 10.9 | 9.2 | 24.6 | 12.2 | 13.0 |
| 60 | 27.0 | 26.5 | 24.0 | 15.1 | 25.5 | 8.0 | 12.3 |
| 70 | 33.7 | 34.0 | 29.4 | 22.9 | 38.3 | 10.2 | 12.9 |
| 80 | 30.7 | 30.3 | 19.8 | 15.5 | 15.3 | 6.3 | 10.8 |
| 90 | 43.3 | 44.2 | 28.8 | 26.3 | 35.5 | 10.5 | 12.6 |
| 100 | 47.5 | 47.0 | 39.3 | 29.4 | 31.9 | 8.9 | 13.5 |
| 120 | 35.2 | 36.1 | 31.0 | 28.7 | 48.3 | 12.9 | 14.4 |
| 160 | 65.1 | 65.2 | 50.1 | 35.6 | 34.3 | 6.4 | 10.7 |

### `hit_last` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 28.8 | 31.4 | 19.8 | 13.5 | 12.4 | 11.2 | 12.6 |
| 50 | 30.1 | 29.7 | 24.3 | 20.8 | 26.9 | 8.7 | 12.2 |
| 60 | 34.1 | 35.0 | 26.2 | 24.1 | 30.6 | 8.4 | 11.1 |
| 70 | 35.7 | 35.8 | 22.6 | 19.8 | 34.0 | 10.6 | 12.7 |
| 80 | 54.4 | 56.0 | 41.4 | 30.7 | 39.5 | 6.9 | 11.3 |
| 90 | 46.3 | 46.1 | 32.0 | 29.4 | 39.1 | 10.1 | 13.1 |
| 100 | 61.2 | 61.3 | 43.0 | 37.4 | 39.5 | 12.4 | 13.8 |
| 120 | 64.2 | 66.4 | 44.1 | 41.3 | 50.1 | 13.2 | 12.2 |
| 160 | 81.1 | 82.8 | 52.6 | 2.1 | 48.8 | 11.8 | 11.2 |

### `hit_random` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 10.8 | 13.7 | 10.3 | 11.0 | 18.5 | 11.7 | 16.3 |
| 50 | 13.0 | 17.6 | 11.7 | 13.5 | 21.1 | 12.0 | 16.8 |
| 60 | 15.2 | 18.7 | 13.2 | 15.8 | 21.2 | 10.9 | 15.2 |
| 70 | 16.1 | 21.4 | 14.0 | 17.9 | 27.6 | 11.4 | 15.1 |
| 80 | 18.0 | 24.4 | 15.9 | 26.2 | 24.6 | 11.0 | 15.3 |
| 90 | 19.8 | 26.8 | 17.4 | 23.7 | 25.6 | 11.0 | 15.2 |
| 100 | 20.5 | 29.4 | 19.1 | 26.0 | 27.5 | 11.2 | 15.3 |
| 120 | 24.4 | 34.4 | 22.3 | 30.9 | 30.2 | 10.9 | 14.7 |
| 160 | 31.9 | 46.5 | 30.4 | 41.2 | 36.9 | 12.4 | 14.8 |

### `miss_short` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 20.5 | 21.1 | 9.6 | 8.1 | 3.2 | 2.5 | 8.5 |
| 50 | 22.6 | 23.9 | 11.6 | 11.0 | 5.0 | 2.4 | 8.5 |
| 60 | 24.8 | 26.3 | 20.8 | 12.3 | 7.4 | 2.3 | 8.1 |
| 70 | 26.8 | 27.2 | 22.0 | 14.5 | 10.3 | 2.5 | 8.1 |
| 80 | 30.0 | 29.5 | 25.7 | 24.2 | 11.5 | 2.3 | 8.0 |
| 90 | 31.7 | 32.2 | 28.4 | 26.0 | 23.4 | 2.4 | 8.3 |
| 100 | 34.3 | 34.0 | 31.0 | 29.1 | 24.5 | 2.3 | 8.2 |
| 120 | 39.7 | 38.6 | 33.9 | 32.5 | 30.5 | 2.4 | 8.1 |
| 160 | 45.3 | 45.9 | 43.4 | 41.9 | 38.3 | 9.7 | 8.0 |

### `miss_typical` — median ns/lookup

| n | lmv1 | lmv2 | esv1 | esv2 | esv3 | esv4 | hashmap |
|---|---|---|---|---|---|---|---|
| 40 | 25.6 | 25.9 | 19.5 | 16.6 | 34.5 | 7.8 | 10.9 |
| 50 | 28.8 | 30.5 | 24.6 | 21.1 | 40.4 | 7.7 | 11.3 |
| 60 | 39.6 | 37.7 | 32.9 | 25.5 | 37.8 | 8.0 | 10.3 |
| 70 | 41.1 | 43.7 | 32.9 | 28.5 | 40.0 | 8.0 | 10.4 |
| 80 | 49.7 | 45.8 | 32.9 | 27.6 | 36.1 | 8.0 | 10.2 |
| 90 | 60.9 | 52.4 | 36.2 | 29.8 | 39.0 | 8.3 | 9.9 |
| 100 | 58.6 | 59.2 | 38.7 | 35.3 | 45.6 | 7.8 | 10.2 |
| 120 | 69.3 | 67.7 | 45.1 | 39.9 | 55.0 | 8.0 | 10.2 |
| 160 | 84.3 | 84.6 | 58.6 | 51.4 | 70.1 | 21.0 | 10.0 |

## Resolution only (no store access)

### `resolve_mid` — median ns/lookup

| n | esv1 | esv2 | esv3 | esv4 |
|---|---|---|---|---|
| 40 | 1.9 | 4.5 | 4.2 | 6.7 |
| 50 | 3.0 | 6.2 | 2.8 | 6.1 |
| 60 | 1.5 | 2.8 | 17.9 | 7.5 |
| 70 | 1.3 | 1.4 | 33.3 | 9.3 |
| 80 | 1.3 | 1.9 | 21.8 | 8.8 |
| 90 | 1.6 | 2.9 | 20.8 | 7.8 |
| 100 | 1.9 | 4.1 | 6.2 | 6.1 |
| 120 | 2.1 | 3.7 | 7.2 | 6.5 |
| 160 | 1.9 | 4.3 | 10.4 | 6.5 |

### `resolve_last` — median ns/lookup

| n | esv1 | esv2 | esv3 | esv4 |
|---|---|---|---|---|
| 40 | 2.0 | 4.4 | 6.6 | 11.1 |
| 50 | 1.3 | 2.5 | 17.3 | 8.3 |
| 60 | 1.4 | 2.3 | 16.7 | 8.0 |
| 70 | 1.2 | 1.7 | 21.4 | 10.4 |
| 80 | 1.9 | 4.3 | 14.6 | 6.2 |
| 90 | 1.3 | 1.7 | 21.5 | 9.6 |
| 100 | 1.3 | 2.1 | 18.8 | 12.1 |
| 120 | 1.3 | 1.7 | 20.9 | 12.7 |
| 160 | 3.0 | 2.2 | 9.0 | 3.6 |

## Reproduce

```bash
cargo bench --bench siem_bench            # full measurement (~1s+warmup per bench × 576)
cargo bench --bench siem_bench -- --quick # indicative numbers, as above
cargo bench --bench siem_bench -- --test  # correctness smoke test of every bench
```

Raw Criterion output for a run lands in `target/criterion/`; this file is
the committed summary.
