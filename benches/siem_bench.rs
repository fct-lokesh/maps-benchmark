//! Lookup-latency benchmarks: LMV1 / LMV2 (+optimal/smart variants) /
//! ESV1 / ESV2 / ESV3 / ESV4 vs std HashMap, over five security datasets.
//!
//! Datasets (`datasets/*.json`, flat string key->value events, generated
//! by `datasets/generate_datasets.py`): edr, siem, ueba, firewall, cloud.
//! Each file holds 3 sample events with >=150 fields; the bench uses
//! event 0 as the loaded event, truncated to its first n fields for
//! n in 40,50,60,70,80,90,100,110,120,130,140,150.
//!
//! All linear-map DS come from `collections` (linearmaps::v1, ::v2 — the
//! same code esv1-esv4 use for dynamic fields), NOT from src/maps.
//! `lmv3` (src/maps/lmv3.rs, naive Vec<(String,String)>) is excluded:
//! collections/linearmaps has only v1 and v2.
//!
//! lmv2 vs lmv2_optimal vs lmv2_smart (all collections LMV2):
//!   lmv2          plain `get()`: linear scan in insertion order.
//!   lmv2_optimal  `get_by_optimal_linear_search()`: entries sorted once
//!                 by key-length (sort_keys), then scan that skips
//!                 shorter-length groups and memcmps only equal-length
//!                 keys, exiting when lengths pass the target.
//!   lmv2_smart    `get_by_smart_linear_search()`: optimal + start/
//!                 median/end key-length hints to jump into the sorted
//!                 array and reject out-of-range lengths immediately.
//!
//! ONE lookup per timed iteration (Criterion `iter`), ns/lookup.
//! No inserts. Categories per (dataset, n):
//!   seg1..seg5 : hit lookups cycling through one quintile of a seeded
//!     shuffled key order (same sequence for every impl; segments are
//!     NOT any impl's storage order — see previous commit message).
//!   hit        : contained hit — cycles through ALL fields of the
//!     loaded event (every key is present in the store).
//!   miss       : non-contained miss — cycles through real field names
//!     taken from the OTHER datasets' events that are NOT keys of the
//!     loaded event (so every queried key is genuinely absent, not a
//!     synthetic string). Note: for esv1/esv2 a miss name that resolves
//!     to a static field returns an empty slice, not None — by design
//!     of those stores; asserted as None-or-empty below.
//!   resolve_seg1 / resolve_seg5 : name->field resolution ONLY.
//!
//! Anti-optimization measures (release -O3 kept, as in production):
//!   - dataset strings come from runtime-parsed, leaked JSON copies;
//!   - the lookup key is `black_box`-ed on every iteration;
//!   - the result is reduced to its length and returned to Criterion,
//!     which black_boxes the return value — work cannot be hoisted,
//!     folded, or eliminated;
//!   - every store is asserted to return the correct value for every
//!     contained key (and None-or-empty for every non-contained key)
//!     before timing, so a wrong-but-fast path fails loudly.

use std::{collections::HashSet, hint::black_box, str::FromStr, time::Duration};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

use map_benchmarks::collections::event_store::event_store::{EventField, EventStore};
use map_benchmarks::collections::event_store::event_storev2::{EventStoreV2, FieldTypeV2};
use map_benchmarks::collections::event_store::event_storev3::{
    EventStoreV3, FieldTypeHolder, FieldTypeV3,
};
use map_benchmarks::collections::event_store::event_storev4::{
    EventStoreV4, FieldTypeHolderV4,
};
use map_benchmarks::collections::linearmaps::v1::LinearMap as Lmv1;
use map_benchmarks::collections::linearmaps::v2::LinearMapV2 as Lmv2;
use map_benchmarks::maps::hm::JSM;

type Kv = (&'static str, &'static str);

const DATASETS: &[(&str, &str)] = &[
    ("edr", include_str!("../datasets/edr.json")),
    ("siem", include_str!("../datasets/siem.json")),
    ("ueba", include_str!("../datasets/ueba.json")),
    ("firewall", include_str!("../datasets/firewall.json")),
    ("cloud", include_str!("../datasets/cloud.json")),
];

const SIZES: &[usize] = &[40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150];

const POINTS: [FieldTypeV3; 32] = [
    FieldTypeV3::Point0,
    FieldTypeV3::Point1,
    FieldTypeV3::Point2,
    FieldTypeV3::Point3,
    FieldTypeV3::Point4,
    FieldTypeV3::Point5,
    FieldTypeV3::Point6,
    FieldTypeV3::Point7,
    FieldTypeV3::Point8,
    FieldTypeV3::Point9,
    FieldTypeV3::Point10,
    FieldTypeV3::Point11,
    FieldTypeV3::Point12,
    FieldTypeV3::Point13,
    FieldTypeV3::Point14,
    FieldTypeV3::Point15,
    FieldTypeV3::Point16,
    FieldTypeV3::Point17,
    FieldTypeV3::Point18,
    FieldTypeV3::Point19,
    FieldTypeV3::Point20,
    FieldTypeV3::Point21,
    FieldTypeV3::Point22,
    FieldTypeV3::Point23,
    FieldTypeV3::Point24,
    FieldTypeV3::Point25,
    FieldTypeV3::Point26,
    FieldTypeV3::Point27,
    FieldTypeV3::Point28,
    FieldTypeV3::Point29,
    FieldTypeV3::Point30,
    FieldTypeV3::Point31,
];

/// esv3: first min(n,32) fields of the event become the static slots.
fn holder3(pool: &[Kv], n: usize) -> FieldTypeHolder {
    let k = n.min(32);
    let v: Vec<(&'static str, FieldTypeV3)> = pool[..k]
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (*name, POINTS[i]))
        .collect();
    FieldTypeHolder::from(v.as_slice())
}

/// esv4: first min(n,127) fields become static (holder re-sorts them by
/// (len, lex) and assigns FieldTypeV4 ids — resolution via get_ft).
fn holder4(pool: &[Kv], n: usize) -> FieldTypeHolderV4 {
    let k = n.min(127);
    let v: Vec<&'static str> = pool[..k].iter().map(|(name, _)| *name).collect();
    FieldTypeHolderV4::from(v.as_slice())
}

fn load_events(json: &str) -> Vec<Vec<Kv>> {
    let v: serde_json::Value = serde_json::from_str(json).expect("dataset must be valid json");
    let arr = v.as_array().expect("dataset must be a json array of events");
    arr.iter()
        .map(|ev| {
            let obj = ev.as_object().expect("each event must be a flat json object");
            obj.iter()
                .map(|(k, val)| {
                    let k2: &'static str = Box::leak(k.clone().into_boxed_str());
                    let s = val.as_str().expect("datasets hold string values only");
                    let v2: &'static str = Box::leak(s.to_string().into_boxed_str());
                    (k2, v2)
                })
                .collect()
        })
        .collect()
}

fn bench_fixed<F>(
    g: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    impl_name: &str,
    n: usize,
    key: &'static str,
    mut f: F,
) where
    F: FnMut(&str) -> usize,
{
    g.bench_with_input(BenchmarkId::new(impl_name, n), &n, |b, _| {
        b.iter(|| f(black_box(key)))
    });
}

fn bench_cycle<F>(
    g: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    impl_name: &str,
    n: usize,
    keys: &[&'static str],
    mut f: F,
) where
    F: FnMut(&str) -> usize,
{
    let mut ctr = 0usize;
    g.bench_with_input(BenchmarkId::new(impl_name, n), &n, |b, _| {
        b.iter(|| {
            let k = keys[ctr % keys.len()];
            ctr += 1;
            f(black_box(k))
        })
    });
}

macro_rules! cycle_cat {
    ($g:expr, $n:expr, $keys:expr, $m1:expr, $m2:expr, $m2o:expr, $m2s:expr, $s1:expr, $s2:expr, $s3:expr, $s4:expr, $hm:expr, $h3:expr, $h4:expr) => {{
        bench_cycle($g, "lmv1", $n, $keys, |k: &str| {
            $m1.get(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_cycle($g, "lmv2", $n, $keys, |k: &str| {
            $m2.get(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_cycle($g, "lmv2_optimal", $n, $keys, |k: &str| {
            $m2o.get_by_optimal_linear_search(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_cycle($g, "lmv2_smart", $n, $keys, |k: &str| {
            $m2s.get_by_smart_linear_search(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_cycle($g, "esv1", $n, $keys, |k: &str| {
            let f = EventField::from_str(k).unwrap();
            $s1.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_cycle($g, "esv2", $n, $keys, |k: &str| {
            let f = FieldTypeV2::from_str(k).unwrap();
            $s2.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_cycle($g, "esv3", $n, $keys, |k: &str| {
            let (f, _) = $h3.get_ft(k);
            $s3.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_cycle($g, "esv4", $n, $keys, |k: &str| {
            let (f, _) = $h4.get_ft(k);
            $s4.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_cycle($g, "hashmap", $n, $keys, |k: &str| {
            $hm.find(k).map_or(0, |v| v.len())
        });
    }};
}

macro_rules! resolve_cat {
    ($g:expr, $n:expr, $key:expr, $h3:expr, $h4:expr) => {{
        bench_fixed($g, "esv1", $n, $key, |k: &str| {
            EventField::from_str(k).unwrap() as usize
        });
        bench_fixed($g, "esv2", $n, $key, |k: &str| {
            FieldTypeV2::from_str(k).unwrap() as usize
        });
        bench_fixed($g, "esv3", $n, $key, |k: &str| {
            let (f, _) = $h3.get_ft(k);
            f as usize
        });
        bench_fixed($g, "esv4", $n, $key, |k: &str| {
            let (f, _) = $h4.get_ft(k);
            f.into_inner() as usize
        });
    }};
}

fn benches(c: &mut Criterion) {
    // Load + leak all datasets: contents are runtime heap, never
    // compile-time constants the optimizer could fold lookups on.
    let datasets: Vec<(&'static str, &'static Vec<Vec<Kv>>)> = DATASETS
        .iter()
        .map(|(name, json)| {
            let events: &'static Vec<Vec<Kv>> = Box::leak(Box::new(load_events(json)));
            (*name, events)
        })
        .collect();
    assert_eq!(datasets.len(), 5);
    for (_, events) in &datasets {
        assert!(!events.is_empty());
        for ev in events.iter() {
            assert!(ev.len() >= 150, "each sample event needs >=150 fields");
            let mut seen = HashSet::new();
            for (k, _) in ev {
                assert!(seen.insert(*k), "duplicate key in dataset event: {k}");
                assert!(k.as_bytes()[0].is_ascii_alphabetic(), "bad field name: {k}");
            }
        }
    }

    for (ds_idx, (ds_name, events)) in datasets.iter().enumerate() {
        let primary: &'static [Kv] = &events[0];
        let primary_keys: HashSet<&'static str> = primary.iter().map(|(k, _)| *k).collect();

        // Non-contained miss pool: real field names from the OTHER
        // datasets' events (all samples), never a key of this event.
        // Also excluded: names that esv1/esv2 alias-resolve onto a
        // static field this event DOES set (e.g. siem's `sourcetype`
        // resolves to esv1 SourceType, same field as edr's
        // `source_type`) — those would be hits, not misses, there.
        let primary_esv1_static: Vec<EventField> = primary
            .iter()
            .map(|(k, _)| EventField::from_str(k).unwrap())
            .filter(|f| *f != EventField::DynamicField)
            .collect();
        let primary_esv2_static: Vec<FieldTypeV2> = primary
            .iter()
            .map(|(k, _)| FieldTypeV2::from_str(k).unwrap())
            .filter(|f| *f != FieldTypeV2::DynamicField)
            .collect();
        let mut miss_pool: Vec<&'static str> = Vec::new();
        {
            let mut seen = HashSet::new();
            for (other_idx, (_, other_events)) in datasets.iter().enumerate() {
                if other_idx == ds_idx {
                    continue;
                }
                for ev in other_events.iter() {
                    for (k, _) in ev {
                        if primary_keys.contains(k) || seen.contains(k) {
                            continue;
                        }
                        let f1 = EventField::from_str(k).unwrap();
                        if f1 != EventField::DynamicField && primary_esv1_static.contains(&f1) {
                            continue;
                        }
                        let f2 = FieldTypeV2::from_str(k).unwrap();
                        if f2 != FieldTypeV2::DynamicField && primary_esv2_static.contains(&f2) {
                            continue;
                        }
                        seen.insert(*k);
                        miss_pool.push(k);
                    }
                }
            }
        }
        assert!(miss_pool.len() >= 150, "missing non-contained pool for {ds_name}");

        for &n in SIZES {
            let data: &'static [Kv] = &primary[..n];
            let h3 = holder3(primary, n);
            let h4 = holder4(primary, n);
            let miss_keys: &[&'static str] = &miss_pool[..n];

            // Seeded shuffle (same algorithm the results generator
            // replicates in Python): defines segments + hit order.
            let mut perm: Vec<usize> = (0..n).collect();
            let mut seed =
                0x9e37_79b9_7f4a_7c15u64 ^ (n as u64) ^ ((ds_idx as u64) << 48);
            for i in (1..n).rev() {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let j = (seed >> 33) as usize % (i + 1);
                perm.swap(i, j);
            }

            let seg_bounds: Vec<(usize, usize)> =
                (0..5).map(|i| ((i * n) / 5, ((i + 1) * n) / 5)).collect();
            let mut seg_keys: Vec<Vec<&'static str>> = Vec::new();
            for (si, (lo, hi)) in seg_bounds.iter().enumerate() {
                let keys: Vec<&'static str> =
                    perm[*lo..*hi].iter().map(|&i| data[i].0).collect();
                eprintln!(
                    "[segments] dataset={ds_name} n={n} seg{}: perm[{lo}..{hi}] ({} fields) first={} last={}",
                    si + 1,
                    hi - lo,
                    keys[0],
                    keys[keys.len() - 1],
                );
                seg_keys.push(keys);
            }
            let hit_keys: Vec<&'static str> = perm.iter().map(|&i| data[i].0).collect();

            // Prebuild all stores once per (dataset, n).
            let mut m1 = Lmv1::new();
            let mut m2 = Lmv2::new();
            let mut m2o = Lmv2::new();
            let mut m2s = Lmv2::new();
            let mut s1 = EventStore::new();
            let mut s2 = EventStoreV2::new();
            let mut s3 = EventStoreV3::new(h3.clone());
            let mut s4 = EventStoreV4::new(h4.clone());
            let mut hm = JSM::new();
            for (k, v) in data {
                m1.append(k.as_bytes(), v.as_bytes()).unwrap();
                m2.append(k.as_bytes(), v.as_bytes()).unwrap();
                m2o.append(k.as_bytes(), v.as_bytes()).unwrap();
                m2s.append(k.as_bytes(), v.as_bytes()).unwrap();
                let f1 = EventField::from_str(k).unwrap();
                s1.insert(f1, k.as_bytes(), v.as_bytes()).unwrap();
                let f2 = FieldTypeV2::from_str(k).unwrap();
                s2.insert(f2, k.as_bytes(), v.as_bytes()).unwrap();
                let (f3, _) = h3.get_ft(k);
                s3.insert(f3, k.as_bytes(), v.as_bytes()).unwrap();
                let (f4, _) = h4.get_ft(k);
                s4.insert(f4, k.as_bytes(), v.as_bytes()).unwrap();
                hm.push(k.to_string(), v.to_string());
            }

            // Correctness gate before timing (see module docs).
            for (k, v) in data {
                let expect = Some(v.as_bytes());
                assert_eq!(m1.get(k.as_bytes()), expect, "lmv1 hit {ds_name} {k}");
                assert_eq!(m2.get(k.as_bytes()), expect, "lmv2 hit {ds_name} {k}");
                assert_eq!(
                    m2o.get_by_optimal_linear_search(k.as_bytes()),
                    expect,
                    "lmv2_optimal hit {ds_name} {k}"
                );
                assert_eq!(
                    m2s.get_by_smart_linear_search(k.as_bytes()),
                    expect,
                    "lmv2_smart hit {ds_name} {k}"
                );
                // esv1/esv2 alias several names onto one static field
                // (host/hostname, source_type/sourcetype, ...): last
                // writer wins, so a static field's expected value is
                // that of the LAST loaded key resolving to it.
                let f1 = EventField::from_str(k).unwrap();
                let expect1 = if f1 == EventField::DynamicField {
                    *v
                } else {
                    data.iter()
                        .rev()
                        .find(|(k2, _)| EventField::from_str(k2).unwrap() == f1)
                        .unwrap()
                        .1
                };
                assert_eq!(
                    s1.get(k.as_bytes(), f1),
                    Some(expect1.as_bytes()),
                    "esv1 hit {ds_name} {k}"
                );
                let f2 = FieldTypeV2::from_str(k).unwrap();
                let expect2 = if f2 == FieldTypeV2::DynamicField {
                    *v
                } else {
                    data.iter()
                        .rev()
                        .find(|(k2, _)| FieldTypeV2::from_str(k2).unwrap() == f2)
                        .unwrap()
                        .1
                };
                assert_eq!(
                    s2.get(k.as_bytes(), f2),
                    Some(expect2.as_bytes()),
                    "esv2 hit {ds_name} {k}"
                );
                let (f3, _) = h3.get_ft(k);
                assert_eq!(s3.get(k.as_bytes(), f3), expect, "esv3 hit {ds_name} {k}");
                let (f4, _) = h4.get_ft(k);
                assert_eq!(s4.get(k.as_bytes(), f4), expect, "esv4 hit {ds_name} {k}");
                assert_eq!(hm.find(k), Some(*v), "hashmap hit {ds_name} {k}");
            }
            for miss in miss_keys {
                assert_eq!(m1.get(miss.as_bytes()), None, "lmv1 miss {ds_name} {miss}");
                assert_eq!(m2.get(miss.as_bytes()), None, "lmv2 miss {ds_name} {miss}");
                assert_eq!(
                    m2o.get_by_optimal_linear_search(miss.as_bytes()),
                    None,
                    "lmv2_optimal miss {ds_name} {miss}"
                );
                assert_eq!(
                    m2s.get_by_smart_linear_search(miss.as_bytes()),
                    None,
                    "lmv2_smart miss {ds_name} {miss}"
                );
                // esv1/esv2 static-resolved misses return Some(empty) by design.
                let f1 = EventField::from_str(miss).unwrap();
                assert!(
                    s1.get(miss.as_bytes(), f1).map_or(true, |v| v.is_empty()),
                    "esv1 miss {ds_name} {miss}"
                );
                let f2 = FieldTypeV2::from_str(miss).unwrap();
                assert!(
                    s2.get(miss.as_bytes(), f2).map_or(true, |v| v.is_empty()),
                    "esv2 miss {ds_name} {miss}"
                );
                let (f3, _) = h3.get_ft(miss);
                assert_eq!(s3.get(miss.as_bytes(), f3), None, "esv3 miss {ds_name} {miss}");
                let (f4, _) = h4.get_ft(miss);
                assert_eq!(s4.get(miss.as_bytes(), f4), None, "esv4 miss {ds_name} {miss}");
                assert_eq!(hm.find(miss), None, "hashmap miss {ds_name} {miss}");
            }

            for (si, keys) in seg_keys.iter().enumerate() {
                let mut g = c.benchmark_group(format!("{ds_name}_seg{}", si + 1));
                cycle_cat!(&mut g, n, keys, m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4);
                g.finish();
            }
            {
                let mut g = c.benchmark_group(format!("{ds_name}_hit"));
                cycle_cat!(&mut g, n, &hit_keys, m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4);
                g.finish();
            }
            {
                let mut g = c.benchmark_group(format!("{ds_name}_miss"));
                cycle_cat!(&mut g, n, miss_keys, m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4);
                g.finish();
            }
            {
                let mut g = c.benchmark_group(format!("{ds_name}_resolve_seg1"));
                resolve_cat!(&mut g, n, seg_keys[0][0], h3, h4);
                g.finish();
            }
            {
                let mut g = c.benchmark_group(format!("{ds_name}_resolve_seg5"));
                resolve_cat!(&mut g, n, seg_keys[4][0], h3, h4);
                g.finish();
            }
        }
    }
}

// Fast smoke config: ~1s per bench. For publication numbers drop
// .sample_size/.measurement_time and rerun with plain `cargo bench`.
criterion_group! {
    name = siem_benches;
    config = Criterion::default()
        .sample_size(20)
        .warm_up_time(Duration::from_millis(200))
        .measurement_time(Duration::from_secs(1));
    targets = benches
}
criterion_main!(siem_benches);
