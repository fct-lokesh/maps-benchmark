//! Lookup-latency benchmarks: LMV1 / LMV2 (+optimal/smart variants) /
//! ESV1 / ESV2 / ESV3 / ESV4 vs std HashMap. ALL linear-map DS come from
//! `collections` (linearmaps::v1, linearmaps::v2 — the same code esv1-esv4
//! use for dynamic fields), NOT from src/maps. `lmv3` (src/maps/lmv3.rs,
//! a naive Vec<(String,String)>) is deliberately excluded: it is not a
//! collections DS and collections/linearmaps has only v1 and v2.
//! Sizes: 40,50,60,70,80,90,100,110,120,150.
//!
//! ONE lookup per timed iteration (Criterion `iter`), reported in ns/lookup.
//! No insert benchmarks here — this suite answers "how expensive is one
//! find by field name", by category:
//!   seg1..seg5  : the shuffled key order (one seeded permutation, same
//!     for EVERY impl) split into quintiles; each segment cycles through
//!     its slice of that order. Segments are deliberately NOT defined by
//!     any impl's storage order — not pool/insertion order (LMV order)
//!     and not esv4's length-sorted order — so every impl is queried
//!     with the identical neutral key sequence per segment.
//!   hit_random  : the full shuffled order (average lookup).
//!   miss_short  : absent 2-char key (rejected mostly by length).
//!   miss_typical: absent 17-char key (worst case for linear scans).
//!   resolve_seg1 / resolve_seg5 : name->field resolution ONLY (first
//!     key of seg1 / seg5 of the shuffled order)
//!     (esv1/esv2 FromStr, esv3 get_ft linear scan, esv4 get_ft sparse
//!     u128 hint) — isolates why esv3 can beat esv4 on some lookups:
//!     esv3 skips whole length groups with one integer compare and most
//!     names sit in small length groups, while esv4 always pays a linear
//!     scan over its per-length sparse entries plus u128 shift/mask math
//!     to compute the hint — which only pays off inside large length
//!     groups (many same-length names, e.g. the long `*_name` fields).
//!
//! Anti-optimization measures (release -O3 kept, as in production):
//!   - pool strings are runtime-allocated (leaked) in `benches` before any
//!     store is built, so no key/value is a compile-time constant;
//!   - the lookup key is `black_box`-ed on every iteration;
//!   - the result is reduced to its length and returned to Criterion,
//!     which black_boxes the return value — the work cannot be hoisted,
//!     folded, or eliminated;
//!   - every store is asserted to return the correct value for every key
//!     (and None for misses) before timing, so a wrong-but-fast path
//!     fails loudly instead of winning fake.
//! Caveat: per-lookup numbers at ~5-50ns sit near timer/interp noise;
//! relative ordering across impls at the same category is the signal.

use std::{hint::black_box, str::FromStr, time::Duration};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

use map_benchmarks::collections::event_store::event_store::{EventField, EventStore};
use map_benchmarks::collections::event_store::event_storev2::{EventStoreV2, FieldTypeV2};
use map_benchmarks::collections::event_store::event_storev3::{
    EventStoreV3, FieldTypeHolder, FieldTypeV3,
};
use map_benchmarks::collections::event_store::event_storev4::{
    EventStoreV4, FieldTypeHolderV4,
};
use map_benchmarks::maps::hm::JSM;
use map_benchmarks::collections::linearmaps::v1::LinearMap as Lmv1;
use map_benchmarks::collections::linearmaps::v2::LinearMapV2 as Lmv2;

type Kv = (&'static str, &'static str);

/// 160 EDR/SIEM fields (hottest first), realistic values. Every name starts
/// with an ASCII letter and is >= 2 chars (required by esv4's sparse index).
const POOL: &[Kv] = &[
    // 1-10 event core
    ("timestamp", "2026-12-16T10:15:30.123Z"),
    ("ingestion_time", "2026-12-16T10:15:31.004Z"),
    ("event_id", "evt-88410"),
    ("event_type", "process_creation"),
    ("event_action", "process_create"),
    ("event_category", "endpoint"),
    ("event_outcome", "success"),
    ("event_severity", "high"),
    ("event_dataset", "edr:process"),
    ("source_type", "endpoint_agent"),
    // 11-20 network core
    ("source_ip", "10.20.30.40"),
    ("source_port", "49812"),
    ("destination_ip", "8.8.8.8"),
    ("destination_port", "53"),
    ("network_protocol", "TCP"),
    ("network_transport", "tcp"),
    ("network_direction", "outbound"),
    ("network_bytes_in", "184320"),
    ("network_bytes_out", "94208"),
    ("network_packets", "312"),
    // 21-30 host + user
    ("host_name", "WS-0142"),
    ("host_ip_address", "10.20.30.40"),
    ("host_mac_address", "00:1a:2b:3c:4d:5e"),
    ("host_os_name", "Windows"),
    ("host_os_version", "11 Pro 23H2"),
    ("host_id", "host-7f3a"),
    ("user_name", "j.doe"),
    ("user_domain", "ACME"),
    ("user_id", "S-1-5-21-8841"),
    ("user_full_name", "John Doe"),
    // 31-40 process / file
    ("process_name", "powershell.exe"),
    ("process_id", "7348"),
    ("process_executable", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
    ("process_command_line", "powershell -enc SQBFAFgALQBJAGUAbAB4"),
    ("process_parent_name", "explorer.exe"),
    ("process_parent_id", "5120"),
    ("process_hash_sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("process_creation_time", "2026-12-16T10:14:02.000Z"),
    ("file_name", "payload.dll"),
    ("file_path", "C:\\Users\\j.doe\\Downloads\\payload.dll"),
    // 41-50 file / registry / service
    ("file_hash_sha256", "44d88612fea8a8f36de82e1278abb02f"),
    ("file_hash_md5", "d41d8cd98f00b204e9800998ecf8427e"),
    ("file_size", "184320"),
    ("file_extension", "dll"),
    ("file_creation_time", "2026-12-16T09:58:11.000Z"),
    ("registry_key", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ("registry_value_name", "UpdateService"),
    ("registry_value_data", "C:\\Users\\Public\\update.exe"),
    ("service_name", "WinDefend"),
    ("service_state", "running"),
    // 51-60 dns / http
    ("dns_query", "malicious-update.example.com"),
    ("dns_response_code", "NOERROR"),
    ("dns_question_type", "A"),
    ("dns_answer", "93.184.216.34"),
    ("dns_ttl", "3600"),
    ("http_request_method", "POST"),
    ("http_request_uri", "/api/v2/beacon"),
    ("http_response_status_code", "200"),
    ("http_user_agent", "curl/8.4.0"),
    ("http_referrer", "https://portal.example.com/home"),
    // 61-70 url / tls
    ("url_full", "https://cdn.example.com/payload.dll?id=8841"),
    ("url_domain", "cdn.example.com"),
    ("url_path", "/payload.dll"),
    ("url_query", "id=8841"),
    ("tls_version", "TLSv1.3"),
    ("tls_cipher_suite", "TLS_AES_256_GCM_SHA384"),
    ("tls_server_name", "cdn.example.com"),
    ("tls_client_hello_id", "72a589da586844d7f0818c7780820425"),
    ("certificate_subject", "CN=cdn.example.com"),
    ("certificate_issuer", "DigiCert Inc"),
    // 71-80 cert / flow
    ("certificate_serial_number", "0A:1B:2C:3D:4E:5F:60:71"),
    ("certificate_not_valid_after", "2027-06-01T00:00:00Z"),
    ("ssl_issuer", "DigiCert Inc"),
    ("ssl_subject", "CN=cdn.example.com"),
    ("network_flow_id", "flow-99173"),
    ("flow_start_time", "2026-12-16T10:15:28.000Z"),
    ("flow_end_time", "2026-12-16T10:15:31.000Z"),
    ("bytes_in", "204800"),
    ("bytes_out", "131072"),
    ("tcp_flags", "PSH,ACK"),
    // 81-91 addressing / geo
    ("icmp_type", "8"),
    ("ip_version", "4"),
    ("source_ipv6_address", "2001:db8::1"),
    ("destination_ipv6_address", "2001:db8:85a3::8a2e:370:7334"),
    ("source_mac_address", "00:1a:2b:3c:4d:5e"),
    ("destination_mac_address", "00:50:56:c0:00:08"),
    ("vlan_id", "42"),
    ("source_asn", "AS64512"),
    ("destination_asn", "AS15169"),
    ("geo_country_source", "DE"),
    ("geo_country_destination", "US"),
    // 92-100 threat
    ("threat_name", "Trojan:Win32/Emotet"),
    ("threat_category", "malware"),
    ("threat_score", "87"),
    ("threat_confidence", "high"),
    ("severity_level", "critical"),
    ("mitre_technique_id", "T1059.001"),
    ("mitre_technique_name", "PowerShell"),
    ("mitre_tactic", "execution"),
    ("detection_name", "EDR.PS.InvokeMimikatz"),
    // 101-110 alert / incident / rule
    ("detection_confidence", "0.98"),
    ("alert_id", "alert-55201"),
    ("alert_name", "Suspicious PowerShell Execution"),
    ("alert_severity", "high"),
    ("alert_status", "open"),
    ("incident_id", "inc-2026-1184"),
    ("case_id", "case-3391"),
    ("rule_name", "Sigma - PS Encoded Command"),
    ("rule_id", "rule-00981"),
    ("rule_version", "7"),
    // 111-120 signature / verdict
    ("signature_id", "sig-sha256-8841"),
    ("signature_name", "Emotet Loader"),
    ("yara_rule", "WIN32_Emotet_A"),
    ("ioc_type", "file_hash"),
    ("ioc_value", "44d88612fea8a8f36de82e1278abb02f"),
    ("reputation_score", "12"),
    ("verdict", "malicious"),
    ("quarantine_action", "quarantined"),
    ("remediation_action", "kill_process"),
    ("containment_status", "contained"),
    // 121-130 agent / sensor / policy / device
    ("agent_id", "agent-7f3a21"),
    ("agent_version", "7.42.1"),
    ("agent_status", "online"),
    ("sensor_id", "sensor-991"),
    ("sensor_name", "FalconSensor"),
    ("policy_name", "DefaultWindowsPolicy"),
    ("policy_id", "pol-118"),
    ("device_id", "dev-8841"),
    ("device_name", "WS-0142"),
    ("device_type", "workstation"),
    // 131-140 device / auth
    ("device_model", "Latitude 7440"),
    ("serial_number", "7KXQ2R1"),
    ("os_build_number", "22631.3958"),
    ("authentication_type", "ntlm"),
    ("authentication_result", "success"),
    ("logon_type", "interactive"),
    ("logon_id", "0x8f42a1"),
    ("session_id", "sess-55190"),
    ("source_user_name", "SYSTEM"),
    ("target_user_name", "j.doe"),
    // 141-150 identity
    ("group_name", "Remote Desktop Users"),
    ("group_sid", "S-1-5-32-555"),
    ("privilege_level", "admin"),
    ("privilege_name", "SeDebugPrivilege"),
    ("workstation_name", "WS-0142"),
    ("domain_name", "ACME.local"),
    ("domain_controller", "DC01.ACME.local"),
    ("kerberos_service", "HOST/ws-0142"),
    ("kerberos_ticket_id", "ticket-88410"),
    ("mfa_result", "passed"),
    // 151-159 cloud / container
    ("cloud_provider", "AWS"),
    ("cloud_region", "eu-west-1"),
    ("cloud_account_id", "123456789012"),
    ("cloud_instance_id", "i-0a1b2c3d4e5f"),
    ("container_name", "agent-sidecar"),
    ("container_image", "registry.example.com/edr-agent:7.42.1"),
    ("container_id", "9f2c4a1b8e3d"),
    ("kubernetes_namespace", "production"),
    ("kubernetes_pod_name", "edr-agent-7f3a21-8841"),
    // 160 message (esv2 static)
    ("message", "PowerShell spawned from explorer.exe with encoded command"),
];

const SIZES: &[usize] = &[40, 50, 60, 70, 80, 90, 100, 110, 120, 150];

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

/// esv3: first min(n,32) pool fields become the static slots.
fn holder3(pool: &[Kv], n: usize) -> FieldTypeHolder {
    let k = n.min(32);
    let v: Vec<(&'static str, FieldTypeV3)> = pool[..k]
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (*name, POINTS[i]))
        .collect();
    FieldTypeHolder::from(v.as_slice())
}

/// esv4: first min(n,127) pool fields become static (holder re-sorts them
/// by (len, lex) and assigns FieldTypeV4 ids — resolution via get_ft).
fn holder4(pool: &[Kv], n: usize) -> FieldTypeHolderV4 {
    let k = n.min(127);
    let v: Vec<&'static str> = pool[..k].iter().map(|(name, _)| *name).collect();
    FieldTypeHolderV4::from(v.as_slice())
}

const MISS_SHORT: &str = "qq";
const MISS_TYPICAL: &str = "missing_field_xyz";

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
        // `key` is black_boxed on every iteration: the compiler cannot
        // const-fold, hoist, or eliminate the lookup even though the pool
        // itself is static data in this binary (the strings were also
        // runtime-allocated in `benches` — see there).
        b.iter(|| f(black_box(key)))
    });
}

fn bench_random<F>(
    g: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    impl_name: &str,
    n: usize,
    data: &'static [Kv],
    perm: &[usize],
    mut f: F,
) where
    F: FnMut(&str) -> usize,
{
    let mut ctr = 0usize;
    g.bench_with_input(BenchmarkId::new(impl_name, n), &n, |b, _| {
        b.iter(|| {
            let idx = perm[ctr % perm.len()];
            ctr += 1;
            f(black_box(data[idx].0))
        })
    });
}

macro_rules! fixed_cat {
    ($g:expr, $n:expr, $key:expr, $m1:expr, $m2:expr, $m2o:expr, $m2s:expr, $s1:expr, $s2:expr, $s3:expr, $s4:expr, $hm:expr, $h3:expr, $h4:expr) => {{
        bench_fixed($g, "lmv1", $n, $key, |k: &str| {
            $m1.get(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_fixed($g, "lmv2", $n, $key, |k: &str| {
            $m2.get(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_fixed($g, "lmv2_optimal", $n, $key, |k: &str| {
            $m2o.get_by_optimal_linear_search(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_fixed($g, "lmv2_smart", $n, $key, |k: &str| {
            $m2s.get_by_smart_linear_search(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_fixed($g, "esv1", $n, $key, |k: &str| {
            let f = EventField::from_str(k).unwrap();
            $s1.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_fixed($g, "esv2", $n, $key, |k: &str| {
            let f = FieldTypeV2::from_str(k).unwrap();
            $s2.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_fixed($g, "esv3", $n, $key, |k: &str| {
            let (f, _) = $h3.get_ft(k);
            $s3.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_fixed($g, "esv4", $n, $key, |k: &str| {
            let (f, _) = $h4.get_ft(k);
            $s4.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_fixed($g, "hashmap", $n, $key, |k: &str| {
            $hm.find(k).map_or(0, |v| v.len())
        });
    }};
}

macro_rules! random_cat {
    ($g:expr, $n:expr, $data:expr, $perm:expr, $m1:expr, $m2:expr, $m2o:expr, $m2s:expr, $s1:expr, $s2:expr, $s3:expr, $s4:expr, $hm:expr, $h3:expr, $h4:expr) => {{
        bench_random($g, "lmv1", $n, $data, $perm, |k: &str| {
            $m1.get(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_random($g, "lmv2", $n, $data, $perm, |k: &str| {
            $m2.get(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_random($g, "lmv2_optimal", $n, $data, $perm, |k: &str| {
            $m2o.get_by_optimal_linear_search(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_random($g, "lmv2_smart", $n, $data, $perm, |k: &str| {
            $m2s.get_by_smart_linear_search(k.as_bytes()).map_or(0, |v| v.len())
        });
        bench_random($g, "esv1", $n, $data, $perm, |k: &str| {
            let f = EventField::from_str(k).unwrap();
            $s1.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_random($g, "esv2", $n, $data, $perm, |k: &str| {
            let f = FieldTypeV2::from_str(k).unwrap();
            $s2.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_random($g, "esv3", $n, $data, $perm, |k: &str| {
            let (f, _) = $h3.get_ft(k);
            $s3.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_random($g, "esv4", $n, $data, $perm, |k: &str| {
            let (f, _) = $h4.get_ft(k);
            $s4.get(k.as_bytes(), f).map_or(0, |v| v.len())
        });
        bench_random($g, "hashmap", $n, $data, $perm, |k: &str| {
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
    assert_eq!(POOL.len(), 160, "POOL must hold exactly 160 EDR/SIEM fields");
    {
        let mut seen = std::collections::HashSet::new();
        for (k, _) in POOL {
            assert!(seen.insert(*k), "duplicate field name in POOL: {k}");
            assert!(k.as_bytes()[0].is_ascii_alphabetic(), "bad field name: {k}");
            assert_ne!(*k, MISS_SHORT);
            assert_ne!(*k, MISS_TYPICAL);
        }
    }

    // Runtime-allocated copies of the pool. The bench binary otherwise
    // *knows* every key/value at compile time (POOL is a const), which
    // invites const-folding/hoisting of lookups. Leaking fresh Strings
    // makes contents opaque to the optimizer; stores below copy the
    // bytes into their own arenas, so only the lookup *input* key is
    // black_boxed per iteration — the stored data is runtime heap.
    // (Release -O3 is kept deliberately: that is how production code
    // runs. What is prevented is elimination/folding of the measured
    // work, not ordinary codegen. -O0 numbers would measure the
    // optimizer's absence, not the data structures.)
    let rt: Vec<Kv> = POOL
        .iter()
        .map(|(k, v)| {
            let k2: &'static str = Box::leak(k.to_string().into_boxed_str());
            let v2: &'static str = Box::leak(v.to_string().into_boxed_str());
            (k2, v2)
        })
        .collect();
    let pool: &'static [Kv] = Box::leak(rt.into_boxed_slice());

    for &n in SIZES {
        let data: &'static [Kv] = &pool[..n];
        let h3 = holder3(pool, n);
        let h4 = holder4(pool, n);

        // Runtime permutation for hit_random (LCG shuffle, seeded here so
        // the order is neither pool order nor compiler-known).
        let mut perm: Vec<usize> = (0..n).collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (n as u64);
        for i in (1..n).rev() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = (seed >> 33) as usize % (i + 1);
            perm.swap(i, j);
        }

        // Prebuild all stores once per size.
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

        // Correctness gate: a fast-but-wrong lookup (e.g. silently
        // returning None for a static field) must fail here, loudly,
        // instead of showing up as a fake "win" in the timings.
        for (k, v) in data {
            let expect = Some(v.as_bytes());
            assert_eq!(m1.get(k.as_bytes()), expect, "lmv1 hit {k}");
            assert_eq!(m2.get(k.as_bytes()), expect, "lmv2 hit {k}");
            assert_eq!(m2o.get_by_optimal_linear_search(k.as_bytes()), expect, "lmv2_optimal hit {k}");
            assert_eq!(m2s.get_by_smart_linear_search(k.as_bytes()), expect, "lmv2_smart hit {k}");
            let f1 = EventField::from_str(k).unwrap();
            assert_eq!(s1.get(k.as_bytes(), f1), expect, "esv1 hit {k}");
            let f2 = FieldTypeV2::from_str(k).unwrap();
            assert_eq!(s2.get(k.as_bytes(), f2), expect, "esv2 hit {k}");
            let (f3, _) = h3.get_ft(k);
            assert_eq!(s3.get(k.as_bytes(), f3), expect, "esv3 hit {k}");
            let (f4, _) = h4.get_ft(k);
            assert_eq!(s4.get(k.as_bytes(), f4), expect, "esv4 hit {k}");
            assert_eq!(hm.find(k), Some(*v), "hashmap hit {k}");
        }
        for miss in [MISS_SHORT, MISS_TYPICAL] {
            assert_eq!(m1.get(miss.as_bytes()), None, "lmv1 miss {miss}");
            assert_eq!(m2.get(miss.as_bytes()), None, "lmv2 miss {miss}");
            assert_eq!(m2o.get_by_optimal_linear_search(miss.as_bytes()), None, "lmv2_optimal miss {miss}");
            assert_eq!(m2s.get_by_smart_linear_search(miss.as_bytes()), None, "lmv2_smart miss {miss}");
            let f1 = EventField::from_str(miss).unwrap();
            assert_eq!(s1.get(miss.as_bytes(), f1), None, "esv1 miss {miss}");
            let f2 = FieldTypeV2::from_str(miss).unwrap();
            assert_eq!(s2.get(miss.as_bytes(), f2), None, "esv2 miss {miss}");
            let (f3, _) = h3.get_ft(miss);
            assert_eq!(s3.get(miss.as_bytes(), f3), None, "esv3 miss {miss}");
            let (f4, _) = h4.get_ft(miss);
            assert_eq!(s4.get(miss.as_bytes(), f4), None, "esv4 miss {miss}");
            assert_eq!(hm.find(miss), None, "hashmap miss {miss}");
        }

        // Segments: quintiles of the ONE shuffled order (`perm`), the
        // same key sequence for every impl. Pool order is LMV's storage
        // order and esv4 stores in length-sorted order — neither defines
        // a segment here, otherwise segment labels would mean different
        // search distances per impl and the comparison would be noise.
        let seg_bounds: Vec<(usize, usize)> =
            (0..5).map(|i| ((i * n) / 5, ((i + 1) * n) / 5)).collect();
        for (si, (lo, hi)) in seg_bounds.iter().enumerate() {
            eprintln!(
                "[segments] n={n} seg{}: perm[{lo}..{hi}] ({} fields) first={} last={}",
                si + 1,
                hi - lo,
                data[perm[*lo]].0,
                data[perm[hi - 1]].0,
            );
        }
        for (si, (lo, hi)) in seg_bounds.iter().enumerate() {
            let mut g = c.benchmark_group(format!("seg{}", si + 1));
            random_cat!(&mut g, n, data, &perm[*lo..*hi], m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4);
            g.finish();
        }
        { let mut g = c.benchmark_group("hit_random"); { random_cat!(&mut g, n, data, &perm, m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4); } g.finish(); }
        { let mut g = c.benchmark_group("miss_short"); { fixed_cat!(&mut g, n, MISS_SHORT, m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4); } g.finish(); }
        { let mut g = c.benchmark_group("miss_typical"); { fixed_cat!(&mut g, n, MISS_TYPICAL, m1, m2, m2o, m2s, s1, s2, s3, s4, hm, h3, h4); } g.finish(); }
        // Resolution-only: isolates name->field cost (esv3 get_ft linear
        // scan vs esv4 sparse u128 hint jump vs esv1/esv2 FromStr match).
        let key_seg1 = data[perm[seg_bounds[0].0]].0;
        let key_seg5 = data[perm[seg_bounds[4].0]].0;
        { let mut g = c.benchmark_group("resolve_seg1"); { resolve_cat!(&mut g, n, key_seg1, h3, h4); } g.finish(); }
        { let mut g = c.benchmark_group("resolve_seg5"); { resolve_cat!(&mut g, n, key_seg5, h3, h4); } g.finish(); }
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
