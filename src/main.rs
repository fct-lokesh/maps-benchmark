use std::{collections::HashMap, hint::black_box, time::Instant};

use map_benchmarks::{
    mitree::MitreObjectHolder, rpc_manager::{AuthEssentials, RpcManager, RulesQuery, WazuhRulesData}, team_id::TeamId,
};

fn main()->std::process::ExitCode {
    // println!(":{:?}",load_all());
    // let holder =
    //     MitreObjectHolder::load("/home/lokesh/Downloads/enterprise-attack-19.2.json").unwrap();
    // println!("{}", serde_json::to_string(&holder.dto).unwrap());
    // let rt = tokio::runtime::Builder::new_current_thread()
    //     .enable_all()
    //     .build()
    //     .unwrap();
    // rt.block_on(authenticate());

    team_id_bench();
    main2();
    std::process::ExitCode::from(200)
}

use std::collections::BTreeMap;

use roxmltree::{Document, Node};

struct EventMetadata<'a> {
    tenant_id: &'a str,
    client_id: &'a str,
    source_type: &'a str,
    product: &'a str,
    vendor: &'a str,
}

fn main2() {
    let raw_log = r#"2026-11-19T06:32:05.405+00:00 New-Anti-Virus windows_event_log:System <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7036</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-11-19T06:32:04.398683500Z'/><EventRecordID>93745</EventRecordID><Correlation/><Execution ProcessID='752' ThreadID='41060'/><Channel>System</Channel><Computer>New-Anti-Virus</Computer><Security/></System><EventData><Data Name='param1'>Microsoft Software Shadow Copy Provider</Data><Data Name='param2'>stopped</Data><Binary>730077007000720076002F0031000000</Binary></EventData></Event>"#;

    let metadata = EventMetadata {
        tenant_id: "LGR-UNKNOWN-DEFAULT-001",
        client_id: "UNKNOWN",
        source_type: "win-2019",
        product: "win-2019",
        vendor: "microsoft",
    };

    if let Err(err) = print_event_fields(raw_log, &metadata) {
        eprintln!("Failed to parse XML: {err}");
    }
}

fn print_event_fields(
    raw_log: &str,
    metadata: &EventMetadata<'_>,
) -> Result<(), roxmltree::Error> {
    // Extract XML from the raw syslog message.
    let Some(xml_start) = raw_log.find("<Event") else {
        eprintln!("No XML Event element found");
        return Ok(());
    };

    let xml = raw_log[xml_start..].trim();

    let document = Document::parse(xml)?;

    let mut fields = BTreeMap::<String, String>::new();

    // Walk through the complete XML tree.
    walk_xml(document.root_element(), "", &mut fields);

    // Add metadata fields that are not part of the XML.
    fields.insert("tenant_id".into(), metadata.tenant_id.into());
    fields.insert("client_id".into(), metadata.client_id.into());
    fields.insert("source_type".into(), metadata.source_type.into());
    fields.insert("product".into(), metadata.product.into());
    fields.insert("vendor".into(), metadata.vendor.into());

    // Print every key and value.
    for (key, value) in fields {
        println!("{key} = {value}");
    }

    Ok(())
}

fn walk_xml(
    node: Node<'_, '_>,
    parent_path: &str,
    fields: &mut BTreeMap<String, String>,
) {
    let element_name = node.tag_name().name();

    let current_path = if parent_path.is_empty() {
        element_name.to_string()
    } else {
        format!("{parent_path}.{element_name}")
    };

    // Extract every attribute.
    for attribute in node.attributes() {
        let key = format!("{}", attribute.name());

        fields.insert(key, attribute.value().to_string());
    }

    let mut has_element_children = false;

    // Recursively process child elements.
    for child in node.children() {
        if child.is_element() {
            has_element_children = true;
            walk_xml(child, &current_path, fields);
        }
    }

    // Extract element text.
    let value = node.text().unwrap_or("").trim();

    if !value.is_empty() {
        // Preserve the Name attribute of Windows EventData fields.
        let key = if element_name == "Data" {
            match node.attribute("Name") {
                Some(name) => format!("{name}"),
                None => current_path.clone(),
            }
        } else {
            current_path.clone()
        };

        fields.insert(key, value.to_string());
    } else if !has_element_children {
        // Preserve empty elements such as <Correlation/> and <Security/>.
        fields.entry(current_path).or_default();
    }
}


pub fn team_id_bench(){

    const START_FROM:u32 = 4000000;
    const N:u32 = 100000;

    let mut grouped_string = String::new();
    let mut reference_vec = Vec::new();
    for i in START_FROM..(START_FROM+ N){
        let start = grouped_string.len();
        let val = format!("{i}");
        let end = val.len() + start;
        grouped_string.push_str(&val);
        reference_vec.push((start,end));
    }

    let s2 = Instant::now();
    for (star,end) in &reference_vec{
        let _r = black_box(TeamId::extract(&grouped_string[*star..*end]));
    }
    let time2 = s2.elapsed();
    println!("Benching u32 parsing:");
    let s1 = Instant::now();
    for (star,end) in &reference_vec{
        let _r = black_box(grouped_string[*star..*end].parse::<u32>());
    }
    let time1 = s1.elapsed();
    

    println!("Time Taken for u32:{time1:?}");
    println!("Time Taken for TeamId:{time2:?}");

}




async fn authenticate() {
    let rpc = RpcManager::new("/security/user/authenticate".to_string()).unwrap();
    let tenent_id = "temp";
    let dummy_auth = AuthEssentials {
        key: "q".to_string(),
        user_name: "wazuh".to_string(),
        passws: "WR9Rfa+MP5R.i2Rk6N?GVdHkAbmnxP76".to_string(),
        last_updated_cycle: 0,
        base_url: "https://54.162.164.229:55000/".into(),
    };
    rpc.register_auth(tenent_id.into(), dummy_auth).unwrap();
    let querry = RulesQuery{limit:1,offset:900};

    let res = rpc
        .request::<WazuhRulesData,_, ()>(
            tenent_id,
            reqwest::Method::GET,
            "/rules/",
            Some(&querry),
            None,
        )
        .await;
    println!("res:{:?}", res)
}

fn loop_orchistratio_main() {
    const N: usize = 120_000_000;
    println!("Hello, world!");
    let data = (0..N).into_iter().map(|d| d as u64).collect::<Vec<_>>();
    println!("Generaited Data with len:{}", data.len());

    let now = Instant::now();
    let r = sp_loop(&data);
    let elapsed = now.elapsed();
    println!("SP_loop is been completed in :{elapsed:?} with sum = {r}");

    let now = Instant::now();
    let r = normal_loop(&data);
    let elapsed = now.elapsed();
    println!("Normal_loop is been completed in :{elapsed:?} with sum = {r}");
}

fn normal_loop(d: &[u64]) -> u64 {
    let mut sum = 0;
    let mut idx = 0;
    let len = d.len() - 1;
    // let mut s1 ;
    // let mut s2 ;
    while idx <= len {
        // s1 = d[idx] + d[idx + 1];
        // s2 = d[idx + 2] + d[idx + 3];
        // let s3 = d[idx + 4] + d[idx + 5];
        sum += d[idx];
        idx += 1;
    }
    sum
}

fn sp_loop(d: &[u64]) -> u64 {
    let mut sum = 0;
    let mut idx = 0;
    let len = d.len() - 4;
    let mut s1 = 0;
    let mut s2 = 0;
    while idx <= len {
        s1 += d[idx] + d[idx + 1];
        s2 += d[idx + 2] + d[idx + 3];
        // let s3 = d[idx + 4] + d[idx + 5];
        // sum += s1 + s2;
        idx += 4;
    }
    sum += s1 + s2;
    sum
    // s1+ s2
}
