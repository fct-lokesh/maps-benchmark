// NOTE(bench-fix): most sibling modules in this directory are WIP copied
// from RuleEngine and do not compile here yet (missing `chrono`/`libc`/
// `tracing`/`wide` deps, edition-2024 unsafe errors). They are gated off
// (files untouched on disk) so the modules the benchmarks need compile:
// event_store (esv1-esv4) -> linearmaps::v2 + ip_networks.
// Re-enable a module by un-commenting its line once its deps are added.
pub mod event_store;
pub mod ip_networks;
pub mod linearmaps;

// pub mod allocators;
// pub mod bstr_helper;
// pub mod byte_arena;
// pub mod cmpop;
// pub mod core_utils;
// pub mod id_generator;
// pub mod searcher;
// pub mod stack_string;
// pub mod statck_bytes;
// pub mod string_jump_table;
// pub mod temp;
// pub mod thread_utils;
// pub mod weeks;
// pub mod x86_utils;
// #[cfg(test)]
// mod smaple_search_txt;

pub const LMV2ERROR_MSG:&str = "According to the assumption \
                    the Given Size Shoudnt be Gt 64KB Untill Its Lt 64KB Theres no Problem, Proboblly \
                    if you are seeing this then it have Crossed that limit.\
                    If you are seeing this err, I sware you are really fucked,\
                    as we dont have any solution for it except removing `except` or `unwrap`";
