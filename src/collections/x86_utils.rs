use std::arch::x86_64::{__rdtscp, _mm_lfence};
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn read_cycles() -> u64 {
    let mut aux = 0;

    _mm_lfence();

    let ts = __rdtscp(&mut aux);

    _mm_lfence();

    ts
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub unsafe fn read_cycles() -> u64 {
    0
}
