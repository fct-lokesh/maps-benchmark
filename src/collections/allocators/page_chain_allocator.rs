use crate::collections::allocators::mmap_alloc::Mapping;
use std::{
    alloc::Layout,
    cell::UnsafeCell,
    ptr::{copy_nonoverlapping, slice_from_raw_parts, NonNull},
};

pub struct PageChainAllocator {
    chain: UnsafeCell<Vec<Page>>,
}
unsafe impl Send for PageChainAllocator {}

struct Page {
    ptr: NonNull<u8>,
    cap: usize,
    used: usize,
}

impl Page {
    fn write<T>(&mut self, data: T) -> Result<*const T, T> {
        let layout = Layout::new::<T>();
        let aligned_used = PageChainAllocator::align_up(self.used, layout.align());
        // single bounds check, overflow-safe
        match self.cap.checked_sub(aligned_used) {
            Some(rem) if rem >= layout.size() => {},
            _ => return Err(data),
        }
        unsafe {
            let base = self.ptr.as_ptr().add(aligned_used);
            self.used = aligned_used + layout.size();
            (base as *mut T).write(data);
            Ok(base as *const T)
        }
    }

    fn write_slice<T: 'static>(&mut self, data: &[T]) -> Result<(*const T, usize), ()> {
        let layout = Layout::new::<T>();
        let aligned_used = PageChainAllocator::align_up(self.used, layout.align());
        let required_cap = layout.size().checked_mul(data.len()).expect("Capacity Overflow");
        // single bounds check, overflow-safe
        match self.cap.checked_sub(aligned_used) {
            Some(rem) if rem >= required_cap => {},
            _ => return Err(()),
        };
        unsafe {
            let base = self.ptr.as_ptr().add(aligned_used) as *mut T;
            self.used = aligned_used + required_cap;
            copy_nonoverlapping(data.as_ptr(), base, data.len());
            Ok((base, data.len()))
        }
    }
}

impl PageChainAllocator {
    const SIZE: usize = 2 * 1024 * 1024;

    pub fn new() -> Self {
        Self::new_with(Self::SIZE)
    }

    pub fn new_with(size: usize) -> Self {
        let page = Self::mmap_alloc(size);
        Self { chain: UnsafeCell::new(vec![page]) }
    }

    fn mmap_alloc(size: usize) -> Page {
        let map = Mapping::allocate(size, true).unwrap();
        let (ptr, size) = unsafe { map.into_raw_parts() };
        Page { ptr: NonNull::new(ptr).expect("mmap returned null"), cap: size, used: 0 }
    }

    pub fn allocate<T>(&self, data: T) -> &T {
        let chain = unsafe { &mut *self.chain.get() };
        let ptr = match chain.last_mut().expect("infallible").write(data) {
            Ok(t) => t,
            Err(data) => {
                let page = Self::mmap_alloc(Self::SIZE.max(Layout::new::<T>().size()));
                chain.push(page);
                match chain.last_mut().expect("infallible").write(data) {
                    Ok(p) => p,
                    Err(_) => {
                        panic!("Failed to allocate into a fresh page. Likely out of memory (OOM).");
                    },
                }
            },
        };

        unsafe { &*ptr }
    }

    pub fn allocate_slice<T: 'static + Copy>(&self, data: &[T]) -> &[T] {
        let chain = unsafe { &mut *self.chain.get() };

        let (ptr, len) = match chain.last_mut().expect("infallible").write_slice(data) {
            Ok(t) => t,
            Err(_) => {
                let page = Self::mmap_alloc(Self::SIZE.max(
                    data.len().checked_mul(Layout::new::<T>().size()).expect("Capacity Overflow"),
                ));
                chain.push(page);
                chain
                    .last_mut()
                    .expect("infallible")
                    .write_slice(data)
                    .expect("fresh page must fit")
            },
        };

        // SAFETY: bytes live in mmap backing valid until Drop; lifetime tied to &self.
        unsafe { &*slice_from_raw_parts(ptr, len) }
    }

    #[inline]
    fn align_up(curr: usize, alignment: usize) -> usize {
        assert!(alignment.is_power_of_two(), "alignment must be power of two");
        (curr + alignment - 1) & !(alignment - 1)
    }

    #[allow(unused)]
    #[inline]
    fn align_ptr(ptr: *const u8, alignment: usize) -> *const u8 {
        assert!(alignment.is_power_of_two(), "alignment must be power of two");
        let addr = ptr as usize;
        let aligned = Self::align_up(addr, alignment);
        ptr.wrapping_add(aligned - addr)
    }

    #[allow(unused)]
    #[inline]
    fn align_ptr_mut(ptr: *mut u8, alignment: usize) -> *mut u8 {
        assert!(alignment.is_power_of_two(), "alignment must be power of two");
        let addr = ptr as usize;
        let aligned = Self::align_up(addr, alignment);
        ptr.wrapping_add(aligned - addr)
    }
}

impl Drop for PageChainAllocator {
    fn drop(&mut self) {
        let chain = self.chain.get_mut();
        for p in chain.iter() {
            unsafe { Mapping::drop_from_raw_parts(p.ptr.as_ptr(), p.cap) };
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    // ---- core: slice path ----

    #[test]
    fn slice_roundtrip() {
        let a = PageChainAllocator::new();
        let s = a.allocate_slice(b"hello");
        assert_eq!(s, b"hello");
    }

    #[test]
    fn slice_contents_independent_of_source() {
        // returned slice must be a copy in arena memory, not aliasing the input
        let a = PageChainAllocator::new();
        let src = vec![1u8, 2, 3, 4];
        let s = a.allocate_slice(&src);
        drop(src); // input gone; arena copy must still be valid
        assert_eq!(s, &[1, 2, 3, 4]);
    }

    #[test]
    fn slice_multiple_live_simultaneously() {
        // the whole point of the &self design: many slices coexist
        let a = PageChainAllocator::new();
        let s1 = a.allocate_slice(b"aaa");
        let s2 = a.allocate_slice(b"bbb");
        let s3 = a.allocate_slice(b"ccc");
        assert_eq!(s1, b"aaa");
        assert_eq!(s2, b"bbb");
        assert_eq!(s3, b"ccc");
        // distinct regions, no overlap
        assert_ne!(s1.as_ptr(), s2.as_ptr());
        assert_ne!(s2.as_ptr(), s3.as_ptr());
    }

    #[test]
    fn slice_no_corruption_across_many_writes() {
        // catches the "used not advanced / overlap" class of bug
        let a = PageChainAllocator::new();
        let mut handles = Vec::new();
        for i in 0..1000u32 {
            let bytes = i.to_le_bytes();
            handles.push((i, a.allocate_slice(&bytes)));
        }
        for (i, s) in handles {
            assert_eq!(s, &i.to_le_bytes(), "slice {i} was clobbered");
        }
    }

    #[test]
    fn slice_empty() {
        let a = PageChainAllocator::new();
        let s = a.allocate_slice(b"");
        assert_eq!(s.len(), 0);
    }

    // ---- page-overflow / chain growth ----

    #[test]
    fn slice_spills_to_new_page() {
        // small page so we force a second page quickly
        let a = PageChainAllocator::new_with(64);
        let s1 = a.allocate_slice(&[1u8; 40]);
        let s2 = a.allocate_slice(&[2u8; 40]); // won't fit in remaining 24 -> new page
        assert_eq!(s1, &[1u8; 40]);
        assert_eq!(s2, &[2u8; 40]);
        // both still valid after the chain grew
        assert_eq!(s1[0], 1);
        assert_eq!(s2[0], 2);
    }

    #[test]
    fn slice_larger_than_initial_page() {
        let a = PageChainAllocator::new_with(64);
        let big = vec![7u8; 4096];
        let s = a.allocate_slice(&big);
        assert_eq!(s.len(), 4096);
        assert!(s.iter().all(|&b| b == 7));
    }

    #[test]
    fn slice_exactly_fills_page() {
        let a = PageChainAllocator::new_with(128);
        // fill to capacity in one shot, then one more byte forces a page
        let s1 = a.allocate_slice(&[9u8; 128]);
        let s2 = a.allocate_slice(&[8u8; 1]);
        assert_eq!(s1.len(), 128);
        assert_eq!(s2, &[8u8]);
    }

    // ---- core: typed path ----

    #[test]
    fn typed_roundtrip() {
        let a = PageChainAllocator::new();
        let x = a.allocate(42u64);
        assert_eq!(*x, 42);
    }

    #[test]
    fn typed_multiple_live() {
        let a = PageChainAllocator::new();
        let x = a.allocate(1u32);
        let y = a.allocate(2u32);
        let z = a.allocate(3u32);
        assert_eq!((*x, *y, *z), (1, 2, 3));
    }

    // ---- alignment edge cases ----

    #[test]
    fn typed_returns_aligned_pointers() {
        // every T must come back correctly aligned regardless of preceding writes
        let a = PageChainAllocator::new();
        // poison alignment with a 1-byte write first
        let _ = a.allocate_slice(b"x");
        let p64 = a.allocate(0xDEADBEEFu64) as *const u64;
        assert_eq!(p64 as usize % align_of::<u64>(), 0, "u64 misaligned");

        let _ = a.allocate_slice(b"yz"); // odd offset again
        let p32 = a.allocate(0xCAFEu32) as *const u32;
        assert_eq!(p32 as usize % align_of::<u32>(), 0, "u32 misaligned");
    }

    #[test]
    fn typed_high_alignment() {
        #[repr(align(64))]
        #[derive(Clone, Copy)]
        struct Aligned64(u8);

        let a = PageChainAllocator::new();
        let _ = a.allocate_slice(b"abc"); // shift offset off any boundary
        let r = a.allocate(Aligned64(7));
        let p = r as *const Aligned64;
        assert_eq!(p as usize % 64, 0, "64-byte alignment not honored");
        assert_eq!(r.0, 7);
    }

    #[test]
    fn typed_mixed_sizes_no_overlap() {
        // interleave sizes/alignments; verify no value clobbers another
        let a = PageChainAllocator::new();
        let b1 = a.allocate(0xAAu8);
        let q1 = a.allocate(0x1122334455667788u64);
        let b2 = a.allocate(0xBBu8);
        let q2 = a.allocate(0x99AABBCCDDEEFF00u64);
        assert_eq!(*b1, 0xAA);
        assert_eq!(*q1, 0x1122334455667788);
        assert_eq!(*b2, 0xBB);
        assert_eq!(*q2, 0x99AABBCCDDEEFF00);
    }

    #[test]
    fn typed_zst() {
        // zero-sized type: size 0, must not corrupt or advance incorrectly
        #[derive(Clone, Copy, PartialEq, Debug)]
        struct Zst;
        let a = PageChainAllocator::new();
        let z = a.allocate(Zst);
        let after = a.allocate(123u32); // must still work
        assert_eq!(*z, Zst);
        assert_eq!(*after, 123);
    }

    #[test]
    fn typed_alignment_padding_does_not_corrupt_prior() {
        // write a value, then a higher-aligned value that needs padding;
        // the padding must not overwrite the first value
        let a = PageChainAllocator::new();
        let first = a.allocate(0xAB_u8);
        let second = a.allocate(0x1122_3344_5566_7788_u64); // forces alignment gap
        assert_eq!(*first, 0xAB, "padding clobbered the previous allocation");
        assert_eq!(*second, 0x1122_3344_5566_7788);
    }

    #[test]
    fn typed_larger_than_page_gets_dedicated() {
        #[derive(Clone, Copy)]
        struct Big([u8; 256]);
        let a = PageChainAllocator::new_with(64); // smaller than Big
        let r = a.allocate(Big([5u8; 256]));
        assert!(r.0.iter().all(|&b| b == 5));
    }

    // ---- align_up unit tests ----

    #[test]
    fn align_up_basic() {
        assert_eq!(PageChainAllocator::align_up(0, 8), 0);
        assert_eq!(PageChainAllocator::align_up(1, 8), 8);
        assert_eq!(PageChainAllocator::align_up(8, 8), 8);
        assert_eq!(PageChainAllocator::align_up(9, 8), 16);
        assert_eq!(PageChainAllocator::align_up(7, 1), 7); // align 1 = no-op
    }
}
