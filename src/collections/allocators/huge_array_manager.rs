use std::{error::Error, fmt, ptr, slice};

use crate::collections::allocators::mmap_alloc::{AllocationError, Mapping};

// bring your mmap allocator into scope
// use crate::mapping::{AllocationError, Mapping};

#[derive(Debug)]
pub enum CusBufferError {
    CapacityExceeded { needed: usize, remaining: usize },
    LengthOverflow,
}

impl fmt::Display for CusBufferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded { needed, remaining } => {
                write!(
                    f,
                    "buffer capacity exceeded: needed {needed} bytes, remaining {remaining} bytes"
                )
            },
            Self::LengthOverflow => write!(f, "buffer length overflow"),
        }
    }
}

impl Error for CusBufferError {}

#[derive(Debug)]
pub struct CusBuffer {
    mapping: Mapping,
    len: usize,
}

impl CusBuffer {
    pub const DEFAULT_CAPACITY: usize = 8 * 1024 * 1024;

    pub fn new() -> Result<Self, AllocationError> {
        Self::new_with(Self::DEFAULT_CAPACITY, true)
    }

    pub fn new_with(size: usize, prefer_huge: bool) -> Result<Self, AllocationError> {
        let mapping = Mapping::allocate(size, prefer_huge)?;
        Ok(Self { mapping, len: 0 })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.mapping.mapped()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn remaining_capacity(&self) -> usize {
        self.capacity() - self.len
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.mapping.as_ptr() as *const u8
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.mapping.as_ptr()
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.as_mut_ptr(), self.len) }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Safe version. Checks capacity before copying.
    pub fn extend_from_slice(&mut self, src: &[u8]) -> Result<(), CusBufferError> {
        let new_len = self.len.checked_add(src.len()).ok_or(CusBufferError::LengthOverflow)?;

        if new_len > self.capacity() {
            return Err(CusBufferError::CapacityExceeded {
                needed: src.len(),
                remaining: self.remaining_capacity(),
            });
        }

        unsafe {
            self.extend_from_slice_unchecked(src);
        }

        Ok(())
    }

    /// Unsafe version. Caller must guarantee enough remaining capacity.
    /// Source and destination must not overlap.
    pub unsafe fn extend_from_slice_unchecked(&mut self, src: &[u8]) {
        let dst = self.as_mut_ptr().add(self.len);
        ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        self.len += src.len();
    }

    /// Unsafe because it lets the caller claim bytes are initialized.
    /// `new_len` must be `<= CAPACITY`, and all bytes in `0..new_len`
    /// must already be initialized.
    pub unsafe fn set_len(&mut self, new_len: usize) {
        debug_assert!(new_len <= self.capacity());
        self.len = new_len;
    }

    #[inline]
    pub fn truncate(&mut self, new_len: usize) {
        self.len = self.len.min(new_len);
    }

    #[inline]
    pub fn full_capacity_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.as_ptr(), self.capacity()) }
    }

    #[inline]
    pub fn full_capacity_slice_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.as_mut_ptr(), self.capacity()) }
    }
}
