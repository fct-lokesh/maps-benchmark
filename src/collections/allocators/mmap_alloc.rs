use std::{fmt, io, mem::forget, ptr::NonNull, slice};

const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
const NORMAL_PAGE_SIZE: usize = 4096;

/// This is the bit offset to specify the HUGE_PAGE_SIZE
/// for more info refer(https://manpages.ubuntu.com/manpages/focal/man2/mmap.2.html)
const MAP_HUGE_SHIFT: i32 = 26;
const MAP_HUGE_2MB: i32 = 21 << MAP_HUGE_SHIFT;
const MAP_HUGE_1GB: i32 = 30 << MAP_HUGE_SHIFT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationKind {
    HugePage,
    Normal,
}

#[derive(Debug)]
pub enum AllocationError {
    ZeroLength,
    Overflow,

    HugePageFailed(io::Error),
    NormalFailed(io::Error),

    BothFailed { huge: io::Error, normal: io::Error },
}

impl fmt::Display for AllocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLength => write!(f, "requested size must be > 0"),

            Self::Overflow => write!(f, "size alignment overflow"),

            Self::HugePageFailed(e) => write!(f, "huge page allocation failed: {e}"),

            Self::NormalFailed(e) => write!(f, "normal mmap failed: {e}"),

            Self::BothFailed { huge, normal } => {
                write!(f, "huge allocation failed ({huge}), fallback failed ({normal})")
            },
        }
    }
}

impl std::error::Error for AllocationError {}

#[derive(Debug)]
pub struct Mapping {
    ptr: NonNull<u8>,

    requested: usize,
    mapped: usize,

    kind: AllocationKind,
}

impl Mapping {
    pub fn allocate(requested: usize, prefer_huge: bool) -> Result<Self, AllocationError> {
        if requested == 0 {
            return Err(AllocationError::ZeroLength);
        }

        if prefer_huge {
            match Self::allocate_huge(requested) {
                Ok(v) => return Ok(v),

                Err(huge_err) => {
                    return match Self::allocate_normal(requested) {
                        Ok(v) => Ok(v),

                        Err(normal_err) => {
                            Err(AllocationError::BothFailed { huge: huge_err, normal: normal_err })
                        },
                    };
                },
            }
        }

        Self::allocate_normal(requested).map_err(AllocationError::NormalFailed)
    }

    fn allocate_huge(requested: usize) -> Result<Self, io::Error> {
        let mapped = Self::align_up(requested, HUGE_PAGE_SIZE)
            .ok_or_else(|| io::Error::other("overflow"))?;

        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB | MAP_HUGE_2MB;

        unsafe { Self::map(mapped, flags, AllocationKind::HugePage, requested) }
    }

    pub fn allocate_v2(requested: usize, prefer_huge: bool) -> Result<Self, AllocationError> {
        if requested == 0 {
            return Err(AllocationError::ZeroLength);
        }

        if prefer_huge {
            return Self::allocate_huge_v2(requested).map_err(AllocationError::HugePageFailed);
        }

        Self::allocate_normal(requested).map_err(AllocationError::NormalFailed)
    }

    fn allocate_huge_v2(requested: usize) -> Result<Self, io::Error> {
        // Try 1GB huge pages.
        let mapped = Self::align_up(requested, 1024 * 1024 * 1024)
            .ok_or_else(|| io::Error::other("overflow"))?;

        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB | MAP_HUGE_1GB;

        match unsafe { Self::map(mapped, flags, AllocationKind::HugePage, requested) } {
            Ok(mapping) => {
                tracing::info!("Allocated using 1GB huge pages.");
                return Ok(mapping);
            },
            Err(err) => {
                tracing::error!("1GB huge page allocation failed: {err}");
            },
        }

        // Fall back to existing 2MB allocator.
        match Self::allocate_huge(requested) {
            Ok(mapping) => {
                tracing::warn!("Falling back to 2MB huge pages.");
                return Ok(mapping);
            },
            Err(err) => {
                tracing::error!("2MB huge page allocation failed: {err}");
            },
        }

        // Final fallback to normal pages.
        match Self::allocate_normal(requested) {
            Ok(mapping) => {
                tracing::warn!("Falling back to normal 4KB pages.");
                Ok(mapping)
            },
            Err(err) => {
                tracing::error!("4KB page allocation failed: {err}");
                Err(err)
            },
        }
    }

    fn allocate_normal(requested: usize) -> Result<Self, io::Error> {
        let mapped = Self::align_up(requested, NORMAL_PAGE_SIZE)
            .ok_or_else(|| io::Error::other("overflow"))?;

        unsafe {
            Self::map(
                mapped,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                AllocationKind::Normal,
                requested,
            )
        }
    }

    unsafe fn map(
        size: usize,
        flags: i32,
        kind: AllocationKind,
        requested: usize,
    ) -> Result<Self, io::Error> {
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            -1,
            0,
        );

        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { ptr: NonNull::new_unchecked(ptr.cast()), requested, mapped: size, kind })
    }

    pub fn kind(&self) -> AllocationKind {
        self.kind
    }

    pub fn is_huge(&self) -> bool {
        self.kind == AllocationKind::HugePage
    }

    pub fn is_normal(&self) -> bool {
        self.kind == AllocationKind::Normal
    }

    pub fn requested(&self) -> usize {
        self.requested
    }

    pub fn mapped(&self) -> usize {
        self.mapped
    }

    pub fn slack(&self) -> usize {
        self.mapped - self.requested
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.mapped) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.mapped) }
    }

    pub fn utilization_info(&self) -> UtilizationInfo {
        UtilizationInfo { requested: self.requested, mapped: self.mapped, free_extra: self.slack() }
    }
    fn align_up(size: usize, align: usize) -> Option<usize> {
        let rem = size % align;

        if rem == 0 {
            Some(size)
        } else {
            size.checked_add(align - rem)
        }
    }

    pub unsafe fn into_raw_parts(self) -> (*mut u8, usize) {
        let res = (self.as_ptr(), self.mapped);
        forget(self);
        res
    }

    pub unsafe fn drop_from_raw_parts(ptr: *mut u8, mapped: usize) -> i32 {
        unsafe { libc::munmap(ptr.cast(), mapped) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.mapped);
        }
    }
}

#[derive(Debug)]
pub struct UtilizationInfo {
    pub requested: usize,
    pub mapped: usize,
    pub free_extra: usize,
}
