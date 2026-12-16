use std::{
    cmp::Ordering::{Equal, Greater, Less},
    error::Error,
    fmt::{self, Debug},
    mem::transmute,
    num::{ParseFloatError, ParseIntError},
    ptr::{slice_from_raw_parts, slice_from_raw_parts_mut},
};

use serde::{Serialize, Serializer};

use crate::{
    collections::{
        ip_networks::IpNetworkErr, linearmaps::v2::{LMV2SerError, LinearMapError, LinearMapV2},
    }, dsl_rulev4::get_static_slice,
};

/// A compact sparse index for accelerating lookups in sorted key data.
///
/// `SparceIdx` is a small, character-based search aid. It does **not**
/// contain exact key positions. Instead, it stores a compact 2-bit
/// approximate offset for each ASCII alphabetic starting character.
///
/// The value produced from the sparse index is used only to determine
/// approximately where a linear search should begin.
///
/// The intended lookup flow is:
///
/// ```text
///                         requested key
///                              │
///                              ▼
///                       first character
///                              │
///                              ▼
///                         SparceIdx
///                              │
///                  ┌───────────┴───────────┐
///                  │                       │
///               base_idx             2-bit offset
///                  │                       │
///                  └───────────┬───────────┘
///                              ▼
///                    approximate search start
///                              │
///                              ▼
///                         linear search
///                              │
///                              ▼
///                       exact key comparison
/// ```
///
/// The position calculated from `SparceIdx` is therefore an
/// **approximate starting position**, not the exact location of
/// the requested key.
///
/// The sparse index exists to reduce the amount of linear searching
/// required after selecting a starting point.
///
/// # Sorted-data requirement
///
/// The underlying key data MUST be sorted according to the same
/// ordering used by the lookup implementation.
///
/// This requirement is fundamental to the correctness of the lookup
/// procedure.
///
/// `SparceIdx` only provides an approximate starting point. The
/// subsequent linear search relies on the sorted ordering to determine
/// when the requested key can no longer occur later in the search range.
///
/// Conceptually:
///
/// ```text
/// current key
///      │
///      ├── current == requested
///      │       └──> key found
///      │
///      ├── current > requested
///      │       └──> continue searching
///      │
///      └── current < requested
///              └──> requested key cannot occur later
///                  -> terminate search
/// ```
///
/// Therefore, the sparse index and the sorted-data invariant work
/// together:
///
/// ```text
/// SparceIdx
///     │
///     └──> reduces where the search begins
///
/// Sorted data
///     │
///     └──> determines when the search can stop
/// ```
///
/// This structure must not be used as an exact positional index for
/// unsorted data.
///
/// # Character model
///
/// The sparse index uses the **first character** of a key.
///
/// The first character MUST be an ASCII alphabetic character:
///
/// ```text
/// 'A'..='Z'
/// 'a'..='z'
/// ```
///
/// Uppercase and lowercase ASCII characters map to the same sparse-index
/// entry:
///
/// ```text
/// 'A' -> 'a'
/// 'B' -> 'b'
/// ...
/// 'Z' -> 'z'
/// ```
///
/// The original key is not modified by this normalization. The actual
/// key may retain its original case.
///
/// Characters after the first character may contain digits, underscores,
/// or other supported special characters.
///
/// Examples of valid keys:
///
/// ```text
/// user123
/// user_name
/// user-name
/// User42
/// ```
///
/// provided that the first character is alphabetic.
///
/// Keys beginning with a non-alphabetic character are outside the
/// supported input domain.
///
/// # Approximate position
///
/// `base_idx` represents a common approximate location in the indexed
/// data.
///
/// Each alphabetic character has a corresponding 2-bit value stored in
/// `masks`. That value represents an additional approximate offset.
///
/// Conceptually:
///
/// ```text
/// approximate_start = base_idx + character_offset
/// ```
///
/// The resulting position is only a search hint.
///
/// It is not guaranteed to contain the requested key. The lookup
/// implementation must continue with an exact linear search.
///
/// The index deliberately trades positional precision for:
///
/// - very small storage,
/// - inexpensive bit manipulation,
/// - cache-friendly access,
/// - and reduced linear-search work.
///
/// # Mask representation
///
/// `masks` contains seven `u8` values.
///
/// Every byte contains four independent 2-bit fields:
///
/// ```text
///                 one u8
///
/// bits:       7 6 | 5 4 | 3 2 | 1 0
///                │     │     │     │
///                └─────┴─────┴─────┘
///
///             four independent 2-bit fields
/// ```
///
/// Each alphabetic character occupies exactly one 2-bit field.
///
/// The alphabet is grouped as follows:
///
/// ```text
/// masks[0] -> a b c d
/// masks[1] -> e f g h
/// masks[2] -> i j k l
/// masks[3] -> m n o p
/// masks[4] -> q r s t
/// masks[5] -> u v w x
/// masks[6] -> y z
/// ```
///
/// Within each byte:
///
/// ```text
/// bits 7..6 -> fourth character in group
/// bits 5..4 -> third character in group
/// bits 3..2 -> second character in group
/// bits 1..0 -> first character in group
/// ```
///
/// Therefore:
///
/// ```text
/// masks[0]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       d |   c |   b |   a
///
/// masks[1]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       h |   g |   f |   e
///
/// masks[2]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       l |   k |   j |   i
///
/// masks[3]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       p |   o |   n |   m
///
/// masks[4]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       t |   s |   r |   q
///
/// masks[5]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       x |   w |   v |   u
///
/// masks[6]:
///
///     7 6 | 5 4 | 3 2 | 1 0
///       - |   - |   z |   y
/// ```
///
/// The last two fields of `masks[6]` are unused because there are only
/// 26 ASCII alphabetic characters.
///
/// Seven bytes provide:
///
/// ```text
/// 7 * 8 = 56 bits
/// 56 / 2 = 28 two-bit fields
/// ```
///
/// which is sufficient to represent all 26 alphabetic characters.
///
/// # Meaning of a 2-bit value
///
/// Each character field can represent a value from `0..=3`:
///
/// ```text
/// 00 -> 0
/// 01 -> 1
/// 10 -> 2
/// 11 -> 3
/// ```
///
/// The value represents an approximate search offset.
///
/// It does not represent an exact index into the underlying data.
///
/// ## Default state
///
/// `SparceIdx::default()` initializes all seven bytes to `0xff`.
///
/// ```text
/// 0xff = 1111_1111
/// ```
///
/// Since every character occupies two bits, this means every character
/// field initially contains:
///
/// ```text
/// 11
/// ```
///
/// Therefore `3` is the default state for every alphabetic character.
///
/// The default `11` value represents the **widest / least-specific
/// approximation** available to the sparse index.
///
/// During construction, a character-specific calculated value can
/// replace this default with a tighter value.
///
/// The important distinction is:
///
/// ```text
/// 11 != "invalid"
/// 11 != "exact position 3"
/// 11 = default / widest approximate search value
/// ```
///
/// # Updating a character field
///
/// The selected 2-bit field is replaced when a new value is written.
///
/// The update therefore consists of two operations:
///
/// ```text
/// existing byte
///      │
///      ▼
/// clear selected 2-bit field
///      │
///      ▼
/// preserve the other three fields
///      │
///      ▼
/// write the new 2-bit value
/// ```
///
/// Only the selected character's two bits are modified.
///
/// For example, if:
///
/// ```text
/// existing byte = 11 10 01 11
/// ```
///
/// and the selected field is the `b` field:
///
/// ```text
///                   b
///                   ▼
///             11 10 01 11
///                   ^^
/// ```
///
/// clearing the selected field produces:
///
/// ```text
///             11 10 00 11
/// ```
///
/// after which the new 2-bit value is inserted.
///
/// This is why the implementation first clears the selected field and
/// then performs the shifted OR operation.
///
/// # `idx` semantics
///
/// The field has only two bits, so the stored representation is limited
/// to `0..=3`.
///
/// The implementation clamps the supplied `idx`:
///
/// ```text
/// idx <= 3 -> stored directly
/// idx >  3 -> stored as 3
/// ```
///
/// In the current construction path, `idx` is supplied as `3` (`11`).
/// The parameter remains a `u8` because the calculation/write primitive
/// operates on a generic byte-sized input, but the sparse representation
/// ultimately stores only two bits.
///
/// # Memory footprint
///
/// The alphabet-specific portion of the sparse index requires only:
///
/// ```text
/// 7 bytes
/// ```
///
/// The storage required for the character mapping is therefore constant
/// regardless of the number of indexed keys.
///
/// The structure intentionally uses this very small representation in
/// exchange for approximate rather than exact positional information.
#[derive(PartialEq, Clone, Copy)]
struct SparceIdx {
    /// Number of elements represented by this sparse index.
    ///
    /// The exact interpretation of this field is defined by the lookup
    /// code consuming the sparse index.
    length: u8,

    /// Approximate base position in the indexed data.
    ///
    /// This is not necessarily the exact position of any key.
    ///
    /// Character-specific approximate information stored in `masks` is
    /// interpreted relative to this base position.
    base_idx: u8,

    /// Packed 2-bit approximate offsets for ASCII alphabetic characters.
    ///
    /// Four alphabetic characters are stored in each byte:
    ///
    /// ```text
    /// masks[0] -> a b c d
    /// masks[1] -> e f g h
    /// masks[2] -> i j k l
    /// masks[3] -> m n o p
    /// masks[4] -> q r s t
    /// masks[5] -> u v w x
    /// masks[6] -> y z
    /// ```
    ///
    /// Each character occupies exactly two bits.
    masks: [u8; 7],
}

impl Debug for SparceIdx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "SparceIdx {{")?;
        writeln!(f, "    length: {}", self.length)?;
        writeln!(f, "    base_idx: {}", self.base_idx)?;
        writeln!(f, "    masks: [")?;

        for (block_idx, &mask) in self.masks.iter().enumerate() {
            let start = b'a' + (block_idx * 4) as u8;

            let v0 = mask & 0x03;
            let v1 = (mask >> 2) & 0x03;
            let v2 = (mask >> 4) & 0x03;
            let v3 = (mask >> 6) & 0x03;

            write!(f, "        masks[{}] = {:08b} -> ", block_idx, mask)?;

            if block_idx < 6 {
                writeln!(
                    f,
                    "{}={} {}={} {}={} {}={}",
                    (start + 3) as char,
                    v3,
                    (start + 2) as char,
                    v2,
                    (start + 1) as char,
                    v1,
                    start as char,
                    v0,
                )?;
            } else {
                // masks[6] contains y and z.
                // The upper two fields are unused.
                writeln!(f, "unused={} unused={} z={} y={}", v3, v2, v1, v0,)?;
            }
        }

        writeln!(f, "    ]")?;
        write!(f, "}}")
    }
}

impl Default for SparceIdx {
    #[inline(always)]
    fn default() -> Self {
        // Fill every mask byte with 1111_1111.
        //
        // Each character occupies two bits, so every character starts
        // with the default value:
        //
        //     11 == 3
        //
        // Value 3 represents the widest / least-specific approximation.
        Self { length: 0, base_idx: 0, masks: [0xff; 7] }
    }
}

impl SparceIdx {
    /// ASCII value of lowercase `a`.
    #[allow(unused)]
    const LOWER_CASE_BASE_VAL: u8 = b'a';

    /// Replaces the approximate 2-bit search offset associated with an
    /// ASCII alphabetic character.
    ///
    /// The character is first normalized to lowercase and converted to
    /// its zero-based alphabet position:
    ///
    /// ```text
    /// 'a' ->  0
    /// 'b' ->  1
    /// 'c' ->  2
    /// ...
    /// 'z' -> 25
    /// ```
    ///
    /// The alphabet position is then decomposed into:
    ///
    /// ```text
    /// mask_index = alphabet_position / 4
    /// slot       = alphabet_position % 4
    /// ```
    ///
    /// Four characters are packed into each byte, and each character
    /// occupies two bits. Consequently, the bit shift is:
    ///
    /// ```text
    /// shift = slot * 2
    /// ```
    ///
    /// producing:
    ///
    /// ```text
    /// slot 0 -> shift 0
    /// slot 1 -> shift 2
    /// slot 2 -> shift 4
    /// slot 3 -> shift 6
    /// ```
    ///
    /// The selected 2-bit field is **cleared before the new value is
    /// written**. This ensures that updating one character does not
    /// modify the three other character fields packed into the same byte.
    ///
    /// The new value is then clamped to the two-bit range and inserted
    /// into the selected field.
    ///
    /// ```text
    /// field value = min(idx, 3)
    /// ```
    ///
    /// The stored value is an approximate search offset relative to
    /// `base_idx`; it is not an exact key position.
    ///
    /// # Safety
    ///
    /// The caller MUST guarantee that `char` is an ASCII alphabetic
    /// character (`A-Z` or `a-z`).
    ///
    /// This invariant guarantees:
    ///
    /// ```text
    /// alphabet position -> 0..=25
    /// mask index         -> 0..=6
    /// ```
    ///
    /// The optimized implementation may use unchecked indexing when
    /// accessing the seven-element `masks` array. Violating the character
    /// precondition can therefore result in undefined behavior.
    ///
    /// `idx` does not introduce an additional safety requirement because
    /// it is explicitly clamped to the representable 2-bit range.
    #[inline(always)]
    #[allow(unused)]
    unsafe fn calculate_set_mask(&mut self, char: u8, relative_idx: u8) {
        // Normalize uppercase ASCII characters to lowercase and convert
        // the character into its zero-based alphabet position.
        //
        // Valid inputs produce:
        //
        //     'a' -> 0
        //     'b' -> 1
        //     ...
        //     'z' -> 25
        //
        // The wrapping subtraction is intentional because the caller is
        // responsible for maintaining the ASCII-alphabetic input invariant.
        let alphabet_offset = char.to_ascii_lowercase().wrapping_sub(Self::LOWER_CASE_BASE_VAL);

        // Four alphabetic characters are packed into each byte.
        //
        // Equivalent to `effective_char / 4` for valid alphabetic input:
        //
        //     a-d -> masks[0]
        //     e-h -> masks[1]
        //     i-l -> masks[2]
        //     m-p -> masks[3]
        //     q-t -> masks[4]
        //     u-x -> masks[5]
        //     y-z -> masks[6]
        let effective_write_idx = alphabet_offset.unbounded_shr(2);

        // Determine which 2-bit field belongs to this character.
        //
        // `effective_char & 0x03` selects the character's slot within
        // its group of four:
        //
        //     0 -> first field
        //     1 -> second field
        //     2 -> third field
        //     3 -> fourth field
        //
        // Each field occupies two bits, so the slot is multiplied by two
        // to obtain the actual bit shift.
        //
        //     slot 0 -> shift 0
        //     slot 1 -> shift 2
        //     slot 2 -> shift 4
        //     slot 3 -> shift 6
        let shift = ((alphabet_offset & 0x03) << 1) as u32;

        // A two-bit mask used to isolate the selected character field.
        //
        // Examples:
        //
        //     shift 0 -> 0000_0011
        //     shift 2 -> 0000_1100
        //     shift 4 -> 0011_0000
        //     shift 6 -> 1100_0000
        let field_mask = 0x03u8.unbounded_shl(shift);

        // Clear only the selected character's 2-bit field.
        //
        // The bitwise NOT is important:
        //
        //     field_mask      -> bits to clear
        //     !field_mask     -> bits to preserve
        //
        // This keeps the other three character fields in the same byte
        // unchanged.
        self.masks[effective_write_idx as usize] &= !field_mask;

        // Insert the new approximate offset into the selected 2-bit field.
        //
        // Only two bits are available, so values greater than 3 are
        // clamped to 3.
        //
        // The current construction path supplies idx as 3 (`11`), while
        // the representation itself is capable of storing 0..=3.
        self.masks[effective_write_idx as usize] |= relative_idx.min(0x03).unbounded_shl(shift);
    }

    /// Returns the approximate starting index for a linear search associated
    /// with an ASCII alphabetic starting character.
    ///
    /// The returned index is a **search hint**, not an exact key position.
    /// The caller must use it only as the starting point for searching the
    /// sorted underlying data.
    ///
    /// Uppercase and lowercase ASCII characters map to the same sparse-index
    /// field:
    ///
    /// ```text
    /// 'A' -> 'a'
    /// 'B' -> 'b'
    /// ...
    /// 'Z' -> 'z'
    /// ```
    ///
    /// The character is converted into a zero-based alphabet offset:
    ///
    /// ```text
    /// 'a' ->  0
    /// 'b' ->  1
    /// ...
    /// 'z' -> 25
    /// ```
    ///
    /// That offset selects:
    ///
    /// ```text
    /// mask_index = alphabet_offset / 4
    /// slot       = alphabet_offset % 4
    /// shift      = slot * 2
    /// ```
    ///
    /// Each character occupies one 2-bit field inside the seven-byte `masks`
    /// array.
    ///
    /// The extracted 2-bit field represents an approximate relative offset
    /// from `base_idx`:
    ///
    /// ```text
    /// effective_idx = base_idx + relative_idx
    /// ```
    ///
    /// The result is intentionally approximate. The actual key may occur at
    /// or after this position and must still be located by an exact linear
    /// search.
    ///
    /// # Sorted-data requirement
    ///
    /// The underlying key data MUST be sorted according to the same ordering
    /// used by the lookup implementation.
    ///
    /// The sparse index only determines where the linear search begins.
    /// Because the data is sorted, the caller may terminate the search once
    /// the current key passes the requested key according to the lookup
    /// ordering.
    ///
    /// # Returned-index bounds
    ///
    /// The returned value is an approximate position and is **not guaranteed
    /// to be a valid index into the underlying data**.
    ///
    /// In particular, the approximate position can land beyond the valid
    /// search range in edge cases, especially near the end of the indexed
    /// data.
    ///
    /// The caller MUST clamp or otherwise bound the returned position to the
    /// valid search ceiling before using it for indexing or slicing.
    ///
    /// The maximum usable search position must be derived from the length of
    /// the underlying data. If the lookup operates on a ceil-sized search
    /// region, the caller must ensure the returned index does not exceed that
    /// ceil boundary.
    ///
    /// Conceptually:
    ///
    /// ```text
    /// approximate_idx
    ///       │
    ///       ▼
    ///   bound to valid search ceiling
    ///       │
    ///       ▼
    /// safe starting index
    ///       │
    ///       ▼
    ///   linear search
    /// ```
    ///
    /// Do not assume that the value returned by this function can be used
    /// directly as an unchecked array/slice index.
    ///
    /// # Safety
    ///
    /// The caller MUST guarantee that `char` is an ASCII alphabetic character
    /// (`A-Z` or `a-z`).
    ///
    /// This guarantees:
    ///
    /// ```text
    /// alphabet offset -> 0..=25
    /// mask index       -> 0..=6
    /// ```
    ///
    /// The optimized implementation may use unchecked indexing when accessing
    /// `masks`. Violating the character precondition can therefore result in
    /// undefined behavior.
    ///
    /// Additionally, the caller is responsible for ensuring that the returned
    /// approximate index is bounded by the valid search range before using it
    /// for unchecked indexing or slicing of the underlying data.
    #[inline(always)]
    #[allow(unused)]
    unsafe fn get_effective_idx(&self, char: u8) -> u8 {
        // Convert the ASCII character to its zero-based alphabet position.
        //
        //     'a' -> 0
        //     'b' -> 1
        //     ...
        //     'z' -> 25
        let alphabet_offset = char.to_ascii_lowercase().wrapping_sub(Self::LOWER_CASE_BASE_VAL);

        // Four alphabetic characters are packed into each mask byte.
        let read_block_idx = alphabet_offset >> 2;

        // Select the 2-bit field belonging to this character.
        //
        //     slot 0 -> shift 0
        //     slot 1 -> shift 2
        //     slot 2 -> shift 4
        //     slot 3 -> shift 6
        let shift = ((alphabet_offset & 0x03) << 1) as u32;

        // Build a mask covering exactly the selected 2-bit field.
        let read_mask = 0x03u8 << shift;

        // Extract the stored approximate offset.
        //
        // The resulting value is always in the range 0..=3.
        let relative_idx = (self.masks[read_block_idx as usize] & read_mask) >> shift;

        // Convert the relative offset into the approximate starting position
        // within the underlying sorted data.
        //
        // NOTE:
        // This value may exceed the valid data range in edge cases.
        // The caller must bound it to the appropriate search ceiling before
        // using it as an array/slice index.
        self.base_idx.saturating_add(relative_idx)
    }
}

/// A compact sparse-search index packed into a single `u128`.
///
/// # Purpose
///
/// `SparceIdxV2` is used as a search accelerator for the statically known
/// fields stored by `FieldTypeHolderV4`.
///
/// The static field names are sorted before they are stored. The ordering is:
///
/// 1. Field-name length.
/// 2. Lexicographic ordering for names having the same length.
///
/// This ordering is important because the sparse index does **not** identify an
/// arbitrary position in the complete field set. Each sparse entry describes
/// one particular field-length group and provides an approximate position
/// inside that group.
///
/// Conceptually, the sorted field table looks like:
///
/// ```text
/// Sorted static fields
///
/// ┌────────────────────────────────────────────────────────────────────┐
/// │ len=2 │ len=2 │ len=2 │ len=3 │ len=3 │ len=4 │ len=4 │ ...        │
/// └────────────────────────────────────────────────────────────────────┘
///    ▲                       ▲                  ▲
///    │                       │                  │
///    │                       │                  └── another length group
///    │                       │
///    │                       └── another length group
///    │
///    └── one particular length group
/// ```
///
/// For each length group, the sparse index stores:
///
/// - the group's starting position (`base_idx`);
/// - a compact hint for each ASCII alphabetic starting character;
/// - optional 16-bit auxiliary data, normally used to store the field length.
///
/// The sparse index therefore changes the lookup from:
///
/// ```text
/// key
///   │
///   ▼
/// scan the complete sorted field list
///   │
///   ▼
/// find the exact key
/// ```
///
/// into:
///
/// ```text
/// key
///   │
///   ├── determine key length
///   │
///   ▼
/// locate the sparse entry for that length
///   │
///   ├── inspect first character
///   │
///   ▼
/// obtain approximate index
///   │
///   ▼
/// begin exact linear search near the expected position
/// ```
///
/// The sparse index is deliberately **approximate**. It must never be treated
/// as the exact location of a key. The exact lookup still performs the normal
/// key comparison against the sorted field table.
///
/// # Representation
///
/// The complete structure occupies exactly 16 bytes because it is represented
/// by one `u128`.
///
/// ```text
/// 127                                                             0
///  ┌───────────────────────────────────────────────────────────────┐
///  │                         mask region                            │
///  │                         104 bits                              │
///  │                    26 × 4-bit entries                         │
///  ├───────────────────────────────┬───────────────────────────────┤
///  │           base_idx            │         extra-data            │
///  │             8 bits            │            16 bits            │
///  └───────────────────────────────┴───────────────────────────────┘
///       bits 16..23                    bits 0..15
///       bits 24..127 = masks
/// ```
///
/// More precisely:
///
/// ```text
/// bits  0.. 15   -> 16-bit extra data
/// bits 16.. 23   -> 8-bit base index
/// bits 24..127   -> 26 × 4-bit character search hints
/// ```
///
/// The 26 four-bit entries correspond to the 26 letters of the English
/// alphabet:
///
/// ```text
/// 'a' / 'A' -> bits  24.. 27
/// 'b' / 'B' -> bits  28.. 31
/// 'c' / 'C' -> bits  32.. 35
/// ...
/// 'z' / 'Z' -> bits 124..127
/// ```
///
/// There are no unused bits:
///
/// ```text
/// 16 bits extra-data
/// +  8 bits base_idx
/// +104 bits character masks
/// ------------------------
/// =128 bits
/// ```
///
/// # Why Four Bits Per Character?
///
/// The previous sparse representation used two bits per character, allowing
/// only four possible relative offsets (`0..=3`).
///
/// This representation uses four bits per character, allowing fifteen
/// representable relative offsets (`0..=15`).
///
/// ```text
/// 2-bit resolution:
///     0 1 2 3
///
/// 4-bit resolution:
///     0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
/// ```
///
/// This gives the sparse index a larger search window within a length group
/// while still keeping the complete index inside one 128-bit value.
///
/// # Character Domain
///
/// The sparse index is intentionally defined only for ASCII alphabetic
/// characters:
///
/// ```text
/// A-Z
/// a-z
/// ```
///
/// Uppercase and lowercase characters refer to the same sparse entry:
///
/// ```text
/// A == a
/// B == b
/// C == c
/// ...
/// Z == z
/// ```
///
/// The character is normalized to lowercase and then converted into a
/// zero-based alphabet offset:
///
/// ```text
/// 'a' / 'A' ->  0
/// 'b' / 'B' ->  1
/// 'c' / 'C' ->  2
/// ...
/// 'z' / 'Z' -> 25
/// ```
///
/// That offset is multiplied by four because every character owns exactly four
/// bits in the packed mask region.
///
/// ```text
/// alphabet_offset = 0..=25
/// mask_offset     = alphabet_offset × 4
/// bit_position    = 24 + mask_offset
/// ```
///
/// # Search Meaning
///
/// For a sparse entry:
///
/// ```text
/// effective_idx = base_idx + relative_idx
/// ```
///
/// where:
///
/// - `base_idx` identifies the beginning of the corresponding field-length
///   group;
/// - `relative_idx` is the four-bit approximate offset associated with the
///   requested starting character.
///
/// The result is therefore an **approximate absolute index** into the sorted
/// field collection.
///
/// It is not an exact index.
///
/// Example:
///
/// ```text
/// Suppose the fields with length 5 occupy:
///
/// index 20 -> apple
/// index 21 -> apricot
/// index 22 -> banana
/// index 23 -> cherry
/// index 24 -> grape
/// ...
///
/// For this length group:
///
/// base_idx = 20
///
/// The sparse entry may store:
///
/// 'a' -> 0
/// 'b' -> 2
/// 'c' -> 3
///
/// Therefore:
///
/// lookup('b...') -> 20 + 2 = 22
/// ```
///
/// The exact lookup begins at the returned position and continues using the
/// normal sorted comparison rules.
///
/// # Approximation Requirement
///
/// The sparse hint must be understood as a search-start hint, not a lookup
/// result.
///
/// The exact search remains responsible for:
///
/// - confirming the complete key matches;
/// - handling multiple keys beginning with the same character;
/// - stopping when lexicographic ordering proves that the requested key cannot
///   occur later.
///
/// The sparse index exists only to avoid scanning unnecessary earlier entries.
///
/// # Saturation
///
/// Each character entry has only four bits available, so it can represent
/// values from `0` through `15`.
///
/// If the actual relative position is larger than `15`, the value is saturated
/// at `15`:
///
/// ```text
/// actual relative index     stored value
/// -----------------------   ------------
/// 0                          0
/// 1                          1
/// ...                        ...
/// 15                         15
/// 16                         15
/// 17                         15
/// ...                        15
/// ```
///
/// Saturation intentionally sacrifices precision rather than allowing the
/// packed representation to exceed its fixed four-bit field.
///
/// A saturated value is still a valid search hint. The exact linear search is
/// responsible for finding the actual key.
///
/// # Default Representation
///
/// The default value initializes:
///
/// ```text
/// extra-data = 0
/// base_idx   = 0
/// every mask = 0b1111
/// ```
///
/// This is produced by setting all bits at and above `MASK_SHIFT`.
///
/// Because a four-bit mask initialized to `0b1111` represents the maximum
/// relative hint, the default effective index is:
///
/// ```text
/// base_idx + 15
/// ```
///
/// with the default `base_idx` being zero.
///
/// The default therefore represents an uninitialized/pessimistic sparse
/// entry rather than a meaningful exact position.
///
/// Callers must populate the sparse entry before relying on its contents.
///
/// # Memory Layout Summary
///
/// ```text
/// u128
///
/// 127                                                        24 23       16 15        0
/// ┌───────────────────────────────────────────────────────────┬────────────┬───────────┐
/// │                    26 × 4-bit masks                       │  base_idx  │ extra-data│
/// │                                                           │   8 bits   │  16 bits  │
/// └───────────────────────────────────────────────────────────┴────────────┴───────────┘
///
/// Mask region:
///
///  a          b          c                              z
///  │          │          │                              │
///  ▼          ▼          ▼                              ▼
/// ┌────┐     ┌────┐     ┌────┐                       ┌────┐
/// │    │ ... │    │ ... │    │          ...          │    │
/// └────┘     └────┘     └────┘                       └────┘
///  4 bits     4 bits     4 bits                       4 bits
/// ```
///
/// The representation deliberately fits exactly into one `u128`, allowing the
/// complete sparse entry to be copied, compared, and accessed as one compact
/// scalar value.
#[derive(PartialEq, Clone, Copy)]
struct SparceIdxV2(u128);

impl Default for SparceIdxV2 {
    fn default() -> Self {
        let data = u128::MAX << Self::MASK_SHIFT;
        Self(data)
    }
}

impl Debug for SparceIdxV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "SparceIdxV2 {{")?;
        writeln!(f, "    u16_data: {}", self.u16_data())?;
        writeln!(f, "    base_idx: {}", self.base_idx())?;
        writeln!(f, "    masks: [")?;

        // The mask region begins at bit 24.
        //
        // Every character owns four bits:
        //
        //     a -> 24..27
        //     b -> 28..31
        //     ...
        //     x -> 112..115
        //     y -> 116..119
        //     z -> 120..123
        //
        // Seven logical blocks are displayed:
        //
        //     masks[0] -> a b c d
        //     masks[1] -> e f g h
        //     masks[2] -> i j k l
        //     masks[3] -> m n o p
        //     masks[4] -> q r s t
        //     masks[5] -> u v w x
        //     masks[6] -> y z
        //
        // Note that the final block contains only two valid character fields.
        for block_idx in 0..7 {
            let base_shift = Self::MASK_SHIFT + (block_idx as u32 * 16);
            let first_char = b'a' + (block_idx * 4) as u8;

            if block_idx < 6 {
                // Four valid four-bit fields occupy the complete 16-bit block.
                //
                // Field layout:
                //
                //     bits +0  -> first_char
                //     bits +4  -> first_char + 1
                //     bits +8  -> first_char + 2
                //     bits +12 -> first_char + 3
                let v0 = ((self.0 >> base_shift) & 0xf) as u8;
                let v1 = ((self.0 >> (base_shift + 4)) & 0xf) as u8;
                let v2 = ((self.0 >> (base_shift + 8)) & 0xf) as u8;
                let v3 = ((self.0 >> (base_shift + 12)) & 0xf) as u8;

                let raw_block = ((self.0 >> base_shift) & 0xffff) as u16;

                write!(f, "        masks[{}] = 0x{:04x} -> ", block_idx, raw_block)?;

                // Display the highest-position nibble first, matching the
                // original SparceIdx Debug representation.
                writeln!(
                    f,
                    "{}={} {}={} {}={} {}={}",
                    (first_char + 3) as char,
                    v3,
                    (first_char + 2) as char,
                    v2,
                    (first_char + 1) as char,
                    v1,
                    first_char as char,
                    v0,
                )?;
            } else {
                // The final block contains only:
                //
                //     y -> bits 120..123
                //     z -> bits 124..127
                //
                // There are no additional character fields. In particular,
                // do not attempt to shift by 128 or 132 bits.
                let y = ((self.0 >> base_shift) & 0xf) as u8;
                let z = ((self.0 >> (base_shift + 4)) & 0xf) as u8;

                let raw_block = ((self.0 >> base_shift) & 0xff) as u8;

                write!(f, "        masks[{}] = 0x{:02x} -> ", block_idx, raw_block)?;

                writeln!(f, "z={} y={} unused=unused", z, y,)?;
            }
        }

        writeln!(f, "    ]")?;
        write!(f, "}}")
    }
}

impl SparceIdxV2 {
    /// ASCII value of lowercase `a`.
    ///
    /// Every valid sparse-index character is normalized to lowercase before
    /// calculating its alphabet offset.
    const LOWER_CASE_BASE_VAL: u8 = b'a';

    /// Bit position at which the `base_idx` field begins.
    ///
    /// ```text
    /// bits 0..15  -> extra-data
    /// bits 16..23 -> base_idx
    /// bits 24..   -> character masks
    /// ```
    const BASE_IDX_SHIFT: u32 = 16;

    /// Bit position at which the character-mask region begins.
    ///
    /// The first 16 bits are reserved for extra data and the next 8 bits hold
    /// `base_idx`, leaving bit 24 as the first bit of the first character mask.
    const MASK_SHIFT: u32 = 24;

    /// Number of bits allocated to each character's search hint.
    ///
    /// Each of the 26 ASCII alphabetic characters owns exactly one four-bit
    /// field in the packed mask region.
    ///
    /// Four bits can represent:
    ///
    /// ```text
    /// 0..=15
    /// ```
    ///
    /// `RESULATION_BITS` is kept here to make the representation explicit even
    /// though the shift calculation currently derives the four-bit placement
    /// through `RESULATION_SHIFTS`.
    #[allow(unused)]
    const RESULATION_BITS: u32 = 4;

    /// Number of bit positions by which the alphabet offset is multiplied to
    /// obtain the four-bit mask position.
    ///
    /// Since every character occupies four bits:
    ///
    /// ```text
    /// 4 bits = 2^2
    /// ```
    ///
    /// therefore:
    ///
    /// ```text
    /// shift = alphabet_offset << 2
    ///       = alphabet_offset * 4
    /// ```
    const RESULATION_SHIFTS: u32 = 2;

    /// Returns the 16-bit auxiliary data stored in the lowest 16 bits.
    ///
    /// The field is intentionally represented as generic auxiliary data rather
    /// than being hard-coded to one semantic meaning. In the current sparse
    /// index construction it is commonly used for the field/key length.
    ///
    /// ```text
    /// u128 layout:
    ///
    /// ┌──────────────────────────────────────────────────┐
    /// │ ... higher bits ... │ base │    extra-data       │
    /// └─────────────────────┴──────┴─────────────────────┘
    ///                           16 bits
    /// ```
    #[inline]
    fn u16_data(&self) -> u16 {
        self.0 as u16
    }

    /// Replaces the 16-bit auxiliary data without modifying any other part of
    /// the packed sparse index.
    ///
    /// Only bits `0..15` are changed. The `base_idx` and all character masks are
    /// preserved.
    #[inline]
    fn set_u16_data(&mut self, data: u16) {
        // Reset the existing u16 data.
        //
        // `!0xffff` has zeros in bits 0..15 and ones everywhere else.
        // Therefore the AND operation clears only the extra-data field.
        self.0 &= !0xffffu128;

        // Write the new 16-bit data.
        self.0 |= data as u128;
    }

    /// Returns the eight-bit base index stored in bits `16..23`.
    ///
    /// `base_idx` identifies the beginning of the field-length group represented
    /// by this sparse entry.
    ///
    /// It is the absolute index from which the four-bit per-character relative
    /// offsets are interpreted.
    ///
    /// ```text
    /// effective_idx = base_idx + character_relative_idx
    /// ```
    #[inline]
    fn base_idx(&self) -> u8 {
        (self.0 >> Self::BASE_IDX_SHIFT) as u8
    }

    /// Replaces the stored `base_idx` without modifying the extra-data field or
    /// any of the character masks.
    ///
    /// The base index occupies exactly eight bits:
    ///
    /// ```text
    /// bits 16..23
    /// ```
    #[inline]
    fn set_base_idx(&mut self, idx: u8) {
        // Reset the existing base_idx data.
        //
        // The cast to u128 is explicit because this is a packed u128
        // representation and the mask should be constructed at the same width.
        self.0 &= !(0xffu128 << Self::BASE_IDX_SHIFT);

        // Write the base_idx.
        self.0 |= (idx as u128) << Self::BASE_IDX_SHIFT;
    }

    /// Stores a four-bit approximate search offset for an ASCII alphabetic
    /// character.
    ///
    /// The character identifies which of the 26 packed four-bit fields should
    /// be updated.
    ///
    /// The mapping is:
    ///
    /// ```text
    /// alphabet_offset = lowercase(ch) - 'a'
    ///
    /// ch       offset
    /// ----------------
    /// a / A       0
    /// b / B       1
    /// c / C       2
    /// ...
    /// z / Z      25
    /// ```
    ///
    /// The corresponding bit position is:
    ///
    /// ```text
    /// shift = MASK_SHIFT + alphabet_offset * 4
    ///       = 24 + alphabet_offset * 4
    /// ```
    ///
    /// Therefore:
    ///
    /// ```text
    /// a / A -> shift  24 -> bits  24..27
    /// b / B -> shift  28 -> bits  28..31
    /// c / C -> shift  32 -> bits  32..35
    /// ...
    /// z / Z -> shift 124 -> bits 124..127
    /// ```
    ///
    /// # Relative Offset
    ///
    /// `relative_idx` is an offset relative to `base_idx`. It is therefore not
    /// an absolute index into the complete field table.
    ///
    /// ```text
    /// absolute search hint = base_idx + relative_idx
    /// ```
    ///
    /// The representation provides only four bits, so the stored value is
    /// saturated to `15`:
    ///
    /// ```text
    /// stored_value = min(relative_idx, 15)
    /// ```
    ///
    /// This preserves the fixed-size 128-bit representation.
    ///
    /// # Update Isolation
    ///
    /// Before writing the new value, the selected four-bit field is cleared.
    /// This is important because four character entries are densely packed into
    /// every 16-bit portion of the mask region.
    ///
    /// Updating one character therefore must not modify any neighboring
    /// character's hint.
    ///
    /// Conceptually:
    ///
    /// ```text
    /// Before:
    /// ┌────┬────┬────┬────┐
    /// │  a │  b │  c │  d │
    /// └────┴────┴────┴────┘
    ///
    /// Update `b`
    ///
    /// After:
    /// ┌────┬────┬────┬────┐
    /// │  a │ new│  c │  d │
    /// └────┴────┴────┴────┘
    /// ```
    ///
    /// Only the selected four bits are replaced.
    ///
    /// # Safety
    ///
    /// `ch` must be an ASCII alphabetic character (`A-Z` or `a-z`).
    ///
    /// The sparse index is defined only for ASCII alphabetic characters because
    /// exactly 26 four-bit fields exist, one for each alphabet letter.
    ///
    /// The conversion from character to alphabet offset assumes that
    /// normalization produces a value in `0..=25`.
    ///
    /// The implementation deliberately uses wrapping arithmetic and unbounded
    /// shifts. Consequently, violating the character precondition does not by
    /// itself make the shift operation produce undefined machine-level
    /// behavior. It does, however, produce semantically invalid sparse-index
    /// data and must therefore be treated as a caller error.
    ///
    /// The `unsafe` marker is intentional. It makes the caller explicitly
    /// acknowledge the character-domain invariant when entering this optimized
    /// path.
    #[inline]
    unsafe fn calculate_set_mask(&mut self, char: u8, relative_idx: u8) {
        // Normalize uppercase ASCII characters to lowercase and convert
        // the character into its zero-based alphabet position.
        //
        // Valid inputs produce:
        //
        //     'a' -> 0
        //     'b' -> 1
        //     ...
        //     'z' -> 25
        //
        // The wrapping subtraction is intentional because the caller is
        // responsible for maintaining the ASCII-alphabetic input invariant.
        let alphabet_offset = char.to_ascii_lowercase().wrapping_sub(Self::LOWER_CASE_BASE_VAL);

        // Every character owns four bits.
        //
        // Therefore the alphabet offset is multiplied by four and added to
        // MASK_SHIFT, which points at the beginning of the character-mask
        // region.
        //
        //     a -> 24
        //     b -> 28
        //     c -> 32
        //     ...
        //     z -> 124
        let shift = (alphabet_offset << Self::RESULATION_SHIFTS) as u32 + Self::MASK_SHIFT;

        // A four-bit field can represent values from 0..=15.
        //
        // Saturating the supplied relative index keeps the representation
        // within those four bits.
        //
        // The explicit `& 0xf` mirrors the four-bit representation and ensures
        // that only the low four bits are ever written.
        let effective_write_spot_mask = ((relative_idx.min(15) & 0xf) as u128).unbounded_shl(shift);

        // Construct a mask that clears exactly the selected four-bit field.
        //
        //     0xf shifted into position -> bits belonging to this character
        //     !mask                       -> every other bit remains unchanged
        let reset_mask = !(0xfu128.unbounded_shl(shift));

        // Clear only the selected character field.
        self.0 &= reset_mask;

        // Insert the newly calculated relative search offset.
        self.0 |= effective_write_spot_mask;
    }

    /// Returns the approximate absolute search index associated with an ASCII
    /// alphabetic starting character.
    ///
    /// The function reverses the encoding performed by
    /// [`calculate_set_mask`].
    ///
    /// # Lookup Model
    ///
    /// The caller first selects the sparse entry belonging to the requested
    /// field length. Once the correct length group has been selected, the first
    /// character of the requested key is used to obtain the approximate
    /// position within that group.
    ///
    /// ```text
    /// key
    ///  │
    ///  ├── length ────────────► select sparse entry
    ///  │
    ///  └── first character ───► select four-bit hint
    ///                              │
    ///                              ▼
    ///                         relative offset
    ///                              │
    ///                              ▼
    ///                         base_idx + offset
    ///                              │
    ///                              ▼
    ///                     exact linear search
    /// ```
    ///
    /// # Character Mapping
    ///
    /// Uppercase and lowercase ASCII letters intentionally address the same
    /// field:
    ///
    /// ```text
    /// 'A' -> 'a'
    /// 'B' -> 'b'
    /// ...
    /// 'Z' -> 'z'
    /// ```
    ///
    /// After normalization:
    ///
    /// ```text
    /// 'a' ->  0
    /// 'b' ->  1
    /// ...
    /// 'z' -> 25
    /// ```
    ///
    /// The corresponding mask starts at:
    ///
    /// ```text
    /// shift = MASK_SHIFT + alphabet_offset * 4
    ///       = 24 + alphabet_offset * 4
    /// ```
    ///
    /// Consequently:
    ///
    /// ```text
    /// a -> bits  24..27
    /// b -> bits  28..31
    /// ...
    /// z -> bits 124..127
    /// ```
    ///
    /// # Returned Value
    ///
    /// The four-bit stored value is interpreted as a relative offset from
    /// `base_idx`:
    ///
    /// ```text
    /// effective_idx = base_idx + relative_idx
    /// ```
    ///
    /// The returned value is therefore a **search hint**, not an exact key
    /// position.
    ///
    /// A caller must still perform the exact sorted linear search after the
    /// returned position.
    ///
    /// Because the relative field can represent values up to `15`, the sparse
    /// index can provide a substantially finer search position than the
    /// previous two-bit representation.
    ///
    /// # Returned-index Bounds
    ///
    /// The returned value is not guaranteed to be a valid direct index into the
    /// underlying field slice.
    ///
    /// For example:
    ///
    /// ```text
    /// base_idx       = 120
    /// stored offset  = 15
    /// effective_idx  = 135
    /// ```
    ///
    /// while the underlying collection may contain fewer than 136 entries.
    ///
    /// The sparse index intentionally allows this because it stores an
    /// approximate search position using a fixed-width representation.
    ///
    /// The caller is responsible for bounding the returned value before using
    /// it as an array or slice index.
    ///
    /// # Safety
    ///
    /// `ch` must be an ASCII alphabetic character (`A-Z` or `a-z`).
    ///
    /// The sparse index has exactly 26 character fields, corresponding to the
    /// 26 alphabetic ASCII characters. Non-alphabetic input therefore violates
    /// the logical representation contract.
    ///
    /// The implementation uses wrapping arithmetic and unbounded shifts so that
    /// violating this precondition does not itself make the shift operation
    /// undefined. Such input remains semantically invalid and must not be used
    /// by callers.
    ///
    /// The `unsafe` marker intentionally makes this invariant visible at every
    /// call site.
    #[inline]
    unsafe fn get_effective_idx(&self, char: u8) -> u8 {
        // Normalize the ASCII character and convert it to the zero-based
        // alphabet position.
        //
        //     'a' -> 0
        //     'b' -> 1
        //     ...
        //     'z' -> 25
        let alphabet_offset = char.to_ascii_lowercase().wrapping_sub(Self::LOWER_CASE_BASE_VAL);

        // Locate the four-bit field belonging to this character.
        //
        // Four bits are allocated to every character, therefore each successive
        // alphabet character advances the bit position by four.
        let shift = (alphabet_offset << Self::RESULATION_SHIFTS) as u32 + Self::MASK_SHIFT;

        // Isolate the selected four-bit field.
        let read_mask = 0xfu128.unbounded_shl(shift);

        // Move the selected field back to the least-significant bits so that it
        // becomes the stored relative offset.
        let data = (self.0 & read_mask).unbounded_shr(shift);

        // Convert the relative hint into an absolute approximate position by
        // adding the beginning of the corresponding length group.
        //
        // `saturating_add` prevents an arithmetic overflow at the u8 boundary
        // if the representation is ever used outside the currently expected
        // field-count bounds.
        (data as u8).saturating_add(self.base_idx())
    }
}

#[derive(Clone)]
pub struct FieldTypeHolderV4 {
    // Buffer which is used to leak the list values
    leaked_buffer: &'static [u8],
    // Here the List idx is the fieldType Value
    list: &'static [StaticFieldPtrV4],
    // field_types below are used to back-track which ft belongs to which fields
    field_types: &'static [FieldTypeV4],
    // Sparse idx list, basically its and linear-map which just holds the idx point to its respective values
    sparse_list: &'static [SparceIdxV2],
}

impl Debug for FieldTypeHolderV4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Preserve the original field_types debug-map representation.
        let mut map = f.debug_map();

        for (idx, field_type) in self.field_types.iter().enumerate() {
            let ptr = self.list[idx];

            let start = ptr.start_idx as usize;
            let end = start + ptr.length as usize;

            let name = unsafe { std::str::from_utf8_unchecked(&self.leaked_buffer[start..end]) };

            map.entry(&name, field_type);
        }

        // Finish the original map first. This gives you the same output
        // format as the previous Debug implementation.
        map.finish()?;

        // Append the sparse index after the original field_types map.
        writeln!(f)?;

        writeln!(f, "sparse_list: [")?;

        for (idx, sparse_idx) in self.sparse_list.iter().enumerate() {
            writeln!(f, "    [{}] {:?}", idx, sparse_idx)?;
        }

        write!(f, "]")
    }
}

impl From<&[(&str, FieldTypeV4)]> for FieldTypeHolderV4 {
    fn from(value: &[(&str, FieldTypeV4)]) -> Self {
        assert!(
            value.len() <= Self::MAX_FIELD_TYPE_IDX as usize,
            "The len of input must be <={} ",
            Self::MAX_FIELD_TYPE_IDX
        );

        let mut vec_value = value.to_vec();

        // Sorting based on Length and Size
        vec_value.sort_by(|a, b| {
            if a.0.len() == b.0.len() {
                return a.0.cmp(b.0);
            }
            a.0.len().cmp(&b.0.len())
        });

        let res = vec_value.iter().all(|d| d.0.len() <= Self::MAX_FIELD_LEN);

        assert!(res, "Length of the field need to be less then:{}", Self::MAX_FIELD_LEN);

        let res = vec_value.iter().map(|d| d.0.len()).sum::<usize>();

        assert!(
            res <= Self::MAX_FIELD_LEN,
            "Length of all the field combained must be less then:{}",
            Self::MAX_FIELD_LEN
        );

        {
            let res = vec_value.iter().all(|d| d.0.len() >= 2);
            assert!(res, "The keys len must be GTE to 2");
        }

        // Duplicate entries will break the flow
        for w in vec_value.windows(2) {
            assert_ne!(w[0].0, w[1].0, "duplicate field name: {}", w[0].0);
        }

        // The Vec Shoudnt contain `DynamicField` if so then it breaks the flow
        assert!(
            vec_value.iter().all(|(_, ft)| ft.into_inner() != FieldTypeV4::DYNAMIC_IDX),
            "DynamicField is reserved"
        );

        let mut leak_buff_vec = vec![];
        let mut ptr_lists = vec![];
        let mut field_types = vec![];
        vec_value.iter().for_each(|(name, ft)| {
            let start = leak_buff_vec.len() as u16;
            let length = name.len() as u16;
            // Push data into leak buffer
            leak_buff_vec.extend_from_slice(name.as_bytes());
            // pushing the pointers
            ptr_lists.push(StaticFieldPtrV4 { length, start_idx: start });
            field_types.push(*ft);
        });

        let sparse_list = {
            if let Some(first) = ptr_lists.first() {
                let mut list = vec![];

                let mut idx = 0u8;

                let mut prev_sparse_idx = list.push_mut(SparceIdxV2::default());
                prev_sparse_idx.set_base_idx(idx);
                prev_sparse_idx.set_u16_data(first.length);
                unsafe {
                    // Converting it to ascii lower-case
                    let char = vec_value[idx as usize].0.as_bytes()[0].to_ascii_lowercase();
                    prev_sparse_idx.calculate_set_mask(char, idx - prev_sparse_idx.base_idx());
                    assert_eq!(0, prev_sparse_idx.get_effective_idx(char))
                }

                let mut sparse_regisry_mask = u32::MAX;

                for ptr in ptr_lists[1..].iter() {
                    idx += 1;
                    if ptr.length != prev_sparse_idx.u16_data() {
                        let len = ptr.length;
                        // insert the data
                        prev_sparse_idx = list.push_mut(SparceIdxV2::default());
                        prev_sparse_idx.set_base_idx(idx);
                        prev_sparse_idx.set_u16_data(len);
                        // reset the sparse mask
                        sparse_regisry_mask = u32::MAX;
                    }
                    unsafe {
                        // Converting it to ascii lower-case
                        let char = vec_value[idx as usize].0.as_bytes()[0].to_ascii_lowercase();

                        assert!(
                            (97u8..=122).contains(&char),
                            "Starting letter of an word cant be non alphabatic"
                        );
                        // We are masking it down the line to u32 so we can hold 26 chars
                        let m = 1u32 << (char - 97);
                        if (m & sparse_regisry_mask) > 0 {
                            prev_sparse_idx
                                .calculate_set_mask(char, idx - prev_sparse_idx.base_idx());
                            let sparse = prev_sparse_idx.get_effective_idx(char);
                            assert!(idx >= sparse, "Idx:{idx},SParsed_val:{sparse}");
                            sparse_regisry_mask &= !m;
                        }
                    }
                }
                get_static_slice(&list)
            } else {
                [].as_slice()
            }
        };

        // Check weather the data in the vec are right
        {
            let res = vec_value.iter().enumerate().all(|(idx, (name,ft))| {
                let static_ptr = ptr_lists[idx];
                let cmp_name =
                    &leak_buff_vec[static_ptr.start_idx as usize..static_ptr.start_idx as usize+static_ptr.length as usize];
                let res = name.as_bytes() == cmp_name && field_types[idx] == *ft;
                // Original Key Composed Key
                assert!(res,"Assertion failed for O_Key:{},C_Key:{:?},OFT:{:?},CFT:{:?}\n FullHolding DataStore:\n\tOriginalVec:{:?}\n\tComposed_Names:{:?}\n\tFieldTypes:{:?}",name,str::from_utf8(cmp_name),ft,field_types[idx],vec_value,str::from_utf8(&leak_buff_vec),field_types);
                res
            });
            assert!(res,"Failed: Test while converting the data-points to ESV4,name and Datas did'nt align properly,{:?},{:?},{:?}",vec_value,str::from_utf8(&leak_buff_vec),field_types);
        }

        let field_type_2 = get_static_slice(&field_types);
        Self {
            field_types: field_type_2,
            leaked_buffer: get_static_slice(&leak_buff_vec),
            list: get_static_slice(&ptr_lists),
            sparse_list,
        }
    }
}

impl From<&[&str]> for FieldTypeHolderV4 {
    fn from(value: &[&str]) -> Self {
        assert!(
            value.len() <= Self::MAX_FIELD_TYPE_IDX as usize,
            "The len of input must be <={} ",
            Self::MAX_FIELD_TYPE_IDX
        );

        let mut vec_value = value.to_vec();

        // Sorting based on Length and Size
        vec_value.sort_by(|a, b| {
            if a.len() == b.len() {
                return a.cmp(b);
            }
            a.len().cmp(&b.len())
        });

        let res = vec_value.iter().all(|d| d.len() <= Self::MAX_FIELD_LEN);

        assert!(res, "Length of the field need to be less then:{}", Self::MAX_FIELD_LEN);

        let res = vec_value.iter().map(|d| d.len()).sum::<usize>();

        assert!(
            res <= Self::MAX_FIELD_LEN,
            "Length of all the field combained must be less then:{}",
            Self::MAX_FIELD_LEN
        );

        // Duplicate entries will break the flow
        for w in vec_value.windows(2) {
            assert_ne!(w[0], w[1], "duplicate field name: {}", w[0]);
        }

        // // The Vec Shoudnt contain `DynamicField` if so then it breaks the flow
        // assert!(
        //     vec_value.iter().all(|(_, ft)| ft.into_inner() != FieldTypeV4::DYNAMIC_IDX),
        //     "DynamicField is reserved"
        // );

        let mut leak_buff_vec = vec![];
        let mut ptr_lists = vec![];
        let mut field_types = vec![];
        vec_value.iter().enumerate().for_each(|(ft_idx, name)| {
            assert!(
                ft_idx <= (Self::MAX_FIELD_TYPE_IDX as usize),
                "Internal Static Field Decleration Error the count is Gt the MAX:{:?}",
                Self::MAX_FIELD_TYPE_IDX
            );
            let start = leak_buff_vec.len() as u16;
            let length = name.len() as u16;
            // Push data into leak buffer
            leak_buff_vec.extend_from_slice(name.as_bytes());
            // pushing the pointers
            ptr_lists.push(StaticFieldPtrV4 { length, start_idx: start });
            field_types.push(FieldTypeV4(ft_idx as u8));
        });

        let sparse_list = {
            if let Some(first) = ptr_lists.first() {
                let mut list = vec![];

                let mut idx = 0u8;

                let mut prev_sparse_idx = list.push_mut(SparceIdxV2::default());
                prev_sparse_idx.set_base_idx(idx);
                prev_sparse_idx.set_u16_data(first.length);
                unsafe {
                    // Converting it to ascii lower-case
                    let char = vec_value[idx as usize].as_bytes()[0].to_ascii_lowercase();
                    prev_sparse_idx.calculate_set_mask(char, idx - prev_sparse_idx.base_idx());
                    assert_eq!(0, prev_sparse_idx.get_effective_idx(char))
                }

                let mut sparse_regisry_mask = u32::MAX;

                for ptr in ptr_lists[1..].iter() {
                    idx += 1;
                    if ptr.length != prev_sparse_idx.u16_data() {
                        // insert the data
                        prev_sparse_idx = list.push_mut(SparceIdxV2::default());

                        prev_sparse_idx.set_base_idx(idx);
                        prev_sparse_idx.set_u16_data(ptr.length);

                        // reset the sparse mask
                        sparse_regisry_mask = u32::MAX;
                    }
                    unsafe {
                        // Converting it to ascii lower-case
                        let char = vec_value[idx as usize].as_bytes()[0].to_ascii_lowercase();

                        assert!(
                            (97u8..=122).contains(&char),
                            "Starting letter of an word cant be non alphabatic"
                        );
                        // We are masking it down the line to u32 so we can hold 26 chars
                        let m = 1u32 << (char - 97);
                        if (m & sparse_regisry_mask) > 0 {
                            prev_sparse_idx
                                .calculate_set_mask(char, idx - prev_sparse_idx.base_idx());
                            let sparse = prev_sparse_idx.get_effective_idx(char);
                            assert!(idx >= sparse, "Idx:{idx},SParsed_val:{sparse}");
                            sparse_regisry_mask &= !m;
                        }
                    }
                }
                get_static_slice(&list)
            } else {
                [].as_slice()
            }
        };

        // Check weather the data in the vec are right
        {
            let res = vec_value.iter().enumerate().all(|(idx, name)| {
                let static_ptr = ptr_lists[idx];
                let cmp_name =
                    &leak_buff_vec[static_ptr.start_idx as usize..static_ptr.start_idx as usize+static_ptr.length as usize];
                let res = name.as_bytes() == cmp_name && field_types[idx] == FieldTypeV4(idx as u8);
                // Original Key Composed Key
                assert!(res,"Assertion failed for O_Key:{},C_Key:{:?},CFT:{:?}\n FullHolding DataStore:\n\tOriginalVec:{:?}\n\tComposed_Names:{:?}\n\tFieldTypes:{:?}",name,str::from_utf8(cmp_name),field_types[idx],vec_value,str::from_utf8(&leak_buff_vec),field_types);
                res
            });
            assert!(res,"Failed: Test while converting the data-points to ESV4,name and Datas did'nt align properly,{:?},{:?},{:?}",vec_value,str::from_utf8(&leak_buff_vec),field_types);
        }

        let field_type_2 = get_static_slice(&field_types);

        Self {
            field_types: field_type_2,
            leaked_buffer: get_static_slice(&leak_buff_vec),
            list: get_static_slice(&ptr_lists),
            sparse_list,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct StaticFieldPtrV4 {
    start_idx: u16,
    length: u16,
}

/// Its an actual Type which holds the field-type
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq)]
pub struct FieldTypeV4(u8);

impl Serialize for FieldTypeV4 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let this = format!("Point{}", self.0);
        serializer.serialize_str(&this)
    }
}

impl Debug for FieldTypeV4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Point{}", self.0)
    }
}

impl FieldTypeV4 {
    pub const DYNAMIC_IDX: u8 = 0xff;
    pub const DYNAMIC_FIELD: Self = Self(Self::DYNAMIC_IDX);
    pub fn new(t: u8) -> Option<Self> {
        if t != Self::DYNAMIC_IDX {
            Some(Self(t))
        } else {
            None
        }
    }
    pub fn into_inner(self) -> u8 {
        self.0
    }
}

impl FieldTypeHolderV4 {
    ///  This indicates maximum number of FieldTypes which could be safely stored
    pub const MAX_FIELD_TYPE_IDX: u8 = i8::MAX as u8;
    pub const MAX_FIELD_LEN: usize = u16::MAX as usize;

    pub fn get_ft<'a>(&self, key: &'a str) -> (FieldTypeV4, &'a str) {
        //self.get_ft_static(key).unwrap_or((self.get_dynamic_val(), key))
        self.get_ft_static_by_smart_linear_search(key).unwrap_or((self.get_dynamic_val(), key))
    }

    #[inline]
    pub fn get_ft_static(&self, key: &str) -> Option<(FieldTypeV4, &'static str)> {
        // Linear search with early exit over sorted static fields.
        // Small fixed field count (<50) makes this cheaper than binary search.
        if !self.list.is_empty() {
            // Internally we call `get_ft_static_by_idx_hint`
            return self.get_ft_static_by_idx_hint(key, 0);
        }
        None
    }

    #[inline]
    pub fn get_ft_static_by_smart_linear_search(
        &self,
        key: &str,
    ) -> Option<(FieldTypeV4, &'static str)> {
        let key_len = key.len();

        if !self.sparse_list.is_empty() & (key_len >= 2) {
            for sparse_data in self.sparse_list {
                if (sparse_data.u16_data() as usize) == key_len {
                    let char = key.as_bytes()[0];
                    let effective_idx = unsafe { sparse_data.get_effective_idx(char) };
                    // Safe to just pass the len coz the Underlying fn will only pannic if the idx is > len
                    return self
                        .get_ft_static_by_idx_hint(key, effective_idx.min(self.list.len() as u8));
                }
                // Skip if the index is exeeded
                else if key_len < (sparse_data.u16_data() as usize) {
                    break;
                }
            }
        }
        None
    }

    #[inline(always)]
    pub fn get_dynamic_val(&self) -> FieldTypeV4 {
        FieldTypeV4(FieldTypeV4::DYNAMIC_IDX)
    }

    #[inline(always)]
    // Starts searching from the index which is passed as an input
    // Safety# The passed input must be valid index else the fn will pannic
    fn get_ft_static_by_idx_hint(&self, key: &str, idx: u8) -> Option<(FieldTypeV4, &'static str)> {
        // Linear search with early exit over sorted static fields.
        // Small fixed field count (<50) makes this cheaper than binary search.
        for idx in (idx as usize)..self.list.len() {
            match key.len().cmp(&(self.list[idx].length as usize)) {
                Equal => {
                    let key_ptr = self.list[idx];

                    let extracted_key = &self.leaked_buffer[(key_ptr.start_idx as usize)
                        ..(key_ptr.length + key_ptr.start_idx) as usize];

                    let cmp_result = key.as_bytes().cmp(extracted_key);

                    if cmp_result == Equal {
                        // Safety: Safe to extract str from utf8 unchecked untill we explicitely add some random shits into the leaked buffer
                        return Some((self.field_types[idx], unsafe {
                            str::from_utf8_unchecked(extracted_key)
                        }));
                    } else if cmp_result == Less {
                        // sorted: gone past it

                        return None;
                    }
                },
                Less => return None, // sorted: gone past it
                Greater => {},
            }
        }
        None
    }

    #[inline]
    pub fn get_static_str(&self, ft: FieldTypeV4) -> Option<&'static str> {
        for idx in 0..self.field_types.len() {
            if self.field_types[idx] == ft {
                let key_ptr = self.list[idx];

                let extracted_key = &self.leaked_buffer
                    [(key_ptr.start_idx as usize)..(key_ptr.length + key_ptr.start_idx) as usize];
                return Some(unsafe { str::from_utf8_unchecked(extracted_key) });
            }
        }
        None
    }
}

#[derive(Debug, PartialEq)]
pub enum EventStoreV4Err {
    StaticNamedOverflowOrInvalidIdx,
    DynIdxError(LinearMapError),
    LMV2SerError(LMV2SerError),
}

impl std::fmt::Display for EventStoreV4Err {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticNamedOverflowOrInvalidIdx => {
                write!(f, "static named overflow or invalid index")
            },
            Self::DynIdxError(err) => {
                write!(f, "dynamic index error: {:?}", err)
            },
            Self::LMV2SerError(err) => {
                write!(f, "LMV2 serialization error: {:?}", err)
            },
        }
    }
}

impl Error for EventStoreV4Err {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StaticNamedOverflowOrInvalidIdx => None,
            Self::DynIdxError(err) => Some(err),
            Self::LMV2SerError(err) => Some(err),
        }
    }
}

impl From<LinearMapError> for EventStoreV4Err {
    fn from(value: LinearMapError) -> Self {
        Self::DynIdxError(value)
    }
}

impl From<LMV2SerError> for EventStoreV4Err {
    fn from(value: LMV2SerError) -> Self {
        Self::LMV2SerError(value)
    }
}
impl From<ParseIntError> for EventStoreV4Err {
    fn from(value: ParseIntError) -> Self {
        Self::LMV2SerError(LMV2SerError::IntParseErr(value))
    }
}

impl From<ParseFloatError> for EventStoreV4Err {
    fn from(value: ParseFloatError) -> Self {
        Self::LMV2SerError(LMV2SerError::FloatParseErr(value))
    }
}

impl From<IpNetworkErr> for EventStoreV4Err {
    #[inline(always)]
    fn from(value: IpNetworkErr) -> Self {
        let err = match value {
            IpNetworkErr::IntParseError(e) => LMV2SerError::IntParseErr(e),

            IpNetworkErr::AddrParseError(e) => LMV2SerError::IpParseErr(e),

            IpNetworkErr::CidrInvalidToken => LMV2SerError::CidrInvalidToken,
        };
        Self::LMV2SerError(err)
    }
}

pub struct EventStoreV4 {
    dyn_fields: LinearMapV2,
    ft_holder: FieldTypeHolderV4,
    static_field_ptrs: &'static mut [StaticFieldPtrV4],
    static_field_data_arena: Vec<u8>,
}

impl EventStoreV4 {
    const DEFAULT_CONST_IDXED_BYTES_SIZE: u16 = 1024;
    const MAX_CONST_INDEXED_BYTES_SIZE: u16 = u16::MAX;

    pub fn new(ft: FieldTypeHolderV4) -> Self {
        Self::new_with(Self::DEFAULT_CONST_IDXED_BYTES_SIZE, ft)
    }

    pub fn new_with(arena_size: u16, ft: FieldTypeHolderV4) -> Self {
        assert!(
            arena_size <= Self::MAX_CONST_INDEXED_BYTES_SIZE,
            "Size Cant be Greater then or equal to `u16::MAX`"
        );
        let static_field_ptr_vec = (0..ft.field_types.len())
            .map(|_| StaticFieldPtrV4 { length: 0, start_idx: 0 })
            .collect::<Vec<_>>();
        // Safe to tranmute the immutable referance to the mutable referance as this &'static slice is been leaked in the MMAP reserved boundary.
        let static_field_ptrs = unsafe {
            #[allow(mutable_transmutes)]
            transmute(get_static_slice(&static_field_ptr_vec))
        };
        let static_field_data_arena = Vec::<u8>::with_capacity(1024);
        Self {
            dyn_fields: LinearMapV2::new(),
            ft_holder: ft,
            static_field_data_arena,
            static_field_ptrs,
        }
    }

    #[inline(always)]
    fn is_static_field(field_type: FieldTypeV4) -> bool {
        (field_type.0) <= FieldTypeHolderV4::MAX_FIELD_TYPE_IDX
    }

    #[inline(always)]
    fn is_static_overflow(&self, val: &[u8]) -> bool {
        (self.static_field_data_arena.len() + val.len())
            > (Self::MAX_CONST_INDEXED_BYTES_SIZE as usize)
    }

    #[inline]
    pub unsafe fn store_static_unchecked(&mut self, field_type: FieldTypeV4, val: &[u8]) {
        let mut_ref = unsafe { self.static_field_ptrs.get_unchecked_mut(field_type.0 as usize) };
        mut_ref.start_idx = self.static_field_data_arena.len() as u16;
        mut_ref.length = val.len() as u16;
        self.static_field_data_arena.extend_from_slice(val);
    }

    // if you are opting for const name resulation then pass and empty/invalid key as it will be ignored
    #[inline]
    pub fn insert(
        &mut self,
        field_type: FieldTypeV4,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), EventStoreV4Err> {
        if Self::is_static_field(field_type) & !self.is_static_overflow(val) {
            unsafe { self.store_static_unchecked(field_type, val) };
            return Ok(());
        }
        if field_type.0 == FieldTypeV4::DYNAMIC_IDX {
            return Ok(self.dyn_fields.append(key, val)?);
        }
        // let key = str::from_utf8(key);
        // let val = str::from_utf8(val);
        // let fth = format!("{:?}", self.ft_holder);
        Err(EventStoreV4Err::StaticNamedOverflowOrInvalidIdx)
    }

    #[inline]
    pub fn get_mut(&mut self, key: &[u8], field_type: FieldTypeV4) -> Option<&mut [u8]> {
        if Self::is_static_field(field_type) {
            let data = unsafe { self.get_const_mut_unchecked(field_type) };
            if data.is_empty() {
                return None;
            }
            return Some(data);
        }

        self.dyn_fields.get_mut(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_mut_unchecked(&mut self, field_type: FieldTypeV4) -> &mut [u8] {
        unsafe {
            let ptr = self.static_field_ptrs.get_unchecked(field_type.0 as usize);
            let data: *mut u8 =
                self.static_field_data_arena.as_mut_ptr().add(ptr.start_idx as usize);
            let len = ptr.length as usize;
            &mut *slice_from_raw_parts_mut(data, len)
        }
    }

    #[inline]
    pub fn get(&self, key: &[u8], field_type: FieldTypeV4) -> Option<&[u8]> {
        if Self::is_static_field(field_type) {
            let data = unsafe { self.get_const_unchecked(field_type) };
            if data.is_empty() {
                return None;
            }
            return Some(data);
        }
        self.dyn_fields.get(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_unchecked(&self, field_type: FieldTypeV4) -> &[u8] {
        unsafe {
            let ptr = self.static_field_ptrs.get_unchecked(field_type.0 as usize);
            let data = self.static_field_data_arena.as_ptr().add(ptr.start_idx as usize);
            let len = ptr.length as usize;
            &*slice_from_raw_parts(data, len)
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.static_field_data_arena.clear();
        self.dyn_fields.clear();
        self.static_field_ptrs.iter_mut().for_each(|d| *d = StaticFieldPtrV4::default());
    }

    #[inline(always)]
    pub fn ft_holder(&self) -> &FieldTypeHolderV4 {
        &self.ft_holder
    }

    #[inline(always)]
    pub fn lmv2(&self) -> &LinearMapV2 {
        &self.dyn_fields
    }
}

impl EventStoreV4 {
    #[inline]
    pub fn extend_from(
        &mut self,
        other: &Self,
        should_overwrite: bool,
    ) -> Result<(), EventStoreV4Err> {
        // Static fields
        for idx in 0..other.static_field_ptrs.len() {
            let ptr = other.static_field_ptrs[idx];

            if ptr.length == 0 {
                continue;
            }

            // FieldTypeV4 is repr(transparent) over u8 and all
            // indices in static_field_ptrs represent static fields.
            let field_type = unsafe { std::mem::transmute::<u8, FieldTypeV4>(idx as u8) };

            let val = unsafe { other.get_const_unchecked(field_type) };

            if should_overwrite {
                self.insert(field_type, b"", val)?;
            }
        }

        // Dynamic fields
        for (key, val) in other.dyn_fields.iter() {
            self.dyn_fields.append(key, val)?;
        }

        Ok(())
    }
}

impl EventStoreV4 {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.dyn_fields.capacity());
        self.write_json(&mut out);
        out
    }

    /// Appends a compact JSON object into `out` (clears it first), so the
    /// allocation can be reused across the ingest loop.
    pub fn write_json(&self, out: &mut String) {
        const IGNORE_VALUES: &[&[u8]] = &[b"group1", b"group2", b"group3", b"kv_data"];
        out.clear();
        out.push('{');
        let mut first = true;

        // --- static (priority) fields, in discriminant order ---
        for idx in 0..self.static_field_ptrs.len() {
            let ptr = self.static_field_ptrs[idx];
            if ptr.length == 0 {
                continue; // never-set OR set-to-empty — indistinguishable
            }
            let start = ptr.start_idx as usize;
            let val = &self.static_field_data_arena[start..start + ptr.length as usize];

            // idx ∈ 0..STATIC_FIELD_COUNT (== 0..=STATIC_FIELD_MAX_IDX); every
            // one of those is a valid non-Dynamic FieldTypeV3, so the transmute
            // is sound — same trick as `get_const_unchecked`.
            let field: FieldTypeV4 = unsafe { core::mem::transmute::<u8, FieldTypeV4>(idx as u8) };

            /// Canonical JSON key per static (priority) field.
            /// If `FieldTypeV3` already has an `as_str()`/`Display` (the inverse of
            /// `from_str`), delete this and call that instead.
            #[inline]
            fn ftv2_field_name(ft: FieldTypeV4, ft_holder: &FieldTypeHolderV4) -> &'static str {
                ft_holder
                    .get_static_str(ft)
                    .expect("Infalible Something Wrong in the execution. plz check the ESV3")
            }

            push_pair(out, &mut first, ftv2_field_name(field, &self.ft_holder).as_bytes(), val);
        }

        // --- dynamic fields, in insertion order ---
        for (key, val) in self.dyn_fields.iter() {
            // let (key, val) = unsafe { self.dyn_fields.get_by_entry(entry) };
            if IGNORE_VALUES.contains(&key) {
                continue;
            }
            push_pair(out, &mut first, key, val);
        }

        out.push('}');
    }
}

#[inline]
fn push_pair(out: &mut String, first: &mut bool, name: &[u8], val: &[u8]) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push('"');
    json_escape_into(name, out);
    out.push_str("\":\"");
    json_escape_into(val, out);
    out.push('"');
}

/// Append `bytes` as the *contents* of a JSON string (caller writes the quotes),
/// escaping per RFC 8259. `from_utf8_lossy` borrows when valid → no alloc on the
/// common path.
fn json_escape_into(bytes: &[u8], out: &mut String) {
    use core::fmt::Write;
    let s = str::from_utf8(bytes).expect("INFALIBLE");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            },
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(data: &[(&str, FieldTypeV4)]) -> FieldTypeHolderV4 {
        FieldTypeHolderV4::from(data)
    }

    fn ft(idx: u8) -> FieldTypeV4 {
        FieldTypeV4::new(idx).expect("test field type must not be dynamic")
    }

    #[test]
    fn should_find_existing_field() {
        let h = holder(&[("src", ft(0)), ("dst", ft(1))]);

        assert_eq!(h.get_ft("src"), (ft(0), "src"));
        assert_eq!(h.get_ft("dst"), (ft(1), "dst"));
    }

    #[test]
    fn should_return_dynamic_for_unknown_field() {
        let h = holder(&[("src", ft(0)), ("dst", ft(1))]);

        assert_eq!(
            h.get_ft("hello"),
            (
                FieldTypeV4::new(FieldTypeV4::DYNAMIC_IDX).unwrap_or_else(|| {
                    // DynamicField is intentionally not constructible through `new()`.
                    h.get_dynamic_val()
                }),
                "hello"
            )
        );
    }

    // Verifies sort + lookup still works.
    #[test]
    fn should_work_when_input_is_unsorted() {
        let h = holder(&[("zebra", ft(0)), ("alpha", ft(1)), ("middle", ft(2))]);

        assert_eq!(h.get_ft("alpha"), (ft(1), "alpha"));
        assert_eq!(h.get_ft("middle"), (ft(2), "middle"));
        assert_eq!(h.get_ft("zebra"), (ft(0), "zebra"));
    }

    #[test]
    fn should_stop_early_when_key_is_before_first() {
        let h = holder(&[("cat", ft(0)), ("dog", ft(1))]);

        assert_eq!(h.get_ft("apple"), (h.get_dynamic_val(), "apple"));
    }

    #[test]
    fn should_return_none_for_dynamic_field_reverse_lookup() {
        let h = holder(&[("src", ft(0))]);

        assert_eq!(h.get_static_str(h.get_dynamic_val()), None);
    }

    #[test]
    fn should_reverse_lookup_correctly_after_sorting() {
        let h = holder(&[("zzz", ft(0)), ("aaa", ft(1))]);

        // This previously broke in V3.
        assert_eq!(h.get_static_str(ft(0)), Some("zzz"));

        assert_eq!(h.get_static_str(ft(1)), Some("aaa"));
    }

    #[test]
    fn should_return_none_for_unconfigured_field() {
        let h = holder(&[("src", ft(0))]);

        assert_eq!(h.get_static_str(ft(20)), None);
    }

    #[test]
    fn should_handle_empty_holder() {
        let h = holder(&[]);

        assert_eq!(h.get_ft("abc"), (h.get_dynamic_val(), "abc"));

        assert_eq!(h.get_static_str(ft(0)), None);
    }

    #[test]
    #[should_panic(expected = "duplicate field name")]
    fn duplicate_names_should_be_detected() {
        holder(&[("src", ft(0)), ("src", ft(1))]);
    }

    #[test]
    fn every_registered_field_should_roundtrip() {
        let h = holder(&[("aa", ft(0)), ("bb", ft(1)), ("cc", ft(2))]);

        for field_type in [ft(0), ft(1), ft(2)] {
            let s = h.get_static_str(field_type).unwrap();

            let (returned_ft, _) = h.get_ft(s);

            assert_eq!(returned_ft, field_type);
        }
    }
}

#[cfg(test)]
mod v4_additional_tests {
    use super::*;

    fn ft(idx: u8) -> FieldTypeV4 {
        FieldTypeV4::new(idx).expect("test field type must be static")
    }

    fn holder(data: &[(&str, FieldTypeV4)]) -> FieldTypeHolderV4 {
        FieldTypeHolderV4::from(data)
    }

    fn store(data: &[(&str, FieldTypeV4)]) -> EventStoreV4 {
        EventStoreV4::new(holder(data))
    }

    // ============================================================
    // FieldTypeHolderV4 - constructor validation
    // ============================================================

    #[test]
    #[should_panic]
    fn should_reject_too_many_field_types() {
        let fields: Vec<(&str, FieldTypeV4)> = (0..=FieldTypeHolderV4::MAX_FIELD_TYPE_IDX)
            .map(|idx| {
                // The test only needs to exercise the count boundary.
                // Names are intentionally unique.
                let name = Box::leak(format!("field_{idx}").into_boxed_str());
                (name as &str, ft(idx))
            })
            .collect();

        holder(&fields);
    }

    #[test]
    #[should_panic]
    fn should_reject_field_name_longer_than_u16() {
        let name = "a".repeat((u16::MAX as usize) + 1);
        let name = Box::leak(name.into_boxed_str());

        holder(&[(name, ft(0))]);
    }

    #[test]
    #[should_panic]
    fn should_reject_combined_field_names_larger_than_u16() {
        let name1 = "a".repeat(40_000);
        let name2 = "b".repeat(30_000);

        let name1 = Box::leak(name1.into_boxed_str());
        let name2 = Box::leak(name2.into_boxed_str());

        holder(&[(name1, ft(0)), (name2, ft(1))]);
    }

    #[test]
    #[should_panic(expected = "DynamicField is reserved")]
    fn should_reject_dynamic_field_in_holder() {
        let dynamic = FieldTypeV4(FieldTypeV4::DYNAMIC_IDX);

        holder(&[("dynamic", dynamic)]);
    }

    // ============================================================
    // FieldTypeHolderV4 - lookup branches
    // ============================================================

    #[test]
    fn should_return_none_when_same_length_key_is_lexicographically_smaller() {
        let h = holder(&[("dog", ft(0))]);

        // Same length, but "cat" < "dog".
        assert_eq!(h.get_ft_static("cat"), None);
        assert_eq!(h.get_ft("cat"), (h.get_dynamic_val(), "cat"));
    }

    #[test]
    fn should_continue_when_same_length_key_is_lexicographically_greater() {
        let h = holder(&[("dog", ft(0)), ("zoo", ft(1))]);

        // "fox" > "dog", so lookup must continue.
        // It must not incorrectly return None immediately.
        assert_eq!(h.get_ft_static("fox"), None);

        // And "zoo" must still be found after traversing "dog".
        assert_eq!(h.get_ft("zoo"), (ft(1), "zoo"));
    }

    #[test]
    fn should_continue_when_key_is_longer_than_current_field() {
        let h = holder(&[("cat", ft(0)), ("elephant", ft(1))]);

        assert_eq!(h.get_ft("elephant"), (ft(1), "elephant"));
    }

    // ============================================================
    // FieldTypeHolderV4 - pointer layout
    // ============================================================

    #[test]
    fn should_preserve_field_names_with_different_offsets() {
        let h = holder(&[
            ("aa", ft(0)),
            ("long_field", ft(1)),
            ("xyz", ft(2)),
            ("another_field", ft(3)),
        ]);

        println!("Holder:{:?}", h);

        assert_eq!(h.get_static_str(ft(0)), Some("aa"));
        assert_eq!(h.get_static_str(ft(1)), Some("long_field"));
        assert_eq!(h.get_static_str(ft(2)), Some("xyz"));
        assert_eq!(h.get_static_str(ft(3)), Some("another_field"));

        assert_eq!(h.get_ft("aa"), (ft(0), "aa"));
        assert_eq!(h.get_ft("long_field"), (ft(1), "long_field"));
        assert_eq!(h.get_ft("xyz"), (ft(2), "xyz"));
        assert_eq!(h.get_ft("another_field"), (ft(3), "another_field"));
    }

    // ============================================================
    // EventStoreV4 - construction
    // ============================================================

    #[test]
    fn should_create_empty_store() {
        let store = store(&[]);

        assert!(store.lmv2().iter().next().is_none());
        assert_eq!(store.ft_holder().get_static_str(ft(0)), None);
    }

    // ============================================================
    // EventStoreV4 - static fields
    // ============================================================

    #[test]
    fn should_insert_and_get_static_field() {
        let mut store = store(&[("src", ft(0))]);

        store.insert(ft(0), b"", b"192.168.1.1").unwrap();

        assert_eq!(store.get(b"", ft(0)), Some(b"192.168.1.1".as_slice()));
    }

    #[test]
    fn should_store_multiple_static_fields_independently() {
        let mut store = store(&[("src", ft(0)), ("dst", ft(1)), ("protocol", ft(2))]);

        store.insert(ft(0), b"", b"source").unwrap();
        store.insert(ft(1), b"", b"destination").unwrap();
        store.insert(ft(2), b"", b"tcp").unwrap();

        assert_eq!(store.get(b"", ft(0)), Some(b"source".as_slice()));
        assert_eq!(store.get(b"", ft(1)), Some(b"destination".as_slice()));
        assert_eq!(store.get(b"", ft(2)), Some(b"tcp".as_slice()));
    }

    #[test]
    fn should_overwrite_static_field() {
        let mut store = store(&[("src", ft(0))]);

        store.insert(ft(0), b"", b"old").unwrap();
        store.insert(ft(0), b"", b"new-value").unwrap();

        assert_eq!(store.get(b"", ft(0)), Some(b"new-value".as_slice()));
    }

    #[test]
    fn should_modify_static_field_through_get_mut() {
        let mut store = store(&[("src", ft(0))]);

        store.insert(ft(0), b"", b"hello").unwrap();

        let value = store.get_mut(b"", ft(0)).unwrap();
        value.copy_from_slice(b"world");

        assert_eq!(store.get(b"", ft(0)), Some(b"world".as_slice()));
    }

    // ============================================================
    // EventStoreV4 - dynamic fields
    // ============================================================

    #[test]
    fn should_insert_and_get_dynamic_field() {
        let mut store = store(&[]);

        let dynamic = store.ft_holder().get_dynamic_val();

        store.insert(dynamic, b"custom_key", b"custom_value").unwrap();

        assert_eq!(store.get(b"custom_key", dynamic), Some(b"custom_value".as_slice()));
    }

    #[test]
    fn should_modify_dynamic_field_through_get_mut() {
        let mut store = store(&[]);

        let dynamic = store.ft_holder().get_dynamic_val();

        store.insert(dynamic, b"key", b"value").unwrap();

        let value = store.get_mut(b"key", dynamic).unwrap();

        value.copy_from_slice(b"VALUE");

        assert_eq!(store.get(b"key", dynamic), Some(b"VALUE".as_slice()));
    }

    // ============================================================
    // EventStoreV4 - clear
    // ============================================================

    #[test]
    fn should_clear_static_fields() {
        let mut store = store(&[("src", ft(0))]);

        store.insert(ft(0), b"", b"value").unwrap();

        assert_eq!(store.get(b"", ft(0)), Some(b"value".as_slice()));

        store.clear();

        assert_eq!(store.get(b"", ft(0)), None);
    }

    #[test]
    fn should_clear_dynamic_fields() {
        let mut store = store(&[]);

        let dynamic = store.ft_holder().get_dynamic_val();

        store.insert(dynamic, b"key", b"value").unwrap();

        assert_eq!(store.get(b"key", dynamic), Some(b"value".as_slice()));

        store.clear();

        assert_eq!(store.get(b"key", dynamic), None);
    }

    // ============================================================
    // EventStoreV4 - overflow
    // ============================================================

    #[test]
    fn should_allow_static_value_that_fits_exactly_in_arena() {
        let h = holder(&[("src", ft(0))]);

        let mut store = EventStoreV4::new_with(u16::MAX, h);

        let value = vec![b'x'; u16::MAX as usize];

        assert!(store.insert(ft(0), b"", &value).is_ok());

        assert_eq!(store.get(b"", ft(0)).unwrap().len(), u16::MAX as usize);
    }

    #[test]
    fn should_reject_static_value_that_overflows_arena() {
        let h = holder(&[("src", ft(0))]);

        let mut store = EventStoreV4::new_with(u16::MAX, h);

        let value = vec![b'x'; (u16::MAX as usize) + 1];

        assert!(matches!(
            store.insert(ft(0), b"", &value),
            Err(EventStoreV4Err::StaticNamedOverflowOrInvalidIdx)
        ));
    }

    // ============================================================
    // EventStoreV4 - accessors
    // ============================================================

    #[test]
    fn should_expose_field_type_holder() {
        let store = store(&[("src", ft(0))]);

        assert_eq!(store.ft_holder().get_static_str(ft(0)), Some("src"));
    }

    #[test]
    fn should_expose_dynamic_linear_map() {
        let mut store = store(&[]);

        let dynamic = store.ft_holder().get_dynamic_val();

        store.insert(dynamic, b"key", b"value").unwrap();

        assert!(store.lmv2().iter().next().is_some());
    }
}

#[cfg(test)]
mod v4_boundary_tests {
    use super::*;

    fn ft(idx: u8) -> FieldTypeV4 {
        FieldTypeV4::new(idx).expect("field type must not be dynamic")
    }

    fn make_fields(count: usize) -> Vec<(String, FieldTypeV4)> {
        (0..count).map(|idx| (format!("field_{idx:03}"), ft(idx as u8))).collect()
    }

    // ============================================================
    // FieldTypeV4 numeric boundaries
    // ============================================================

    #[test]
    fn field_type_zero_is_valid() {
        assert!(FieldTypeV4::new(0).is_some());
    }

    #[test]
    fn field_type_127_is_valid() {
        assert!(FieldTypeV4::new(127).is_some());
    }

    #[test]
    fn field_type_254_is_valid() {
        assert!(FieldTypeV4::new(254).is_some());
    }

    #[test]
    fn field_type_255_is_reserved_for_dynamic() {
        assert!(FieldTypeV4::new(FieldTypeV4::DYNAMIC_IDX).is_none());
    }

    // ============================================================
    // FieldTypeHolderV4 - field count boundaries
    // ============================================================

    #[test]
    fn should_accept_126_field_types() {
        let fields = make_fields(126);

        let fields_ref: Vec<(&str, FieldTypeV4)> =
            fields.iter().map(|(name, ft)| (name.as_str(), *ft)).collect();

        let holder = FieldTypeHolderV4::from(fields_ref.as_slice());

        assert_eq!(holder.field_types.len(), 126);
    }

    #[test]
    fn should_accept_exactly_127_field_types() {
        let fields = make_fields(127);

        let fields_ref: Vec<(&str, FieldTypeV4)> =
            fields.iter().map(|(name, ft)| (name.as_str(), *ft)).collect();

        let holder = FieldTypeHolderV4::from(fields_ref.as_slice());

        assert_eq!(holder.field_types.len(), 127);
    }

    #[test]
    #[should_panic]
    fn should_reject_128_field_types() {
        let fields = make_fields(128);

        let fields_ref: Vec<(&str, FieldTypeV4)> =
            fields.iter().map(|(name, ft)| (name.as_str(), *ft)).collect();

        _ = FieldTypeHolderV4::from(fields_ref.as_slice());
    }

    // ============================================================
    // FieldTypeHolderV4 - individual field-name length boundaries
    // ============================================================

    #[test]
    fn should_accept_field_name_of_65534_bytes() {
        let name = "a".repeat(u16::MAX as usize - 1);

        let holder = FieldTypeHolderV4::from([(name.as_str(), ft(0))].as_slice());

        assert_eq!(holder.get_static_str(ft(0)), Some(name.as_str()));
    }

    #[test]
    fn should_accept_field_name_of_exactly_65535_bytes() {
        let name = "a".repeat(u16::MAX as usize);

        let holder = FieldTypeHolderV4::from([(name.as_str(), ft(0))].as_slice());

        assert_eq!(holder.get_static_str(ft(0)), Some(name.as_str()));
    }

    #[test]
    #[should_panic]
    fn should_reject_field_name_of_65536_bytes() {
        let name = "a".repeat((u16::MAX as usize) + 1);

        _ = FieldTypeHolderV4::from([(name.as_str(), ft(0))].as_slice());
    }

    // ============================================================
    // FieldTypeHolderV4 - combined field-name buffer boundaries
    // ============================================================

    #[test]
    fn should_accept_combined_field_names_of_exactly_65535_bytes() {
        let name1 = "a".repeat(32_767);
        let name2 = "b".repeat(32_768);

        let holder =
            FieldTypeHolderV4::from([(name1.as_str(), ft(0)), (name2.as_str(), ft(1))].as_slice());

        assert_eq!(holder.get_static_str(ft(0)), Some(name1.as_str()));

        assert_eq!(holder.get_static_str(ft(1)), Some(name2.as_str()));
    }

    #[test]
    #[should_panic]
    fn should_reject_combined_field_names_of_65536_bytes() {
        let name1 = "a".repeat(32_768);
        let name2 = "b".repeat(32_768);

        _ = FieldTypeHolderV4::from([(name1.as_str(), ft(0)), (name2.as_str(), ft(1))].as_slice());
    }

    // ============================================================
    // EventStoreV4 - maximum configured field count
    // ============================================================

    #[test]
    fn event_store_should_support_127_static_fields() {
        let fields = make_fields(127);

        let fields_ref: Vec<(&str, FieldTypeV4)> =
            fields.iter().map(|(name, ft)| (name.as_str(), *ft)).collect();

        let holder = FieldTypeHolderV4::from(fields_ref.as_slice());
        let mut store = EventStoreV4::new(holder);

        store.insert(ft(126), b"", b"last-field").unwrap();

        assert_eq!(store.get(b"", ft(126)), Some(b"last-field".as_slice()));
    }

    // ============================================================
    // EventStoreV4 - static arena value boundaries
    // ============================================================

    #[test]
    fn should_accept_static_value_of_exactly_65535_bytes() {
        let holder = FieldTypeHolderV4::from([("src", ft(0))].as_slice());

        let mut store = EventStoreV4::new(holder);

        let value = vec![b'x'; u16::MAX as usize];

        assert!(store.insert(ft(0), b"", &value).is_ok());

        assert_eq!(store.get(b"", ft(0)).unwrap().len(), u16::MAX as usize);
    }

    #[test]
    fn should_reject_static_value_of_65536_bytes() {
        let holder = FieldTypeHolderV4::from([("src", ft(0))].as_slice());

        let mut store = EventStoreV4::new(holder);

        let value = vec![b'x'; (u16::MAX as usize) + 1];
        let res = store.insert(ft(0), b"", &value);
        println!("should_reject_static_value_of_65536_bytes res:{:?}", res);

        assert_eq!(res, Err(EventStoreV4Err::StaticNamedOverflowOrInvalidIdx));
    }

    // ============================================================
    // EventStoreV4 - cumulative arena boundaries
    // ============================================================

    #[test]
    fn should_allow_cumulative_static_values_up_to_65535_bytes() {
        let holder = FieldTypeHolderV4::from([("aa", ft(0)), ("bb", ft(1))].as_slice());

        let mut store = EventStoreV4::new(holder);

        let first = vec![b'a'; 32_767];
        let second = vec![b'b'; 32_768];

        assert!(store.insert(ft(0), b"", &first).is_ok());

        assert!(store.insert(ft(1), b"", &second).is_ok());

        assert_eq!(store.get(b"", ft(0)).unwrap().len(), 32_767);

        assert_eq!(store.get(b"", ft(1)).unwrap().len(), 32_768);
    }

    #[test]
    fn should_reject_cumulative_static_values_over_65535_bytes() {
        let holder = FieldTypeHolderV4::from([("aa", ft(0)), ("bb", ft(1))].as_slice());

        let mut store = EventStoreV4::new(holder);

        let first = vec![b'a'; 32_768];
        let second = vec![b'b'; 32_768];

        assert!(store.insert(ft(0), b"", &first).is_ok());

        assert!(matches!(
            store.insert(ft(1), b"", &second),
            Err(EventStoreV4Err::StaticNamedOverflowOrInvalidIdx)
        ));
    }
}

#[cfg(test)]
mod sparse_idx_tests {
    use super::*;

    /// Returns the naive first position at which a key beginning with
    /// `ch` can occur in sorted data.
    ///
    /// This intentionally does not use SparceIdx. It is the reference
    /// implementation used to validate the sparse index.
    fn naive_first_idx(data: &[&str], ch: u8) -> Option<u8> {
        let target = ch.to_ascii_lowercase();

        data.iter()
            .position(|key| {
                key.as_bytes()
                    .first()
                    .map(|first| first.to_ascii_lowercase() == target)
                    .unwrap_or(false)
            })
            .map(|idx| idx as u8)
    }

    /// Returns whether the key exists in the data using the same forward
    /// linear-search model expected by the sparse index.
    fn naive_contains(data: &[&str], key: &str, start: usize) -> bool {
        let target = key.as_bytes();

        for current in data.iter().skip(start) {
            match current.as_bytes().cmp(target) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Greater => return false,
                std::cmp::Ordering::Less => continue,
            }
        }

        false
    }

    // ---------------------------------------------------------------------
    // DEFAULT STATE
    // ---------------------------------------------------------------------

    #[test]
    fn default_all_mask_fields_are_11() {
        let sparse = SparceIdx::default();

        assert_eq!(sparse.length, 0);
        assert_eq!(sparse.base_idx, 0);
        assert_eq!(sparse.masks, [0xff; 7]);
    }

    #[test]
    fn default_effective_index_is_base_plus_three_for_every_letter() {
        let sparse = SparceIdx { length: 100, base_idx: 20, masks: [0xff; 7] };

        for ch in b'a'..=b'z' {
            let idx = unsafe { sparse.get_effective_idx(ch) };
            assert_eq!(idx, 23, "unexpected default effective index for {}", ch as char);
        }
    }

    #[test]
    fn uppercase_and_lowercase_use_same_mask_field() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10);

        assert_eq!(unsafe { sparse.get_effective_idx(b'A') }, 10);
    }

    // ---------------------------------------------------------------------
    // FORWARD / NAIVE DETECTION
    // ---------------------------------------------------------------------

    #[test]
    fn forward_naive_detection_matches_first_occurrence() {
        let data = [
            "apple",
            "apricot",
            "banana",
            "blueberry",
            "carrot",
            "cherry",
            "date",
            "grape",
            "kiwi",
            "orange",
            "pear",
        ];

        for ch in b'a'..=b'z' {
            let expected = naive_first_idx(&data, ch);

            // This test assumes the sparse index has been populated from
            // the known first occurrence.
            if let Some(expected_idx) = expected {
                let mut sparse = SparceIdx {
                    length: data.len() as u8,
                    base_idx: expected_idx,
                    masks: [0xff; 7],
                };

                // Store relative offset 0 for the first occurrence.
                unsafe {
                    sparse.calculate_set_mask(ch, 0);
                }

                let actual = unsafe { sparse.get_effective_idx(ch) };

                assert_eq!(
                    actual, expected_idx,
                    "naive first occurrence mismatch for '{}'",
                    ch as char
                );
            }
        }
    }

    #[test]
    fn forward_naive_lookup_finds_existing_keys() {
        let data = [
            "apple",
            "apricot",
            "banana",
            "blueberry",
            "carrot",
            "cherry",
            "date",
            "grape",
            "kiwi",
            "orange",
            "pear",
        ];

        let cases = [
            ("apple", b'a'),
            ("apricot", b'a'),
            ("banana", b'b'),
            ("blueberry", b'b'),
            ("cherry", b'c'),
            ("date", b'd'),
            ("grape", b'g'),
            ("kiwi", b'k'),
            ("orange", b'o'),
            ("pear", b'p'),
        ];

        for (key, ch) in cases {
            let naive_start = naive_first_idx(&data, ch).unwrap() as usize;

            assert!(naive_contains(&data, key, naive_start), "naive lookup failed for {key}");
        }
    }

    // ---------------------------------------------------------------------
    // NON-PRESENT CHARACTER
    // ---------------------------------------------------------------------

    #[test]
    fn non_present_character_keeps_default_offset() {
        let mut sparse = SparceIdx { length: 100, base_idx: 30, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'c', 1);
            sparse.calculate_set_mask(b'z', 2);
        }

        // 'b' was never populated, therefore it keeps its default 11 => 3.
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 33);

        // Likewise for other characters that were never explicitly set.
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 33);

        assert_eq!(unsafe { sparse.get_effective_idx(b'x') }, 33);
    }

    #[test]
    fn non_present_character_does_not_modify_neighboring_fields() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'c', 2);
        }

        // 'b' was never touched.
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 13);

        // Existing values remain intact.
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10);

        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 12);
    }

    // ---------------------------------------------------------------------
    // EVERY ALPHABET SLOT
    // ---------------------------------------------------------------------

    #[test]
    fn every_alphabet_character_has_independent_2bit_field() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        for ch in b'a'..=b'z' {
            unsafe {
                sparse.calculate_set_mask(ch, 0);
            }
        }

        for ch in b'a'..=b'z' {
            let idx = unsafe { sparse.get_effective_idx(ch) };

            assert_eq!(idx, 10, "incorrect value for '{}'", ch as char);
        }
    }

    #[test]
    fn all_four_fields_inside_each_byte_are_independent() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'b', 1);
            sparse.calculate_set_mask(b'c', 2);
            sparse.calculate_set_mask(b'd', 3);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10);
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 11);
        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 12);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 13);
    }

    // ---------------------------------------------------------------------
    // MULTIPLE IDX / REPLACEMENT
    // ---------------------------------------------------------------------

    #[test]
    fn multiple_idx_updates_replace_existing_value() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
        }
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10);

        unsafe {
            sparse.calculate_set_mask(b'a', 1);
        }
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 11);

        unsafe {
            sparse.calculate_set_mask(b'a', 2);
        }
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 12);

        unsafe {
            sparse.calculate_set_mask(b'a', 3);
        }
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 13);
    }

    #[test]
    fn replacement_does_not_destroy_other_fields_in_same_byte() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'b', 1);
            sparse.calculate_set_mask(b'c', 2);
            sparse.calculate_set_mask(b'd', 3);
        }

        // Now replace only `b`.
        unsafe {
            sparse.calculate_set_mask(b'b', 3);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10);
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 13);
        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 12);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 13);
    }

    #[test]
    fn replacement_in_each_mask_byte_preserves_other_bytes() {
        let mut sparse = SparceIdx { length: 100, base_idx: 50, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'e', 1);
            sparse.calculate_set_mask(b'i', 2);
            sparse.calculate_set_mask(b'm', 3);
            sparse.calculate_set_mask(b'q', 0);
            sparse.calculate_set_mask(b'u', 1);
            sparse.calculate_set_mask(b'y', 2);
        }

        unsafe {
            sparse.calculate_set_mask(b'i', 0);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 50);
        assert_eq!(unsafe { sparse.get_effective_idx(b'e') }, 51);
        assert_eq!(unsafe { sparse.get_effective_idx(b'i') }, 50);
        assert_eq!(unsafe { sparse.get_effective_idx(b'm') }, 53);
        assert_eq!(unsafe { sparse.get_effective_idx(b'q') }, 50);
        assert_eq!(unsafe { sparse.get_effective_idx(b'u') }, 51);
        assert_eq!(unsafe { sparse.get_effective_idx(b'y') }, 52);
    }

    // ---------------------------------------------------------------------
    // CLAMPING
    // ---------------------------------------------------------------------

    #[test]
    fn idx_values_above_three_are_clamped() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 4);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 13);

        unsafe {
            sparse.calculate_set_mask(b'b', 255);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 13);
    }

    #[test]
    fn zero_one_two_three_are_stored_exactly() {
        let mut sparse = SparceIdx { length: 100, base_idx: 20, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'b', 1);
            sparse.calculate_set_mask(b'c', 2);
            sparse.calculate_set_mask(b'd', 3);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 20);
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 21);
        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 22);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 23);
    }

    // ---------------------------------------------------------------------
    // BOUNDARY CHARACTERS
    // ---------------------------------------------------------------------

    #[test]
    fn alphabet_boundaries_map_to_correct_mask_bytes() {
        let mut sparse = SparceIdx { length: 100, base_idx: 0, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'd', 1);
            sparse.calculate_set_mask(b'e', 2);
            sparse.calculate_set_mask(b'h', 3);
            sparse.calculate_set_mask(b'i', 0);
            sparse.calculate_set_mask(b'l', 1);
            sparse.calculate_set_mask(b'm', 2);
            sparse.calculate_set_mask(b'p', 3);
            sparse.calculate_set_mask(b'q', 0);
            sparse.calculate_set_mask(b't', 1);
            sparse.calculate_set_mask(b'u', 2);
            sparse.calculate_set_mask(b'x', 3);
            sparse.calculate_set_mask(b'y', 0);
            sparse.calculate_set_mask(b'z', 1);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 0);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 1);

        assert_eq!(unsafe { sparse.get_effective_idx(b'e') }, 2);
        assert_eq!(unsafe { sparse.get_effective_idx(b'h') }, 3);

        assert_eq!(unsafe { sparse.get_effective_idx(b'i') }, 0);
        assert_eq!(unsafe { sparse.get_effective_idx(b'l') }, 1);

        assert_eq!(unsafe { sparse.get_effective_idx(b'm') }, 2);
        assert_eq!(unsafe { sparse.get_effective_idx(b'p') }, 3);

        assert_eq!(unsafe { sparse.get_effective_idx(b'q') }, 0);
        assert_eq!(unsafe { sparse.get_effective_idx(b't') }, 1);

        assert_eq!(unsafe { sparse.get_effective_idx(b'u') }, 2);
        assert_eq!(unsafe { sparse.get_effective_idx(b'x') }, 3);

        assert_eq!(unsafe { sparse.get_effective_idx(b'y') }, 0);
        assert_eq!(unsafe { sparse.get_effective_idx(b'z') }, 1);
    }

    // ---------------------------------------------------------------------
    // CASE NORMALIZATION
    // ---------------------------------------------------------------------

    #[test]
    fn every_uppercase_letter_maps_to_lowercase_field() {
        let mut sparse = SparceIdx { length: 100, base_idx: 30, masks: [0xff; 7] };

        for ch in b'a'..=b'z' {
            unsafe {
                sparse.calculate_set_mask(ch, 0);
            }
        }

        for ch in b'A'..=b'Z' {
            assert_eq!(
                unsafe { sparse.get_effective_idx(ch) },
                30,
                "uppercase '{}' did not map to lowercase field",
                ch as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // CROSS-BYTE ISOLATION
    // ---------------------------------------------------------------------

    #[test]
    fn updating_one_mask_byte_does_not_change_another() {
        let mut sparse = SparceIdx { length: 100, base_idx: 10, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'e', 1);
            sparse.calculate_set_mask(b'i', 2);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10);
        assert_eq!(unsafe { sparse.get_effective_idx(b'e') }, 11);
        assert_eq!(unsafe { sparse.get_effective_idx(b'i') }, 12);
    }

    // ---------------------------------------------------------------------
    // OVERWRITE / DEFAULT 11 TRANSITION
    // ---------------------------------------------------------------------

    #[test]
    fn calculated_value_can_replace_default_11() {
        let mut sparse = SparceIdx { length: 100, base_idx: 40, masks: [0xff; 7] };

        // Default field is 11 -> relative offset 3.
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 43);

        // Replace default 11 with 00.
        unsafe {
            sparse.calculate_set_mask(b'a', 0);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 40);
    }

    #[test]
    fn calculated_value_can_replace_default_without_affecting_neighbors() {
        let mut sparse = SparceIdx { length: 100, base_idx: 40, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'b', 1);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 43);
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 41);
        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 43);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 43);
    }

    // ---------------------------------------------------------------------
    // EXACT MASK CONTENT TESTS
    // ---------------------------------------------------------------------

    #[test]
    fn packed_bits_for_a_b_c_d_are_correct() {
        let mut sparse = SparceIdx { length: 100, base_idx: 0, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'b', 1);
            sparse.calculate_set_mask(b'c', 2);
            sparse.calculate_set_mask(b'd', 3);
        }

        // d=11, c=10, b=01, a=00
        //
        // 11 10 01 00
        // = 0b1110_0100
        assert_eq!(sparse.masks[0], 0b1110_0100);
    }

    #[test]
    fn packed_bits_for_e_f_g_h_are_correct() {
        let mut sparse = SparceIdx { length: 100, base_idx: 0, masks: [0xff; 7] };

        unsafe {
            sparse.calculate_set_mask(b'e', 0);
            sparse.calculate_set_mask(b'f', 1);
            sparse.calculate_set_mask(b'g', 2);
            sparse.calculate_set_mask(b'h', 3);
        }

        assert_eq!(sparse.masks[1], 0b1110_0100);
    }

    // ---------------------------------------------------------------------
    // SEARCH BEHAVIOR
    // ---------------------------------------------------------------------

    #[test]
    fn sparse_start_never_loses_key_when_using_valid_forward_boundary() {
        let data = [
            "apple",
            "apricot",
            "banana",
            "blueberry",
            "carrot",
            "cherry",
            "date",
            "grape",
            "kiwi",
            "orange",
            "pear",
        ];

        let mut sparse = SparceIdx { length: data.len() as u8, base_idx: 0, masks: [0xff; 7] };

        // Use exact naive first positions as the tightest possible
        // reference offsets for this test.
        for ch in b'a'..=b'z' {
            if let Some(idx) = naive_first_idx(&data, ch) {
                // Relative offset is limited to two bits.
                // This test only uses offsets representable by the sparse index.
                let relative = idx.saturating_sub(sparse.base_idx).min(3);

                unsafe {
                    sparse.calculate_set_mask(ch, relative);
                }
            }
        }

        for ch in b'a'..=b'z' {
            let Some(expected) = naive_first_idx(&data, ch) else {
                continue;
            };

            let start = unsafe { sparse.get_effective_idx(ch) } as usize;

            assert!(
                start <= expected as usize,
                "sparse start {} skipped first '{}' entry at {}",
                start,
                ch as char,
                expected
            );
        }
    }

    // ---------------------------------------------------------------------
    // EDGE / BASE INDEX
    // ---------------------------------------------------------------------

    #[test]
    fn base_idx_zero_is_handled_correctly() {
        let mut sparse = SparceIdx::default();

        sparse.base_idx = 0;

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'b', 1);
            sparse.calculate_set_mask(b'c', 2);
            sparse.calculate_set_mask(b'd', 3);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 0);
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 1);
        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 2);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 3);
    }

    #[test]
    fn base_idx_near_u8_max_saturates() {
        let sparse = SparceIdx { length: 255, base_idx: u8::MAX, masks: [0xff; 7] };

        // relative_idx = 3 by default.
        //
        // 255 + 3 saturates at 255.
        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, u8::MAX);
    }
}

#[cfg(test)]
mod sparse_idx_v2_tests {
    use super::*;

    // ---------------------------------------------------------------------
    // HELPERS
    // ---------------------------------------------------------------------

    /// Returns the absolute bit position of the four-bit field belonging to
    /// an ASCII alphabetic character.
    ///
    /// The implementation under test uses the same mapping:
    ///
    ///     a -> bits 24..27
    ///     b -> bits 28..31
    ///     ...
    ///     z -> bits 124..127
    ///
    /// This helper intentionally performs the calculation independently so
    /// the tests do not merely duplicate the implementation expression.
    fn expected_mask_shift(ch: u8) -> u32 {
        let normalized = ch.to_ascii_lowercase();
        let alphabet_offset = normalized - b'a';
        24 + (alphabet_offset as u32 * 4)
    }

    /// Returns the four-bit value stored for `ch` in a packed `u128`.
    fn expected_mask_bits(value: u128, ch: u8) -> u8 {
        let shift = expected_mask_shift(ch);
        ((value >> shift) & 0xf) as u8
    }

    /// Creates a sparse index with explicit base and extra data.
    ///
    /// The masks start with the default `0b1111` state.
    fn sparse(base_idx: u8, extra_data: u16) -> SparceIdxV2 {
        let mut sparse = SparceIdxV2::default();
        sparse.set_base_idx(base_idx);
        sparse.set_u16_data(extra_data);
        sparse
    }

    // ---------------------------------------------------------------------
    // DEFAULT STATE
    // ---------------------------------------------------------------------

    #[test]
    fn default_has_zero_extra_data_and_base_idx() {
        let sparse = SparceIdxV2::default();

        assert_eq!(sparse.u16_data(), 0);
        assert_eq!(sparse.base_idx(), 0);
    }

    #[test]
    fn default_has_all_26_character_masks_set_to_four_bit_maximum() {
        let sparse = SparceIdxV2::default();

        for ch in b'a'..=b'z' {
            assert_eq!(
                unsafe { sparse.get_effective_idx(ch) },
                15,
                "unexpected default value for '{}'",
                ch as char
            );
        }
    }

    #[test]
    fn default_packed_value_has_only_mask_region_set() {
        let sparse = SparceIdxV2::default();

        let expected = u128::MAX << SparceIdxV2::MASK_SHIFT;

        assert_eq!(sparse.0, expected);
    }

    // ---------------------------------------------------------------------
    // EXTRA DATA
    // ---------------------------------------------------------------------

    #[test]
    fn extra_data_round_trip() {
        let values = [0u16, 1, 2, 255, 256, 1024, u16::MAX];

        for value in values {
            let mut sparse = SparceIdxV2::default();

            sparse.set_u16_data(value);

            assert_eq!(sparse.u16_data(), value, "extra-data round trip failed for {value}");
        }
    }

    #[test]
    fn changing_extra_data_does_not_modify_base_idx() {
        let mut sparse = sparse(73, 0);

        sparse.set_u16_data(u16::MAX);

        assert_eq!(sparse.base_idx(), 73);
        assert_eq!(sparse.u16_data(), u16::MAX);
    }

    #[test]
    fn changing_extra_data_does_not_modify_character_masks() {
        let mut sparse = sparse(20, 123);

        unsafe {
            sparse.calculate_set_mask(b'a', 2);
            sparse.calculate_set_mask(b'z', 14);
        }

        let before_a = unsafe { sparse.get_effective_idx(b'a') };
        let before_z = unsafe { sparse.get_effective_idx(b'z') };

        sparse.set_u16_data(u16::MAX);

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, before_a);
        assert_eq!(unsafe { sparse.get_effective_idx(b'z') }, before_z);
    }

    // ---------------------------------------------------------------------
    // BASE INDEX
    // ---------------------------------------------------------------------

    #[test]
    fn base_idx_round_trip() {
        let values = [0u8, 1, 2, 10, 63, 100, 127, 200, 254, u8::MAX];

        for value in values {
            let mut sparse = SparceIdxV2::default();

            sparse.set_base_idx(value);

            assert_eq!(sparse.base_idx(), value, "base_idx round trip failed for {value}");
        }
    }

    #[test]
    fn changing_base_idx_does_not_modify_extra_data() {
        let mut sparse = sparse(10, 0xBEEF);

        sparse.set_base_idx(200);

        assert_eq!(sparse.base_idx(), 200);
        assert_eq!(sparse.u16_data(), 0xBEEF);
    }

    #[test]
    fn changing_base_idx_does_not_modify_character_masks() {
        let mut sparse = sparse(10, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 2);
            sparse.calculate_set_mask(b'm', 7);
            sparse.calculate_set_mask(b'z', 15);
        }

        sparse.set_base_idx(100);

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 102);
        assert_eq!(unsafe { sparse.get_effective_idx(b'm') }, 107);
        assert_eq!(unsafe { sparse.get_effective_idx(b'z') }, 115);
    }

    // ---------------------------------------------------------------------
    // FOUR-BIT RESOLUTION
    // ---------------------------------------------------------------------

    #[test]
    fn values_zero_through_fifteen_are_stored_exactly() {
        for relative_idx in 0..=15 {
            let mut sparse = sparse(20, 0);

            unsafe {
                sparse.calculate_set_mask(b'a', relative_idx);
            }

            assert_eq!(
                unsafe { sparse.get_effective_idx(b'a') },
                20 + relative_idx,
                "incorrect four-bit value for relative_idx={relative_idx}"
            );
        }
    }

    #[test]
    fn values_above_fifteen_are_clamped_to_fifteen() {
        let values = [16u8, 17, 31, 63, 127, 200, u8::MAX];

        for value in values {
            let mut sparse = sparse(20, 0);

            unsafe {
                sparse.calculate_set_mask(b'a', value);
            }

            assert_eq!(
                unsafe { sparse.get_effective_idx(b'a') },
                35,
                "value {value} was not clamped to 15"
            );
        }
    }

    #[test]
    fn four_bit_mask_can_represent_all_values_independently() {
        let mut sparse = sparse(0, 0);

        for (offset, ch) in (b'a'..=b'z').enumerate() {
            let relative_idx = (offset % 16) as u8;

            unsafe {
                sparse.calculate_set_mask(ch, relative_idx);
            }
        }

        for (offset, ch) in (b'a'..=b'z').enumerate() {
            let expected = (offset % 16) as u8;

            assert_eq!(
                unsafe { sparse.get_effective_idx(ch) },
                expected,
                "incorrect value for '{}'",
                ch as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // COMPLETE a-z CHARACTER COVERAGE
    // ---------------------------------------------------------------------

    #[test]
    fn every_lowercase_letter_has_an_independent_four_bit_field() {
        let mut sparse = sparse(100, 0);

        for (offset, ch) in (b'a'..=b'z').enumerate() {
            unsafe {
                sparse.calculate_set_mask(ch, offset as u8 % 16);
            }
        }

        for (offset, ch) in (b'a'..=b'z').enumerate() {
            let expected = 100 + (offset as u8 % 16);

            assert_eq!(
                unsafe { sparse.get_effective_idx(ch) },
                expected,
                "lowercase '{}' mapped to the wrong field",
                ch as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // COMPLETE A-Z CHARACTER COVERAGE
    // ---------------------------------------------------------------------

    #[test]
    fn every_uppercase_letter_maps_to_its_lowercase_four_bit_field() {
        let mut sparse = sparse(100, 0);

        for (offset, ch) in (b'a'..=b'z').enumerate() {
            unsafe {
                sparse.calculate_set_mask(ch, offset as u8 % 16);
            }
        }

        for (offset, ch) in (b'A'..=b'Z').enumerate() {
            let expected = 100 + (offset as u8 % 16);

            assert_eq!(
                unsafe { sparse.get_effective_idx(ch) },
                expected,
                "uppercase '{}' did not map to lowercase '{}'",
                ch as char,
                (ch + (b'a' - b'A')) as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // PAIRWISE a/A ... z/Z COVERAGE
    // ---------------------------------------------------------------------

    #[test]
    fn every_lowercase_uppercase_pair_maps_to_the_same_field() {
        let mut sparse = sparse(50, 0);

        for offset in 0..26u8 {
            let lowercase = b'a' + offset;
            let uppercase = b'A' + offset;
            let relative_idx = offset % 16;

            unsafe {
                sparse.calculate_set_mask(lowercase, relative_idx);
            }

            assert_eq!(
                unsafe { sparse.get_effective_idx(lowercase) },
                50 + relative_idx,
                "lowercase '{}' mapped incorrectly",
                lowercase as char
            );

            assert_eq!(
                unsafe { sparse.get_effective_idx(uppercase) },
                50 + relative_idx,
                "uppercase '{}' did not map to the same field as '{}'",
                uppercase as char,
                lowercase as char
            );
        }
    }

    #[test]
    fn uppercase_write_is_visible_through_lowercase_read_and_vice_versa() {
        for offset in 0..26u8 {
            let lowercase = b'a' + offset;
            let uppercase = b'A' + offset;

            let mut sparse_h = sparse(30, 0);

            unsafe {
                sparse_h.calculate_set_mask(uppercase, 7);
            }

            assert_eq!(
                unsafe { sparse_h.get_effective_idx(lowercase) },
                37,
                "lowercase read failed after uppercase write for '{}'",
                uppercase as char
            );

            let mut sparse_h = sparse(30, 0);

            unsafe {
                sparse_h.calculate_set_mask(lowercase, 11);
            }

            assert_eq!(
                unsafe { sparse_h.get_effective_idx(uppercase) },
                41,
                "uppercase read failed after lowercase write for '{}'",
                lowercase as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // MASK POSITION / ALPHABET BOUNDARIES
    // ---------------------------------------------------------------------

    #[test]
    fn first_letter_starts_at_bit_24() {
        let mut sparse = sparse(0, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 0b1010);
        }

        assert_eq!(expected_mask_bits(sparse.0, b'a'), 0b1010);

        // Bits below the mask region must remain unchanged.
        assert_eq!(sparse.0 & ((1u128 << 24) - 1), 0);
    }

    #[test]
    fn last_letter_occupies_bits_124_through_127() {
        let mut sparse = sparse(0, 0);

        unsafe {
            sparse.calculate_set_mask(b'z', 0b1010);
        }

        assert_eq!(expected_mask_bits(sparse.0, b'z'), 0b1010);

        let expected = (0b1010u128) << 124;
        assert_eq!(sparse.0 & (0xfu128 << 124), expected);
    }

    #[test]
    fn every_letter_uses_the_expected_bit_position() {
        let mut sparse = sparse(0, 0);

        for ch in b'a'..=b'z' {
            unsafe {
                sparse.calculate_set_mask(ch, 0b1010);
            }

            let shift = expected_mask_shift(ch);
            let stored = (sparse.0 >> shift) & 0xf;

            assert_eq!(stored, 0b1010, "incorrect packed position for '{}'", ch as char);
        }
    }

    // ---------------------------------------------------------------------
    // EXACT FOUR-BIT PACKING
    // ---------------------------------------------------------------------

    #[test]
    fn packed_bits_for_a_b_c_d_are_exactly_correct() {
        let mut sparse = sparse(0, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
            sparse.calculate_set_mask(b'b', 1);
            sparse.calculate_set_mask(b'c', 2);
            sparse.calculate_set_mask(b'd', 3);
        }

        // Each character occupies four bits:
        //
        // a = 0000 -> bits 24..27
        // b = 0001 -> bits 28..31
        // c = 0010 -> bits 32..35
        // d = 0011 -> bits 36..39
        //
        // Therefore bits 24..39 are:
        //
        //     0011 0010 0001 0000
        //       d    c    b    a
        //
        // = 0x3210
        //
        // Since the mask region starts at bit 24:
        //
        //     expected = 0x3210 << 24
        let expected = 0x3210u128 << 24;

        assert_eq!(sparse.0 & (0xffffu128 << 24), expected);
    }

    #[test]
    fn packed_bits_for_last_four_letters_are_exactly_correct() {
        let mut sparse = sparse(0, 0);

        unsafe {
            sparse.calculate_set_mask(b'w', 0);
            sparse.calculate_set_mask(b'x', 1);
            sparse.calculate_set_mask(b'y', 2);
            sparse.calculate_set_mask(b'z', 3);
        }

        let expected = 0b0011_0010_0001_0000u128 << 112;

        assert_eq!(sparse.0 & (u128::MAX << 112), expected);
    }

    // ---------------------------------------------------------------------
    // FIELD ISOLATION
    // ---------------------------------------------------------------------

    #[test]
    fn updating_one_four_bit_field_does_not_modify_neighbors() {
        let mut sparse = sparse(10, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 1);
            sparse.calculate_set_mask(b'b', 2);
            sparse.calculate_set_mask(b'c', 3);
            sparse.calculate_set_mask(b'd', 4);
        }

        unsafe {
            sparse.calculate_set_mask(b'b', 15);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 11);
        assert_eq!(unsafe { sparse.get_effective_idx(b'b') }, 25);
        assert_eq!(unsafe { sparse.get_effective_idx(b'c') }, 13);
        assert_eq!(unsafe { sparse.get_effective_idx(b'd') }, 14);
    }

    #[test]
    fn updating_one_character_does_not_modify_another_mask_region() {
        let mut sparse = sparse(20, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 1);
            sparse.calculate_set_mask(b'e', 2);
            sparse.calculate_set_mask(b'i', 3);
            sparse.calculate_set_mask(b'm', 4);
            sparse.calculate_set_mask(b'q', 5);
            sparse.calculate_set_mask(b'u', 6);
            sparse.calculate_set_mask(b'y', 7);
        }

        unsafe {
            sparse.calculate_set_mask(b'i', 15);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 21);
        assert_eq!(unsafe { sparse.get_effective_idx(b'e') }, 22);
        assert_eq!(unsafe { sparse.get_effective_idx(b'i') }, 35);
        assert_eq!(unsafe { sparse.get_effective_idx(b'm') }, 24);
        assert_eq!(unsafe { sparse.get_effective_idx(b'q') }, 25);
        assert_eq!(unsafe { sparse.get_effective_idx(b'u') }, 26);
        assert_eq!(unsafe { sparse.get_effective_idx(b'y') }, 27);
    }

    // ---------------------------------------------------------------------
    // DEFAULT MASK REPLACEMENT
    // ---------------------------------------------------------------------

    #[test]
    fn writing_zero_replaces_default_four_bit_1111() {
        let mut sparse = sparse(40, 0);

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 55);

        unsafe {
            sparse.calculate_set_mask(b'a', 0);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 40);
    }

    #[test]
    fn replacing_default_value_does_not_change_other_default_fields() {
        let mut sparse = sparse(40, 0);

        unsafe {
            sparse.calculate_set_mask(b'm', 0);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'm') }, 40);

        for ch in b'a'..=b'z' {
            if ch != b'm' {
                assert_eq!(
                    unsafe { sparse.get_effective_idx(ch) },
                    55,
                    "default value for '{}' was modified",
                    ch as char
                );
            }
        }
    }

    // ---------------------------------------------------------------------
    // MULTIPLE WRITES / REPLACEMENT
    // ---------------------------------------------------------------------

    #[test]
    fn repeated_updates_replace_the_existing_value() {
        let mut sparse = sparse(10, 0);

        for relative_idx in 0..=15 {
            unsafe {
                sparse.calculate_set_mask(b'a', relative_idx);
            }

            assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 10 + relative_idx);
        }
    }

    #[test]
    fn repeated_updates_to_uppercase_replace_same_underlying_field() {
        let mut sparse = sparse(10, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 1);
            sparse.calculate_set_mask(b'A', 2);
            sparse.calculate_set_mask(b'a', 3);
            sparse.calculate_set_mask(b'A', 4);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, 14);
        assert_eq!(unsafe { sparse.get_effective_idx(b'A') }, 14);
    }

    // ---------------------------------------------------------------------
    // BASE + RELATIVE INDEX
    // ---------------------------------------------------------------------

    #[test]
    fn effective_index_is_base_plus_stored_relative_offset() {
        let mut sparse = sparse(73, 0);

        for relative_idx in 0..=15 {
            unsafe {
                sparse.calculate_set_mask(b'k', relative_idx);
            }

            assert_eq!(unsafe { sparse.get_effective_idx(b'k') }, 73 + relative_idx);
        }
    }

    #[test]
    fn changing_base_idx_changes_effective_index_without_changing_mask() {
        let mut sparse = sparse(10, 0);

        unsafe {
            sparse.calculate_set_mask(b'r', 7);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'r') }, 17);

        sparse.set_base_idx(100);

        assert_eq!(unsafe { sparse.get_effective_idx(b'r') }, 107);
    }

    // ---------------------------------------------------------------------
    // BASE INDEX NEAR u8 LIMIT
    // ---------------------------------------------------------------------

    #[test]
    fn effective_index_saturates_at_u8_max() {
        let mut sparse = sparse(u8::MAX, 0);

        unsafe {
            sparse.calculate_set_mask(b'a', 15);
        }

        assert_eq!(unsafe { sparse.get_effective_idx(b'a') }, u8::MAX);
    }

    #[test]
    fn base_index_max_with_default_mask_saturates_at_u8_max() {
        let sparse = sparse(u8::MAX, 0);

        assert_eq!(unsafe { sparse.get_effective_idx(b'z') }, u8::MAX);
    }

    // ---------------------------------------------------------------------
    // u16 / BASE / MASK FIELD ISOLATION
    // ---------------------------------------------------------------------

    #[test]
    fn all_three_packed_regions_can_be_modified_independently() {
        let mut sparse = SparceIdxV2::default();

        sparse.set_u16_data(0x1234);
        sparse.set_base_idx(0x56);

        unsafe {
            sparse.calculate_set_mask(b'z', 0xA);
        }

        assert_eq!(sparse.u16_data(), 0x1234);
        assert_eq!(sparse.base_idx(), 0x56);
        assert_eq!(unsafe { sparse.get_effective_idx(b'z') }, 0x56 + 0xA);
    }

    #[test]
    fn packed_regions_do_not_overlap() {
        let mut sparse = SparceIdxV2::default();

        sparse.set_u16_data(0xABCD);
        sparse.set_base_idx(0xEF);

        unsafe {
            sparse.calculate_set_mask(b'a', 1);
            sparse.calculate_set_mask(b'z', 15);
        }

        assert_eq!(sparse.u16_data(), 0xABCD);
        assert_eq!(sparse.base_idx(), 0xEF);

        assert_eq!(expected_mask_bits(sparse.0, b'a'), 1);

        assert_eq!(expected_mask_bits(sparse.0, b'z'), 15);
    }

    // ---------------------------------------------------------------------
    // COMPLETE ALPHABET ROUND TRIP WITH DISTINCT VALUES
    // ---------------------------------------------------------------------

    #[test]
    fn every_letter_round_trips_with_a_distinct_representable_value() {
        let mut sparse = sparse(0, 0);

        for offset in 0..26u8 {
            let ch = b'a' + offset;

            // Only 16 distinct values are representable. Wrap deliberately
            // after 15 while still ensuring neighboring fields are distinct
            // where possible.
            let relative_idx = offset % 16;

            unsafe {
                sparse.calculate_set_mask(ch, relative_idx);
            }
        }

        for offset in 0..26u8 {
            let ch = b'a' + offset;
            let expected = offset % 16;

            assert_eq!(
                unsafe { sparse.get_effective_idx(ch) },
                expected,
                "round-trip failed for '{}'",
                ch as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // EXACT MASK CONTENT FOR ALL 26 CHARACTERS
    // ---------------------------------------------------------------------

    #[test]
    fn every_character_has_the_expected_packed_nibble() {
        let mut sparse = sparse(0, 0);

        for offset in 0..26u8 {
            let ch = b'a' + offset;
            let value = offset % 16;

            unsafe {
                sparse.calculate_set_mask(ch, value);
            }
        }

        for offset in 0..26u8 {
            let ch = b'a' + offset;
            let expected = offset % 16;

            assert_eq!(
                expected_mask_bits(sparse.0, ch),
                expected,
                "incorrect packed nibble for '{}'",
                ch as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // UPPERCASE PACKING
    // ---------------------------------------------------------------------

    #[test]
    fn uppercase_writes_land_in_exact_same_packed_nibble() {
        let mut sparse = sparse(0, 0);

        for offset in 0..26u8 {
            let uppercase = b'A' + offset;
            let lowercase = b'a' + offset;
            let value = offset % 16;

            unsafe {
                sparse.calculate_set_mask(uppercase, value);
            }

            assert_eq!(
                expected_mask_bits(sparse.0, lowercase),
                value,
                "uppercase '{}' was packed into the wrong nibble",
                uppercase as char
            );

            assert_eq!(
                expected_mask_bits(sparse.0, uppercase),
                value,
                "uppercase '{}' could not be read back from its own nibble",
                uppercase as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // CHARACTER BOUNDARIES
    // ---------------------------------------------------------------------

    #[test]
    fn alphabet_group_boundaries_are_correct() {
        let boundary_chars = [
            (b'a', 0u32),
            (b'd', 12),
            (b'e', 16),
            (b'h', 28),
            (b'i', 32),
            (b'l', 44),
            (b'm', 48),
            (b'p', 60),
            (b'q', 64),
            (b't', 76),
            (b'u', 80),
            (b'x', 92),
            (b'y', 96),
            (b'z', 100),
        ];

        for (ch, expected_relative_shift) in boundary_chars {
            assert_eq!(
                expected_mask_shift(ch) - SparceIdxV2::MASK_SHIFT,
                expected_relative_shift,
                "incorrect boundary shift for '{}'",
                ch as char
            );
        }
    }

    // ---------------------------------------------------------------------
    // INVALID INPUT DOCUMENTATION CONTRACT
    // ---------------------------------------------------------------------

    #[test]
    fn ascii_alphabet_range_is_exactly_a_to_z_and_a_to_z() {
        assert_eq!(b'z' - b'a', 25);
        assert_eq!(b'Z' - b'A', 25);

        for ch in b'a'..=b'z' {
            assert!(ch.is_ascii_lowercase());
        }

        for ch in b'A'..=b'Z' {
            assert!(ch.is_ascii_uppercase());
        }
    }

    // ---------------------------------------------------------------------
    // REPRESENTATION SIZE
    // ---------------------------------------------------------------------

    #[test]
    fn sparse_idx_v2_is_exactly_16_bytes() {
        assert_eq!(std::mem::size_of::<SparceIdxV2>(), 16);
    }

    #[test]
    fn sparse_idx_v2_is_exactly_128_bits() {
        assert_eq!(std::mem::size_of::<SparceIdxV2>() * 8, 128);
    }
}
