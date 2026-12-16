use wide::u8x16;

const SIMD_LANE_SIZE: usize = 16;
type SimdChunk = [u8; SIMD_LANE_SIZE];
const fn create_array(val: u8) -> SimdChunk {
    [val; SIMD_LANE_SIZE]
}

#[inline(always)]
pub fn byte_search(data: &[u8], target: u8) -> Option<usize> {
    let len = data.len();

    let simd_cmp = u8x16::new(create_array(target));

    let n_chunks = len / SIMD_LANE_SIZE;

    let ptr = data.as_ptr();

    // SIMD Search for the chunk
    for epoch in 0..n_chunks {
        // Defining the Offset
        let offset = unsafe { epoch.unchecked_mul(SIMD_LANE_SIZE) };
        let rhs = u8x16::new(unsafe { *(ptr.add(offset) as *const SimdChunk) });

        let res = simd_cmp.simd_eq(rhs).to_bitmask();

        if res != 0 {
            return Some(unsafe { offset.unchecked_add(res.trailing_zeros() as usize) });
        }
    }

    let tail_start = unsafe { n_chunks.unchecked_mul(SIMD_LANE_SIZE) };
    // Manual Search
    for (idx, val) in data[tail_start..].iter().enumerate() {
        if target == *val {
            return Some(tail_start + idx);
        }
    }

    None
}

#[inline(always)]
pub fn byte_count(data: &[u8], target: u8) -> usize {
    let len = data.len();

    let simd_cmp = u8x16::new(create_array(target));

    let n_chunks = len / SIMD_LANE_SIZE;

    let ptr = data.as_ptr();

    let mut count = 0;

    // SIMD Search for the chunk
    for epoch in 0..n_chunks {
        // Defining the Offset
        let offset = unsafe { epoch.unchecked_mul(SIMD_LANE_SIZE) };
        let rhs = u8x16::new(unsafe { *(ptr.add(offset) as *const SimdChunk) });

        let res = simd_cmp.simd_eq(rhs).to_bitmask();
        // Branchless addition
        count += res.count_ones() as usize;
    }

    let tail_start = unsafe { n_chunks.unchecked_mul(SIMD_LANE_SIZE) };
    // Manual Search
    for val in data[tail_start..].iter() {
        // Branchless addition
        count += (target == *val) as usize
    }

    count
}

// pub fn slice_search(data: &[u8],target: &[u8])->Option<usize>{
//     if data.len() < target.len(){
//         None
//     }else {
//         unsafe {slice_search_unchecked(data, target)}
//     }
// }

// pub fn slice_count(data: &[u8],target: &[u8])->usize{
//     if data.len() < target.len(){
//         0
//     }else {
//         unsafe {slice_count_unchecked(data, target)}
//     }
// }

// pub unsafe fn slice_search_unchecked(data: &[u8],target: &[u8])->Option<usize>{
//     unimplemented!()
// }

// pub unsafe fn slice_count_unchecked(data: &[u8],target: &[u8])->usize{
//     unimplemented!()
// }

#[cfg(test)]
mod byte_search_tests {
    use super::*;

    use super::super::smaple_search_txt::TEXT;

    #[test]
    fn test_empty_input() {
        assert_eq!(byte_search(b"", b'a'), None);
    }

    #[test]
    fn test_single_byte_found() {
        assert_eq!(byte_search(b"a", b'a'), Some(0));
    }

    #[test]
    fn test_single_byte_not_found() {
        assert_eq!(byte_search(b"a", b'z'), None);
    }

    #[test]
    fn test_exact_simd_lane_match_start() {
        let data = b"abcdefghijklmnop";

        assert_eq!(byte_search(data, b'a'), Some(0));
    }

    #[test]
    fn test_exact_simd_lane_match_end() {
        let data = b"abcdefghijklmnop";

        assert_eq!(byte_search(data, b'p'), Some(15));
    }

    #[test]
    fn test_exact_simd_lane_not_found() {
        let data = b"abcdefghijklmnop";

        assert_eq!(byte_search(data, b'z'), None);
    }

    #[test]
    fn test_tail_match() {
        let data = b"abcdefghijklmnopq";

        assert_eq!(byte_search(data, b'q'), Some(16));
    }

    #[test]
    fn test_tail_not_found() {
        let data = b"abcdefghijklmnopq";

        assert_eq!(byte_search(data, b'z'), None);
    }

    #[test]
    fn test_multiple_chunks() {
        let data = b"abcdefghijklmnopqrstuvwxyz1234567890";

        assert_eq!(byte_search(data, b'1'), Some(26));
        assert_eq!(byte_search(data, b'9'), Some(34));
    }

    #[test]
    fn test_first_occurrence_returned() {
        let data = b"aaaaaaaabaaaaaaa";

        assert_eq!(byte_search(data, b'a'), Some(0));
    }

    #[test]
    fn test_match_after_multiple_simd_chunks() {
        let mut data = vec![b'x'; 128];

        data[93] = b'z';

        assert_eq!(byte_search(&data, b'z'), Some(93));
    }

    #[test]
    fn test_no_match_large_input() {
        let data = vec![b'a'; 4096];

        assert_eq!(byte_search(&data, b'z'), None);
    }

    #[test]
    fn test_all_ascii_values() {
        let data: Vec<u8> = (0u8..=127u8).collect();

        for byte in 0u8..=127u8 {
            assert_eq!(byte_search(&data, byte), Some(byte as usize));
        }
    }

    #[test]
    fn test_real_paragraph_newline_search() {
        let data = TEXT.as_bytes();

        let expected = data.iter().position(|v| *v == b'\n');

        assert_eq!(byte_search(data, b'\n'), expected);
    }

    #[test]
    fn test_real_paragraph_whitespace_search() {
        let data = TEXT.as_bytes();

        let expected = data.iter().position(|v| *v == b' ');

        assert_eq!(byte_search(data, b' '), expected);
    }

    #[test]
    fn test_real_paragraph_uppercase_search() {
        let data = TEXT.as_bytes();

        let expected = data.iter().position(|v| *v == b'R');

        assert_eq!(byte_search(data, b'R'), expected);
    }

    #[test]
    fn test_real_paragraph_not_found() {
        let data = TEXT.as_bytes();

        assert_eq!(byte_search(data, 0xFF), None);
    }

    #[test]
    fn test_large_repeated_real_paragraph() {
        let repeated = TEXT.repeat(128);

        let data = repeated.as_bytes();

        for target in [b'a', b'e', b'R', b' ', b'\n', b'U', b'z'] {
            let expected = data.iter().position(|v| *v == target);

            assert_eq!(byte_search(data, target), expected);
        }
    }

    #[test]
    fn test_every_byte_against_std_position() {
        let repeated = TEXT.repeat(32);

        let data = repeated.as_bytes();

        for target in 0u8..=255u8 {
            let expected = data.iter().position(|v| *v == target);

            assert_eq!(byte_search(data, target), expected, "failed for byte: {}", target);
        }
    }

    #[test]
    fn test_boundary_conditions() {
        for len in 0usize..64usize {
            let mut data = vec![b'a'; len];

            if len > 0 {
                data[len - 1] = b'z';

                assert_eq!(byte_search(&data, b'z'), Some(len - 1), "failed at len={}", len);
            } else {
                assert_eq!(byte_search(&data, b'z'), None);
            }
        }
    }

    #[test]
    fn test_match_every_possible_position_under_256() {
        for len in 1usize..256usize {
            for pos in 0usize..len {
                let mut data = vec![b'x'; len];

                data[pos] = b'z';

                assert_eq!(byte_search(&data, b'z'), Some(pos), "failed len={} pos={}", len, pos);
            }
        }
    }

    #[test]
    fn test_large_alignment_stress() {
        let mut data = vec![b'a'; 8192];

        for pos in [
            0usize, 1, 15, 16, 17, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512, 1023, 2047, 4095,
            8191,
        ] {
            data.fill(b'a');

            data[pos] = b'z';

            assert_eq!(byte_search(&data, b'z'), Some(pos), "failed at position {}", pos);
        }
    }

    #[test]
    fn test_null_byte_search() {
        let mut data = vec![1u8; 1024];

        data[777] = 0;

        assert_eq!(byte_search(&data, 0), Some(777));
    }

    #[test]
    fn test_simd_tail_transition() {
        for len in 15usize..20usize {
            let mut data = vec![b'a'; len];

            data[len - 1] = b'z';

            assert_eq!(byte_search(&data, b'z'), Some(len - 1));
        }
    }
}
#[cfg(test)]
mod byte_count_tests {
    use super::super::smaple_search_txt::TEXT;
    use super::*;

    #[test]
    fn test_empty_input() {
        assert_eq!(byte_count(b"", b'a'), 0);
    }

    #[test]
    fn test_single_match() {
        assert_eq!(byte_count(b"a", b'a'), 1);
    }

    #[test]
    fn test_single_no_match() {
        assert_eq!(byte_count(b"a", b'z'), 0);
    }

    #[test]
    fn test_all_match() {
        let data = vec![b'x'; 1024];

        assert_eq!(byte_count(&data, b'x'), 1024);
    }

    #[test]
    fn test_no_match_large() {
        let data = vec![b'a'; 4096];

        assert_eq!(byte_count(&data, b'z'), 0);
    }

    #[test]
    fn test_exact_simd_lane() {
        let data = b"aaaaaaaaaaaaaaaa";

        assert_eq!(byte_count(data, b'a'), 16);
    }

    #[test]
    fn test_exact_simd_lane_partial_match() {
        let data = b"aaaabbbbccccdddd";

        assert_eq!(byte_count(data, b'a'), 4);
        assert_eq!(byte_count(data, b'b'), 4);
        assert_eq!(byte_count(data, b'c'), 4);
        assert_eq!(byte_count(data, b'd'), 4);
    }

    #[test]
    fn test_tail_only_match() {
        let data = b"abcdefghijklmnopz";

        assert_eq!(byte_count(data, b'z'), 1);
    }

    #[test]
    fn test_tail_multiple_matches() {
        let data = b"abcdefghijklmnopzzzz";

        assert_eq!(byte_count(data, b'z'), 4);
    }

    #[test]
    fn test_multiple_simd_chunks() {
        let mut data = vec![b'a'; 256];

        data[17] = b'z';
        data[77] = b'z';
        data[129] = b'z';
        data[255] = b'z';

        assert_eq!(byte_count(&data, b'z'), 4);
    }

    #[test]
    fn test_every_ascii_value_once() {
        let data: Vec<u8> = (0u8..=127u8).collect();

        for byte in 0u8..=127u8 {
            assert_eq!(byte_count(&data, byte), 1, "failed for byte {}", byte);
        }
    }

    #[test]
    fn test_every_byte_value_multiple_times() {
        let mut data = Vec::new();

        for _ in 0..4 {
            for byte in 0u8..=255u8 {
                data.push(byte);
            }
        }

        for byte in 0u8..=255u8 {
            assert_eq!(byte_count(&data, byte), 4, "failed for byte {}", byte);
        }
    }

    #[test]
    fn test_real_paragraph_spaces() {
        let data = TEXT.as_bytes();

        let expected = data.iter().filter(|v| **v == b' ').count();

        assert_eq!(byte_count(data, b' '), expected);
    }

    #[test]
    fn test_real_paragraph_newlines() {
        let data = TEXT.as_bytes();

        let expected = data.iter().filter(|v| **v == b'\n').count();

        assert_eq!(byte_count(data, b'\n'), expected);
    }

    #[test]
    fn test_real_paragraph_letter_frequency() {
        let data = TEXT.as_bytes();

        for target in [b'a', b'e', b't', b's', b'R', b'U'] {
            let expected = data.iter().filter(|v| **v == target).count();

            assert_eq!(byte_count(data, target), expected, "failed for target {}", target);
        }
    }

    #[test]
    fn test_real_paragraph_not_present() {
        let data = TEXT.as_bytes();

        assert_eq!(byte_count(data, 0xFF), 0);
    }

    #[test]
    fn test_large_repeated_real_paragraph() {
        let repeated = TEXT.repeat(128);

        let data = repeated.as_bytes();

        for target in [b'a', b'e', b' ', b'\n', b'R', b'z'] {
            let expected = data.iter().filter(|v| **v == target).count();

            assert_eq!(byte_count(data, target), expected, "failed for target {}", target);
        }
    }

    #[test]
    fn test_boundary_lengths() {
        for len in 0usize..128usize {
            let mut data = vec![b'a'; len];

            if len > 0 {
                data[len - 1] = b'z';
            }

            let expected = data.iter().filter(|v| **v == b'z').count();

            assert_eq!(byte_count(&data, b'z'), expected, "failed len={}", len);
        }
    }

    #[test]
    fn test_simd_transition_boundaries() {
        for len in 15usize..20usize {
            let mut data = vec![b'a'; len];

            data[len - 1] = b'z';

            assert_eq!(byte_count(&data, b'z'), 1, "failed len={}", len);
        }
    }

    #[test]
    fn test_match_every_possible_position_under_256() {
        for len in 1usize..256usize {
            for pos in 0usize..len {
                let mut data = vec![b'a'; len];

                data[pos] = b'z';

                let expected = data.iter().filter(|v| **v == b'z').count();

                assert_eq!(byte_count(&data, b'z'), expected, "failed len={} pos={}", len, pos);
            }
        }
    }

    #[test]
    fn test_dense_match_pattern() {
        let mut data = vec![b'a'; 4096];

        for idx in (0..4096).step_by(2) {
            data[idx] = b'z';
        }

        assert_eq!(byte_count(&data, b'z'), 2048);
    }

    #[test]
    fn test_sparse_match_pattern() {
        let mut data = vec![b'a'; 8192];

        for idx in (0..8192).step_by(257) {
            data[idx] = b'z';
        }

        let expected = data.iter().filter(|v| **v == b'z').count();

        assert_eq!(byte_count(&data, b'z'), expected);
    }

    #[test]
    fn test_null_byte_count() {
        let mut data = vec![1u8; 4096];

        for idx in (0..4096).step_by(33) {
            data[idx] = 0;
        }

        let expected = data.iter().filter(|v| **v == 0).count();

        assert_eq!(byte_count(&data, 0), expected);
    }

    #[test]
    fn test_all_bytes_against_stdlib() {
        let repeated = TEXT.repeat(16);

        let data = repeated.as_bytes();

        for target in 0u8..=255u8 {
            let expected = data.iter().filter(|v| **v == target).count();

            assert_eq!(byte_count(data, target), expected, "failed for byte {}", target);
        }
    }

    #[test]
    fn test_large_randomish_distribution() {
        let mut data = Vec::with_capacity(10000);

        for i in 0..10000usize {
            data.push(((i * 31 + 7) % 251) as u8);
        }

        for target in [0u8, 1, 7, 31, 127, 200, 250] {
            let expected = data.iter().filter(|v| **v == target).count();

            assert_eq!(byte_count(&data, target), expected, "failed for target {}", target);
        }
    }

    #[test]
    fn test_alignment_stress_positions() {
        let positions = [
            0usize, 1, 15, 16, 17, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512, 1023, 2047, 4095,
            8191,
        ];

        let mut data = vec![b'a'; 8192];

        for pos in positions {
            data.fill(b'a');

            data[pos] = b'z';

            assert_eq!(byte_count(&data, b'z'), 1, "failed at pos={}", pos);
        }
    }
}
