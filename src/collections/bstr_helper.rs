pub const ASCII_UPPER_START: u8 = b'A'; // 65
pub const ASCII_UPPER_END: u8 = b'Z'; // 90

pub const ASCII_LOWER_START: u8 = b'a'; // 97
pub const ASCII_LOWER_END: u8 = b'z'; // 122

pub const ASCII_CASE_DIFF: u8 = b'a' - b'A'; // 32

pub const fn is_ascii_upper(chr: u8) -> bool {
    (chr >= ASCII_UPPER_START) & (chr <= ASCII_UPPER_END)
}

pub const fn is_ascii_lower(chr: u8) -> bool {
    (chr >= ASCII_LOWER_START) & (chr <= ASCII_LOWER_END)
}

#[inline(always)]
pub fn to_ascii_lowercase(string: &mut [u8]) {
    for chr in string {
        let data = *chr;
        let is_ascii_upper_mask = (-(is_ascii_upper(data) as i8)) as u8;
        let res = (is_ascii_upper_mask & data.wrapping_add(ASCII_CASE_DIFF))
            | ((!is_ascii_upper_mask) & data);
        *chr = res
    }
}

#[inline(always)]
pub fn to_ascii_uppercase(string: &mut [u8]) {
    for chr in string {
        let data = *chr;
        let is_ascii_lower_mask = (-(is_ascii_lower(data) as i8)) as u8;
        let res = (is_ascii_lower_mask & data.wrapping_sub(ASCII_CASE_DIFF))
            | ((!is_ascii_lower_mask) & data);
        *chr = res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================
    // is_ascii_upper
    // =========================================================

    #[test]
    fn test_is_ascii_upper_basic() {
        for chr in b'A'..=b'Z' {
            assert!(is_ascii_upper(chr), "failed for {}", chr);
        }
    }

    #[test]
    fn test_is_ascii_upper_negative() {
        for chr in 0u8..=255 {
            let expected = chr.is_ascii_uppercase();
            assert_eq!(is_ascii_upper(chr), expected, "mismatch for byte {}", chr);
        }
    }

    #[test]
    fn test_is_ascii_upper_boundaries() {
        assert!(!is_ascii_upper(b'@'));
        assert!(is_ascii_upper(b'A'));
        assert!(is_ascii_upper(b'Z'));
        assert!(!is_ascii_upper(b'['));
    }

    // =========================================================
    // is_ascii_lower
    // =========================================================

    #[test]
    fn test_is_ascii_lower_basic() {
        for chr in b'a'..=b'z' {
            assert!(is_ascii_lower(chr), "failed for {}", chr);
        }
    }

    #[test]
    fn test_is_ascii_lower_negative() {
        for chr in 0u8..=255 {
            let expected = chr.is_ascii_lowercase();
            assert_eq!(is_ascii_lower(chr), expected, "mismatch for byte {}", chr);
        }
    }

    #[test]
    fn test_is_ascii_lower_boundaries() {
        assert!(!is_ascii_lower(b'`'));
        assert!(is_ascii_lower(b'a'));
        assert!(is_ascii_lower(b'z'));
        assert!(!is_ascii_lower(b'{'));
    }

    // =========================================================
    // lowercase conversion
    // =========================================================

    #[test]
    fn test_to_ascii_lowercase_alpha_only() {
        let mut input = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

        to_ascii_lowercase(&mut input);

        assert_eq!(&input, b"abcdefghijklmnopqrstuvwxyz");
    }

    #[test]
    fn test_to_ascii_lowercase_already_lower() {
        let mut input = *b"abcdefghijklmnopqrstuvwxyz";
        let original = input;

        to_ascii_lowercase(&mut input);

        assert_eq!(input, original);
    }

    #[test]
    fn test_to_ascii_lowercase_mixed() {
        let mut input = *b"HeLLo_World_123";

        to_ascii_lowercase(&mut input);

        assert_eq!(&input, b"hello_world_123");
    }

    #[test]
    fn test_to_ascii_lowercase_non_ascii_letters_unchanged() {
        let mut input = [0, 1, b'@', b'[', b'{', 255, b'1', b'_', b'-'];

        let original = input;

        to_ascii_lowercase(&mut input);

        assert_eq!(input, original);
    }

    #[test]
    fn test_to_ascii_lowercase_full_ascii() {
        for byte in 0u8..=255 {
            let mut arr = [byte];

            to_ascii_lowercase(&mut arr);

            let expected = byte.to_ascii_lowercase();

            assert_eq!(arr[0], expected, "failed for byte {}", byte);
        }
    }

    // =========================================================
    // uppercase conversion
    // =========================================================

    #[test]
    fn test_to_ascii_uppercase_alpha_only() {
        let mut input = *b"abcdefghijklmnopqrstuvwxyz";

        to_ascii_uppercase(&mut input);

        assert_eq!(&input, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }

    #[test]
    fn test_to_ascii_uppercase_already_upper() {
        let mut input = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let original = input;

        to_ascii_uppercase(&mut input);

        assert_eq!(input, original);
    }

    #[test]
    fn test_to_ascii_uppercase_mixed() {
        let mut input = *b"HeLLo_World_123";

        to_ascii_uppercase(&mut input);

        assert_eq!(&input, b"HELLO_WORLD_123");
    }

    #[test]
    fn test_to_ascii_uppercase_non_ascii_letters_unchanged() {
        let mut input = [0, 1, b'@', b'[', b'{', 255, b'1', b'_', b'-'];

        let original = input;

        to_ascii_uppercase(&mut input);

        assert_eq!(input, original);
    }

    #[test]
    fn test_to_ascii_uppercase_full_ascii() {
        for byte in 0u8..=255 {
            let mut arr = [byte];

            to_ascii_uppercase(&mut arr);

            let expected = byte.to_ascii_uppercase();

            assert_eq!(arr[0], expected, "failed for byte {}", byte);
        }
    }

    // =========================================================
    // roundtrip + stress
    // =========================================================

    #[test]
    fn test_roundtrip_upper_then_lower() {
        let mut data = *b"TheQuickBrownFoxJumpsOverTheLazyDog123";

        let original = data;

        to_ascii_uppercase(&mut data);
        to_ascii_lowercase(&mut data);

        assert_eq!(&data, b"thequickbrownfoxjumpsoverthelazydog123");

        assert_ne!(data, original);
    }

    #[test]
    fn test_roundtrip_lower_then_upper() {
        let mut data = *b"TheQuickBrownFoxJumpsOverTheLazyDog123";

        to_ascii_lowercase(&mut data);
        to_ascii_uppercase(&mut data);

        assert_eq!(&data, b"THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG123");
    }

    #[test]
    fn test_large_buffer() {
        let mut data = vec![b'A'; 1_000_000];

        to_ascii_lowercase(&mut data);

        assert!(data.iter().all(|&x| x == b'a'));

        to_ascii_uppercase(&mut data);

        assert!(data.iter().all(|&x| x == b'A'));
    }

    #[test]
    fn test_empty_slice() {
        let mut data = [];

        to_ascii_lowercase(&mut data);
        to_ascii_uppercase(&mut data);

        assert_eq!(data.len(), 0);
    }

    #[test]
    fn test_single_byte_cases() {
        let mut a = [b'A'];
        to_ascii_lowercase(&mut a);
        assert_eq!(a[0], b'a');

        let mut z = [b'z'];
        to_ascii_uppercase(&mut z);
        assert_eq!(z[0], b'Z');
    }

    // =========================================================
    // consistency against std
    // =========================================================

    #[test]
    fn test_against_std_full_range_lower() {
        let mut custom = [0u8; 256];
        let mut stdlib = [0u8; 256];

        for i in 0..=255 {
            custom[i as usize] = i as u8;
            stdlib[i as usize] = i as u8;
        }

        to_ascii_lowercase(&mut custom);

        for byte in &mut stdlib {
            *byte = byte.to_ascii_lowercase();
        }

        assert_eq!(custom, stdlib);
    }

    #[test]
    fn test_against_std_full_range_upper() {
        let mut custom = [0u8; 256];
        let mut stdlib = [0u8; 256];

        for i in 0..=255 {
            custom[i as usize] = i as u8;
            stdlib[i as usize] = i as u8;
        }

        to_ascii_uppercase(&mut custom);

        for byte in &mut stdlib {
            *byte = byte.to_ascii_uppercase();
        }

        assert_eq!(custom, stdlib);
    }
}
