
use std::{mem::transmute, ptr::copy_nonoverlapping};

use serde::{Deserialize, Serialize, de::Visitor};

const _CONST_LEN_ASSERTION:() = assert!(TeamId::null().0.len()==8,"TeamId expected to be in 8 byte as the is_null and other methods uses this constraine to validate it");

pub const TEAM_ID_LEN:usize = 8;

#[repr(align(8))]
#[derive(Clone, Copy,PartialEq, PartialOrd,Debug)]
pub struct TeamId([u8;TEAM_ID_LEN]);


impl TeamId{
    
    pub const fn null()->Self{
        Self([0;TEAM_ID_LEN])
    }
    
    pub const fn is_null(&self)->bool{
        unsafe {
            let id_u64 = transmute::<TeamId,u64>(*self);
            id_u64 == 0
        }
    }

    pub fn extract(str:&str)->TeamId{
        let effective_id = str.trim_start_matches("\"").trim();
        let mut team_id = Self::null();
        if effective_id.len() == 8 {
            unsafe { team_id.0 = u64::from_ne_bytes(*effective_id.as_bytes().as_array::<8>().unwrap_unchecked()).to_ne_bytes() }
            // unsafe { copy_nonoverlapping(effective_id.as_ptr(), team_id.0.as_mut_ptr(), 8) };
        }
        team_id
    }


    // Should neverve be used in Hotpath
    pub fn from_u32(team_id:u32)->Result<TeamId,String>{
        let str_team_id = format!("{team_id}");
        if str_team_id.len() > TEAM_ID_LEN{
            return Err(format!("Expected the TeamId with the exact length of {TEAM_ID_LEN}"));
        }
        
        let team_id = Self::extract(&str_team_id);
        if team_id.is_null(){
            return Err(format!(" Error While Parsing the TeamId. Err: Null TeamId is been returned by the TeamId Parser"));
        }
        Ok(team_id)
    
    }

    pub fn as_str(&self)->&str{
        unsafe { str::from_utf8_unchecked(self.0.as_slice()) }
    }
}


impl Serialize for TeamId{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer
    {
        serializer.serialize_str(self.as_str())
    }
}


struct TeamIdVisitor;
impl<'de> Visitor<'de> for TeamIdVisitor{
    type Value = TeamId;
    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("Expecting U32")
    }
    
    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        let value = u32::try_from(value)
            .map_err(|_| E::custom("rule ID exceeds u32::MAX"))?;

        TeamId::from_u32(value).map_err(E::custom)
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        let value = u32::try_from(value)
            .map_err(|_| E::custom("rule ID must be between 0 and u32::MAX"))?;

        TeamId::from_u32(value).map_err(E::custom)
    }

}

impl<'de> Deserialize<'de> for TeamId{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>
    {
        deserializer.deserialize_u32(TeamIdVisitor)
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_team_id_null() {
        let id = TeamId::null();

        assert_eq!(id.0, [0u8; TEAM_ID_LEN]);
        assert!(id.is_null());
    }

    #[test]
    fn test_team_id_non_null() {
        let id = TeamId(*b"TEAM0001");

        assert!(!id.is_null());
    }

    #[test]
    fn test_team_id_is_null_checks_every_byte() {
        for index in 0..TEAM_ID_LEN {
            let mut bytes = [0u8; TEAM_ID_LEN];
            bytes[index] = 1;

            let id = TeamId(bytes);

            assert!(
                !id.is_null(),
                "Expected non-null ID when byte at index {index} is non-zero"
            );
        }
    }

    #[test]
    fn test_extract_valid_id() {
        let id = TeamId::extract("TEAM0001");

        assert_eq!(&id.0, b"TEAM0001");
        assert!(!id.is_null());
    }

    #[test]
    fn test_extract_with_whitespace() {
        let id = TeamId::extract("  TEAM0001  ");

        assert_eq!(&id.0, b"TEAM0001");
        assert!(!id.is_null());
    }

    #[test]
    fn test_extract_with_leading_quote() {
        let id = TeamId::extract("\"TEAM0001");

        assert_eq!(&id.0, b"TEAM0001");
        assert!(!id.is_null());
    }

    #[test]
    fn test_extract_with_multiple_leading_quotes() {
        let id = TeamId::extract("\"\"\"TEAM0001 ");

        assert_eq!(&id.0, b"TEAM0001");
        assert!(!id.is_null());
    }

    #[test]
    fn test_extract_empty_string() {
        let id = TeamId::extract("");

        assert!(id.is_null());
    }

    #[test]
    fn test_extract_short_id() {
        let id = TeamId::extract("TEAM001");

        assert!(id.is_null());
    }

    #[test]
    fn test_extract_long_id() {
        let id = TeamId::extract("TEAM00001");

        assert!(id.is_null());
    }

    #[test]
    fn test_extract_unicode_eight_bytes() {
        // Four characters, but eight UTF-8 bytes.
        let input = "éééé";

        assert_eq!(input.len(), 8);

        let id = TeamId::extract(input);

        assert_eq!(&id.0, input.as_bytes());
        assert!(!id.is_null());
    }

    #[test]
    fn test_extract_unicode_with_invalid_byte_length() {
        // Three characters, six UTF-8 bytes.
        let input = "ééé";

        assert_eq!(input.len(), 6);

        let id = TeamId::extract(input);

        assert!(id.is_null());
    }

    #[test]
    fn test_extract_trailing_quote() {
        // Current implementation removes only leading quotes.
        let id = TeamId::extract("\"TEAM0001 \"");

        assert!(id.is_null());
    }

    #[test]
    fn test_extract_whitespace_before_leading_quote() {
        // trim_start_matches runs before trim, so the quote remains.
        let id = TeamId::extract(" \"TEAM0001");

        assert!(id.is_null());
    }
        // ---------------- Serialization tests ----------------

    #[test]
    fn test_serialize_team_id() {
        let id = TeamId(*b"TEAM0001");

        let serialized = serde_json::to_string(&id).unwrap();

        assert_eq!(serialized, "\"TEAM0001\"");
    }

    #[test]
    fn test_serialize_null_team_id() {
        let id = TeamId::null();

        let serialized = serde_json::to_string(&id).unwrap();

        // as_str() returns eight null bytes, which JSON escapes.
        assert_eq!(serialized, "\"\\u0000\\u0000\\u0000\\u0000\\u0000\\u0000\\u0000\\u0000\"");
    }

    // ---------------- Deserialization tests ----------------

    #[test]
    fn test_deserialize_valid_u32_team_id() {
        let serialized = "12345678";

        let id: TeamId = serde_json::from_str(serialized).unwrap();

        assert_eq!(&id.0, b"12345678");
        assert_eq!(id.as_str(), "12345678");
        assert!(!id.is_null());
    }

    #[test]
    fn test_deserialize_single_digit_team_id() {
        let serialized = "1";

        let id: Result<TeamId,_> = serde_json::from_str(serialized);

        assert!(id.is_err());
    }

    #[test]
    fn test_deserialize_zero_team_id() {
        let serialized = "0";

        let result = serde_json::from_str::<TeamId>(serialized);

        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_max_u32_team_id() {
        let serialized = "4294967295";

        let result = serde_json::from_str::<TeamId>(serialized);

        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_u32_overflow() {
        let serialized = "4294967296";

        let result = serde_json::from_str::<TeamId>(serialized);

        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_negative_integer() {
        let serialized = "-1";

        let result = serde_json::from_str::<TeamId>(serialized);

        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_float() {
        let serialized = "123.45";

        let result = serde_json::from_str::<TeamId>(serialized);

        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_string() {
        let serialized = "\"TEAM0001\"";

        let result = serde_json::from_str::<TeamId>(serialized);

        // Current visitor expects u32, not a string.
        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_empty_string() {
        let serialized = "\"\"";

        let result = serde_json::from_str::<TeamId>(serialized);

        assert!(result.is_err());
    }
}
