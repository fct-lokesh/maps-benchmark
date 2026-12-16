pub mod v1;
pub mod v2;

pub trait BytesConverter {
    fn to_bytes(&self) -> &[u8];

    fn from_bytes(bytes: &[u8]) -> Self;

    fn buffer_write(&self, buff: &mut Vec<u8>);
}
