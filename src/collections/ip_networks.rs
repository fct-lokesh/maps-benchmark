use std::{
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr},
    num::ParseIntError,
    str::FromStr,
};

use serde::{Serialize, Serializer};

pub const IP_NETWORK_BYTES: usize = 18;

#[derive(Debug, Clone, PartialEq)]
pub struct IpNetwork {
    ip: IpAddr,
    sub: u8,
}

impl std::fmt::Display for IpNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.sub)
    }
}

impl Serialize for IpNetwork {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let ip = format!("{}/{}", self.ip, self.sub);
        serializer.serialize_str(&ip)
    }
}

#[derive(Debug)]
pub enum IpNetworkErr {
    IntParseError(ParseIntError),
    AddrParseError(AddrParseError),
    CidrInvalidToken,
}

#[derive(Debug)]
pub enum IpNetworkBytesErr {
    InvalidLength,
    InvalidIpVersion,
    InvalidSubnet,
}
pub trait AsBytes<const N: usize> {
    fn as_bytes(&self) -> [u8; N];
}

pub trait FromBytes: Sized {
    type Err;

    fn from_bytes(bytes: &[u8]) -> Result<Self, Self::Err>;
}

impl From<ParseIntError> for IpNetworkErr {
    fn from(value: ParseIntError) -> Self {
        Self::IntParseError(value)
    }
}

impl From<AddrParseError> for IpNetworkErr {
    fn from(value: AddrParseError) -> Self {
        Self::AddrParseError(value)
    }
}

impl IpNetwork {
    #[inline(always)]
    pub fn ip(&self) -> &IpAddr {
        &self.ip
    }

    pub fn to_string(&self) -> String {
        format!("{}", self)
    }

    pub fn is_private_ip(&self) -> bool {
        match *self.ip() {
            IpAddr::V4(ip) => {
                let ip = ip.octets();

                // Class A
                if (ip[0] == 10) | (ip[0] == 127) {
                    return true;
                }

                // Class B
                if (u32::from_be_bytes(ip) >= u32::from_be_bytes([172, 16, 0, 0]))
                    & (u32::from_be_bytes(ip) <= u32::from_be_bytes([172, 31, 255, 255]))
                {
                    return true;
                }

                // Class C
                if (u32::from_be_bytes(ip) >= u32::from_be_bytes([192, 168, 0, 0]))
                    & (u32::from_be_bytes(ip) <= u32::from_be_bytes([192, 168, 255, 255]))
                {
                    return true;
                }
                false
            },
            IpAddr::V6(ip) => {
                if let Some(v4) = ip.to_ipv4_mapped() {
                    return v4.is_private()
                        || v4.is_loopback()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64);
                    // CGNAT 100.64.0.0/10
                }

                ip.is_unique_local()          // fc00::/7
                    || ip.is_unicast_link_local() // fe80::/10
                    || ip.is_loopback()       // ::1
                    || ip.is_unspecified()    // ::
                    || ip.is_multicast() // ff00::/8
            },
        }
    }

    #[inline]
    pub fn contains(&self, rhs: &IpAddr) -> bool {
        match (self.ip, rhs) {
            (IpAddr::V4(tar_ipv4), IpAddr::V4(rhs)) => Self::cmp_ipv4(tar_ipv4, *rhs, self.sub),
            (IpAddr::V6(tar_ipv6), IpAddr::V6(rhs)) => Self::cmp_ipv6(tar_ipv6, *rhs, self.sub),
            _ => false, // Different IP versions
        }
    }

    /// supports both Cidr ip and normal ips
    #[inline]
    fn cmp_ipv4(tar_ip: Ipv4Addr, rhs: Ipv4Addr, sub: u8) -> bool {
        // Extracting target ip
        let tar_ip_u32 = u32::from(tar_ip);
        let rhs_ip_u32 = u32::from(rhs);

        // As the result,the max shift we can able to do is 32
        let shift = 32u32.saturating_sub(sub as _);
        let mask = !((1u32.unbounded_shl(shift)).wrapping_sub(1));
        (tar_ip_u32 & mask) == (rhs_ip_u32 & mask)
    }

    /// supports both Cidr ip and normal ips
    #[inline]
    fn cmp_ipv6(tar_ip: Ipv6Addr, rhs: Ipv6Addr, sub: u8) -> bool {
        let tar_ip_u128 = u128::from(tar_ip);
        let rhs_ip_u128 = u128::from(rhs);
        // As the result,the max shift we can able to do is 128
        let shift = 128u32.saturating_sub(sub as _);
        let mask = !(1u128.unbounded_shl(shift).wrapping_sub(1));
        (tar_ip_u128 & mask) == (rhs_ip_u128 & mask)
    }
}
impl FromStr for IpNetwork {
    type Err = IpNetworkErr;
    fn from_str(s: &str) -> Result<Self, IpNetworkErr> {
        let trimed = s.trim();

        let cidr_ip = trimed.split_once('/');

        // Decode the Cidr Ip
        if let Some(ip_str) = cidr_ip {
            // Decode the Ipvalue
            let ip: IpAddr = ip_str.0.parse()?;

            // Decode the Subnet value
            let sub: u8 = ip_str.1.parse()?;

            // Verify subnet ranges
            if ((sub > 32) & ip.is_ipv4()) | ((sub > 128) & ip.is_ipv6()) {
                return Err(IpNetworkErr::CidrInvalidToken);
            }
            Ok(Self { ip, sub })
        } else {
            // Decode the Ipvalue
            let ip: IpAddr = trimed.parse()?;
            let is_v4_mask = (-(ip.is_ipv4() as i8)) as u8;
            let sub = (is_v4_mask & 32) | ((!is_v4_mask) & 128);
            Ok(Self { ip, sub })
        }
    }
}

impl AsBytes<IP_NETWORK_BYTES> for IpNetwork {
    /// Layout:
    ///
    /// byte 0  => ip version
    ///            0 = ipv4
    ///            1 = ipv6
    ///
    /// byte 1  => subnet
    ///
    /// byte 2..18 => ip bytes
    ///
    /// IPv4 uses only bytes 2..6
    ///
    /// Humans invented "self describing formats"
    /// because apparently remembering 1 byte offsets
    /// was spiritually exhausting.
    #[inline]
    fn as_bytes(&self) -> [u8; IP_NETWORK_BYTES] {
        let mut out = [0u8; IP_NETWORK_BYTES];

        match self.ip {
            IpAddr::V4(ipv4) => {
                out[0] = 0;
                out[1] = self.sub;
                out[2..6].copy_from_slice(&ipv4.octets());
            },

            IpAddr::V6(ipv6) => {
                out[0] = 1;
                out[1] = self.sub;
                out[2..18].copy_from_slice(&ipv6.octets());
            },
        }

        out
    }
}

impl FromBytes for IpNetwork {
    type Err = IpNetworkBytesErr;

    #[inline]
    fn from_bytes(bytes: &[u8]) -> Result<Self, Self::Err> {
        if bytes.len() != IP_NETWORK_BYTES {
            return Err(IpNetworkBytesErr::InvalidLength);
        }

        let ip_ver = bytes[0];
        let sub = bytes[1];

        match ip_ver {
            0 => {
                if sub > 32 {
                    return Err(IpNetworkBytesErr::InvalidSubnet);
                }

                let ip = Ipv4Addr::from([bytes[2], bytes[3], bytes[4], bytes[5]]);

                Ok(Self { ip: IpAddr::V4(ip), sub })
            },

            1 => {
                if sub > 128 {
                    return Err(IpNetworkBytesErr::InvalidSubnet);
                }

                let mut octets = [0u8; 16];
                octets.copy_from_slice(&bytes[2..IP_NETWORK_BYTES]);

                Ok(Self { ip: IpAddr::V6(Ipv6Addr::from(octets)), sub })
            },

            _ => Err(IpNetworkBytesErr::InvalidIpVersion),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        str::FromStr,
    };

    // =========================================================
    // Parsing - IPv4 CIDR
    // =========================================================

    #[test]
    fn test_parse_ipv4_cidr_valid() {
        let net = IpNetwork::from_str("192.168.1.0/24").unwrap();

        match net.ip {
            IpAddr::V4(ip) => {
                assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 0));
            },
            _ => panic!("expected ipv4"),
        }

        assert_eq!(net.sub, 24);
    }

    #[test]
    fn test_parse_ipv4_boundary_masks() {
        let net0 = IpNetwork::from_str("0.0.0.0/0").unwrap();
        let net32 = IpNetwork::from_str("255.255.255.255/32").unwrap();

        assert_eq!(net0.sub, 0);
        assert_eq!(net32.sub, 32);
    }

    #[test]
    fn test_parse_ipv4_invalid_subnet() {
        assert!(IpNetwork::from_str("192.168.1.0/33").is_err());
        assert!(IpNetwork::from_str("10.0.0.1/255").is_err());
    }

    #[test]
    fn test_parse_invalid_ipv4() {
        assert!(IpNetwork::from_str("999.999.999.999/24").is_err());
        assert!(IpNetwork::from_str("192.168.1/24").is_err());
        assert!(IpNetwork::from_str("abc/24").is_err());
    }

    // =========================================================
    // Parsing - IPv6 CIDR
    // =========================================================

    #[test]
    fn test_parse_ipv6_cidr_valid() {
        let net = IpNetwork::from_str("2001:db8::/64").unwrap();

        match net.ip {
            IpAddr::V6(ip) => {
                assert_eq!(ip, Ipv6Addr::from_str("2001:db8::").unwrap());
            },
            _ => panic!("expected ipv6"),
        }

        assert_eq!(net.sub, 64);
    }

    #[test]
    fn test_parse_ipv6_boundary_masks() {
        let net0 = IpNetwork::from_str("::/0").unwrap();
        let net128 = IpNetwork::from_str("::1/128").unwrap();

        assert_eq!(net0.sub, 0);
        assert_eq!(net128.sub, 128);
    }

    #[test]
    fn test_parse_ipv6_invalid_subnet() {
        assert!(IpNetwork::from_str("::1/129").is_err());
        assert!(IpNetwork::from_str("2001:db8::/255").is_err());
    }

    #[test]
    fn test_parse_invalid_ipv6() {
        assert!(IpNetwork::from_str("::::/64").is_err());
        assert!(IpNetwork::from_str("2001::db8::1/64").is_err());
    }

    // =========================================================
    // Parsing - Plain IPs
    // =========================================================

    #[test]
    fn test_parse_plain_ipv4() {
        let net = IpNetwork::from_str("127.0.0.1").unwrap();

        match net.ip {
            IpAddr::V4(ip) => {
                assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 1));
            },
            _ => panic!("expected ipv4"),
        }

        assert_eq!(net.sub, 32);
    }

    #[test]
    fn test_parse_plain_ipv6() {
        let net = IpNetwork::from_str("::1").unwrap();

        match net.ip {
            IpAddr::V6(ip) => {
                assert_eq!(ip, Ipv6Addr::LOCALHOST);
            },
            _ => panic!("expected ipv6"),
        }

        assert_eq!(net.sub, 128);
    }

    // =========================================================
    // Parsing malformed CIDRs
    // =========================================================

    #[test]
    fn test_parse_malformed_cidrs() {
        assert!(IpNetwork::from_str("/24").is_err());
        assert!(IpNetwork::from_str("192.168.1.1/").is_err());
        assert!(IpNetwork::from_str("192.168.1.1//24").is_err());
        assert!(IpNetwork::from_str("192.168.1.1/24/1").is_err());
        assert!(IpNetwork::from_str("").is_err());
        assert!(IpNetwork::from_str(" ").is_err());
    }

    #[test]
    fn test_parse_trimmed_input() {
        let net = IpNetwork::from_str("   192.168.1.1/24   ").unwrap();

        match net.ip {
            IpAddr::V4(ip) => {
                assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 1));
            },
            _ => panic!("expected ipv4"),
        }

        assert_eq!(net.sub, 24);
    }

    // =========================================================
    // IPv4 contains
    // =========================================================

    #[test]
    fn test_contains_ipv4_basic() {
        let net = IpNetwork::from_str("192.168.1.0/24").unwrap();

        assert!(net.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

        assert!(net.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255))));

        assert!(!net.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
    }

    #[test]
    fn test_contains_ipv4_subnet_32() {
        let net = IpNetwork::from_str("10.0.0.1/32").unwrap();

        assert!(net.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));

        assert!(!net.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    }

    #[test]
    fn test_contains_ipv4_subnet_0() {
        let net = IpNetwork::from_str("0.0.0.0/0").unwrap();

        for ip in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            assert!(net.contains(&IpAddr::V4(ip)));
        }
    }

    #[test]
    fn test_contains_ipv4_cross_family() {
        let net = IpNetwork::from_str("192.168.1.0/24").unwrap();

        assert!(!net.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    // =========================================================
    // IPv6 contains
    // =========================================================

    #[test]
    fn test_contains_ipv6_basic() {
        let net = IpNetwork::from_str("2001:db8::/64").unwrap();

        assert!(net.contains(&IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap())));

        assert!(net.contains(&IpAddr::V6(Ipv6Addr::from_str("2001:db8::ffff").unwrap())));

        assert!(!net.contains(&IpAddr::V6(Ipv6Addr::from_str("2001:db9::1").unwrap())));
    }

    #[test]
    fn test_contains_ipv6_subnet_128() {
        let net = IpNetwork::from_str("::1/128").unwrap();

        assert!(net.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));

        assert!(!net.contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn test_contains_ipv6_subnet_0() {
        let net = IpNetwork::from_str("::/0").unwrap();

        let ips = [
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::from_str("2001:db8::1").unwrap(),
            Ipv6Addr::from_str("ffff::1").unwrap(),
        ];

        for ip in ips {
            assert!(net.contains(&IpAddr::V6(ip)));
        }
    }

    #[test]
    fn test_contains_ipv6_cross_family() {
        let net = IpNetwork::from_str("::1/128").unwrap();

        assert!(!net.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    // =========================================================
    // Mask edge validation
    // =========================================================

    #[test]
    fn test_ipv4_mask_edges() {
        let net31 = IpNetwork::from_str("192.168.1.0/31").unwrap();

        assert!(net31.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))));

        assert!(net31.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

        assert!(!net31.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))));
    }

    #[test]
    fn test_ipv6_mask_edges() {
        let net127 = IpNetwork::from_str("ffff::/127").unwrap();

        assert!(net127.contains(&IpAddr::V6(Ipv6Addr::from_str("ffff::").unwrap())));

        assert!(net127.contains(&IpAddr::V6(Ipv6Addr::from_str("ffff::1").unwrap())));

        assert!(!net127.contains(&IpAddr::V6(Ipv6Addr::from_str("ffff::2").unwrap())));
    }

    // =========================================================
    // Stress tests
    // =========================================================

    #[test]
    fn test_many_ipv4_matches() {
        let net = IpNetwork::from_str("10.10.0.0/16").unwrap();

        for i in 0..=255u8 {
            for j in 0..=255u8 {
                assert!(net.contains(&IpAddr::V4(Ipv4Addr::new(10, 10, i, j))));
            }
        }
    }

    #[test]
    fn test_many_ipv4_non_matches() {
        let net = IpNetwork::from_str("10.10.0.0/16").unwrap();

        for i in 0..=255u8 {
            assert!(!net.contains(&IpAddr::V4(Ipv4Addr::new(10, 11, i, 1))));
        }
    }

    #[test]
    fn test_roundtrip_parse() {
        let inputs = ["127.0.0.1", "127.0.0.1/32", "0.0.0.0/0", "::1", "::1/128", "2001:db8::/64"];

        for input in inputs {
            let parsed = IpNetwork::from_str(input);
            assert!(parsed.is_ok(), "failed parsing {}", input);
        }
    }

    #[test]
    fn test_as_bytes_ipv4() {
        let net = IpNetwork::from_str("192.168.1.10/24").unwrap();

        let bytes = net.as_bytes();

        let mut expected = [0u8; IP_NETWORK_BYTES];

        expected[0] = 0;
        expected[1] = 24;
        expected[2] = 192;
        expected[3] = 168;
        expected[4] = 1;
        expected[5] = 10;

        assert_eq!(bytes, expected);
    }

    #[test]
    fn test_as_bytes_ipv6() {
        let net = IpNetwork::from_str("2001:db8::1/64").unwrap();

        let bytes = net.as_bytes();

        let mut expected = [0u8; IP_NETWORK_BYTES];

        expected[0] = 1;
        expected[1] = 64;
        expected[2..18].copy_from_slice(&Ipv6Addr::from_str("2001:db8::1").unwrap().octets());

        assert_eq!(bytes, expected);
    }

    #[test]
    fn test_as_bytes_ipv4_zero_padding() {
        let net = IpNetwork::from_str("10.0.0.1/8").unwrap();

        let bytes = net.as_bytes();

        assert_eq!(bytes[0], 0);
        assert_eq!(bytes[1], 8);

        assert_eq!(bytes[2], 10);
        assert_eq!(bytes[3], 0);
        assert_eq!(bytes[4], 0);
        assert_eq!(bytes[5], 1);

        for byte in &bytes[6..] {
            assert_eq!(*byte, 0);
        }
    }

    // =========================================================
    // from_bytes
    // =========================================================

    #[test]
    fn test_from_bytes_ipv4() {
        let mut bytes = [0u8; IP_NETWORK_BYTES];

        bytes[0] = 0;
        bytes[1] = 24;
        bytes[2] = 192;
        bytes[3] = 168;
        bytes[4] = 1;
        bytes[5] = 100;

        let net = IpNetwork::from_bytes(&bytes).unwrap();

        match net.ip {
            IpAddr::V4(ip) => {
                assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 100));
            },
            _ => panic!("expected ipv4"),
        }

        assert_eq!(net.sub, 24);
    }

    #[test]
    fn test_from_bytes_ipv6() {
        let mut bytes = [0u8; IP_NETWORK_BYTES];

        bytes[0] = 1;
        bytes[1] = 128;

        let ipv6 = Ipv6Addr::LOCALHOST.octets();

        bytes[2..18].copy_from_slice(&ipv6);

        let net = IpNetwork::from_bytes(&bytes).unwrap();

        match net.ip {
            IpAddr::V6(ip) => {
                assert_eq!(ip, Ipv6Addr::LOCALHOST);
            },
            _ => panic!("expected ipv6"),
        }

        assert_eq!(net.sub, 128);
    }

    #[test]
    fn test_from_bytes_invalid_length_small() {
        let bytes = [0u8; 5];

        let res = IpNetwork::from_bytes(&bytes);

        assert!(matches!(res, Err(IpNetworkBytesErr::InvalidLength)));
    }

    #[test]
    fn test_from_bytes_invalid_length_large() {
        let bytes = [0u8; 32];

        let res = IpNetwork::from_bytes(&bytes);

        assert!(matches!(res, Err(IpNetworkBytesErr::InvalidLength)));
    }

    #[test]
    fn test_from_bytes_invalid_ip_version() {
        let mut bytes = [0u8; IP_NETWORK_BYTES];

        bytes[0] = 7;

        let res = IpNetwork::from_bytes(&bytes);

        assert!(matches!(res, Err(IpNetworkBytesErr::InvalidIpVersion)));
    }

    #[test]
    fn test_from_bytes_invalid_ipv4_subnet() {
        let mut bytes = [0u8; IP_NETWORK_BYTES];

        bytes[0] = 0;
        bytes[1] = 33;

        let res = IpNetwork::from_bytes(&bytes);

        assert!(matches!(res, Err(IpNetworkBytesErr::InvalidSubnet)));
    }

    #[test]
    fn test_from_bytes_invalid_ipv6_subnet() {
        let mut bytes = [0u8; IP_NETWORK_BYTES];

        bytes[0] = 1;
        bytes[1] = 129;

        let res = IpNetwork::from_bytes(&bytes);

        assert!(matches!(res, Err(IpNetworkBytesErr::InvalidSubnet)));
    }

    // =========================================================
    // Roundtrip
    // =========================================================

    #[test]
    fn test_roundtrip_ipv4() {
        let original = IpNetwork::from_str("172.16.10.25/20").unwrap();

        let bytes = original.as_bytes();

        let decoded = IpNetwork::from_bytes(&bytes).unwrap();

        match decoded.ip {
            IpAddr::V4(ip) => {
                assert_eq!(ip, Ipv4Addr::new(172, 16, 10, 25));
            },
            _ => panic!("expected ipv4"),
        }

        assert_eq!(decoded.sub, 20);
    }

    #[test]
    fn test_roundtrip_ipv6() {
        let original = IpNetwork::from_str("2001:db8:abcd::1/96").unwrap();

        let bytes = original.as_bytes();

        let decoded = IpNetwork::from_bytes(&bytes).unwrap();

        match decoded.ip {
            IpAddr::V6(ip) => {
                assert_eq!(ip, Ipv6Addr::from_str("2001:db8:abcd::1").unwrap());
            },
            _ => panic!("expected ipv6"),
        }

        assert_eq!(decoded.sub, 96);
    }

    #[test]
    fn test_roundtrip_multiple_cases() {
        let cases =
            ["0.0.0.0/0", "255.255.255.255/32", "127.0.0.1", "::/0", "::1/128", "2001:db8::/64"];

        for case in cases {
            let original = IpNetwork::from_str(case).unwrap();

            let bytes = original.as_bytes();

            let decoded = IpNetwork::from_bytes(&bytes).unwrap();

            assert_eq!(original.sub, decoded.sub);

            match (original.ip, decoded.ip) {
                (IpAddr::V4(lhs), IpAddr::V4(rhs)) => {
                    assert_eq!(lhs, rhs);
                },

                (IpAddr::V6(lhs), IpAddr::V6(rhs)) => {
                    assert_eq!(lhs, rhs);
                },

                _ => panic!("ip family mismatch"),
            }
        }
    }

    // =========================================================
    // is_private_ip
    // =========================================================

    #[test]
    fn test_private_ipv4_class_a() {
        assert!(IpNetwork::from_str("10.0.0.1").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("10.255.255.255").unwrap().is_private_ip());

        assert!(!IpNetwork::from_str("11.0.0.1").unwrap().is_private_ip());
    }

    #[test]
    fn test_private_ipv4_class_b() {
        assert!(IpNetwork::from_str("172.16.0.0").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("172.31.255.255").unwrap().is_private_ip());

        // boundaries
        assert!(!IpNetwork::from_str("172.15.255.255").unwrap().is_private_ip());

        assert!(!IpNetwork::from_str("172.32.0.0").unwrap().is_private_ip());
    }

    #[test]
    fn test_private_ipv4_class_c() {
        assert!(IpNetwork::from_str("192.168.0.0").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("192.168.255.255").unwrap().is_private_ip());

        // boundaries
        assert!(!IpNetwork::from_str("192.167.255.255").unwrap().is_private_ip());

        assert!(!IpNetwork::from_str("192.169.0.0").unwrap().is_private_ip());
    }

    #[test]
    fn test_public_ipv4() {
        let ips = ["8.8.8.8", "1.1.1.1", "100.64.0.1", "169.254.1.1"];

        for ip in ips {
            assert!(
                !IpNetwork::from_str(ip).unwrap().is_private_ip(),
                "{} should not be private",
                ip
            );
        }
    }

    #[test]
    fn test_private_ipv6_ula() {
        assert!(IpNetwork::from_str("fc00::1").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("fdff:ffff::1").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("fe80::f50f:5917:6351:946c").unwrap().is_private_ip());
    }

    #[test]
    fn test_private_ipv6_boundaries() {
        assert!(!IpNetwork::from_str("fbff::").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("fc00::").unwrap().is_private_ip());

        assert!(IpNetwork::from_str("fdff::").unwrap().is_private_ip());

        assert!(!IpNetwork::from_str("fe00::").unwrap().is_private_ip());
    }

    #[test]
    fn test_public_ipv6() {
        let ips = ["2001:4860:4860::8888", "2001:db8::1"];

        for ip in ips {
            assert!(
                !IpNetwork::from_str(ip).unwrap().is_private_ip(),
                "{} should not be private",
                ip
            );
        }
    }
}
