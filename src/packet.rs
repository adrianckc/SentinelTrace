//! Decode packet metadata without exposing application payloads on stdout.
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Serialize)]
pub struct Packet {
    pub protocol: &'static str,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload_bytes: usize,
    pub tcp_flags: Option<u8>,
    pub dns: Option<Dns>,
}

#[derive(Debug, Serialize)]
pub struct Dns {
    pub id: u16,
    pub response: bool,
    pub rcode: u8,
    pub questions: u16,
    pub answers: u16,
    pub name: String,
    pub qtype: u16,
}

fn be(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

// Only the first complete question. Accept backward pointers with a traversal
// limit and escape arbitrary label bytes before writing terminal output.
fn dns(mut b: &[u8], tcp: bool) -> Option<Dns> {
    if tcp {
        let length = be(b, 0)? as usize;
        b = b.get(2..2 + length)?;
    }
    let questions = be(b, 4)?;
    if questions == 0 {
        return None;
    }
    let mut pos = 12;
    let mut end = None;
    let mut name = String::new();
    let mut wire_len = 1;
    for _ in 0..128 {
        let len = usize::from(*b.get(pos)?);
        if len == 0 {
            let q = end.unwrap_or(pos + 1);
            be(b, q + 2)?;
            return Some(Dns {
                id: be(b, 0)?,
                response: b[2] & 128 != 0,
                rcode: b[3] & 15,
                questions,
                answers: be(b, 6)?,
                name: if name.is_empty() { ".".into() } else { name },
                qtype: be(b, q)?,
            });
        }
        if len >= 192 {
            let next = (be(b, pos)? & 0x3fff) as usize;
            if next < 12 || next >= pos {
                return None;
            }
            end.get_or_insert(pos + 2);
            pos = next;
            continue;
        }
        wire_len += len + 1;
        if len > 63 || wire_len > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &v in b.get(pos + 1..pos + 1 + len)? {
            if v.is_ascii_graphic() && v != b'.' && v != b'\\' {
                name.push(char::from(v));
            } else {
                name.push_str(&format!("\\x{v:02x}"));
            }
        }
        pos += 1 + len;
    }
    None
}

pub fn decode(link: u16, b: &[u8], dns_port: Option<u16>) -> Option<Packet> {
    let p = match link {
        1 => SlicedPacket::from_ethernet(b).ok()?,
        101 | 228 | 229 => SlicedPacket::from_ip(b).ok()?,
        0 | 108 => SlicedPacket::from_ip(b.get(4..)?).ok()?,
        113 => SlicedPacket::from_linux_sll(b).ok()?,
        _ => return None,
    };
    if p.is_ip_payload_fragmented() {
        return None;
    }
    let (src, dst): (IpAddr, IpAddr) = match p.net? {
        NetSlice::Ipv4(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        NetSlice::Ipv6(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        _ => return None,
    };
    let (protocol, sp, dp, payload, flags) = match p.transport? {
        TransportSlice::Tcp(t) => (
            "TCP",
            t.source_port(),
            t.destination_port(),
            t.payload(),
            Some(t.header_slice()[13]),
        ),
        TransportSlice::Udp(u) => (
            "UDP",
            u.source_port(),
            u.destination_port(),
            u.payload(),
            None,
        ),
        _ => return None,
    };
    let dns = if matches!(sp, 53 | 5353)
        || matches!(dp, 53 | 5353)
        || dns_port == Some(sp)
        || dns_port == Some(dp)
    {
        dns(payload, flags.is_some())
    } else {
        None
    };
    Some(Packet {
        protocol,
        source: SocketAddr::new(src, sp),
        destination: SocketAddr::new(dst, dp),
        payload_bytes: payload.len(),
        tcp_flags: flags,
        dns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_bounds_and_tcp_length() {
        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03www\x04test\0\0\x1c\0\x01";
        for end in 0..query.len() {
            assert!(dns(&query[..end], false).is_none());
        }
        assert_eq!(dns(query, false).unwrap().name, "www.test");
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend(query);
        assert_eq!(dns(&framed, true).unwrap().qtype, 28);
        framed[14] = 0xc0;
        framed[15] = 12;
        assert!(dns(&framed, true).is_none());
    }
}
