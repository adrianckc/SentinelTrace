use crate::model::*;
use std::{
    ffi::c_void,
    io,
    mem::{align_of, offset_of, size_of},
    net::{Ipv4Addr, SocketAddr, SocketAddrV6},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA},
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
};

type Row = (Endpoint, &'static str);

fn v4(ip: u32, port: u32) -> SocketAddr {
    SocketAddr::new(
        Ipv4Addr::from(ip.to_ne_bytes()).into(),
        u16::from_be(port as u16),
    )
}
fn v6(ip: [u8; 16], scope: u32, port: u32) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(
        ip.into(),
        u16::from_be(port as u16),
        0,
        u32::from_be(scope),
    ))
}

fn tcp(pid: u32, local: SocketAddr, peer: SocketAddr, state: u32) -> Row {
    let state = match state as i32 {
        MIB_TCP_STATE_CLOSED => "CLOSED",
        MIB_TCP_STATE_LISTEN => "LISTEN",
        MIB_TCP_STATE_SYN_SENT => "SYN_SENT",
        MIB_TCP_STATE_SYN_RCVD => "SYN_RCVD",
        MIB_TCP_STATE_ESTAB => "ESTABLISHED",
        MIB_TCP_STATE_FIN_WAIT1 => "FIN_WAIT1",
        MIB_TCP_STATE_FIN_WAIT2 => "FIN_WAIT2",
        MIB_TCP_STATE_CLOSE_WAIT => "CLOSE_WAIT",
        MIB_TCP_STATE_CLOSING => "CLOSING",
        MIB_TCP_STATE_LAST_ACK => "LAST_ACK",
        MIB_TCP_STATE_TIME_WAIT => "TIME_WAIT",
        MIB_TCP_STATE_DELETE_TCB => "DELETE_TCB",
        _ => "UNKNOWN",
    };
    let remote = (state != "LISTEN").then_some(peer);
    (
        Endpoint {
            pid,
            protocol: Protocol::Tcp,
            local,
            remote,
            owner_birth: None,
        },
        state,
    )
}
fn udp(pid: u32, local: SocketAddr) -> Row {
    (
        Endpoint {
            pid,
            protocol: Protocol::Udp,
            local,
            remote: None,
            owner_birth: None,
        },
        "BOUND",
    )
}

/// Retry when sockets appear between the size check and the table read.
fn table(mut query: impl FnMut(*mut c_void, &mut u32) -> u32) -> io::Result<Vec<u32>> {
    let mut words = vec![0u32; 4096];
    for _ in 0..6 {
        let mut bytes = (words.len() * 4) as u32;
        match query(words.as_mut_ptr().cast(), &mut bytes) {
            0 => return Ok(words),
            ERROR_NO_DATA => return Ok(vec![0]),
            ERROR_INSUFFICIENT_BUFFER if bytes <= 128 * 1024 * 1024 => {
                words.resize((bytes as usize).div_ceil(4), 0);
            }
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::Error::other(
        "socket table changed during all 6 retries",
    ))
}

// Only instantiated with Win32 OWNER_PID rows, which contain integers and byte
// arrays with alignment <= u32 and admit every bit pattern.
macro_rules! rows {
    ($api:ident, $af:ident, $class:ident, $table:ty, $row:ty, $r:ident, $make:expr, $out:ident) => {{
        // SAFETY: table supplies writable aligned storage of the advertised size.
        let data = table(|p, n| unsafe { $api(p, n, 0, $af.into(), $class, 0) }).map_err(|e| {
            io::Error::other(format!("{} {}: {e}", stringify!($api), stringify!($af)))
        })?;
        let offset = offset_of!($table, table);
        let count = data[0] as usize;
        if count > (data.len() * 4).saturating_sub(offset) / size_of::<$row>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inconsistent socket row count",
            ));
        }
        const {
            assert!(align_of::<$row>() <= align_of::<u32>());
        }
        // SAFETY: count was checked above. The SDK struct determines the start
        // offset, and the underlying allocation is live for this loop.
        let rows = unsafe {
            std::slice::from_raw_parts(data.as_ptr().byte_add(offset).cast::<$row>(), count)
        };
        for $r in rows {
            $out.push($make);
        }
    }};
}

pub(super) fn read() -> io::Result<Vec<Row>> {
    let mut out = Vec::new();
    rows!(
        GetExtendedTcpTable,
        AF_INET,
        TCP_TABLE_OWNER_PID_ALL,
        MIB_TCPTABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID,
        r,
        tcp(
            r.dwOwningPid,
            v4(r.dwLocalAddr, r.dwLocalPort),
            v4(r.dwRemoteAddr, r.dwRemotePort),
            r.dwState
        ),
        out
    );
    rows!(
        GetExtendedTcpTable,
        AF_INET6,
        TCP_TABLE_OWNER_PID_ALL,
        MIB_TCP6TABLE_OWNER_PID,
        MIB_TCP6ROW_OWNER_PID,
        r,
        tcp(
            r.dwOwningPid,
            v6(r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort),
            v6(r.ucRemoteAddr, r.dwRemoteScopeId, r.dwRemotePort),
            r.dwState
        ),
        out
    );
    rows!(
        GetExtendedUdpTable,
        AF_INET,
        UDP_TABLE_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID,
        r,
        udp(r.dwOwningPid, v4(r.dwLocalAddr, r.dwLocalPort)),
        out
    );
    rows!(
        GetExtendedUdpTable,
        AF_INET6,
        UDP_TABLE_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID,
        r,
        udp(
            r.dwOwningPid,
            v6(r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort)
        ),
        out
    );
    Ok(out)
}

/// Return only assigned local addresses, without interface descriptions.
pub fn local_ipv4() -> io::Result<Vec<Ipv4Addr>> {
    // SAFETY: table supplies aligned storage and the address API only writes
    // within the provided byte count. Parse the DWORD fields with bounds checks.
    let data = table(|p, n| unsafe { GetIpAddrTable(p.cast(), n, 0) })?;
    let start = offset_of!(MIB_IPADDRTABLE, table) / 4;
    let stride = size_of::<MIB_IPADDRROW_XP>() / 4;
    let n = data[0] as usize;
    if n > data.len().saturating_sub(start) / stride {
        return Err(io::Error::other("inconsistent IP table"));
    }
    let mut out = Vec::new();
    for row in data[start..].chunks_exact(stride).take(n) {
        let address = Ipv4Addr::from(row[offset_of!(MIB_IPADDRROW_XP, dwAddr) / 4].to_ne_bytes());
        if !address.is_unspecified() && !out.contains(&address) {
            out.push(address)
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_scope_and_listen_peer() {
        let local = v4(u32::from_ne_bytes([127, 0, 0, 1]), 443u16.to_be().into());
        assert_eq!(local.to_string(), "127.0.0.1:443");
        let remote = v6(
            std::net::Ipv6Addr::LOCALHOST.octets(),
            3u32.to_be(),
            80u16.to_be().into(),
        );
        assert_eq!(remote.to_string(), "[::1%3]:80");
        assert_eq!(tcp(1, local, remote, 2).0.remote, None);
        assert_eq!(udp(1, local).0.remote, None);
    }

    #[test]
    fn retries_and_propagates_errors() {
        let mut calls = 0;
        let data = table(|_, n| {
            calls += 1;
            if calls == 1 {
                *n = 32768;
                ERROR_INSUFFICIENT_BUFFER
            } else {
                0
            }
        })
        .unwrap();
        assert_eq!(data.len(), 8192);
        assert_eq!(table(|_, _| 5).unwrap_err().raw_os_error(), Some(5));
        assert!(table(|_, _| ERROR_INSUFFICIENT_BUFFER).is_err());
    }
}
