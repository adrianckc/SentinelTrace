//! Receive IPv4 packets on one local interface. No promiscuous mode or driver.
use crate::pcap::Frame;
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    os::windows::io::{FromRawSocket, OwnedSocket},
    ptr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Networking::WinSock::*;

fn error() -> io::Error {
    // SAFETY: read the calling thread's last Winsock error immediately.
    let code = unsafe { WSAGetLastError() };
    if code == WSAEACCES {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows raw IP capture requires Administrator (WSAEACCES 10013); --etw and --read do not require a raw socket",
        );
    }
    io::Error::from_raw_os_error(code)
}

pub fn live(
    ip: Ipv4Addr,
    seconds: u64,
    handle: impl FnMut(Frame) -> io::Result<()>,
) -> io::Result<()> {
    live_controlled(
        ip,
        seconds,
        || {
            eprintln!("Capturing IPv4 for {seconds}s on {ip}");
            Ok(())
        },
        || false,
        handle,
    )
}

pub fn live_controlled(
    ip: Ipv4Addr,
    seconds: u64,
    ready: impl FnOnce() -> io::Result<()>,
    stop_requested: impl Fn() -> bool,
    mut handle: impl FnMut(Frame) -> io::Result<()>,
) -> io::Result<()> {
    // Initialize Winsock through std::net. Only the raw socket receives packets.
    let _init = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    // SAFETY: non-inheritable socket, no optional protocol info or callbacks.
    let raw = unsafe {
        WSASocketW(
            AF_INET.into(),
            SOCK_RAW,
            IPPROTO_IP,
            ptr::null(),
            0,
            WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED,
        )
    };
    if raw == INVALID_SOCKET {
        return Err(error());
    }
    // SAFETY: sole owner. All returns, including errors, close the capture socket.
    let _socket = unsafe { OwnedSocket::from_raw_socket(raw as _) };
    let mut addr = SOCKADDR_IN {
        sin_family: AF_INET,
        ..Default::default()
    };
    addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    let mode = RCVALL_IPLEVEL;
    let mut returned = 0;
    let timeout = 100u32;
    // SAFETY: pointers reference initialized inputs/outputs for synchronous calls.
    unsafe {
        if bind(
            raw,
            ptr::from_ref(&addr).cast(),
            size_of::<SOCKADDR_IN>() as i32,
        ) != 0
        {
            return Err(error());
        }
        if setsockopt(
            raw,
            SOL_SOCKET,
            SO_RCVTIMEO,
            ptr::from_ref(&timeout).cast(),
            4,
        ) != 0
        {
            return Err(error());
        }
        if WSAIoctl(
            raw,
            SIO_RCVALL,
            ptr::from_ref(&mode).cast(),
            4,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            None,
        ) != 0
        {
            return Err(error());
        }
    }
    let stop = Instant::now() + Duration::from_secs(seconds);
    let mut buffer = vec![0; 65535];
    ready()?;
    while !stop_requested() && Instant::now() < stop {
        // SAFETY: receive up to the initialized buffer length, no retained pointer.
        let n = unsafe { recv(raw, buffer.as_mut_ptr(), buffer.len() as i32, 0) };
        if n == SOCKET_ERROR {
            let err = error();
            if err.kind() == io::ErrorKind::TimedOut {
                continue;
            }
            return Err(err);
        }
        let us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_micros() as u64;
        handle(Frame {
            link: 101,
            original: n as u32,
            us,
            data: &buffer[..n as usize],
        })?;
    }
    Ok(())
}
