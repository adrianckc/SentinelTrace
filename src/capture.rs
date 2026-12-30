use sentineltrace::{
    packet,
    pcap::{self, Frame, Writer},
};
use serde_json::json;
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    net::Ipv4Addr,
};

#[derive(Default, Debug)]
pub struct Config {
    pub ip: Option<Ipv4Addr>,
    pub read: Option<String>,
    pub out: Option<String>,
    pub port: Option<u16>,
    pub peer: Option<std::net::IpAddr>,
    pub dns_port: Option<u16>,
    pub seconds: Option<u64>,
}
impl Config {
    pub fn active(&self) -> bool {
        self.ip.is_some() || self.read.is_some()
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.ip.is_some() && self.read.is_some() {
            return Err("choose --capture or --read".into());
        }
        if self
            .ip
            .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
        {
            return Err("use a specific local unicast address".into());
        }
        if self.seconds.is_some() && self.ip.is_none() {
            return Err("--seconds requires --capture".into());
        }
        if !self.active()
            && (self.port.is_some()
                || self.out.is_some()
                || self.peer.is_some()
                || self.dns_port.is_some())
        {
            return Err("packet output and filters require --read or --capture".into());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
fn live(_: Ipv4Addr, _: u64, _: impl FnMut(Frame) -> io::Result<()>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native capture requires Windows",
    ))
}
#[cfg(windows)]
use sentineltrace::windows::capture::live;

pub fn run(c: Config, json: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let (mut total, mut selected, mut undecoded) = (0u64, 0u64, 0u64);
    let mut output = None;
    let mut handle = |f: Frame| -> io::Result<()> {
        total += 1;
        let decoded = packet::decode(f.link, f.data, c.dns_port);
        if decoded.is_none() {
            undecoded += 1;
        }
        if let Some(ip) = c.peer
            && !decoded
                .as_ref()
                .is_some_and(|p| p.source.ip() == ip || p.destination.ip() == ip)
        {
            return Ok(());
        }
        if let Some(port) = c.port
            && !decoded
                .as_ref()
                .is_some_and(|p| p.source.port() == port || p.destination.port() == port)
        {
            return Ok(());
        }
        if let Some(path) = &c.out {
            if output.is_none() {
                output = Some(Writer::new(BufWriter::new(File::create_new(path)?))?);
            }
            if let Some(w) = &mut output {
                w.write(&f)?;
                if c.ip.is_some() {
                    w.flush()?;
                }
            }
        }
        selected += 1;
        if json {
            writeln!(
                stdout,
                "{}",
                json!({"event":"packet","unix_us":f.us,"link":f.link,"captured":f.data.len(),"original":f.original,"decoded":decoded})
            )?;
        } else if let Some(p) = decoded {
            write!(
                stdout,
                "{}us {} {} -> {}  {} bytes",
                f.us, p.protocol, p.source, p.destination, p.payload_bytes
            )?;
            if let Some(flags) = p.tcp_flags {
                write!(stdout, " flags=0x{flags:02x}")?;
            }
            if let Some(d) = p.dns {
                write!(
                    stdout,
                    "  DNS {} {} type={} rcode={} answers={}",
                    if d.response { "reply" } else { "query" },
                    d.name,
                    d.qtype,
                    d.rcode,
                    d.answers
                )?;
            }
            writeln!(stdout)?;
        } else {
            writeln!(
                stdout,
                "{}us link={} {} bytes (undecoded)",
                f.us,
                f.link,
                f.data.len()
            )?;
        }
        Ok(())
    };
    if let Some(path) = c.read {
        if path == "-" {
            pcap::read(io::stdin().lock(), &mut handle)?;
        } else {
            pcap::read(BufReader::new(File::open(path)?), &mut handle)?;
        }
    } else if let Some(ip) = c.ip {
        live(ip, c.seconds.unwrap_or(10), &mut handle)?;
    }
    if let Some(w) = &mut output {
        w.flush()?;
    }
    let saved = if output.is_some() { selected } else { 0 };
    let stats = json!({"event":"packet_stats","total":total,"selected":selected,"undecoded":undecoded,"saved":saved});
    writeln!(stdout, "{stats}")?;
    if c.out.is_some() && saved == 0 {
        return Err(io::Error::other("no matching packets; no file created"));
    }
    Ok(())
}
