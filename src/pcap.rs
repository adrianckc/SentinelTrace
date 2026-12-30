//! Bounded streaming reader and PCAPNG writer. Never infer packet bytes from ETW.
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};

const MAX: usize = 4 * 1024 * 1024;
const SECTION: u32 = 0x0a0d0d0a;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "inconsistent or unsupported capture format",
    )
}
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes(b[..2].try_into().unwrap())
}

pub struct Frame<'a> {
    pub link: u16,
    pub us: u64,
    pub original: u32,
    pub data: &'a [u8],
}

pub struct Writer<W> {
    out: W,
    ids: BTreeMap<u16, u32>,
}
impl<W: Write> Writer<W> {
    pub fn new(mut out: W) -> io::Result<Self> {
        for n in [SECTION, 28, 0x1a2b3c4d, 1, u32::MAX, u32::MAX, 28] {
            out.write_all(&n.to_le_bytes())?;
        }
        Ok(Self {
            out,
            ids: BTreeMap::new(),
        })
    }
    pub fn write(&mut self, f: &Frame) -> io::Result<()> {
        let len = f.data.len();
        if len > MAX - 32 || len > f.original as usize {
            return Err(invalid());
        }
        if !self.ids.contains_key(&f.link) {
            for n in [1, 20, u32::from(f.link), MAX as u32, 20] {
                self.out.write_all(&n.to_le_bytes())?;
            }
            self.ids.insert(f.link, self.ids.len() as u32);
        }
        let padding = (4 - len % 4) % 4;
        let size = (32 + len + padding) as u32;
        for n in [
            6,
            size,
            self.ids[&f.link],
            (f.us >> 32) as u32,
            f.us as u32,
            len as u32,
            f.original,
        ] {
            self.out.write_all(&n.to_le_bytes())?;
        }
        self.out.write_all(f.data)?;
        self.out.write_all(&[0; 3][..padding])?;
        self.out.write_all(&size.to_le_bytes())
    }
    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn next(r: &mut impl Read) -> io::Result<Option<u32>> {
    let mut buf = [0; 4];
    if r.read(&mut buf[..1])? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut buf[1..])?;
    Ok(Some(u32le(&buf)))
}

#[derive(Clone, Copy)]
struct Interface {
    link: u16,
    ticks: u64,
    offset: i64,
}
impl Interface {
    fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() < 8 {
            return Err(invalid());
        }
        let mut info = Self {
            link: u16le(b),
            ticks: 1_000_000,
            offset: 0,
        };
        let mut opts = &b[8..];
        while !opts.is_empty() {
            if opts.len() < 4 {
                return Err(invalid());
            }
            let kind = u16le(opts);
            let len = u16le(&opts[2..]) as usize;
            let value = opts.get(4..4 + len).ok_or_else(invalid)?;
            match kind {
                0 => break,
                9 if len == 1 => {
                    let n = value[0];
                    info.ticks = if n < 128 {
                        10u64.checked_pow(n.into())
                    } else {
                        1u64.checked_shl((n & 127).into())
                    }
                    .ok_or_else(invalid)?;
                }
                14 if len == 8 => info.offset = i64::from_le_bytes(value.try_into().unwrap()),
                9 | 14 => return Err(invalid()),
                _ => {}
            }
            opts = opts
                .get(4 + len.next_multiple_of(4)..)
                .ok_or_else(invalid)?;
        }
        Ok(info)
    }
}

pub fn read(mut r: impl Read, mut handle: impl FnMut(Frame) -> io::Result<()>) -> io::Result<()> {
    let magic = next(&mut r)?.ok_or_else(invalid)?;
    if matches!(magic, 0xa1b2c3d4 | 0xa1b23c4d) {
        let mut header = [0; 20];
        r.read_exact(&mut header)?;
        if u32le(&header) != 0x00040002 {
            return Err(invalid());
        }
        let link = u16le(&header[16..]);
        while let Some(sec) = next(&mut r)? {
            let mut meta = [0; 12];
            r.read_exact(&mut meta)?;
            let len = u32le(&meta[4..]) as usize;
            let original = u32le(&meta[8..]);
            let sub = u32le(&meta) / if magic == 0xa1b23c4d { 1000 } else { 1 };
            if len > MAX - 32 || len > original as usize || sub >= 1_000_000 {
                return Err(invalid());
            }
            let mut data = vec![0; len];
            r.read_exact(&mut data)?;
            handle(Frame {
                link,
                us: u64::from(sec) * 1_000_000 + u64::from(sub),
                original,
                data: &data,
            })?;
        }
        return Ok(());
    }
    if magic != SECTION {
        return Err(invalid());
    }
    let mut interfaces = Vec::new();
    let mut kind = magic;
    loop {
        let size = next(&mut r)?.ok_or_else(invalid)? as usize;
        if !(12..=MAX).contains(&size) || size % 4 != 0 {
            return Err(invalid());
        }
        let mut buf = vec![0; size - 8];
        r.read_exact(&mut buf)?;
        if u32le(&buf[size - 12..]) as usize != size {
            return Err(invalid());
        }
        let b = &buf[..size - 12];
        match kind {
            SECTION => {
                if b.len() < 16 || u32le(b) != 0x1a2b3c4d || u16le(&b[4..]) != 1 {
                    return Err(invalid());
                }
                interfaces.clear();
            }
            1 => {
                if interfaces.len() >= 4096 {
                    return Err(invalid());
                }
                interfaces.push(Interface::parse(b)?);
            }
            6 => {
                if b.len() < 20 {
                    return Err(invalid());
                }
                let info = interfaces.get(u32le(b) as usize).ok_or_else(invalid)?;
                let ts = (u64::from(u32le(&b[4..])) << 32) | u64::from(u32le(&b[8..]));
                let us = i128::from(ts) * 1_000_000 / i128::from(info.ticks)
                    + i128::from(info.offset) * 1_000_000;
                let cap = u32le(&b[12..]);
                let original = u32le(&b[16..]);
                if cap > original || cap as usize > b.len() - 20 {
                    return Err(invalid());
                }
                handle(Frame {
                    link: info.link,
                    us: us.try_into().map_err(|_| invalid())?,
                    original,
                    data: &b[20..20 + cap as usize],
                })?;
            }
            2 | 3 => return Err(invalid()),
            _ => {}
        }
        let Some(next_kind) = next(&mut r)? else {
            break;
        };
        kind = next_kind;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_bounds() {
        let mut bytes = Vec::new();
        let mut w = Writer::new(&mut bytes).unwrap();
        for n in 0..8 {
            w.write(&Frame {
                link: if n % 2 == 0 { 101 } else { 1 },
                us: 1 << 50,
                original: 10,
                data: &[1; 8][..n],
            })
            .unwrap();
        }
        let mut seen = 0;
        read(&bytes[..], |f| {
            assert_eq!(f.us, 1 << 50);
            assert_eq!(f.data.len(), seen);
            seen += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, 8);
        bytes.pop();
        assert!(read(&bytes[..], |_| Ok(())).is_err());
        bytes[4..8].fill(0xff);
        assert!(read(&bytes[..], |_| Ok(())).is_err());
    }
}
