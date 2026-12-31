//! Optional companion to a packet capture. This code runs in the ordinary
//! process. The elevated worker never receives the PID, an archive path,
//! a database handle or an analyst's notes.
use crate::{
    source::{Mode, Start},
    store::{Lines, Recording, Store, invalid},
};
use sentineltrace::{
    tree::Node,
    windows::{self, etw::Session},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub pid: u32,
    pub birth: String,
}

impl Target {
    pub fn check(&self, req: &Start) -> io::Result<Node> {
        if req.mode != Mode::Packet
            || self.pid == 0
            || self.birth.is_empty()
            || self.birth.len() > 32
        {
            return Err(invalid(crate::locale::label(
                "封包配對需要一個有效的程序實例。",
                "Packet pairing requires a valid process instance.",
            )));
        }
        windows::process_tree(Some(self.pid))?
            .into_iter()
            .find(|n| n.process.pid == self.pid && n.process.birth.as_ref() == Some(&self.birth))
            .ok_or_else(|| {
                invalid(crate::locale::label(
                    "指定配對程序已退出或身份改變。",
                    "The paired process has exited or its identity changed.",
                ))
            })
    }
}

fn filtered(req: &Start, v: &Value) -> bool {
    let addr = |k: &str| v[k].as_str()?.parse::<SocketAddr>().ok();
    let (Some(a), Some(b)) = (addr("local"), addr("remote")) else {
        return false;
    };
    let either =
        |ip: std::net::Ipv4Addr| a.ip().to_canonical() == ip || b.ip().to_canonical() == ip;
    req.ip.is_some_and(either)
        && req.peer.is_none_or(either)
        && req.port.is_none_or(|p| a.port() == p || b.port() == p)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

pub struct Observer {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<io::Result<Recording>>>,
}

impl Observer {
    pub fn start(req: Start, target: Target) -> io::Result<Self> {
        let actor = target.check(&req)?;
        let from = now();
        let trace = Session::network_stream(Some(target.pid))?;
        let stop = Arc::new(AtomicBool::new(false));
        let end = stop.clone();
        let worker = thread::Builder::new()
            .name("sentinel-network-pair".into())
            .spawn(move || observe(req, target, actor, from, trace, end))?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
    pub fn finish(mut self) -> io::Result<Recording> {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().map_err(|_| {
            invalid(crate::locale::label(
                "配對程序意外中止。",
                "Paired process aborted unexpectedly.",
            ))
        })?
    }
}
impl Drop for Observer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn observe(
    req: Start,
    target: Target,
    actor: Node,
    from: u64,
    mut trace: Session,
    stop: Arc<AtomicBool>,
) -> io::Result<Recording> {
    let pid = target.pid;
    let mut source = Store::new(
        "basic",
        format!(
            "{} {pid}",
            crate::locale::label("配對觀察 · PID", "Pairing observation · PID")
        ),
        true,
        req.seconds,
    );
    source.note = crate::locale::label("只收集符合封包範圍的指定 PID 網絡 ETW，未收集 DNS Client 或其他程序。","Only network ETW for the specified PIDs within packet scope was collected; DNS Client and other processes were not.").into();
    source.row(
        &json!({"event":"basic_start","event_unix_us":from,"pid":pid,"birth":target.birth,
        "network_etw":true,"packet_scope":{"interface":req.ip,"port":req.port,"peer":req.peer}}),
    )?;
    source.row(
        &json!({"event":"process_present","event_unix_us":from,"actor":actor,
        "process":actor.process,"pid":pid,"category":"process","sequence":1}),
    )?;
    let mut seq = 1;
    let mut stats = Value::Null;
    let mut lines = Lines::new(|mut v: Value| {
        if v["event"] == "etw_stats" {
            stats = v;
            return Ok(());
        }
        if v["pid"] == pid
            && filtered(&req, &v)
            && v["event_unix_us"].as_u64().is_some_and(|n| n >= from)
        {
            seq += 1;
            v["sequence"] = seq.into();
            v["category"] = "network".into();
            source.row(&v)?
        }
        Ok(())
    });
    let mut verified = from;
    let mut next = Instant::now();
    let deadline = next + Duration::from_secs(req.seconds + 3);
    let mut samples = 1;
    let mut ended = false;
    loop {
        let done = stop.load(Ordering::Acquire) || Instant::now() >= deadline;
        if done || Instant::now() >= next {
            let before = now();
            if target.check(&req).is_err() || before < verified {
                ended = true;
                break;
            }
            samples += 1;
            verified = before;
            next = Instant::now() + Duration::from_millis(400);
        }
        if done {
            break;
        }
        trace.drain(&mut lines, true)?;
        thread::sleep(Duration::from_millis(30));
    }
    trace.finish(&mut lines, true)?;
    lines.complete()?;
    source.row(
        &json!({"event":"basic_stats","network_etw":stats,"events":seq,
        "samples":samples,"verified_until_us":verified,"target_exited":ended}),
    )?;
    source.finish(Ok(()));
    source.recording()
}
#[cfg(test)]
mod tests {
    use super::*;
    use sentineltrace::history::{Database, Filter};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    // Windows assigns ephemeral ports separately for TCP and UDP. A port
    // selected by TCP may already be in use or reserved on the UDP side.
    fn loopback_pair() -> io::Result<(TcpListener, UdpSocket)> {
        for attempt in 1..=16 {
            let server = TcpListener::bind("127.0.0.1:0")?;
            match UdpSocket::bind(server.local_addr()?) {
                Ok(udp) => return Ok((server, udp)),
                Err(e) if attempt < 16 && matches!(e.raw_os_error(), Some(10013 | 10048)) => {
                    eprintln!("Retrying loopback port pair after UDP bind failed: {e}");
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    #[test]
    #[ignore = "Windows network ETW, bounded PID and its own loopback port only"]
    fn local_companion_network_events() {
        let pid = std::process::id();
        let birth = windows::process_tree(Some(pid)).unwrap()[0]
            .process
            .birth
            .clone()
            .unwrap();
        let (server, udp) = loopback_pair().unwrap();
        let addr = server.local_addr().unwrap();
        let req:Start=serde_json::from_value(json!({"mode":"packet","seconds":4,"ip":"127.0.0.1","peer":"127.0.0.1","port":addr.port()})).unwrap();
        let observer = Observer::start(
            req,
            Target {
                pid,
                birth: birth.clone(),
            },
        )
        .unwrap();
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let (_peer, _) = server.accept().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(addr).unwrap();
        let mut bytes = [0; 16];
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        tx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        tx.send(b"ST06-LOOP").unwrap();
        let (n, src) = udp.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], b"ST06-LOOP");
        udp.send_to(&bytes[..n], src).unwrap();
        assert_eq!(tx.recv(&mut bytes).unwrap(), n);
        let tcp_addr = tcp.local_addr().unwrap();
        thread::sleep(Duration::from_millis(400));
        let recording = observer.finish().unwrap();
        let mut db = Database::memory().unwrap();
        db.save(&[recording], "").unwrap();
        let rows = db
            .search(&Filter {
                category: "network".into(),
                ..Filter::default()
            })
            .unwrap();
        let items = rows["items"].as_array().unwrap();
        let ops: Vec<_> = items.iter().map(|v| v["event"].as_str().unwrap()).collect();
        println!("Scoped observation types {ops:?}");
        assert!(items.iter().all(|v| v["pid"] == pid
            && v["birth"] == birth
            && v["detail"].as_str().unwrap().contains(&addr.to_string())));
        for (name, endpoint) in [
            ("etw_tcp_connect", tcp_addr),
            ("etw_udp_send", src),
            ("etw_udp_receive", src),
        ] {
            assert!(
                items.iter().any(|r| r["event"] == name
                    && r["detail"]
                        .as_str()
                        .unwrap()
                        .contains(&endpoint.to_string())),
                "missing {name}"
            );
        }
    }
}
