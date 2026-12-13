use crate::model::{ProbeStatus, SocketEntry};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Actively probe a listening TCP socket with a fast TCP connect + optional HTTP HEAD check.
pub fn probe_socket(entry: &SocketEntry, timeout_ms: u64) -> ProbeStatus {
    if !entry.proto.is_tcp() {
        return ProbeStatus {
            ok: true,
            latency_ms: 0.0,
            summary: "UDP bound".to_string(),
        };
    }

    let connect_ip: IpAddr = match entry.local_ip.parse::<IpAddr>() {
        Ok(ip) if ip.is_unspecified() => {
            if ip.is_ipv6() {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            }
        }
        Ok(ip) => ip,
        Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };

    let addr = SocketAddr::new(connect_ip, entry.port);
    let dur = Duration::from_millis(timeout_ms.max(100));
    let started = Instant::now();

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, dur) else {
        return ProbeStatus {
            ok: false,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            summary: "TCP connect failed".to_string(),
        };
    };

    let tcp_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));

    let req = format!("HEAD / HTTP/1.0\r\nHost: localhost:{}\r\n\r\n", entry.port);
    if stream.write_all(req.as_bytes()).is_ok() {
        let mut buf = [0u8; 256];
        if let Ok(n) = stream.read(&mut buf) {
            if n > 0 {
                let text = String::from_utf8_lossy(&buf[..n]);
                let first_line = text.lines().next().unwrap_or("").trim();
                if first_line.starts_with("HTTP/") {
                    let status = first_line.split_whitespace().nth(1).unwrap_or("?");
                    return ProbeStatus {
                        ok: true,
                        latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                        summary: format!("HTTP {status}"),
                    };
                }
                if first_line.starts_with("SSH-") {
                    return ProbeStatus {
                        ok: true,
                        latency_ms: tcp_ms,
                        summary: first_line.to_string(),
                    };
                }
            }
        }
    }

    ProbeStatus {
        ok: true,
        latency_ms: tcp_ms,
        summary: "TCP OK".to_string(),
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
