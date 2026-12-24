//! `sd_notify` by hand: one datagram with `KEY=value` lines to the socket in
//! `$NOTIFY_SOCKET` (a path, or `@name` for an abstract socket). Only used
//! with `Type=notify` units, so no libsystemd is needed.

use std::time::Duration;

/// The messages the service sends.
pub fn ready(status: &str) -> String {
    format!("READY=1\nSTATUS={}", one_line(status))
}

pub fn status(status: &str) -> String {
    format!("STATUS={}", one_line(status))
}

pub fn stopping(status: &str) -> String {
    format!("STOPPING=1\nSTATUS={}", one_line(status))
}

/// Asks systemd to wait `by` longer for the current start/stop phase.
pub fn extend_timeout(by: Duration, status: &str) -> String {
    format!("EXTEND_TIMEOUT_USEC={}\nSTATUS={}", by.as_micros(), one_line(status))
}

/// A newline would end the message early.
fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

#[cfg(unix)]
pub struct Notifier {
    socket: std::os::unix::net::UnixDatagram,
    target: Target,
}

#[cfg(unix)]
enum Target {
    Path(std::path::PathBuf),
    #[cfg(target_os = "linux")]
    Abstract(Vec<u8>),
}

#[cfg(unix)]
impl Notifier {
    /// From `$NOTIFY_SOCKET`; `None` when not started by systemd with `Type=notify`.
    pub fn from_env() -> Option<Notifier> {
        let v = std::env::var_os("NOTIFY_SOCKET").filter(|v| !v.is_empty())?;
        Notifier::new(&v.to_string_lossy())
    }

    pub fn new(address: &str) -> Option<Notifier> {
        let target = match address.strip_prefix('@') {
            #[cfg(target_os = "linux")]
            Some(name) => Target::Abstract(name.as_bytes().to_vec()),
            #[cfg(not(target_os = "linux"))]
            Some(_) => return None,
            None if address.starts_with('/') => Target::Path(address.into()),
            None => return None,
        };
        let socket = std::os::unix::net::UnixDatagram::unbound().ok()?;
        Some(Notifier { socket, target })
    }

    /// Sends one message; failures are not worth stopping for.
    pub fn send(&self, message: &str) {
        let r = match &self.target {
            Target::Path(p) => self.socket.send_to(message.as_bytes(), p),
            #[cfg(target_os = "linux")]
            Target::Abstract(name) => {
                use std::os::linux::net::SocketAddrExt;
                match std::os::unix::net::SocketAddr::from_abstract_name(name) {
                    Ok(addr) => self.socket.send_to_addr(message.as_bytes(), &addr),
                    Err(e) => Err(e),
                }
            }
        };
        if let Err(e) = r {
            eprintln!("sd_notify failed: {e}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn messages_are_single_lines_per_key() {
        assert_eq!(ready("up"), "READY=1\nSTATUS=up");
        assert_eq!(stopping("a\nb"), "STOPPING=1\nSTATUS=a b");
        assert_eq!(extend_timeout(Duration::from_secs(30), "x"), "EXTEND_TIMEOUT_USEC=30000000\nSTATUS=x");
        assert_eq!(status("hi"), "STATUS=hi");
    }

    #[test]
    fn datagrams_arrive_on_a_path_socket() {
        let dir = std::env::temp_dir().join(format!("vc-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let _ = std::fs::remove_file(&path);
        let server = UnixDatagram::bind(&path).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = Notifier::new(path.to_str().unwrap()).unwrap();
        n.send(&ready("serving"));
        n.send(&stopping("bye"));
        n.send(&extend_timeout(Duration::from_secs(5), "waiting"));
        let mut buf = [0u8; 256];
        let mut got = Vec::new();
        for _ in 0..3 {
            let len = server.recv(&mut buf).unwrap();
            got.push(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        assert_eq!(got, ["READY=1\nSTATUS=serving", "STOPPING=1\nSTATUS=bye", "EXTEND_TIMEOUT_USEC=5000000\nSTATUS=waiting"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn datagrams_arrive_on_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("vc-notify-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let server = UnixDatagram::bind_addr(&addr).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = Notifier::new(&format!("@{name}")).unwrap();
        n.send("READY=1");
        let mut buf = [0u8; 64];
        let len = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"READY=1");
    }

    #[test]
    fn bad_addresses_are_refused() {
        assert!(Notifier::new("relative/path").is_none());
        assert!(Notifier::new("").is_none());
    }
}
