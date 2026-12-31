//! Test helpers shared by the modules' tests.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use crate::http::Endpoint;

/// Held by each test that starts a child process, and by each test whose
/// result depends on which processes hold one of its sockets. On macOS the
/// standard library marks a socket close-on-exec only after making it, and
/// `Command` does not ask that every descriptor be closed in the child, so a
/// child another test starts in that moment keeps a copy of the socket, and
/// the peer check, which judges every holder of the server's end, then
/// fails closed on the child (shown 3 times in 400 loaded runs of this binary).
static SPAWN: Mutex<()> = Mutex::new(());

/// Takes [`SPAWN`] for the rest of the caller's scope. A test that panicked
/// while holding it does not stop the others.
pub fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN.lock().unwrap_or_else(|e| e.into_inner())
}

/// A server on 127.0.0.1 that reads one request and answers with `reply`,
/// after `delay`. Returns the endpoint and, once joined, the request it read.
pub fn serve(reply: Vec<u8>, delay: Duration) -> (Endpoint, thread::JoinHandle<String>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        // Read the head, then the body by its Content-Length.
        loop {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some(end) = text.find("\r\n\r\n") {
                let len: usize = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                if got.len() >= end + 4 + len {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        thread::sleep(delay);
        let _ = s.write_all(&reply);
        String::from_utf8_lossy(&got).to_string()
    });
    (Endpoint { host: "127.0.0.1".into(), port }, handle)
}

/// A 200 response carrying `body` with a Content-Length.
pub fn ok(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// A 200 response carrying `body` in chunks of at most `size` bytes.
pub fn ok_chunked(body: &str, size: usize) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for chunk in body.as_bytes().chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// The JSON body of a request `serve` read.
pub fn body_of(request: &str) -> serde_json::Value {
    let (_, body) = request.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(body).unwrap()
}
