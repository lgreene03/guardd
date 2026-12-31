//! What a listener hands its handler, fed mutated messages as any process
//! may send them, not only as [`Client`] does: a request string of any
//! bytes, a request of another type or under another key, none, and keys
//! besides.

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::Arc;

use super::*;
use crate::fuzz::{self, Target};

unsafe extern "C" {
    fn xpc_string_create(string: *const c_char) -> Object;
    fn xpc_data_create(bytes: *const c_void, length: usize) -> Object;
    fn xpc_int64_create(value: i64) -> Object;
    fn xpc_dictionary_set_value(dictionary: Object, key: *const c_char, value: Object);
    fn xpc_connection_send_message_with_reply_sync(connection: Object, message: Object) -> Object;
}

const LIMIT: usize = 4096;

/// What the handler was handed, and by whom, as its reply.
fn told(peer: Peer, r: Request<'_>) -> String {
    let what = match r {
        Request::Text(t) => format!("text:{t}"),
        Request::TooLong(n) => format!("long:{n}"),
        Request::Missing => "missing".to_owned(),
    };
    format!("{}:{what}", peer.pid)
}

/// A connection to a listener that sends whatever message it is given.
struct Raw(Object);

// SAFETY: an XPC connection may be used from any thread.
unsafe impl Send for Raw {}
unsafe impl Sync for Raw {}

impl Raw {
    fn to(listener: &Listener) -> Raw {
        // SAFETY: the listener is live; the endpoint is ours, released once
        // the connection is made from it; the connection has its handler
        // before it is activated.
        unsafe {
            let endpoint = Owned(xpc_endpoint_create(listener.conn));
            let conn = xpc_connection_create_from_endpoint(endpoint.0);
            let events = block(|_| {});
            xpc_connection_set_event_handler(conn, &events);
            xpc_connection_activate(conn);
            Raw(conn)
        }
    }

    /// The reply's string to `message`, or none.
    fn send(&self, message: &Owned) -> Option<String> {
        // SAFETY: the message is a live dictionary of ours; the reply is
        // ours, read and released here.
        unsafe {
            let reply = Owned(xpc_connection_send_message_with_reply_sync(self.0, message.0));
            if reply.0.is_null() || xpc_get_type(reply.0) != type_dictionary() {
                return None;
            }
            let p = xpc_dictionary_get_string(reply.0, REPLY.as_ptr());
            (!p.is_null()).then(|| CStr::from_ptr(p).to_string_lossy().into_owned())
        }
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        // SAFETY: ours, and released once, here.
        unsafe {
            xpc_connection_cancel(self.0);
            xpc_release(self.0);
        }
    }
}

/// The handler is handed a request string as its bytes read, measured and
/// left unread past its limit, and anything else as no request; every
/// message is answered, the listener serving on.
#[test]
fn a_request_is_handed_on_only_as_the_string_it_is() {
    let handler: Arc<Handler> = Arc::new(told);
    let listener = Listener::anonymous(Limits { request: LIMIT, peers: 4 }, None, handler, Arc::new(|_| {})).unwrap();
    let raw = Raw::to(&listener);
    let corpus = vec![b"\x00{\"v\":1,\"op\":\"status\"}".to_vec(), b"\x01{\"v\":1,\"op\":\"blocks\",\"limit\":5}".to_vec(), b"\x05caf\xc3\xa9 \xff".to_vec()];
    fuzz::run(Target::new("xpc-request", corpus), move |bytes| {
        let _listener = &listener;
        let (&shape, rest) = bytes.split_first().unwrap_or((&0, &[]));
        let shape = shape % 6;
        let text: Vec<u8> = rest.iter().copied().take_while(|&b| b != 0).collect();
        let s = CString::new(text.clone()).expect("no NUL");
        // SAFETY: every object is ours and released as it goes; a
        // dictionary keeps its own reference to each value set in it.
        let message = unsafe {
            let m = Owned(xpc_dictionary_create(ptr::null(), ptr::null(), 0));
            let value = Owned(match shape {
                0 | 5 => xpc_string_create(s.as_ptr()),
                1 => xpc_data_create(rest.as_ptr().cast(), rest.len()),
                2 => xpc_int64_create(rest.len() as i64),
                3 => xpc_dictionary_create(ptr::null(), ptr::null(), 0),
                _ => ptr::null_mut(),
            });
            if !value.0.is_null() {
                xpc_dictionary_set_value(m.0, if shape == 5 { c"requests".as_ptr() } else { REQUEST.as_ptr() }, value.0);
            }
            let besides = Owned(xpc_string_create(s.as_ptr()));
            xpc_dictionary_set_value(m.0, c"reply".as_ptr(), besides.0);
            m
        };
        let what = match shape {
            0 if text.len() > LIMIT => format!("long:{}", text.len()),
            0 => format!("text:{}", String::from_utf8_lossy(&text)),
            _ => "missing".to_owned(),
        };
        assert_eq!(raw.send(&message), Some(format!("{}:{what}", std::process::id())));
    });
}
