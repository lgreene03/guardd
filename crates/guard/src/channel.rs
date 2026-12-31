//! How `guard` reaches `guardd` for one request: the XPC control service
//! first, and the control socket, which carries the same protocol, whenever
//! the service gives no answer of its own; what only the socket answers
//! (`protocol::socket_only`) goes there at once, and `GUARD_CHANNEL=service`
//! or `socket` forces one way.

use std::time::{Duration, Instant};

use control::protocol::{self, CallError, Reply, Request};
use model::Slot;

/// Which way to ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// The service, then the socket if the service gives no answer.
    Either,
    Service,
    Socket,
}

impl Way {
    /// From `GUARD_CHANNEL`'s value; anything else is [`Way::Either`].
    pub fn from_env(value: Option<&str>) -> Way {
        match value {
            Some("service") => Way::Service,
            Some("socket") => Way::Socket,
            _ => Way::Either,
        }
    }
}

/// The socket's time when the service gave none back, at the least.
const SOCKET_AT_LEAST: Duration = Duration::from_millis(200);

/// One request, one reply, the way `GUARD_CHANNEL` says or else either. A
/// refusal is always [`CallError::Refused`], never a reply.
pub fn call(req: &Request, timeout: Duration) -> Result<Reply, CallError> {
    call_by(Way::from_env(std::env::var("GUARD_CHANNEL").ok().as_deref()), req, timeout)
}

/// One request, one reply, by `way`.
pub fn call_by(way: Way, req: &Request, timeout: Duration) -> Result<Reply, CallError> {
    call_via(way, req, timeout, service, protocol::call)
}

/// [`call_by`], with the socket at `path`, for a test's own daemon.
#[cfg(test)]
pub(crate) fn call_at(way: Way, path: &std::path::Path, req: &Request, timeout: Duration) -> Result<Reply, CallError> {
    call_via(way, req, timeout, service, |r, t| protocol::call_at(path, r, t))
}

/// [`call_by`], asking the service by `service` and the socket by `socket`.
fn call_via(
    way: Way,
    req: &Request,
    timeout: Duration,
    service: impl Fn(&Request, Duration) -> Service,
    socket: impl Fn(&Request, Duration) -> Result<Reply, CallError>,
) -> Result<Reply, CallError> {
    match way {
        Way::Socket => socket(req, timeout),
        Way::Service => match service(req, timeout) {
            Service::Answer(r) => r,
            Service::Unavailable(e) => Err(e),
            Service::Retired => Err(CallError::Refused(protocol::RETIRED.to_owned())),
        },
        Way::Either if protocol::socket_only(req.op) => socket(req, timeout),
        Way::Either => {
            let start = Instant::now();
            match service(req, timeout / 2) {
                Service::Answer(r) => r,
                Service::Unavailable(_) | Service::Retired => socket(req, timeout.saturating_sub(start.elapsed()).max(SOCKET_AT_LEAST)),
            }
        }
    }
}

/// What the service made of a request. One lives for one call, on the stack,
/// so its size does not matter. Off macOS there is no service, so it is
/// never an answer.
#[allow(clippy::large_enum_variant)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
enum Service {
    /// Its answer, which the socket would give too.
    Answer(Result<Reply, CallError>),
    /// No answer of its own, and why: ask the socket.
    Unavailable(CallError),
    /// Its daemon has retired, which is no answer either: ask the socket, for
    /// a request meant for any daemon.
    Retired,
}

/// What a reply line from the service means for the caller.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn read(line: &str) -> Service {
    match protocol::parse_reply(line) {
        Ok(Reply::Error { error }) if error == protocol::RETIRED => Service::Retired,
        Ok(Reply::Error { error }) if error == protocol::UNKNOWN_CALLER => {
            Service::Unavailable(CallError::NoAnswer(format!("the control service {error}")))
        }
        Ok(r) => Service::Answer(r.unless_refused()),
        Err(e) => Service::Unavailable(CallError::Unreadable(format!("the control service's reply: {e}"))),
    }
}

/// The control service to ask, given what `active-slot` read as: the active
/// slot's own, or the base one where no slot is named, as in a Guard
/// installed before slots, or where the file is not root's alone.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn service_asked(active: Result<String, String>) -> String {
    control::slot::control_service(control::slot::named(active))
}

/// One request, one reply, from the control service of `slot` alone: not the
/// active slot's, and never the socket, which belongs to whichever daemon is
/// the one that enforces and tells, so that what is said is of one daemon
/// and no other. A service that gives no answer is an error, and a daemon that
/// has retired answers [`protocol::RETIRED`] as an error reply, which is for the
/// caller to read.
pub fn call_slot(slot: Slot, req: &Request, timeout: Duration) -> Result<Reply, CallError> {
    call_slot_via(slot, req, timeout, service_at)
}

/// [`call_slot`], asking the service named by `ask`.
fn call_slot_via(slot: Slot, req: &Request, timeout: Duration, ask: impl Fn(&str, &Request, Duration) -> Service) -> Result<Reply, CallError> {
    let name = control::slot::service(slot);
    match ask(&name, req, timeout) {
        Service::Answer(r) => r,
        Service::Retired => Ok(Reply::Error { error: protocol::RETIRED.to_owned() }),
        Service::Unavailable(CallError::NotRunning(e)) => Err(CallError::NotRunning(format!("{name}: {e}"))),
        Service::Unavailable(e) => Err(CallError::NoAnswer(format!("{name}: {e}"))),
    }
}

#[cfg(target_os = "macos")]
fn service(req: &Request, timeout: Duration) -> Service {
    service_at(&service_asked(control::slot::read_active()), req, timeout)
}

#[cfg(target_os = "macos")]
fn service_at(name: &str, req: &Request, timeout: Duration) -> Service {
    let client = match xpc::Client::privileged(name, None) {
        Ok(c) => c,
        Err(e) => return Service::Unavailable(CallError::NoAnswer(e.to_string())),
    };
    match client.call(&protocol::request_line(req), timeout, protocol::MAX_REPLY) {
        Ok(line) => read(&line),
        Err(e @ xpc::Error::NoService(_)) => Service::Unavailable(CallError::NotRunning(format!("{name} is not answering: {e}"))),
        Err(e @ (xpc::Error::Interrupted | xpc::Error::Timeout)) => {
            Service::Unavailable(CallError::NoAnswer(format!("{name} is not answering: {e}")))
        }
        Err(e @ xpc::Error::Failed(_)) => Service::Answer(Err(CallError::Unreadable(format!("guardd's control service: {e}")))),
        Err(e) => Service::Answer(Err(CallError::NoAnswer(format!("guardd's control service: {e}")))),
    }
}

#[cfg(not(target_os = "macos"))]
fn service(_: &Request, _: Duration) -> Service {
    Service::Unavailable(CallError::NoAnswer("there is no control service off macOS".into()))
}

#[cfg(not(target_os = "macos"))]
fn service_at(_: &str, _: &Request, _: Duration) -> Service {
    Service::Unavailable(CallError::NoAnswer("there is no control service off macOS".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::protocol::Op;

    #[test]
    fn guard_channel_picks_one_way_or_else_either() {
        assert_eq!(Way::from_env(Some("service")), Way::Service);
        assert_eq!(Way::from_env(Some("socket")), Way::Socket);
        assert_eq!(Way::from_env(None), Way::Either);
        assert_eq!(Way::from_env(Some("xpc")), Way::Either);
    }

    #[test]
    fn what_only_the_socket_answers_never_goes_to_the_service() {
        let t = Duration::from_secs(1);
        let service = |_: &Request, _: Duration| Service::Answer(Ok(Reply::Heartbeat));
        let socket = |_: &Request, _: Duration| Ok(Reply::Watching);
        for op in [Op::Begin, Op::Why, Op::Watch, Op::Exposure, Op::Phrase, Op::Noticed] {
            assert!(matches!(call_via(Way::Either, &Request::new(op), t, service, socket), Ok(Reply::Watching)), "{op:?}");
        }
        for op in [Op::Status, Op::Blocks] {
            assert!(matches!(call_via(Way::Either, &Request::new(op), t, service, socket), Ok(Reply::Heartbeat)), "{op:?}");
        }
    }

    /// The service asked is the active slot's own, and the base one only where
    /// `active-slot` names none: not there, not root's alone, or anything but
    /// a slot's name.
    #[test]
    fn the_service_asked_is_the_active_slots_else_the_base_one() {
        assert_eq!(service_asked(Ok("a\n".into())), "local.guard.control.a");
        assert_eq!(service_asked(Ok("b\n".into())), "local.guard.control.b");
        assert_eq!(service_asked(Ok("b".into())), "local.guard.control.b");
        for none in [Err("No such file or directory".to_owned()), Err("the file is owned by uid 501".into()), Ok(String::new()), Ok("c\n".into()), Ok("a\nb\n".into()), Ok("a/..\n".into())] {
            assert_eq!(service_asked(none.clone()), control::paths::SERVICE, "{none:?}");
        }
    }

    /// A service that gives no answer of its own, as a slot's does while no
    /// daemon is in it, sends the request to the socket, which the daemon in
    /// either slot serves at the one path; one that answers is never asked
    /// twice, and a request the socket alone answers never asks the service.
    #[test]
    fn a_service_that_does_not_answer_sends_the_request_to_the_socket() {
        use std::cell::Cell;
        let asked = (Cell::new(0), Cell::new(0));
        let unavailable = |_: &Request, _: Duration| {
            asked.0.set(asked.0.get() + 1);
            Service::Unavailable(CallError::NotRunning("local.guard.control.b is not answering".into()))
        };
        let answering = |_: &Request, _: Duration| {
            asked.0.set(asked.0.get() + 1);
            Service::Answer(Ok(Reply::Heartbeat))
        };
        let socket = |_: &Request, _: Duration| {
            asked.1.set(asked.1.get() + 1);
            Ok(Reply::Heartbeat)
        };
        let status = Request::new(Op::Status);
        let t = Duration::from_secs(1);
        let counts = || (asked.0.replace(0), asked.1.replace(0));
        assert!(matches!(call_via(Way::Either, &status, t, unavailable, socket), Ok(Reply::Heartbeat)));
        assert_eq!(counts(), (1, 1), "the service first, then the socket");
        assert!(matches!(call_via(Way::Either, &status, t, answering, socket), Ok(Reply::Heartbeat)));
        assert_eq!(counts(), (1, 0), "an answer from the service is the answer");
        assert!(matches!(call_via(Way::Either, &Request::new(Op::Watch), t, unavailable, socket), Ok(Reply::Heartbeat)));
        assert_eq!(counts(), (0, 1), "a request only the socket answers never asks the service");
        assert!(matches!(call_via(Way::Socket, &status, t, unavailable, socket), Ok(Reply::Heartbeat)));
        assert_eq!(counts(), (0, 1));
        assert!(call_via(Way::Service, &status, t, unavailable, socket).is_err(), "forced to the service, none answering is an error");
        assert_eq!(counts(), (1, 0), "and the socket is not asked");
    }

    /// A request for one daemon asks that slot's own service by its name and
    /// nothing else, whichever slot `active-slot` names: a service that gives
    /// no answer is an error naming it, with no socket to fall back to, whose
    /// answer would be the other daemon's; and one that has retired says so.
    #[test]
    fn a_request_for_one_slot_asks_that_slots_service_alone() {
        use std::cell::RefCell;
        let t = Duration::from_secs(1);
        let status = Request::new(Op::Status);
        let asked = RefCell::new(Vec::new());
        let answering = |name: &str, _: &Request, _: Duration| {
            asked.borrow_mut().push(name.to_owned());
            Service::Answer(Ok(Reply::Heartbeat))
        };
        assert!(matches!(call_slot_via(Slot::B, &status, t, answering), Ok(Reply::Heartbeat)));
        assert!(matches!(call_slot_via(Slot::A, &status, t, answering), Ok(Reply::Heartbeat)));
        assert_eq!(*asked.borrow(), ["local.guard.control.b", "local.guard.control.a"], "each slot's own service, by name");
        let none = |_: &str, _: &Request, _: Duration| Service::Unavailable(CallError::NotRunning("not answering".into()));
        let Err(CallError::NotRunning(why)) = call_slot_via(Slot::B, &status, t, none) else { panic!("an error") };
        assert!(why.contains("local.guard.control.b") && why.contains("not answering"), "{why}");
        let retired = |_: &str, _: &Request, _: Duration| Service::Retired;
        assert!(matches!(call_slot_via(Slot::A, &status, t, retired), Ok(Reply::Error { error }) if error == protocol::RETIRED), "a daemon that has retired is told as it says");
    }

    #[test]
    fn the_socket_is_asked_when_the_service_cannot_tell_who_asked_or_answers_nonsense() {
        let unknown = protocol::reply_line(Reply::Error {
            error: protocol::UNKNOWN_CALLER.into(),
        });
        assert!(matches!(read(&unknown), Service::Unavailable(_)));
        assert!(matches!(read(""), Service::Unavailable(_)), "an empty reply, as from a handler that panicked");
        let retired = protocol::reply_line(Reply::Error { error: protocol::RETIRED.into() });
        assert!(matches!(read(&retired), Service::Retired), "a daemon that has retired is no answer either");
        let refused = protocol::reply_line(Reply::Error { error: "no".into() });
        assert!(matches!(read(&refused), Service::Answer(Err(CallError::Refused(e))) if e == "no"));
        assert!(matches!(read(&protocol::reply_line(Reply::Heartbeat)), Service::Answer(Ok(Reply::Heartbeat))));
    }
}
