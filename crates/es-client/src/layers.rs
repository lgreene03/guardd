//! The events the main client subscribes to after its main list, each in a
//! call of its own. An event that a macOS lacks, or refuses, leaves its layer
//! off and is said so at the start, and the main list, which every decision
//! the daemon makes rests on, is never in question: a failed subscription
//! there ends the client, so a new event is never put in it.

use endpoint_sec::sys::es_event_type_t;

/// The events after the main list, in the order they are subscribed. An
/// event joins this list, never `es::subscriptions`'s. Two are R-035's: a
/// connection to the screen's or the clipboard's service, from macOS 14, and
/// an input device opened. R-018 reads a connection to another application's
/// helper from the first. The third is R-037's: an extended attribute removed.
/// The fourth is R-033's: a signal sent.
pub const LATER: [es_event_type_t; 4] = [
    es_event_type_t::ES_EVENT_TYPE_NOTIFY_XPC_CONNECT,
    es_event_type_t::ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN,
    es_event_type_t::ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR,
    es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL,
];

/// What subscribing to the later events came to.
#[derive(Debug, PartialEq, Eq)]
pub struct Subscribed {
    /// The events whose layer is on.
    pub on: Vec<es_event_type_t>,
    /// The events whose layer is off, and why.
    pub off: Vec<(es_event_type_t, String)>,
}

/// Subscribe to each of `later` on its own, through `subscribe`, which is
/// given that event alone; one the system refuses leaves the others as they
/// were.
pub fn subscribe_each(later: &[es_event_type_t], mut subscribe: impl FnMut(es_event_type_t) -> Result<(), String>) -> Subscribed {
    let mut done = Subscribed { on: Vec::new(), off: Vec::new() };
    for &event in later {
        match subscribe(event) {
            Ok(()) => done.on.push(event),
            Err(why) => done.off.push((event, why)),
        }
    }
    done
}

/// The line the start says it by, with events named by `name`: none when
/// nothing is subscribed after the main list, so the start-up is as it was.
pub fn line(done: &Subscribed, name: fn(&es_event_type_t) -> String) -> Option<String> {
    if done.on.is_empty() && done.off.is_empty() {
        return None;
    }
    let on: Vec<String> = done.on.iter().map(name).collect();
    let off: Vec<String> = done.off.iter().map(|(e, why)| format!("{} ({why})", name(e))).collect();
    Some(match (on.is_empty(), off.is_empty()) {
        (_, true) => format!("guardd: later layers on: {}.", on.join(", ")),
        (true, false) => format!("guardd: later layers off, which this macOS does not give: {}.", off.join(", ")),
        (false, false) => format!("guardd: later layers on: {}; off, which this macOS does not give: {}.", on.join(", "), off.join(", ")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(e: &es_event_type_t) -> String {
        format!("{e:?}")
    }

    /// Each event is subscribed on its own; one refused leaves the rest on,
    /// and is said to be off with its reason, never ending the client.
    #[test]
    fn each_later_event_is_subscribed_alone_and_one_refused_leaves_the_rest() {
        let events = [
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
        ];
        let mut calls = Vec::new();
        let done = subscribe_each(&events, |e| {
            calls.push(e);
            if e == es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK { Err("not on this macOS".to_owned()) } else { Ok(()) }
        });
        assert_eq!(calls, events, "one call for each, in order, each given that event alone");
        assert_eq!(done.on, [es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC, es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT]);
        assert_eq!(done.off, [(es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK, "not on this macOS".to_owned())]);
        let said = line(&done, named).unwrap();
        assert!(said.contains("on:") && said.contains("off") && said.contains("not on this macOS"), "{said}");
        // Every one refused, or every one given.
        let none = subscribe_each(&events, |_| Err("no".to_owned()));
        assert!(none.on.is_empty() && none.off.len() == 3);
        assert!(line(&none, named).unwrap().contains("off"));
        let all = subscribe_each(&events, |_| Ok(()));
        assert!(all.off.is_empty() && all.on.len() == 3);
        assert!(!line(&all, named).unwrap().contains("off"));
    }

    /// With no later event, nothing is subscribed and nothing is said, so
    /// the start-up is as it was.
    #[test]
    fn with_no_later_event_nothing_is_subscribed_or_said() {
        let mut calls = 0;
        let done = subscribe_each(&[], |_| {
            calls += 1;
            Ok(())
        });
        assert_eq!((calls, line(&done, named)), (0, None));
    }

    /// The download mark's removal and a signal are notices, made once each is
    /// done, so no program on the Mac waits for either.
    #[test]
    fn a_removed_attribute_and_a_signal_are_later_events_and_notices() {
        for event in [es_event_type_t::ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR, es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL] {
            assert!(LATER.contains(&event), "{event:?}");
        }
        assert!(LATER.iter().all(|e| format!("{e:?}").contains("NOTIFY_")));
    }

    /// The main list is the one it was: these are its events, in its order,
    /// as its source names them, and no later event is among them. A new
    /// event put in it fails here, since a refused one would end the client.
    /// `subscriptions` is private to the code that needs Endpoint Security, so
    /// this reads its source.
    #[test]
    fn the_main_list_is_unchanged_and_holds_no_later_event() {
        let es = include_str!("es.rs");
        let start = es.find("fn subscriptions(").expect("subscriptions");
        let body = &es[start..start + es[start..].find("\n}\n").expect("its end")];
        let named_in_it: Vec<&str> = body
            .split(|c: char| !(c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()))
            .filter(|w| w.starts_with("ES_EVENT_TYPE_"))
            .collect();
        assert_eq!(
            named_in_it,
            [
                "ES_EVENT_TYPE_AUTH_EXEC",
                "ES_EVENT_TYPE_NOTIFY_EXEC",
                "ES_EVENT_TYPE_NOTIFY_EXEC",
                "ES_EVENT_TYPE_NOTIFY_FORK",
                "ES_EVENT_TYPE_NOTIFY_EXIT",
                "ES_EVENT_TYPE_AUTH_OPEN",
                "ES_EVENT_TYPE_AUTH_LINK",
                "ES_EVENT_TYPE_AUTH_RENAME",
                "ES_EVENT_TYPE_AUTH_CLONE",
                "ES_EVENT_TYPE_AUTH_EXCHANGEDATA",
                "ES_EVENT_TYPE_NOTIFY_CLONE",
                "ES_EVENT_TYPE_AUTH_UIPC_CONNECT",
                "ES_EVENT_TYPE_AUTH_UIPC_BIND",
                "ES_EVENT_TYPE_NOTIFY_UIPC_BIND",
                "ES_EVENT_TYPE_AUTH_CREATE",
                "ES_EVENT_TYPE_AUTH_TRUNCATE",
                "ES_EVENT_TYPE_AUTH_COPYFILE",
                "ES_EVENT_TYPE_AUTH_UNLINK",
                "ES_EVENT_TYPE_AUTH_SETATTRLIST",
                "ES_EVENT_TYPE_AUTH_MOUNT",
                "ES_EVENT_TYPE_NOTIFY_MOUNT",
                "ES_EVENT_TYPE_NOTIFY_UNMOUNT",
                "ES_EVENT_TYPE_AUTH_REMOUNT",
                "ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN",
                "ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT",
            ]
        );
        for event in LATER {
            let name = format!("{event:?}");
            assert!(!named_in_it.iter().any(|n| name.contains(n)), "{name} is in the main list");
        }
    }

    /// The call is where the client is set up, after the main list's own.
    #[test]
    fn the_later_events_are_subscribed_where_the_client_is_set_up() {
        let es = include_str!("es.rs");
        let start = es.find("fn serve(").expect("serve");
        let body = &es[start..start + es[start..].find("\n}\n").expect("its end")];
        let main = body.find("client.subscribe(&subscriptions(").expect("the main list");
        let later = body.find("layers::subscribe_each(&layers::LATER").expect("the later events");
        assert!(main < later, "after the main list");
    }
}
