//! `guard hook claude` and `guard hook codex`: tell the agent why Guard
//! refused something. Before a tool call it marks the call's start with
//! `guardd` by its `tool_use_id`; after it, it asks for the session's refusals
//! during the call and hands their words to the agent as `additionalContext`. Enforcement never depends on it: on any failure it
//! gives the agent nothing, says why on standard error and ends well, and it
//! never holds a call up longer than [`BEGIN_LIMIT`].

use std::io::Read;
use std::time::Duration;

use control::protocol::{self, CallError, Op, Reply, Request};
use model::AgentKind;
use serde::Deserialize;

use crate::words;

/// The hook after a tool call waits for `guardd` at most this long.
pub const LIMIT: Duration = Duration::from_millis(1500);
/// The hook before a tool call, which holds the call up, waits at most this
/// long.
pub const BEGIN_LIMIT: Duration = Duration::from_millis(500);
/// The most of the agent's input the hook keeps and parses.
const MAX_INPUT: u64 = 1 << 20;
/// The most it reads past that, unkept, so a write that never ends cannot
/// hold it.
const MAX_DRAIN: u64 = 8 << 20;

#[derive(Deserialize, Default)]
struct Input {
    #[serde(default)]
    hook_event_name: Option<String>,
    /// The agent's id for the tool call, the same before and after it.
    #[serde(default)]
    tool_use_id: Option<String>,
}

/// What to ask `guardd` for this input of `agent`'s, and how long to wait;
/// None for nothing to ask.
fn request(agent: AgentKind, input: &Input) -> Option<(Request, Duration)> {
    let call = input.tool_use_id.as_deref().filter(|id| protocol::is_call_id(id));
    let (req, limit) = match (input.hook_event_name.as_deref(), call) {
        (Some("PreToolUse"), Some(id)) => (Request::for_call(Op::Begin, id), BEGIN_LIMIT),
        // Before a call with no id there is nothing to mark.
        (Some("PreToolUse"), None) => return None,
        (_, Some(id)) => (Request::for_call(Op::Why, id), LIMIT),
        (_, None) => (Request::new(Op::Why), LIMIT),
    };
    Some((Request { agent: Some(agent), ..req }, limit))
}

/// The answer `call` gives to `req`, asked again without the agent's name
/// where the daemon is an older one that does not know it.
fn ask(req: &Request, call: impl Fn(&Request) -> Result<Reply, CallError>) -> Result<Reply, CallError> {
    match call(req) {
        Err(CallError::Refused(e)) if e.starts_with(protocol::NOT_A_REQUEST) => call(&Request { agent: None, ..req.clone() }),
        answer => answer,
    }
}

/// The JSON for Claude Code, or None when there is nothing to say.
pub fn output(event: &str, message: &str) -> Option<String> {
    if message.is_empty() {
        return None;
    }
    // additionalContext is only read for the tool events.
    let event = match event {
        "PostToolUse" | "PostToolUseFailure" => event,
        _ => "PostToolUseFailure",
    };
    Some(
        serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": event,
                "additionalContext": message,
            }
        })
        .to_string(),
    )
}

/// The agent's input, or None when it is not whole, valid JSON.
fn parse(raw: &[u8]) -> Option<Input> {
    serde_json::from_slice(raw).ok()
}

/// The value of `hook_event_name` in the first bytes of the input, where
/// agents send it, ahead of the tool's input and output.
fn event_in(prefix: &[u8]) -> Option<&str> {
    let key = b"\"hook_event_name\"";
    let at = prefix.windows(key.len()).position(|w| w == key)? + key.len();
    let rest = prefix[at..].trim_ascii_start().strip_prefix(b":")?.trim_ascii_start().strip_prefix(b"\"")?;
    let name = std::str::from_utf8(&rest[..rest.iter().position(|&c| c == b'"')?]).ok()?;
    name.bytes().all(|c| c.is_ascii_alphabetic()).then_some(name)
}

/// What to make of input longer than [`MAX_INPUT`], which cannot be parsed.
/// Before a call, nothing: there is no id to mark it by. After one, as a
/// large tool output makes it, ask the way that needs no call id, so the
/// agent is still told of a refusal.
fn overflow(prefix: &[u8]) -> Option<Input> {
    let event = event_in(prefix);
    let before = match event {
        Some(e) => e == "PreToolUse",
        None => prefix.windows(10).any(|w| w == b"PreToolUse"),
    };
    (!before).then(|| Input {
        hook_event_name: event.map(str::to_owned),
        tool_use_id: None,
    })
}

/// Read the agent's input: up to [`MAX_INPUT`] kept, then at most
/// [`MAX_DRAIN`] more read and dropped so the agent's write does not fail.
fn read_input(mut r: impl Read) -> Option<Input> {
    let mut raw = Vec::new();
    let _ = (&mut r).take(MAX_INPUT + 1).read_to_end(&mut raw);
    if raw.len() as u64 <= MAX_INPUT {
        return parse(&raw);
    }
    let _ = std::io::copy(&mut r.take(MAX_DRAIN), &mut std::io::sink());
    overflow(&raw)
}

/// The refusals `reply` tells of, or why there are none to be had. A call
/// outside every session is no fault: Guard has nothing to tell it.
fn told(reply: Result<Reply, CallError>) -> Result<Vec<protocol::Block>, Option<String>> {
    match reply {
        Ok(Reply::Why { blocks }) => Ok(blocks),
        Ok(_) => Ok(Vec::new()),
        Err(CallError::Refused(e)) if [protocol::BEGIN_OUTSIDE, protocol::WHY_OUTSIDE].contains(&e.as_str()) => Err(None),
        Err(e) => Err(Some(e.to_string())),
    }
}

/// Read `agent`'s input, ask `guardd`, print the explanation if any.
pub fn run(agent: AgentKind) {
    let Some(input) = read_input(std::io::stdin().lock()) else {
        return;
    };
    let Some((req, limit)) = request(agent, &input) else {
        return;
    };
    let blocks = match told(ask(&req, |r| crate::channel::call(r, limit))) {
        Ok(blocks) => blocks,
        Err(why) => {
            if let Some(why) = why {
                model::stderr_line!("guard: {why}");
            }
            return;
        }
    };
    let event = input.hook_event_name.unwrap_or_default();
    let home = words::home();
    if let Some(out) = output(&event, &words::agent_messages(&blocks, home.as_deref())) {
        println!("{out}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Over a real socket: refusals are told to the agent, a call outside
    /// every session is no fault, and any other failure is said.
    #[test]
    fn a_hook_says_why_it_was_told_nothing() {
        use crate::answer::tests::asked;
        let req = Request::new(Op::Why);
        let line = |r: Reply| Some(protocol::reply_line(r).into_bytes());
        let refused = |e: &str| line(Reply::Error { error: e.into() });
        assert_eq!(told(asked("why", &req, line(Reply::Why { blocks: Vec::new() }))), Ok(Vec::new()));
        for outside in [protocol::BEGIN_OUTSIDE, protocol::WHY_OUTSIDE] {
            assert_eq!(told(asked("why", &req, refused(outside))), Err(None), "{outside}");
        }
        assert_eq!(told(asked("why", &req, refused("no"))), Err(Some("guardd refused the request: no".into())));
        assert_eq!(told(asked("why", &req, None)), Err(Some("reading guardd's reply: none came in time".into())));
    }

    #[test]
    fn nothing_to_explain_prints_nothing() {
        assert_eq!(output("PostToolUseFailure", ""), None);
    }

    fn input(json: &str) -> Input {
        serde_json::from_str(json).unwrap()
    }

    fn request(input: &Input) -> Option<(Request, Duration)> {
        super::request(AgentKind::Codex, input)
    }

    /// `req`, as Codex's hook sends it.
    fn codexs(req: Request) -> Request {
        Request { agent: Some(AgentKind::Codex), ..req }
    }

    /// A daemon that does not know the agent's name in a request refuses it
    /// whole, and is asked as one of its own time was.
    #[test]
    fn an_older_daemon_is_asked_again_without_the_agents_name() {
        let asked = std::cell::RefCell::new(Vec::new());
        let older = |r: &Request| {
            asked.borrow_mut().push(r.agent);
            match r.agent {
                Some(_) => Err(CallError::Refused(format!("{}: unknown field `agent`", protocol::NOT_A_REQUEST))),
                None => Ok(Reply::Why { blocks: Vec::new() }),
            }
        };
        let req = codexs(Request::for_call(Op::Why, "toolu_01A"));
        assert_eq!(told(ask(&req, older)), Ok(Vec::new()));
        assert_eq!(*asked.borrow(), [Some(AgentKind::Codex), None]);
        // Nothing else is asked twice.
        let times = std::cell::Cell::new(0);
        let outside = |_: &Request| {
            times.set(times.get() + 1);
            Err(CallError::Refused(protocol::WHY_OUTSIDE.into()))
        };
        assert_eq!((told(ask(&req, outside)), times.get()), (Err(None), 1));
    }

    #[test]
    fn before_a_call_it_begins_the_call_and_after_it_asks_for_that_call() {
        let pre = request(&input(r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"toolu_01A"}"#));
        assert_eq!(pre, Some((codexs(Request::for_call(Op::Begin, "toolu_01A")), BEGIN_LIMIT)));
        for event in ["PostToolUse", "PostToolUseFailure"] {
            let post = request(&input(&format!(r#"{{"hook_event_name":"{event}","tool_use_id":"toolu_01A"}}"#)));
            assert_eq!(post, Some((codexs(Request::for_call(Op::Why, "toolu_01A")), LIMIT)), "{event}");
        }
        // No id, or one no agent would give: before, nothing; after, it asks
        // without one.
        assert_eq!(request(&input(r#"{"hook_event_name":"PreToolUse"}"#)), None);
        assert_eq!(request(&input(r#"{"hook_event_name":"PreToolUse","tool_use_id":"a b"}"#)), None);
        assert_eq!(request(&input(r#"{"hook_event_name":"PostToolUse"}"#)), Some((codexs(Request::new(Op::Why)), LIMIT)));
        assert_eq!(request(&Input::default()), Some((codexs(Request::new(Op::Why)), LIMIT)));
    }

    /// Input that is cut short or not JSON is not acted on at all, so a
    /// PreToolUse that could not be read never becomes a question.
    #[test]
    fn input_it_cannot_read_whole_is_not_acted_on() {
        let whole = br#"{"hook_event_name":"PreToolUse","tool_use_id":"toolu_01A"}"#;
        assert!(parse(whole).is_some());
        assert!(parse(&whole[..whole.len() - 1]).is_none());
        assert!(parse(b"").is_none());
        assert!(parse(b"not json").is_none());
        assert!(parse(br#"{}"#).is_some());
    }

    /// Input too long to keep: after a call the hook still asks, without a
    /// call id; before one it does nothing. It never reads without end.
    #[test]
    fn input_too_long_to_keep_is_still_answered_after_a_call_and_never_holds_the_hook() {
        let big = "x".repeat(2 << 20);
        let post = format!(r#"{{"session_id":"s","hook_event_name" : "PostToolUse","tool_use_id":"toolu_01A","tool_response":"{big}"}}"#);
        let input = read_input(post.as_bytes()).expect("asked");
        assert_eq!(input.hook_event_name.as_deref(), Some("PostToolUse"));
        assert_eq!(request(&input), Some((codexs(Request::new(Op::Why)), LIMIT)));

        let pre = format!(r#"{{"hook_event_name":"PreToolUse","tool_use_id":"toolu_01A","tool_input":"{big}"}}"#);
        assert!(read_input(pre.as_bytes()).is_none(), "nothing to mark without an id");
        // With the event's key not found, PreToolUse anywhere in what was
        // kept is enough to do nothing.
        let unnamed = format!(r#"{{"event":"PreToolUse","tool_input":"{big}"}}"#);
        assert!(read_input(unnamed.as_bytes()).is_none());
        let unknown = read_input(format!(r#"{{"tool_response":"{big}"}}"#).as_bytes()).expect("asked");
        assert_eq!(request(&unknown), Some((codexs(Request::new(Op::Why)), LIMIT)));

        // An input that never ends: the hook stops reading and still asks.
        let endless = br#"{"hook_event_name":"PostToolUseFailure","tool_response":""#.chain(std::io::repeat(b'x'));
        let input = read_input(endless).expect("asked");
        assert_eq!(input.hook_event_name.as_deref(), Some("PostToolUseFailure"));
        assert_eq!(input.tool_use_id, None);

        // Input that fits is parsed whole.
        let small = read_input(&br#"{"hook_event_name":"PostToolUse","tool_use_id":"toolu_01A"}"#[..]).expect("parsed");
        assert_eq!(small.tool_use_id.as_deref(), Some("toolu_01A"));
        assert_eq!(event_in(br#"{"hook_event_name": "Post Tool"}"#), None, "only a plain name");
    }

    #[test]
    fn the_explanation_goes_to_claude_as_additional_context_for_the_event_that_ran() {
        let msg = "Guard blocked cat from reading ~/.aws/credentials (rule R-001).";
        let v: serde_json::Value = serde_json::from_str(&output("PostToolUse", msg).unwrap()).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert_eq!(v["hookSpecificOutput"]["additionalContext"], msg);
        let v: serde_json::Value = serde_json::from_str(&output("", msg).unwrap()).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUseFailure");
    }
}
