//! The model interface, and the backends behind it.
//!
//! `Model` is the only thing the rest of the analyser knows about a model:
//! it is given a fixed system prompt, the untrusted content as a JSON
//! document, and the JSON schema the answer must match, within a deadline
//! and a cap on output tokens, and returns the model's answer as text. The
//! answer is checked by `judge::parse`, never by a backend, so no backend
//! can widen what is accepted.
//!
//! Two backends talk to a server on this Mac, over loopback only, and only
//! once the process at the other end is the configured server
//! (`crate::http`, `crate::peer`): Ollama's own API and the OpenAI-compatible
//! chat completions shape. Backend `off` asks no model at all. A hosted
//! backend would be another implementation of the trait; it is not built.

use std::fmt;
use std::time::Instant;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::{self, HttpError, Server};

/// The most a model server's response may hold. An answer is a few hundred
/// bytes; the envelope around it a few hundred more.
pub const MAX_RESPONSE_BYTES: u64 = 256 * 1024;

/// What a model is asked.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    /// Fixed instructions, the same for every call.
    pub system: String,
    /// The untrusted content, a JSON document. It is passed as the user's
    /// message, never spliced into the instructions.
    pub content: String,
    /// The JSON schema the answer must match.
    pub schema: Value,
}

/// The limits of one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// When the call is abandoned, however far it has got.
    pub deadline: Instant,
    /// The most tokens the model may write.
    pub max_tokens: u32,
}

/// Why a model gave no answer.
#[derive(Debug)]
pub enum ModelError {
    Http(HttpError),
    /// The server answered, but not in its API's shape.
    Shape(String),
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModelError::Http(e) => write!(f, "{e}"),
            ModelError::Shape(m) => write!(f, "unexpected reply: {m}"),
        }
    }
}

impl std::error::Error for ModelError {}

/// A model the analyser can ask. One call at a time; the analyser never
/// calls it from two threads at once, but a backend must be safe to share.
pub trait Model: Send + Sync {
    /// Which backend, model and server, for the findings' record.
    fn id(&self) -> String;
    /// Ask, and return the model's answer as text.
    fn ask(&self, ask: &Ask, budget: &Budget) -> Result<String, ModelError>;
}

/// Ollama's own API, `POST /api/chat` with `stream` false and `format` set to
/// the answer's JSON schema. Request and response as documented in
/// `docs/api.md` of the ollama/ollama repository, “Generate a chat
/// completion” (parameters `model`, `messages`, `format`, `options`,
/// `stream`) and its “Chat request (Structured outputs)” example, whose
/// response carries the answer in `message.content`. The output cap is
/// `options.num_predict`, a Modelfile parameter the same page's `options`
/// example sets.
pub struct Ollama {
    pub server: Server,
    pub model: String,
}

#[derive(Deserialize)]
struct OllamaReply {
    message: OllamaMessage,
}

#[derive(Deserialize)]
struct OllamaMessage {
    content: String,
}

impl Ollama {
    fn body(&self, ask: &Ask, budget: &Budget) -> Value {
        json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": ask.system},
                {"role": "user", "content": ask.content},
            ],
            "stream": false,
            "format": ask.schema,
            "options": {"temperature": 0, "num_predict": budget.max_tokens},
        })
    }
}

impl Model for Ollama {
    fn id(&self) -> String {
        format!("ollama:{}@{}", self.model, self.server.endpoint.authority())
    }

    fn ask(&self, ask: &Ask, budget: &Budget) -> Result<String, ModelError> {
        let body = serde_json::to_vec(&self.body(ask, budget)).map_err(|e| ModelError::Shape(e.to_string()))?;
        let reply = http::post_json(&self.server, "/api/chat", &body, budget.deadline, MAX_RESPONSE_BYTES)
            .map_err(ModelError::Http)?;
        let reply: OllamaReply = serde_json::from_slice(&reply).map_err(|e| ModelError::Shape(e.to_string()))?;
        Ok(reply.message.content)
    }
}

/// The OpenAI-compatible chat completions shape, `POST /v1/chat/completions`,
/// that llama.cpp's server, LM Studio and MLX servers serve. The request
/// uses `response_format` in OpenAI's wrapper form, `{"type":
/// "json_schema", "json_schema": {"name", "strict", "schema"}}`, which
/// llama.cpp's server documents as accepted (`tools/server/README.md` of the
/// ggml-org/llama.cpp repository, “POST /v1/chat/completions”), and
/// `max_tokens`; the answer is in `choices[0].message.content`, as that
/// page's example reads it. Ollama serves the same shape and lists
/// `response_format` and `max_tokens` as supported
/// (`docs/api/openai-compatibility.mdx` of the ollama/ollama repository).
/// LM Studio's and MLX servers' support is unverified.
pub struct OpenAi {
    pub server: Server,
    pub model: String,
}

#[derive(Deserialize)]
struct Completion {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ChoiceMessage,
}

#[derive(Deserialize)]
struct ChoiceMessage {
    #[serde(default)]
    content: Option<String>,
}

impl OpenAi {
    fn body(&self, ask: &Ask, budget: &Budget) -> Value {
        json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": ask.system},
                {"role": "user", "content": ask.content},
            ],
            "stream": false,
            "temperature": 0,
            "max_tokens": budget.max_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "judgement", "strict": true, "schema": ask.schema},
            },
        })
    }
}

impl Model for OpenAi {
    fn id(&self) -> String {
        format!("openai:{}@{}", self.model, self.server.endpoint.authority())
    }

    fn ask(&self, ask: &Ask, budget: &Budget) -> Result<String, ModelError> {
        let body = serde_json::to_vec(&self.body(ask, budget)).map_err(|e| ModelError::Shape(e.to_string()))?;
        let reply = http::post_json(&self.server, "/v1/chat/completions", &body, budget.deadline, MAX_RESPONSE_BYTES)
            .map_err(ModelError::Http)?;
        let reply: Completion = serde_json::from_slice(&reply).map_err(|e| ModelError::Shape(e.to_string()))?;
        reply
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| ModelError::Shape("no choice with content".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{body_of, ok, ok_chunked, serve};
    use std::time::Duration;

    fn ask() -> Ask {
        Ask {
            system: "fixed instructions".into(),
            content: r#"{"sample":["/Users/a/.x"]}"#.into(),
            schema: json!({"type": "object"}),
        }
    }

    fn budget() -> Budget {
        Budget { deadline: Instant::now() + Duration::from_secs(10), max_tokens: 321 }
    }

    #[test]
    fn ollama_sends_its_chat_shape_and_reads_message_content() {
        let reply = r#"{"model":"m","created_at":"2026-01-01T00:00:00Z","message":{"role":"assistant","content":"{\"verdict\":\"ordinary\"}"},"done_reason":"stop","done":true}"#;
        let (endpoint, server) = serve(ok(reply), Duration::ZERO);
        let m = Ollama { server: Server::anyone(endpoint.clone()), model: "qwen2.5-coder:latest".into() };
        assert_eq!(m.ask(&ask(), &budget()).unwrap(), r#"{"verdict":"ordinary"}"#);
        assert_eq!(m.id(), format!("ollama:qwen2.5-coder:latest@127.0.0.1:{}", endpoint.port));
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /api/chat HTTP/1.1\r\n"));
        let body = body_of(&request);
        assert_eq!(body["model"], "qwen2.5-coder:latest");
        assert_eq!(body["stream"], false);
        assert_eq!(body["format"], json!({"type": "object"}));
        assert_eq!(body["options"]["num_predict"], 321);
        assert_eq!(body["messages"][0], json!({"role": "system", "content": "fixed instructions"}));
        // The content goes as the user's message, as given, never into the
        // instructions.
        assert_eq!(body["messages"][1]["role"], "user");
        assert_eq!(body["messages"][1]["content"], ask().content);
    }

    #[test]
    fn openai_sends_the_chat_completions_shape_and_reads_the_first_choice() {
        let reply = r#"{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"verdict\":\"suspicious\"}"},"finish_reason":"stop"}]}"#;
        let (endpoint, server) = serve(ok_chunked(reply, 17), Duration::ZERO);
        let m = OpenAi { server: Server::anyone(endpoint), model: "local".into() };
        assert_eq!(m.ask(&ask(), &budget()).unwrap(), r#"{"verdict":"suspicious"}"#);
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
        let body = body_of(&request);
        assert_eq!(body["max_tokens"], 321);
        assert_eq!(body["response_format"]["type"], "json_schema");
        assert_eq!(body["response_format"]["json_schema"]["schema"], json!({"type": "object"}));
        assert_eq!(body["messages"][1]["content"], ask().content);
    }

    #[test]
    fn a_reply_in_the_wrong_shape_is_an_error() {
        let (endpoint, server) = serve(ok(r#"{"choices":[]}"#), Duration::ZERO);
        let m = OpenAi { server: Server::anyone(endpoint), model: "local".into() };
        assert!(matches!(m.ask(&ask(), &budget()), Err(ModelError::Shape(_))));
        server.join().unwrap();
        let (endpoint, server) = serve(ok(r#"{"response":"text"}"#), Duration::ZERO);
        let m = Ollama { server: Server::anyone(endpoint), model: "m".into() };
        assert!(matches!(m.ask(&ask(), &budget()), Err(ModelError::Shape(_))));
        server.join().unwrap();
    }
}
