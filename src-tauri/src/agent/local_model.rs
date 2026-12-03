//! First provider slice: text-only inference against an operator-selected local
//! OpenAI-compatible server. Never forward agent credentials or tool results.

use crate::{agent::AgentState, navigation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;

const MAX_PROMPT_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_TEXT_BYTES: usize = 32 * 1024;
const DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ModelError {
    #[error("Invalid model prompt")]
    InvalidPrompt,
    #[error("Local inference capacity exceeded")]
    Busy,
    #[error("Local inference provider unavailable")]
    Unavailable,
    #[error("Local inference provider timed out")]
    Timeout,
    #[error("Invalid local inference response")]
    InvalidResponse,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Completion {
    pub message: String,
    pub finish_reason: String,
}

pub(crate) struct LocalModelProvider {
    client: reqwest::Client,
    endpoint: String,
    model: String,
    slots: Semaphore,
}

impl LocalModelProvider {
    /// Opt-in only at trusted application startup. No caller-supplied URL.
    pub(crate) fn from_env() -> Result<Option<Self>, String> {
        match std::env::var("SECURITY_AGENT_LOCAL_MODEL") {
            Ok(model) => Self::new(model, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 11434)).map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err("Invalid local model configuration".into()),
        }
    }

    fn new(model: String, address: SocketAddrV4) -> Result<Self, String> {
        if *address.ip() != Ipv4Addr::LOCALHOST
            || model.is_empty()
            || model.len() > 128
            || !model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
        {
            return Err("Invalid local model configuration".into());
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(DEADLINE)
            .build()
            .map_err(|_| "Cannot initialize local inference client")?;
        Ok(Self {
            client,
            endpoint: format!("http://{address}/v1/chat/completions"),
            model,
            slots: Semaphore::new(2),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(address: SocketAddrV4) -> Self {
        Self::new("fixture-model".into(), address).unwrap()
    }

    pub(crate) async fn complete(&self, prompt: &str) -> Result<Completion, ModelError> {
        if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT_BYTES {
            return Err(ModelError::InvalidPrompt);
        }
        let _slot = self.slots.try_acquire().map_err(|_| ModelError::Busy)?;
        tokio::time::timeout(DEADLINE, self.request(prompt))
            .await
            .map_err(|_| ModelError::Timeout)?
    }

    async fn request(&self, prompt: &str) -> Result<Completion, ModelError> {
        // No tools, chat history, bearer, Keychain data or caller headers.
        let payload = json!({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": false,
            "max_tokens": 1024
        });
        let bytes = self.request_bytes(&payload).await?;
        parse_completion(&bytes)
    }

    pub(super) async fn structured_request(&self, payload: &Value) -> Result<Vec<u8>, ModelError> {
        let _slot = self.slots.try_acquire().map_err(|_| ModelError::Busy)?;
        tokio::time::timeout(DEADLINE, self.request_bytes(payload))
            .await
            .map_err(|_| ModelError::Timeout)?
    }

    pub(super) fn model_name(&self) -> &str {
        &self.model
    }

    // Trusted immutable destination used by the actual HTTP request.
    pub(super) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn request_bytes(&self, payload: &Value) -> Result<Vec<u8>, ModelError> {
        let body = serde_json::to_vec(payload).map_err(|_| ModelError::InvalidPrompt)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(ModelError::InvalidPrompt);
        }
        let mut response = self
            .client
            .post(&self.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;
        if !response.status().is_success() {
            return Err(ModelError::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(ModelError::InvalidResponse);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(bytes.len()) {
                return Err(ModelError::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

/// The native desktop is another caller of the same provider instance and
/// concurrency budget as authenticated loopback HTTP, not a second client.
#[tauri::command]
pub(crate) async fn chat_text(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<AgentState>>,
    message: String,
) -> Result<Completion, String> {
    navigation::ensure_privileged_webview(&window)?;
    state.ensure_running()?;
    let epoch = state.gate.current_epoch()?;
    let _lease = state.gate.dispatch_for_epoch(epoch).await?;
    state.ensure_running()?;
    let result = complete_native_text(state.local_model.as_ref(), &message).await;
    state.ensure_running()?;
    state.gate.ensure_epoch(epoch)?;
    result
}

async fn complete_native_text(
    provider: Option<&LocalModelProvider>,
    message: &str,
) -> Result<Completion, String> {
    let provider = provider.ok_or("No local inference provider configured")?;
    provider
        .complete(message)
        .await
        .map_err(|error| error.to_string())
}

fn transport_error(error: reqwest::Error) -> ModelError {
    if error.is_timeout() {
        ModelError::Timeout
    } else {
        ModelError::Unavailable
    }
}

#[derive(Deserialize)]
struct ProviderResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
    finish_reason: String,
}

#[derive(Deserialize)]
struct Message {
    role: String,
    content: Option<String>,
    tool_calls: Option<Vec<Value>>,
    function_call: Option<Value>,
}

fn parse_completion(bytes: &[u8]) -> Result<Completion, ModelError> {
    // Serde structs can also accept positional sequences. Explicitly
    // require the OpenAI-compatible object envelopes before typed decoding.
    // Duplicate keys (even in ignored metadata) must never be ambiguous.
    let value = crate::tools::mcp_wire::decode_unique_with_limit(bytes, MAX_RESPONSE_BYTES)
        .map_err(|_| ModelError::InvalidResponse)?;
    let choices = value
        .as_object()
        .and_then(|root| root.get("choices"))
        .and_then(Value::as_array)
        .ok_or(ModelError::InvalidResponse)?;
    let [choice] = choices.as_slice() else {
        return Err(ModelError::InvalidResponse);
    };
    if !choice
        .as_object()
        .and_then(|choice| choice.get("message"))
        .is_some_and(Value::is_object)
    {
        return Err(ModelError::InvalidResponse);
    }
    let response: ProviderResponse =
        serde_json::from_value(value).map_err(|_| ModelError::InvalidResponse)?;
    let [choice] = response.choices.as_slice() else {
        return Err(ModelError::InvalidResponse);
    };
    if choice.message.role != "assistant"
        || choice
            .message
            .tool_calls
            .as_ref()
            .is_some_and(|calls| !calls.is_empty())
        || choice.message.function_call.is_some()
        || !matches!(choice.finish_reason.as_str(), "stop" | "length")
    {
        return Err(ModelError::InvalidResponse);
    }
    let message = choice
        .message
        .content
        .as_ref()
        .filter(|text| !text.trim().is_empty() && text.len() <= MAX_TEXT_BYTES)
        .ok_or(ModelError::InvalidResponse)?;
    Ok(Completion {
        message: message.clone(),
        finish_reason: choice.finish_reason.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, routing::post, Json, Router};
    use tokio::net::TcpListener;

    async fn fixture(router: Router) -> (LocalModelProvider, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("expected IPv4 fixture");
        };
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (LocalModelProvider::for_test(address), task)
    }

    #[tokio::test]
    async fn native_text_uses_configured_provider_and_fixed_error_classes() {
        assert_eq!(
            complete_native_text(None, "hello").await.unwrap_err(),
            "No local inference provider configured"
        );
        let router = Router::new().route(
            "/v1/chat/completions",
            post(|Json(body): Json<Value>| async move {
                assert_eq!(
                    body["messages"],
                    json!([{"role": "user", "content": "hello"}])
                );
                assert!(body.get("tools").is_none());
                Json(json!({"choices": [{
                    "message": {"role": "assistant", "content": "native fixture"},
                    "finish_reason": "length"
                }]}))
            }),
        );
        let (provider, task) = fixture(router).await;
        let answer = complete_native_text(Some(&provider), "hello")
            .await
            .unwrap();
        assert_eq!(answer.message, "native fixture");
        assert_eq!(answer.finish_reason, "length");
        assert_eq!(
            complete_native_text(Some(&provider), " ")
                .await
                .unwrap_err(),
            "Invalid model prompt"
        );
        let _slots = provider.slots.try_acquire_many(2).unwrap();
        assert_eq!(
            complete_native_text(Some(&provider), "hello")
                .await
                .unwrap_err(),
            "Local inference capacity exceeded"
        );
        task.abort();
    }

    #[tokio::test]
    async fn genuine_http_request_returns_only_assistant_text() {
        let router = Router::new().route(
            "/v1/chat/completions",
            post(
                |headers: axum::http::HeaderMap, Json(body): Json<Value>| async move {
                    assert!(!headers.contains_key("authorization"));
                    assert!(!headers.contains_key("cookie"));
                    assert_eq!(
                        body,
                        json!({
                            "model": "fixture-model",
                            "messages": [{"role": "user", "content": "hello"}],
                            "stream": false,
                            "max_tokens": 1024
                        })
                    );
                    Json(json!({"choices": [{
                        "message": {"role": "assistant", "content": "fixture answer"},
                        "finish_reason": "stop"
                    }]}))
                },
            ),
        );
        let (provider, task) = fixture(router).await;
        let answer = provider.complete("hello").await.unwrap();
        assert_eq!(answer.message, "fixture answer");
        assert_eq!(answer.finish_reason, "stop");
        task.abort();
    }

    #[tokio::test]
    async fn rejects_invalid_prompt_and_full_provider_budget() {
        let provider = LocalModelProvider::for_test(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1));
        assert_eq!(provider.complete(" ").await, Err(ModelError::InvalidPrompt));
        assert_eq!(
            provider.complete(&"x".repeat(MAX_PROMPT_BYTES + 1)).await,
            Err(ModelError::InvalidPrompt)
        );
        let _slots = provider.slots.try_acquire_many(2).unwrap();
        assert_eq!(provider.complete("hello").await, Err(ModelError::Busy));
    }

    #[tokio::test]
    async fn rejects_oversized_body_and_redacts_provider_errors() {
        let router = Router::new().route(
            "/v1/chat/completions",
            post(|| async { "x".repeat(MAX_RESPONSE_BYTES + 1) }),
        );
        let (provider, task) = fixture(router).await;
        assert_eq!(
            provider.complete("hello").await,
            Err(ModelError::InvalidResponse)
        );
        task.abort();

        let router = Router::new().route(
            "/v1/chat/completions",
            post(|| async { (StatusCode::BAD_GATEWAY, "private provider diagnostic") }),
        );
        let (provider, task) = fixture(router).await;
        assert_eq!(
            provider.complete("hello").await,
            Err(ModelError::Unavailable)
        );
        task.abort();
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let router = Router::new().route(
            "/v1/chat/completions",
            post(|| async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/other")]) }),
        );
        let (provider, task) = fixture(router).await;
        assert_eq!(
            provider.complete("hello").await,
            Err(ModelError::Unavailable)
        );
        task.abort();
    }

    #[tokio::test]
    async fn text_completion_requires_unique_bounded_object_envelopes() {
        let good = json!({
            "id":"fixture",
            "choices":[{
                "message":{"role":"assistant","content":"answer","tool_calls":[],"function_call":null},
                "finish_reason":"stop"
            }]
        });
        let mut large = good.clone();
        large["metadata"] = json!("x".repeat(70 * 1024));
        let mut deep = good.clone();
        let mut nested = json!(null);
        for _ in 0..30 {
            nested = json!([nested]);
        }
        deep["metadata"] = nested;
        let mut wide = good.clone();
        wide["metadata"] = json!(vec![0; 4096]);
        let cases = [
            (good.to_string(), true),
            (large.to_string(), true),
            (
                r#"[[[["assistant","answer",null,null],"stop"]]]"#.into(),
                false,
            ),
            (
                r#"{"choices":[[{"role":"assistant","content":"answer"},"stop"]]}"#.into(),
                false,
            ),
            (
                r#"{"choices":[{"message":["assistant","answer",null,null],"finish_reason":"stop"}]}"#.into(),
                false,
            ),
            (
                r#"{"choices":[{"message":{"role":"assistant","content":"answer","cont\u0065nt":"changed"},"finish_reason":"stop"}]}"#.into(),
                false,
            ),
            (
                r#"{"choices":[{"message":{"role":"assistant","content":"answer"},"finish_reason":"stop"}],"metadata":{"x":1,"x":2}}"#.into(),
                false,
            ),
            (format!("{good} null"), false),
            (deep.to_string(), false),
            (wide.to_string(), false),
        ];
        for (body, valid) in cases {
            let router = Router::new().route(
                "/v1/chat/completions",
                post(move || {
                    let body = body.clone();
                    async move { body }
                }),
            );
            let (provider, task) = fixture(router).await;
            let result = provider.complete("hello").await;
            if valid {
                assert_eq!(result.unwrap().message, "answer");
            } else {
                assert_eq!(result, Err(ModelError::InvalidResponse));
            }
            task.abort();
        }
    }

    #[test]
    fn model_output_cannot_request_execution_or_claim_multiple_choices() {
        let good = json!({"choices": [{
            "message": {"role": "assistant", "content": "answer"},
            "finish_reason": "stop"
        }]});
        assert!(parse_completion(good.to_string().as_bytes()).is_ok());
        let mut calls = good.clone();
        calls["choices"][0]["message"]["tool_calls"] = json!([{"id": "unexpected"}]);
        let mut legacy = good.clone();
        legacy["choices"][0]["message"]["function_call"] = json!({"name": "unexpected"});
        let mut wrong_role = good.clone();
        wrong_role["choices"][0]["message"]["role"] = json!("user");
        let mut multiple = good.clone();
        multiple["choices"]
            .as_array_mut()
            .unwrap()
            .push(good["choices"][0].clone());
        for bad in [calls, legacy, wrong_role, multiple, json!({})] {
            assert_eq!(
                parse_completion(bad.to_string().as_bytes()),
                Err(ModelError::InvalidResponse)
            );
        }
    }
}
