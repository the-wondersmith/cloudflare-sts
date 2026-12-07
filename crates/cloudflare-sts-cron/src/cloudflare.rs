//! Reaching Cloudflare's API as the rotator's own token.
//!
//! The generated client covers the account-tokens calls. Secrets Store is
//! written by hand in [`secrets`](super::secrets), for the reason the broker
//! writes its Access calls by hand: the generated product is a dozen
//! operations for the two this Worker makes.

use cloudflare::v4::HttpClient;
use serde_json::Value;
use worker::{Method, wasm_bindgen::JsValue};

use crate::config::Config;

/// What Cloudflare answered, when it wasn't what was asked: `returned 403`,
/// or what its errors said.
pub type Failure = String;

/// A [`Failure`] from a status and a body.
pub fn failure(status: u16, body: &Value) -> Failure {
    let said = body
        .pointer("/errors/0/message")
        .and_then(Value::as_str)
        .map(|message| format!(": {message}"))
        .unwrap_or_default();
    format!("returned {status}{said}")
}

/// Cloudflare's API, as the rotator.
///
/// The token is read once a turn rather than per call: a turn is a handful of
/// requests inside one cron invocation, and a binding that stopped answering
/// halfway through would leave the state machine reasoning about two different
/// credentials.
pub struct Api {
    account_id: String,
    url: String,
    token: String,
}

impl Api {
    /// Reads the rotator's token and points at the account.
    ///
    /// # Errors
    ///
    /// That the token binding couldn't be read.
    pub async fn new(config: &Config) -> Result<Self, String> {
        Ok(Self {
            account_id: config.account_id().to_string(),
            url: config.url().to_string(),
            token: config.token().await?,
        })
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The credential every call this turn is made with.
    ///
    /// Only for asking Cloudflare who it belongs to. The self-roll guard has
    /// to ask about *this* value rather than re-reading the binding: a second
    /// read can answer with a different token, and a guard that checked the
    /// token the turn isn't using would clear a slot the turn is about to roll
    /// out from under itself.
    pub(crate) fn credential(&self) -> &str {
        &self.token
    }

    /// The API as the rotator's token.
    pub fn client(&self) -> HttpClient {
        self.client_as(&self.token)
    }

    /// The API as `token`: the copy it just made, to prove it works.
    pub fn client_as(&self, token: &str) -> HttpClient {
        HttpClient::new()
            .with_base_url(&self.url)
            .with_api_key(token)
    }

    /// One call to the API as the rotator's token, for what the generated
    /// client can't say. Returns the status and the JSON body, which isn't
    /// parsed on a non-JSON error page.
    pub(crate) async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> worker::Result<(u16, Value)> {
        let headers = worker::Headers::new();
        headers.set("authorization", &format!("Bearer {}", self.token))?;
        headers.set("accept", "application/json")?;
        let mut init = worker::RequestInit::new();
        init.with_method(method);
        if let Some(body) = body {
            headers.set("content-type", "application/json")?;
            init.with_body(Some(JsValue::from_str(&body.to_string())));
        }
        init.with_headers(headers);
        let request = worker::Request::new_with_init(&format!("{}{path}", self.url), &init)?;
        let mut response = worker::Fetch::Request(request).send().await?;
        let status = response.status_code();
        let text = response.text().await.unwrap_or_default();
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
    }
}

/// A Cloudflare API failure from the generated client, worded as
/// [`failure`] words the hand-rolled calls.
///
/// The status alone doesn't say enough to act on: a 403 from `tokens.update`
/// is a missing permission group, a resource the token can't name, or the
/// sub-token rule, and only the body distinguishes them. The broker keeps the
/// status by itself deliberately — its wording reaches a client over HTTP —
/// but nothing here leaves Workers Logs, so the operator gets what Cloudflare
/// said.
pub fn upstream<E: std::fmt::Debug>(what: &str, err: &cloudflare::v4::ApiOpError<E>) -> String {
    let why = match err {
        cloudflare::v4::ApiOpError::Api(api) => {
            let body = serde_json::from_str(&api.body).unwrap_or(Value::Null);
            failure(api.status, &body)
        }
        cloudflare::v4::ApiOpError::Transport(err) => err.to_string(),
    };
    format!("Cloudflare: {what}: {why}")
}
