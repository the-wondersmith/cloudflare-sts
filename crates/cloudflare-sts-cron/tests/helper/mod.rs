//! The integration tests' setup: a stand-in for Cloudflare's API, and the
//! handful of calls that drive the rotator through `wrangler dev`.
//!
//! The rotator has no public surface, so there is nothing to call but its
//! cron. Each scenario is a sequence of turns against a world the test sets
//! up: `tokens` is what the account holds, `secrets` is the Secrets Store the
//! broker's binding reads, and the test moves `last_used_on` to stand in for
//! the broker picking a token up.
//!
//! All IDs, tokens and keys are made up.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, OnceLock},
};

use axum::{
    Json, Router,
    extract::{Path, Query, Request},
    http::{Method, StatusCode},
    response::IntoResponse,
    routing::any,
};
use serde_json::{Value, json};

/// Where the Worker is, as wrangler.toml has it.
pub const ROTATOR: &str = "http://127.0.0.1:8792";

/// Where the stand-in listens, as the Worker's
/// `CLOUDFLARE_STS_CRON_CLOUDFLARE_URL` points.
pub const STANDIN_PORT: u16 = 8793;

pub const ACCOUNT_ID: &str = "0123456789abcdef0123456789abcdef";
pub const STORE_ID: &str = "00000000000000000000000000000000";
pub const SECRET_NAME: &str = "cloudflare-token";

/// The rotator's own token, as wrangler.toml binds it.
pub const ROTATOR_TOKEN: &str = "test-rotator-token";

/// The broker's URL, which the settings carry as `issuer`. Its digest is what
/// the prefix below ends with.
pub const BROKER: &str = "http://127.0.0.1:8790";

/// What the rotator recognises its tokens by. Pinned in `rotate.rs`'s own
/// tests against `broker_prefix(BROKER)`, so the two can't drift.
pub const PREFIX: &str = "cloudflare-sts-broker:127.0.0.1.de1f5fd1:";

pub const DAY: i64 = 24 * 60 * 60;
pub const HOUR: i64 = 60 * 60;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs() as i64
}

/// An RFC 3339 timestamp, as Cloudflare writes them.
pub fn stamp(at: i64) -> String {
    let days = at / 86_400;
    let secs = at % 86_400;
    // 1970-01-01 plus `days`, by the civil-from-days algorithm.
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A token the account holds.
#[derive(Clone, Debug)]
pub struct StoredToken {
    pub id: String,
    pub name: String,
    pub value: String,
    pub policies: Value,
    pub condition: Option<Value>,
    pub issued_on: i64,
    pub expires_on: Option<i64>,
    pub last_used_on: Option<i64>,
    /// A use Cloudflare has recorded but hasn't published yet: it is not in
    /// any answer until [`World::publishes_the_delayed_use`] moves it into
    /// `last_used_on`. The field's refresh rate is undocumented, so the
    /// rotator has to hold up when the mark of its own check of a copy is
    /// still on its way.
    pub unpublished_use: Option<i64>,
}

impl StoredToken {
    /// A token as `GET /tokens/{id}` hands it back, policies and all.
    fn full(&self) -> Value {
        let mut out = json!({
            "id": self.id,
            "name": self.name,
            "status": "active",
            "issued_on": stamp(self.issued_on),
            "policies": self.policies,
        });
        if let Some(at) = self.expires_on {
            out["expires_on"] = stamp(at).into();
        }
        if let Some(at) = self.last_used_on {
            out["last_used_on"] = stamp(at).into();
        }
        if let Some(condition) = &self.condition {
            out["condition"] = condition.clone();
        }
        out
    }
}

/// A secret in the stand-in Secrets Store.
#[derive(Clone, Debug)]
pub struct StoredSecret {
    pub id: String,
    pub name: String,
    pub value: String,
    pub scopes: Option<Vec<String>>,
    pub comment: Option<String>,
}

/// One call the rotator made.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub body: Value,
}

/// What the stand-in holds, and how it should misbehave.
#[derive(Default)]
pub struct World {
    pub tokens: BTreeMap<String, StoredToken>,
    pub secrets: BTreeMap<String, StoredSecret>,
    pub requests: Vec<Recorded>,
    /// Answer the next Secrets Store patch with this status instead of
    /// applying it. `None` applies it.
    pub patch_status: Option<u16>,
    /// Answer the patch `200 {"success": false}`: a refusal Cloudflare said
    /// out loud, which is the only thing that proves the secret is unchanged.
    pub patch_refuses: bool,
    /// Apply the patch and then answer `500`: a write that landed whose answer
    /// was lost, which the rotator cannot tell from one that never happened.
    pub patch_unanswered: bool,
    /// Refuse every token delete with a `500`, to leave discards failing.
    pub delete_fails: bool,
    /// Refuse token creation.
    pub create_fails: bool,
    /// Mint the token and then answer `500`: a create that happened and whose
    /// answer never came back, which is the one way the rotator can be left
    /// with a copy no record names.
    pub create_unanswered: bool,
    /// Record what a `tokens/verify` uses without publishing it, so a copy
    /// comes back with no `last_used_on` at all until the test says otherwise.
    pub verify_publishes_late: bool,
    /// Answer the token listing `200` with a null `result`: an answer with
    /// nothing in it, which is not the same as an account with no tokens.
    pub list_says_nothing: bool,
    /// How many tokens the stand-in has minted, for unique IDs.
    pub minted: usize,
}

impl World {
    /// Clears everything and puts one token in the account, under the broker's
    /// prefix, with the secret pointing at it: a deployment that has been
    /// renamed and is ready to roll.
    pub fn ready(&mut self, issued_on: i64) -> String {
        *self = World::default();
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1".to_string();
        self.tokens.insert(
            id.clone(),
            StoredToken {
                id: id.clone(),
                name: format!("{PREFIX}adopted"),
                value: "broker-token-value".into(),
                policies: json!([{
                    "id": "pol-1",
                    "effect": "allow",
                    "permission_groups": [{ "id": "pg-1", "name": "Workers Scripts Write", "meta": {} }],
                    "resources": { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*" },
                }]),
                condition: None,
                issued_on,
                expires_on: None,
                last_used_on: Some(issued_on),
                unpublished_use: None,
            },
        );
        self.secrets.insert(
            "sec-1".into(),
            StoredSecret {
                id: "sec-1".into(),
                name: SECRET_NAME.into(),
                value: "broker-token-value".into(),
                scopes: Some(vec!["workers".into()]),
                comment: Some("the broker's token".into()),
            },
        );
        id
    }

    /// The tokens carrying the rotator's prefix, oldest first.
    pub fn mine(&self) -> Vec<StoredToken> {
        let mut out: Vec<_> = self
            .tokens
            .values()
            .filter(|token| token.name.starts_with(PREFIX))
            .cloned()
            .collect();
        out.sort_by_key(|token| token.issued_on);
        out
    }

    /// The token the secret holds, if the account still has it.
    pub fn bound(&self) -> Option<StoredToken> {
        let value = &self.secrets.values().next()?.value;
        self.tokens.values().find(|t| &t.value == value).cloned()
    }

    /// Stands in for the broker picking up whatever the secret holds: the
    /// token's `last_used_on` moves, which is the only thing the rotator reads
    /// a handover from.
    pub fn broker_uses_the_secret(&mut self, at: i64) {
        let Some(bound) = self.bound() else { return };
        if let Some(token) = self.tokens.get_mut(&bound.id) {
            token.last_used_on = Some(at);
        }
    }

    /// Cloudflare catches up: every use it had recorded and not shown is now
    /// in `last_used_on`. What surfaces is the moment of the use, not the
    /// moment it surfaced — so a check the rotator made turns ago arrives
    /// carrying that turn's timestamp, and must not be read as the broker's.
    pub fn publishes_the_delayed_use(&mut self) {
        for token in self.tokens.values_mut() {
            if let Some(at) = token.unpublished_use.take() {
                token.last_used_on = Some(at);
            }
        }
    }

    pub fn calls(&self, method: &str, needle: &str) -> Vec<Recorded> {
        self.requests
            .iter()
            .filter(|r| r.method == method && r.path.contains(needle))
            .cloned()
            .collect()
    }
}

static WORLD: OnceLock<Mutex<World>> = OnceLock::new();

pub fn world() -> MutexGuard<'static, World> {
    WORLD
        .get_or_init(|| Mutex::new(World::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

static SERVER: OnceLock<()> = OnceLock::new();

/// Starts the stand-in once, on a thread and a runtime of its own.
///
/// Not `tokio::spawn`: each `#[tokio::test]` builds its own runtime and drops
/// it at the end of the test, which would take the server with it and leave
/// every later turn failing to reach Cloudflare — silently passing any test
/// that only asserts nothing happened.
fn ensure_server() {
    SERVER.get_or_init(|| {
        let (ready, started) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime for the stand-in");
            runtime.block_on(async move {
                let app = Router::new().route("/cloudflare/client/v4/{*path}", any(cloudflare));
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", STANDIN_PORT))
                    .await
                    .expect("the stand-in's port is free");
                ready.send(()).expect("the test is listening");
                axum::serve(listener, app).await.expect("it serves");
            });
        });
        started.recv().expect("the stand-in starts");
    });
}

/// Starts the stand-in and clears the rotator's Durable Object, so each
/// scenario begins from nothing.
pub async fn start() {
    ensure_server();
    reset_state().await;
    world().requests.clear();
}

/// Clears the Durable Object, over the `fetch` handler a `stand-ins` build
/// has for exactly this.
pub async fn reset_state() {
    let response = reqwest::Client::new()
        .get(ROTATOR)
        .send()
        .await
        .expect("the rotator answers");
    assert!(
        response.status().is_success(),
        "the rotator's state should clear"
    );
}

/// What the rotator believes, over the same `stand-ins` `fetch` handler.
///
/// Most of a turn's correctness is in the record rather than in the account:
/// which token it thinks is the broker's, whether a swap is still in flight,
/// what it is draining. Reading it back beats inferring it from token
/// listings, which is how a test ends up passing for the wrong reason.
pub async fn record() -> Value {
    let response = reqwest::Client::new()
        .get(format!("{ROTATOR}/state"))
        .send()
        .await
        .expect("the rotator answers");
    assert!(
        response.status().is_success(),
        "the rotator's state should be readable"
    );
    let body = response.text().await.expect("a body");
    serde_json::from_str(&body).unwrap_or_else(|why| panic!("state isn't JSON: {why}: {body}"))
}

/// Puts a record in place before a turn, over the same `stand-ins` handler.
///
/// For the states wall clock stands in the way of: a replaced token's window
/// is a full overlap long, so a test can't wait one out, and the rotator takes
/// its floor from its own clock rather than anything the stand-in can say.
pub async fn seed(record: Value) -> Value {
    let response = reqwest::Client::new()
        .post(format!("{ROTATOR}/seed"))
        .body(record.to_string())
        .send()
        .await
        .expect("the rotator answers");
    let status = response.status();
    let body = response.text().await.expect("a body");
    assert!(status.is_success(), "the record should be seeded: {body}");
    record
}

/// One turn of the cron.
///
/// Asserts the rotator actually reached the stand-in. Without that, a stand-in
/// that wasn't listening would quietly pass every test whose point is that
/// nothing happened.
pub async fn turn() {
    let before = world().requests.len();
    let response = reqwest::Client::new()
        .get(format!("{ROTATOR}/__scheduled"))
        .send()
        .await
        .expect("the rotator answers");
    assert!(response.status().is_success(), "a turn should be delivered");
    assert!(
        world().requests.len() > before,
        "the turn should have reached the stand-in for Cloudflare's API"
    );
}

/// Cloudflare's API, as much of it as the rotator asks for.
async fn cloudflare(
    Path(path): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    request: Request,
) -> impl IntoResponse {
    let method = request.method().clone();
    let auth = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .trim_start_matches("Bearer ")
        .to_string();
    let bytes = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    let mut world = world();
    world.requests.push(Recorded {
        method: method.to_string(),
        path: path.clone(),
        body: body.clone(),
    });

    let acct = format!("accounts/{ACCOUNT_ID}");
    // The generated client wants the whole envelope, `errors` and `messages`
    // included: a response missing them doesn't deserialize, and comes back as
    // an API error rather than a result.
    let ok = |result: Value| {
        (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "errors": [],
                "messages": [],
                "result": result,
            })),
        )
    };
    let fail = |status: StatusCode, message: &str| {
        (
            status,
            Json(json!({
                "success": false,
                "errors": [{ "code": 1000, "message": message }],
                "messages": [],
                "result": Value::Null,
            })),
        )
    };

    // GET /tokens/verify — who the caller is. The rotator only ever asks this
    // about a copy it has just made, to prove the copy works.
    if method == Method::GET && path == format!("{acct}/tokens/verify") {
        return match world.tokens.values().find(|t| t.value == auth).cloned() {
            Some(token) => {
                // Using a token is what moves its `last_used_on`. Dated a
                // minute back, because Cloudflare doesn't say how promptly the
                // field follows a use — and because a whole scenario here runs
                // inside one second, which would otherwise make the rotator's
                // own use of a copy indistinguishable from the broker's.
                let used_at = now() - 60;
                let late = world.verify_publishes_late;
                if let Some(held) = world.tokens.get_mut(&token.id) {
                    if late {
                        held.unpublished_use = Some(used_at);
                    } else {
                        held.last_used_on = Some(used_at);
                    }
                }
                ok(json!({ "id": token.id, "status": "active" }))
            }
            None => fail(StatusCode::UNAUTHORIZED, "invalid token"),
        };
    }

    // GET /tokens — the account's tokens, paged.
    if method == Method::GET && path == format!("{acct}/tokens") {
        if world.list_says_nothing {
            // `200 {"success": true, "result": null}`. Not an account with no
            // tokens — an answer with nothing in it.
            return ok(Value::Null);
        }
        let page: usize = query.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
        let per: usize = query
            .get("per_page")
            .and_then(|v| v.parse().ok())
            .unwrap_or(50);
        let all: Vec<Value> = world.tokens.values().map(StoredToken::full).collect();
        let start = (page - 1) * per;
        let slice: Vec<Value> = all.into_iter().skip(start).take(per).collect();
        return ok(Value::Array(slice));
    }

    // POST /tokens — a copy.
    if method == Method::POST && path == format!("{acct}/tokens") {
        if world.create_fails {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "create failed");
        }
        // Cloudflare assigns policy IDs and names the permission groups
        // itself; a request that hands them back is one it refuses.
        let policies = body["policies"].as_array().cloned().unwrap_or_default();
        if policies.is_empty() {
            return fail(StatusCode::BAD_REQUEST, "policies must not be empty");
        }
        for policy in &policies {
            if !policy["id"].is_null() {
                return fail(StatusCode::BAD_REQUEST, "policy id is read-only");
            }
            for group in policy["permission_groups"].as_array().into_iter().flatten() {
                if !group["name"].is_null() || !group["meta"].is_null() {
                    return fail(
                        StatusCode::BAD_REQUEST,
                        "permission group name and meta are read-only",
                    );
                }
            }
        }
        world.minted += 1;
        let n = world.minted;
        let id = format!("copy{n:028}");
        let value = format!("copy-value-{n}");
        let token = StoredToken {
            id: id.clone(),
            name: body["name"].as_str().unwrap_or_default().to_string(),
            value: value.clone(),
            policies: Value::Array(policies),
            condition: body.get("condition").cloned().filter(|v| !v.is_null()),
            issued_on: now(),
            expires_on: None,
            last_used_on: None,
            unpublished_use: None,
        };
        world.tokens.insert(id.clone(), token);
        if world.create_unanswered {
            // The token exists; the caller just never finds out. All the
            // rotator is left with is the name it wrote down beforehand.
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "create answered nothing");
        }
        return ok(json!({ "id": id, "value": value, "status": "active" }));
    }

    // GET and DELETE /tokens/{id}
    if let Some(id) = path.strip_prefix(&format!("{acct}/tokens/")) {
        let Some(token) = world.tokens.get(id).cloned() else {
            return fail(StatusCode::NOT_FOUND, "no such token");
        };
        if method == Method::DELETE {
            if world.delete_fails {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed");
            }
            world.tokens.remove(id);
            return ok(json!({ "id": id }));
        }
        return ok(token.full());
    }

    // GET /secrets_store/stores/{store}/secrets — by name.
    let secrets_path = format!("{acct}/secrets_store/stores/{STORE_ID}/secrets");
    if method == Method::GET && path == secrets_path {
        let search = query.get("search").cloned().unwrap_or_default();
        let found: Vec<Value> = world
            .secrets
            .values()
            .filter(|s| search.is_empty() || s.name.contains(&search))
            .map(|s| {
                let mut out = json!({ "id": s.id, "name": s.name });
                if let Some(scopes) = &s.scopes {
                    out["scopes"] = scopes.clone().into();
                }
                if let Some(comment) = &s.comment {
                    out["comment"] = comment.as_str().into();
                }
                out
            })
            .collect();
        return ok(Value::Array(found));
    }

    // PATCH /secrets_store/stores/{store}/secrets/{id} — the write.
    if let Some(id) = path.strip_prefix(&format!("{secrets_path}/")) {
        if method == Method::PATCH {
            if world.patch_refuses {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "success": false,
                        "errors": [{ "code": 1000, "message": "refused" }],
                        "messages": [],
                        "result": Value::Null,
                    })),
                );
            }
            if let Some(status) = world.patch_status {
                return fail(
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    "the store said no",
                );
            }
            let Some(secret) = world.secrets.get_mut(id) else {
                return fail(StatusCode::NOT_FOUND, "no such secret");
            };
            if let Some(value) = body["value"].as_str() {
                secret.value = value.to_string();
            }
            // A patch that named scopes must not drop them.
            if let Some(scopes) = body["scopes"].as_array() {
                secret.scopes = Some(
                    scopes
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                );
            }
            let id = secret.id.clone();
            if world.patch_unanswered {
                // Applied, and the caller never finds out. The rotator can't
                // tell this from a write that never happened, and can't ask
                // the secret what it holds.
                return fail(StatusCode::INTERNAL_SERVER_ERROR, "the store said nothing");
            }
            return ok(json!({ "id": id }));
        }
    }

    fail(StatusCode::NOT_FOUND, "the stand-in doesn't serve that")
}
