//! The integration tests' setup: a stand-in for Cloudflare's API, and the
//! handful of calls that drive the rotator through `wrangler dev`.
//!
//! The rotator has no public surface, so there is nothing to call but its
//! cron. Each scenario is a world the test sets up and then one or more turns
//! against it: `tokens` is what the account holds, `secrets` is the Secrets
//! Store the broker's binding reads, and `ledger` is what the broker has
//! recorded about the credentials it minted.
//!
//! The ledger is the one piece that isn't served from here. The rotator reads
//! it through a KV binding rather than over the API, so it goes in through the
//! `fetch` handler a `stand-ins` build has for exactly that.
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

/// The two slots, as wrangler.toml's `CLOUDFLARE_STS_CRON_ROTATION` names
/// them. The rotator takes these as settings; it never discovers them.
pub const SLOT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const SLOT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The rotator's own token, as wrangler.toml binds it, and the ID it verifies
/// as. Deliberately neither slot: the rotator refuses a turn where it would be
/// rolling the credential it is making the call with.
pub const ROTATOR_TOKEN: &str = "test-rotator-token";
pub const ROTATOR_TOKEN_ID: &str = "cccccccccccccccccccccccccccccccc";

/// As wrangler.toml's settings have them.
pub const EVERY: i64 = 30 * 60;
pub const LIFETIME: i64 = 7 * 24 * 60 * 60;

pub const DAY: i64 = 24 * 60 * 60;
pub const HOUR: i64 = 60 * 60;
pub const MINUTE: i64 = 60;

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

/// The comment the rotator writes beside a value. Pinned here as a literal
/// rather than built from the Worker's own code, so that a change to the
/// marker has to be made in both places deliberately: it is the one field
/// that says which slot the secret holds.
pub fn marker(slot: &str) -> String {
    format!("active slot {slot} — written with the value by cloudflare-sts-cron, do not edit")
}

/// A ledger key, as the broker writes them: the parent token, the credential's
/// expiry zero-padded to ten digits, and something to make it unique.
pub fn ledger_key(slot: &str, expires_at: i64, mint: &str) -> String {
    format!("child:{slot}:{expires_at:010}:{mint}")
}

/// A token the account holds.
#[derive(Clone, Debug)]
pub struct StoredToken {
    pub id: String,
    pub name: String,
    pub value: String,
    pub status: String,
    pub policies: Value,
    pub condition: Option<Value>,
    pub issued_on: i64,
    pub modified_on: i64,
    pub expires_on: Option<i64>,
}

impl StoredToken {
    /// A token as `GET /tokens/{id}` hands it back, policies and all.
    fn full(&self) -> Value {
        let mut out = json!({
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "issued_on": stamp(self.issued_on),
            "modified_on": stamp(self.modified_on),
            "policies": self.policies,
        });
        if let Some(at) = self.expires_on {
            out["expires_on"] = stamp(at).into();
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
    /// When the secret was last written — the handover itself, which is what
    /// the rotator measures its visibility barrier from. `None` stands in for
    /// a store that doesn't say, which the rotator has to cope with.
    pub modified: Option<i64>,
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
    /// was lost. The whole point of the marker is that the next turn can tell.
    pub patch_unanswered: bool,
    /// Refuse to roll a slot.
    pub roll_fails: bool,
    /// Roll it, and answer with a value that verifies as some other token: a
    /// roll that produced the wrong credential.
    pub roll_returns_a_stranger: bool,
    /// Refuse to extend a slot's expiry.
    pub extend_fails: bool,
    /// Roll the slot again *behind* the next `n` writes, the instant each
    /// lands: another turn, racing this one, killing the value that was just
    /// put into the secret. Nothing about the tokens or the marker looks
    /// wrong afterwards — only the value is dead — which is why the rotator
    /// has to go back and check.
    pub steals_the_value_after: usize,
    /// Publish slot B from under the turn, between its drain check and its
    /// roll: another turn, further along, that got there first. The slot the
    /// turn was about to roll is now the broker's.
    pub flips_to_b_before_the_roll: bool,
    /// Rewrite both slots' policies to this the instant the turn takes its
    /// second look at the secret: an operator editing the pair while the turn
    /// is already running. The turn read the slots several calls ago, and the
    /// extension it is about to send states a whole token, so this is the edit
    /// that a turn working from its first reading would quietly undo.
    ///
    /// Both slots, because a turn that re-reads them also re-checks that they
    /// agree, and an edit to one of them alone is a freeze rather than a
    /// rotation.
    pub edits_both_slots_before_the_roll: Option<Value>,
    /// Disable the *active* slot the instant the turn takes its second look at
    /// the secret: the broker's own credential going dead under an operator's
    /// hand, after the turn already checked it and found it fine.
    pub disables_the_active_slot_before_the_roll: bool,
    /// Narrow the target secret's scopes the instant the turn takes its second
    /// look at it: an operator restricting what the secret may be read by,
    /// after the turn already took its copy of the metadata.
    pub narrows_the_secret_scopes_before_the_roll: Option<Vec<String>>,
    /// How many times the secrets list has been read this turn. The turn reads
    /// it once at the start and once more just before it rolls.
    pub secret_lists: usize,
    /// How many values the stand-in has rolled, for unique ones.
    pub rolled: usize,
}

/// The policies a slot holds. Two slots get the same grants with different
/// policy IDs, which is what the real API does and what the rotator has to
/// see through.
fn policies(policy_id: &str, group: &str) -> Value {
    json!([{
        "id": policy_id,
        "effect": "allow",
        "permission_groups": [{ "id": group, "name": "Workers R2 Storage Write", "meta": {} }],
        "resources": { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*" },
    }])
}

impl World {
    /// Clears everything and sets up a deployment mid-life: both slots live
    /// and granting the same things, the secret holding slot A's value and
    /// saying so, and nothing outstanding against either.
    ///
    /// `flipped_at` is when slot A was last prepared, which is the only thing
    /// the rotator reads a rotation's due date from.
    pub fn ready(&mut self, flipped_at: i64) {
        *self = World::default();

        // The rotator's own token. Neither slot, which is what lets a turn
        // run at all.
        self.tokens.insert(
            ROTATOR_TOKEN_ID.into(),
            StoredToken {
                id: ROTATOR_TOKEN_ID.into(),
                name: "cloudflare-sts-rotator".into(),
                value: ROTATOR_TOKEN.into(),
                status: "active".into(),
                policies: policies("pol-rotator", "pg-tokens-write"),
                condition: None,
                issued_on: flipped_at - 30 * DAY,
                modified_on: flipped_at - 30 * DAY,
                expires_on: None,
            },
        );

        // Slot A: active, written when it was prepared and not since.
        self.slot(SLOT_A, "slot-a-value", flipped_at, "pol-on-a");
        // Slot B: idle, prepared one period before A.
        self.slot(SLOT_B, "slot-b-value", flipped_at - EVERY, "pol-on-b");

        self.secrets.insert(
            "sec-1".into(),
            StoredSecret {
                id: "sec-1".into(),
                name: SECRET_NAME.into(),
                value: "slot-a-value".into(),
                scopes: Some(vec!["workers".into()]),
                comment: Some(marker(SLOT_A)),
                // The flip that made A active wrote the secret a moment after
                // it updated the token, as a real one does.
                modified: Some(flipped_at + 1),
            },
        );
    }

    fn slot(&mut self, id: &str, value: &str, prepared_at: i64, policy_id: &str) {
        self.tokens.insert(
            id.into(),
            StoredToken {
                id: id.into(),
                name: format!("cloudflare-sts broker slot {}", &id[..1]),
                value: value.into(),
                status: "active".into(),
                policies: policies(policy_id, "pg-r2-write"),
                condition: None,
                issued_on: prepared_at - 60 * DAY,
                modified_on: prepared_at,
                expires_on: Some(prepared_at + LIFETIME),
            },
        );
    }

    /// The token the secret holds, if the account still has it.
    pub fn bound(&self) -> Option<StoredToken> {
        let value = &self.secrets.values().next()?.value;
        self.tokens.values().find(|t| &t.value == value).cloned()
    }

    /// What the secret's comment says is in it.
    /// The scopes the target secret is left holding.
    pub fn secrets_scopes(&self) -> Option<Vec<String>> {
        self.secrets.values().next()?.scopes.clone()
    }

    pub fn marked(&self) -> Option<String> {
        self.secrets.values().next()?.comment.clone()
    }

    pub fn token(&self, id: &str) -> StoredToken {
        self.tokens.get(id).cloned().expect("the token is there")
    }

    /// Moves a slot's expiry, for the scenarios about a pair running out.
    ///
    /// The cold start is the reason this exists: a hand-created pair given
    /// exactly the documented minimum has less life than the first flip of a
    /// deployment's life takes to arrive, because the ledger's warm-up sits in
    /// front of it and no budget accounts for that.
    pub fn expires_at(&mut self, id: &str, at: i64) {
        self.tokens
            .get_mut(id)
            .expect("the token is there")
            .expires_on = Some(at);
    }

    pub fn calls(&self, method: &str, needle: &str) -> Vec<Recorded> {
        self.requests
            .iter()
            .filter(|r| r.method == method && r.path.contains(needle))
            .cloned()
            .collect()
    }

    /// Every call that would have changed either slot.
    pub fn writes_to(&self, slot: &str) -> Vec<Recorded> {
        self.requests
            .iter()
            .filter(|r| r.method == "PUT" && r.path.contains(&format!("tokens/{slot}")))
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

/// Starts the stand-in and empties the mint ledger, so each scenario begins
/// from a ledger it has described in full.
pub async fn start() {
    ensure_server();
    ledger(&[]).await;
    world().requests.clear();
}

/// Puts exactly these keys in the mint ledger, clearing whatever was there.
///
/// Over the `fetch` handler a `stand-ins` build has: the ledger is a KV
/// binding, so it is the one thing a test can't set up through the stand-in
/// for Cloudflare's API.
pub async fn ledger(keys: &[String]) {
    // A settled epoch, so a scenario that isn't about the warm-up doesn't have
    // to say so. Older than the day the rotator waits out before it believes
    // an empty listing.
    seed(keys, Some(now() - 25 * HOUR)).await;
}

/// The ledger, with the epoch said explicitly.
///
/// `None` is the state of a broker that has never recorded a mint — either it
/// has served nothing since the upgrade, or it is an older build that doesn't
/// keep a ledger at all.
pub async fn seed(keys: &[String], epoch: Option<i64>) {
    seed_raw(keys, epoch.map(|at| at.to_string())).await;
}

/// The same, with the epoch key's value given verbatim.
///
/// For the scenarios whose point is a value that isn't a timestamp: the
/// `unmarked` placeholder the Terraform module creates the key with, and
/// anything else the rotator has to refuse to measure from.
pub async fn seed_raw(keys: &[String], epoch: Option<String>) {
    seed_full(keys, epoch, true).await;
}

/// The same again, saying whether the broker is still checking in.
///
/// `false` is a broker that kept a ledger and stopped: rolled back outside
/// Terraform, or its binding taken away by hand. Everything else defaults to
/// `true`, because a broker that is up and current is what every other
/// scenario means by a ledger.
pub async fn seed_full(keys: &[String], epoch: Option<String>, alive: bool) {
    seed_certified(keys, epoch, alive, None).await;
}

/// The same again, with the heartbeat certifying an epoch of its own.
///
/// The broker always writes the two in step; they come apart only in the
/// window where a recovery lands between the rotator's two reads.
pub async fn seed_certified(
    keys: &[String],
    epoch: Option<String>,
    alive: bool,
    alive_epoch: Option<String>,
) {
    let response = reqwest::Client::new()
        .post(ROTATOR)
        .json(&serde_json::json!({
            "keys": keys,
            "epoch": epoch,
            "alive": alive,
            "alive_epoch": alive_epoch,
        }))
        .send()
        .await
        .expect("the rotator answers");
    let status = response.status();
    let body = response.text().await.expect("a body");
    assert!(status.is_success(), "the ledger should be seeded: {body}");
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

    // GET /tokens/verify — who the caller is. Asked twice a turn: once for the
    // rotator's own token, so it can refuse to roll itself, and once for a
    // value it has just rolled, to prove it works and is the token it meant.
    if method == Method::GET && path == format!("{acct}/tokens/verify") {
        return match world.tokens.values().find(|t| t.value == auth).cloned() {
            Some(token) if token.status == "active" => {
                ok(json!({ "id": token.id, "status": token.status }))
            }
            Some(_) => fail(StatusCode::UNAUTHORIZED, "this token is not active"),
            None => fail(StatusCode::UNAUTHORIZED, "invalid token"),
        };
    }

    // PUT /tokens/{id}/value — the roll. Changes the value and nothing else.
    if method == Method::PUT
        && let Some(id) = path
            .strip_prefix(&format!("{acct}/tokens/"))
            .and_then(|rest| rest.strip_suffix("/value"))
    {
        if world.roll_fails {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "the roll failed");
        }
        if !world.tokens.contains_key(id) {
            return fail(StatusCode::NOT_FOUND, "no such token");
        }
        world.rolled += 1;
        let n = world.rolled;
        let value = format!("rolled-value-{n}");
        let stranger = world.roll_returns_a_stranger;
        let token = world.tokens.get_mut(id).expect("just checked");
        // Everything but the value is left alone, which is what makes rolling
        // safe to do to a token whose policies must not be restated.
        token.value = value.clone();
        if stranger {
            // The call answers with a value belonging to something else. The
            // rotator must not write that into the secret.
            //
            // `result` is the value itself, bare, not an object wrapping it:
            // that is how Cloudflare answers a roll.
            return ok(json!(ROTATOR_TOKEN));
        }
        return ok(json!(value));
    }

    // PUT /tokens/{id} — the update, which is only ever used to move the
    // expiry out. It must not disturb the value.
    if method == Method::PUT
        && let Some(id) = path.strip_prefix(&format!("{acct}/tokens/"))
        && !id.contains('/')
    {
        if world.extend_fails {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "the update failed");
        }
        let Some(token) = world.tokens.get_mut(id) else {
            return fail(StatusCode::NOT_FOUND, "no such token");
        };
        // Cloudflare refuses an expiry in the past.
        if let Some(at) = body["expires_on"].as_str() {
            token.expires_on = Some(parse_stamp(at));
        }
        if let Some(name) = body["name"].as_str() {
            token.name = name.to_string();
        }
        token.modified_on = now();
        return ok(token.full());
    }

    // GET /tokens/{id}
    if method == Method::GET
        && let Some(id) = path.strip_prefix(&format!("{acct}/tokens/"))
    {
        return match world.tokens.get(id) {
            Some(token) => ok(token.full()),
            None => fail(StatusCode::NOT_FOUND, "no such token"),
        };
    }

    // GET /secrets_store/stores/{store}/secrets — by name.
    let secrets_path = format!("{acct}/secrets_store/stores/{STORE_ID}/secrets");
    if method == Method::GET && path == secrets_path {
        world.secret_lists += 1;
        // The other turn's flip lands between this turn's drain check and its
        // roll, which is exactly the window the second read exists to close.
        if world.flips_to_b_before_the_roll && world.secret_lists == 2 {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or_default();
            if let Some(secret) = world.secrets.values_mut().next() {
                secret.value = "slot-b-value".into();
                secret.comment = Some(marker(SLOT_B));
                secret.modified = Some(at);
            }
        }
        if world.secret_lists == 2
            && let Some(scopes) = world.narrows_the_secret_scopes_before_the_roll.clone()
            && let Some(secret) = world.secrets.values_mut().next()
        {
            secret.scopes = Some(scopes);
        }
        if world.secret_lists == 2
            && world.disables_the_active_slot_before_the_roll
            && let Some(token) = world.tokens.get_mut(SLOT_A)
        {
            token.status = "disabled".into();
        }
        if world.secret_lists == 2
            && let Some(policies) = world.edits_both_slots_before_the_roll.clone()
        {
            for slot in [SLOT_A, SLOT_B] {
                if let Some(token) = world.tokens.get_mut(slot) {
                    token.policies = policies.clone();
                }
            }
        }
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
                if let Some(modified) = s.modified {
                    out["modified"] = stamp(modified).into();
                }
                out
            })
            .collect();
        return ok(Value::Array(found));
    }

    // PATCH /secrets_store/stores/{store}/secrets/{id} — the write.
    if method == Method::PATCH
        && let Some(id) = path.strip_prefix(&format!("{secrets_path}/"))
    {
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
        let unanswered = world.patch_unanswered;
        let Some(secret) = world.secrets.get_mut(id) else {
            return fail(StatusCode::NOT_FOUND, "no such secret");
        };
        // The value and the comment move together or not at all, which is the
        // property the whole design rests on.
        if let Some(value) = body["value"].as_str() {
            secret.value = value.to_string();
        }
        if let Some(comment) = body["comment"].as_str() {
            secret.comment = Some(comment.to_string());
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
        // The write is the handover, and this is when it happened.
        secret.modified = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or_default(),
        );
        let id = secret.id.clone();
        let written = secret.value.clone();
        // Another turn, rolling the same slot the moment this write lands.
        // The secret now holds a value that no longer authenticates, and
        // nothing else about the world gives that away.
        if world.steals_the_value_after > 0 {
            world.steals_the_value_after -= 1;
            world.rolled += 1;
            let n = world.rolled;
            if let Some(token) = world.tokens.values_mut().find(|t| t.value == written) {
                token.value = format!("stolen-value-{n}");
            }
        }
        if unanswered {
            // Applied, and the caller never finds out. The next turn has to
            // work out that it landed, from the comment alone.
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "the store said nothing");
        }
        return ok(json!({ "id": id }));
    }

    fail(StatusCode::NOT_FOUND, "the stand-in doesn't serve that")
}

/// The seconds an RFC 3339 stamp names. Only the shape [`stamp`] writes.
fn parse_stamp(at: &str) -> i64 {
    let bytes = at.as_bytes();
    let num = |from: usize, to: usize| -> i64 { at[from..to].parse().unwrap_or(0) };
    if bytes.len() < 19 {
        return 0;
    }
    let (y, m, d) = (num(0, 4), num(5, 7), num(8, 10));
    let (hh, mm, ss) = (num(11, 13), num(14, 16), num(17, 19));
    // Days from civil, the inverse of `civil` above.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hh * 3600 + mm * 60 + ss
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stand-in reads back what it writes, or a scenario that turns on an
    /// expiry is asserting against noise.
    #[test]
    fn reads_back_the_timestamps_it_writes() {
        for at in [0, 1_796_420_997, 946_684_800, 2_000_000_000] {
            assert_eq!(parse_stamp(&stamp(at)), at, "{at} -> {}", stamp(at));
        }
    }
}
