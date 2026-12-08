//! The rotator: a cron-only companion to the broker, which rolls the
//! Cloudflare token the broker's Secrets Store binding hands over.
//!
//! It has no `fetch` handler in a release. Nothing it does is reachable from
//! the public internet, and the only thing it answers is its own cron. A
//! `stand-ins` build adds one, for the integration tests alone.
//!
//! # Why it isn't the broker
//!
//! Rolling the token means writing Secrets Store, and that needs "Secrets
//! Store Write" on whatever token makes the call. Doing it in the broker would
//! put that permission on the credential read on every public request. Here it
//! sits on a token nothing public ever touches, and the broker's own token
//! keeps exactly the permissions it had.
//!
//! # What it shares with the broker
//!
//! Two things, and neither is a binding to the other Worker. The Secrets Store
//! secret, which the broker reads and the rotator writes. And the KV namespace
//! the broker already keeps its policy in, where it records each credential it
//! mints so the rotator can tell when a token is safe to roll — see
//! [`ledger`]. The broker is not called, bound, or configured from here.
//!
//! # Why there is no Durable Object
//!
//! There used to be one, holding what the rotator was in the middle of. It is
//! gone because there is nothing to hold: the secret's own comment records
//! which slot its value came from, written in the same call as the value, so a
//! turn can work out where it is by reading rather than by remembering. See
//! [`secrets`] for why that one field is enough and why nothing else would do.
//!
//! What that buys is more than a module. A Worker with a Durable Object can't
//! be deployed in one step — the class has to exist before a version can bind
//! it — so the Terraform module needed two Worker versions and a migration
//! dance to stand this up. None of that is here now.

mod cloudflare;
mod config;
mod ledger;
mod rotate;
mod secrets;
mod tokens;

use tracing::error;
use tracing_web::MakeWebConsoleWriter;
use worker::*;

/// Logs as JSON lines, one per event with its fields at the top level, which
/// Workers Logs indexes. The time is left to Workers Logs.
#[event(start)]
fn start() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_target(false)
        .without_time()
        .with_writer(MakeWebConsoleWriter::new())
        .init();
}

/// One turn of the rotation.
///
/// Nothing is kept between turns, so there is no state to take a lock on.
/// That is not the same as two turns being safe to overlap, and this used to
/// say it was. The ledger check doesn't make it so: the other turn never
/// writes the ledger — the *broker* does, after a flip publishes a slot to it
/// — so a turn that reads the ledger clear may be reading a window the other
/// turn has already opened and no write has yet landed in, let alone become
/// visible in. The roll is what's destructive, and it can still take
/// credentials minted from a slot the other turn just published.
///
/// What narrows it: the marker is re-read immediately before anything is
/// destroyed, and no flip happens within [`config::Rotation::barrier`] of the
/// previous handover. Neither closes it. Closing it needs mutual exclusion
/// across instances, which on Workers means a Durable Object; see the
/// limitations in the crate README for that trade.
///
/// What *does* close it, for most deployments, is the platform: a Cron
/// Trigger invocation is capped at fifteen minutes of wall time, so a second
/// turn cannot start while the first is still alive unless `every` is below
/// that. At the 30m default two turns never overlap at all.
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    match config::Config::load(&env) {
        Err(why) => error!(event = "rotation.failed", message = %why),
        Ok(config) => match rotate::turn(&config).await {
            Ok(outcome) => rotate::report(&outcome),
            Err(why) => error!(event = "rotation.failed", message = %why),
        },
    }
}

/// A way in for the integration tests, and only for them: a release is built
/// without `stand-ins` and exports no `fetch` handler at all, so the rotator
/// has no public surface whatever its routes would be.
///
/// It does one thing — put the mint ledger into a known state. That can't be
/// done from outside: the ledger is a KV binding rather than something the
/// rotator fetches, so the tests' stand-in for Cloudflare's API never sees it.
/// Every `child:` key is cleared, then the posted ones are written, so a
/// scenario starts from a ledger it described in full rather than from
/// whatever the last one left.
/// What a test posts to describe the ledger it wants.
///
/// `epoch` is separate from the keys because its absence is a state worth
/// testing in its own right: a broker that has never recorded a mint. Sending
/// `null` leaves the epoch key unwritten rather than writing an empty one.
#[cfg(feature = "stand-ins")]
#[derive(serde::Deserialize)]
struct Seed {
    keys: Vec<String>,
    /// The epoch key's value, verbatim, or `None` to leave it absent.
    ///
    /// A string rather than a number so a scenario can seed what the Terraform
    /// module creates the key with — the `unmarked` placeholder, which exists
    /// so that disabling rotation can destroy the key — and prove the rotator
    /// reads it as "no moment to measure from" rather than as an epoch.
    epoch: Option<String>,
    /// Whether the broker's "still recording" key is there.
    ///
    /// Defaults to present, because that is what a healthy deployment looks
    /// like and almost every scenario wants it; a test of a broker that has
    /// stopped keeping the ledger sends `false`. A bool rather than a value
    /// because the rotator only ever asks whether the key exists — the
    /// threshold is the key's own TTL, which lives on the broker.
    #[serde(default = "present")]
    alive: bool,
    /// What the heartbeat certifies, when that has to differ from `epoch`.
    ///
    /// Defaults to `epoch`, which is what the broker always writes. A test
    /// sets it apart to stand in for a recovery landing between the rotator's
    /// two reads — the one pairing the two keys can never legitimately show.
    #[serde(default)]
    alive_epoch: Option<String>,
}

#[cfg(feature = "stand-ins")]
const fn present() -> bool {
    true
}

#[cfg(feature = "stand-ins")]
#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let seed: Seed = match req.json().await {
        Ok(seed) => seed,
        Err(why) => return Response::error(format!("the seed can't be read: {why}"), 400),
    };
    match seed_ledger(&env, &seed).await {
        Ok(()) => Response::ok(format!("{} keys", seed.keys.len())),
        Err(why) => Response::error(why, 500),
    }
}

#[cfg(feature = "stand-ins")]
async fn seed_ledger(env: &Env, seed: &Seed) -> std::result::Result<(), String> {
    let kv = env
        .kv("CLOUDFLARE_STS_CRON_LEDGER_KV")
        .map_err(|why| format!("no ledger binding: {why}"))?;

    // The epoch is cleared first and rewritten only if the scenario asked for
    // one, so a test of the never-started case can't inherit the last test's.
    kv.delete("ledger:epoch")
        .await
        .map_err(|why| format!("the epoch can't be cleared: {why}"))?;
    if let Some(epoch) = &seed.epoch {
        kv.put("ledger:epoch", epoch.clone())
            .map_err(|why| format!("the epoch can't be written: {why}"))?
            .execute()
            .await
            .map_err(|why| format!("the epoch can't be written: {why}"))?;
    }

    // Likewise the heartbeat, which the broker refreshes every cron run. No
    // TTL is set here: the scenario decides whether the key is there, and
    // letting it expire mid-test would make the result depend on how long the
    // suite took to get to its assertion.
    kv.delete("ledger:alive")
        .await
        .map_err(|why| format!("the heartbeat can't be cleared: {why}"))?;
    if seed.alive {
        let certifies = seed
            .alive_epoch
            .clone()
            .or_else(|| seed.epoch.clone())
            .unwrap_or_else(|| "0".into());
        kv.put("ledger:alive", certifies)
            .map_err(|why| format!("the heartbeat can't be written: {why}"))?
            .execute()
            .await
            .map_err(|why| format!("the heartbeat can't be written: {why}"))?;
    }

    let mut cursor: Option<String> = None;

    // Cleared a page at a time, following the cursor. A single `list` caps out
    // at a thousand keys, and a scenario that seeds more than that — the ones
    // covering the rotator paging past expired entries — would otherwise leave
    // the remainder behind for whichever test ran next.
    loop {
        let mut listing = kv.list().prefix("child:".to_string());
        if let Some(from) = cursor.take() {
            listing = listing.cursor(from);
        }
        let listed = listing
            .execute()
            .await
            .map_err(|why| format!("the ledger can't be listed: {why}"))?;
        for key in listed.keys {
            kv.delete(&key.name)
                .await
                .map_err(|why| format!("{} can't be cleared: {why}", key.name))?;
        }
        if listed.list_complete {
            break;
        }
        cursor = listed.cursor;
        if cursor.is_none() {
            break;
        }
    }

    for key in &seed.keys {
        // No expiry: the tests say when a credential dies with the timestamp
        // in the key, and letting KV expire these too would make a scenario
        // depend on the hour it ran at. Expiry is the rotator's to read, not
        // KV's to enforce — which is exactly the property being tested.
        kv.put(key, "")
            .map_err(|why| format!("{key} can't be written: {why}"))?
            .execute()
            .await
            .map_err(|why| format!("{key} can't be written: {why}"))?;
    }
    Ok(())
}
