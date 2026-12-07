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
/// Nothing is kept between turns, so there is no state to take a lock on and
/// no harm in two of these overlapping: each reads where things stand and
/// acts, and the only destructive call either could make is guarded by a
/// ledger check that the other's write would have changed the answer to.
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
#[cfg(feature = "stand-ins")]
#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let keys: Vec<String> = match req.json().await {
        Ok(keys) => keys,
        Err(why) => return Response::error(format!("the keys can't be read: {why}"), 400),
    };
    match seed_ledger(&env, &keys).await {
        Ok(()) => Response::ok(format!("{} keys", keys.len())),
        Err(why) => Response::error(why, 500),
    }
}

#[cfg(feature = "stand-ins")]
async fn seed_ledger(env: &Env, keys: &[String]) -> std::result::Result<(), String> {
    let kv = env
        .kv("CLOUDFLARE_STS_CRON_LEDGER_KV")
        .map_err(|why| format!("no ledger binding: {why}"))?;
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

    for key in keys {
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
