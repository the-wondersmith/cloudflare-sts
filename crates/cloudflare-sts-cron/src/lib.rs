//! The rotator: a cron-only companion to the broker, which rolls the
//! Cloudflare token the broker's Secrets Store binding hands over.
//!
//! It has no `fetch` handler. Nothing it does is reachable from the public
//! internet, and the only thing it answers is its own cron.
//!
//! # Why it isn't the broker
//!
//! Rolling the token means writing Secrets Store, and that needs "Secrets
//! Store Write" on whatever token makes the call. Doing it in the broker would
//! put that permission on the credential read on every public request. Here it
//! sits on a token nothing public ever touches, and the broker's own token
//! keeps exactly the permissions it had.
//!
//! The broker is not called, bound, or configured from here, and knows nothing
//! about any of this. The two Workers share one thing: the Secrets Store
//! secret, which the broker reads and the rotator writes. Everything the
//! rotator needs to know about the broker it reads from Cloudflare's own API —
//! see [`rotate`] for how it tells which token is the broker's and when the
//! broker has picked up a new one.

mod cloudflare;
mod config;
mod rotate;
mod secrets;
mod state;

use tracing::{error, info};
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

/// One turn of the rotation, hourly.
///
/// The work is in the Durable Object, not here: that's what makes the record
/// of a half-finished swap safe to read and write. This only pokes it and logs
/// what came back.
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    match turn(&env).await {
        // `outstanding` is what the record still has in flight now the turn is
        // over. A turn that swapped finishes with the swap outstanding — the
        // handover is still to come — so "the turn finished" on its own never
        // meant "the rotator is between swaps", and anything that has to wait
        // for a quiet moment needs this rather than the event alone.
        Ok(outstanding) => info!(event = "rotation.done", outstanding = %outstanding),
        Err(why) => error!(event = "rotation.failed", message = %why),
    }
}

async fn turn(env: &Env) -> std::result::Result<String, String> {
    poke(env, "https://rotation/turn").await
}

/// Hands the Durable Object a request and returns what it said.
async fn poke(env: &Env, url: &str) -> std::result::Result<String, String> {
    poke_with(env, url, None).await
}

async fn poke_with(
    env: &Env,
    url: &str,
    body: Option<String>,
) -> std::result::Result<String, String> {
    let namespace = config::state_namespace(env)
        .map_err(|why| format!("{} isn't bound: {why}", config::STATE_BINDING))?;
    let stub = namespace
        .id_from_name(state::INSTANCE)
        .and_then(|id| id.get_stub())
        .map_err(|why| format!("the rotator's state can't be reached: {why}"))?;

    let mut response = match body {
        None => stub.fetch_with_str(url).await,
        Some(body) => {
            let mut init = RequestInit::new();
            init.with_method(Method::Post).with_body(Some(body.into()));
            let request = Request::new_with_init(url, &init)
                .map_err(|why| format!("the request couldn't be made: {why}"))?;
            stub.fetch_with_request(request).await
        }
    }
    .map_err(|why| format!("the turn couldn't be run: {why}"))?;

    let status = response.status_code();
    let body = response.text().await.unwrap_or_default();
    if status == 200 {
        return Ok(body);
    }
    Err(if body.is_empty() {
        format!("the turn answered {status}")
    } else {
        body
    })
}

/// A way in for the integration tests, and only for them: a release is built
/// without `stand-ins` and exports no `fetch` handler at all, so the rotator
/// has no public surface whatever its routes would be.
///
/// `/state` reads the record back, `/seed` puts one in place, and anything
/// else clears it — so a test can start a scenario from nothing, or from a
/// state that would otherwise take a day of wall clock to reach, and then
/// check what the turn believes. The tests drive everything else through the
/// cron.
#[cfg(feature = "stand-ins")]
#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let outcome = if req.path().ends_with("/state") {
        poke(&env, "https://rotation/state").await
    } else if req.path().ends_with("/seed") {
        let body = req.text().await?;
        poke_with(&env, "https://rotation/seed", Some(body)).await
    } else {
        poke(&env, "https://rotation/reset").await
    };
    match outcome {
        Ok(said) => Response::ok(said),
        Err(why) => Response::error(why, 500),
    }
}
