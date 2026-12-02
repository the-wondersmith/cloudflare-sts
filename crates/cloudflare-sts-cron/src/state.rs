//! The rotator's state, and the turn that runs against it.
//!
//! A single Durable Object — one instance, named [`INSTANCE`] — holds the
//! record of what the rotator is in the middle of, and runs the turn itself.
//!
//! # Why the work happens in here
//!
//! The state machine's correctness rests on reading the record, acting, and
//! writing it back without anything else interleaving. Workers KV can't offer
//! that: it's eventually consistent, and it takes one write per key per
//! second, which a swap exceeds whenever Cloudflare answers quickly. A turn
//! that couldn't record itself would have to undo itself.
//!
//! A Durable Object gives strongly-consistent storage, so the turn can write
//! as often as it needs to.
//!
//! What it does not give is a turn to itself. A Durable Object's input gates
//! hold events back around a *storage* operation, not around a `fetch` to
//! somewhere else, and a turn spends most of its life awaiting Cloudflare's
//! API. A second cron firing arriving then would be delivered beside the
//! first, and the two would read one record, make competing copies, and write
//! over each other. [`Rotator::running`] is what stops that: a turn is already
//! the whole of what the next one would do, so the second is dropped rather
//! than queued.

use std::cell::Cell;

use tracing::warn;
use worker::{
    DurableObject, Env, Request, Response, Result, State as DurableState, durable_object,
    wasm_bindgen,
};

use crate::{
    cloudflare::Api,
    config::Config,
    rotate::{outstanding, rotate},
};

/// The one instance. The rotator's state is a single record, so there is
/// nothing to shard and a fixed name keeps every turn on the same object.
pub const INSTANCE: &str = "rotation";

/// Where the rotator's state lives, and where its turn runs.
#[durable_object]
pub struct Rotator {
    state: DurableState,
    env: Env,
    /// Set while a turn is running. In memory rather than in storage: it is
    /// asking whether *this* object is in the middle of a turn right now, and
    /// a flag that outlived the turn — a Worker killed mid-flight, an object
    /// evicted — would jam the rotator for good.
    running: Cell<bool>,
}

/// Clears [`Rotator::running`] however the turn leaves: returned, errored, or
/// dropped.
struct Running<'a>(&'a Cell<bool>);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl DurableObject for Rotator {
    fn new(state: DurableState, env: Env) -> Self {
        Self {
            state,
            env,
            running: Cell::new(false),
        }
    }

    /// One turn, poked by the cron.
    ///
    /// Reachable only from the rotator's own `scheduled` handler: a Durable
    /// Object is addressed through its binding, and the rotator has no public
    /// surface to reach that from.
    ///
    /// The answer is the turn's outcome as text, which the cron logs. A turn
    /// that failed is still a `200`: there is nothing on the other end to
    /// retry it, and the failure is already in the logs.
    async fn fetch(&self, _req: Request) -> Result<Response> {
        // The integration tests reach states a swap only arrives at turns
        // later, so they need to start each one from nothing, to put a record
        // in place where waiting for one would mean waiting out an overlap,
        // and to read back what the turn believes — which is most of what its
        // correctness consists of. Only ever in a `stand-ins` build: a release
        // has no way in here at all.
        #[cfg(feature = "stand-ins")]
        {
            let mut req = _req;
            if req.path().ends_with("/reset") {
                self.state.storage().delete_all().await?;
                return Response::ok("reset");
            }
            if req.path().ends_with("/state") {
                return Response::ok(crate::rotate::record(&self.state.storage()).await);
            }
            if req.path().ends_with("/seed") {
                let body = req.text().await?;
                return match crate::rotate::seed(&self.state.storage(), &body).await {
                    Ok(()) => Response::ok("seeded"),
                    Err(why) => Response::error(why, 400),
                };
            }
        }

        // One turn at a time. The one already running will do everything this
        // one would, so there is nothing to wait for and nothing lost.
        if self.running.replace(true) {
            warn!(
                event = "rotation.overlapped",
                message = "a turn was already running, so this cron firing was dropped; \
                           the turn in flight does the same work",
            );
            return Response::ok("not run: a turn was already running");
        }
        let _running = Running(&self.running);

        let config = match Config::load(&self.env) {
            Ok(config) => config,
            Err(why) => return Response::error(why, 500),
        };
        let api = match Api::new(&config).await {
            Ok(api) => api,
            Err(why) => return Response::error(why, 500),
        };
        match rotate(&self.state.storage(), &api, config.rotation()).await {
            // What the record still has in flight, which is what the cron
            // logs. A reading that can't be had is not a turn that failed:
            // the turn is over and whatever it did stands.
            Ok(()) => Response::ok(
                outstanding(&self.state.storage())
                    .await
                    .unwrap_or_else(|_| "unknown: the record couldn't be read back".into()),
            ),
            Err(why) => Response::error(why, 500),
        }
    }
}
