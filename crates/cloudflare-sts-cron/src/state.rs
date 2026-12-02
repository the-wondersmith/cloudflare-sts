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
//! A Durable Object gives strongly-consistent storage and serializes the
//! requests to it, so the turn can write as often as it needs to and a second
//! cron firing can't run a turn beside the first.

use worker::{
    DurableObject, Env, Request, Response, Result, State as DurableState, durable_object,
    wasm_bindgen,
};

use crate::{cloudflare::Api, config::Config, rotate::rotate};

/// The one instance. The rotator's state is a single record, so there is
/// nothing to shard and a fixed name keeps every turn on the same object.
pub const INSTANCE: &str = "rotation";

/// Where the rotator's state lives, and where its turn runs.
#[durable_object]
pub struct Rotator {
    state: DurableState,
    env: Env,
}

impl DurableObject for Rotator {
    fn new(state: DurableState, env: Env) -> Self {
        Self { state, env }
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
        // later, so they need to start each one from nothing. Only ever in a
        // `stand-ins` build: a release has no way in here at all.
        #[cfg(feature = "stand-ins")]
        if _req.path().ends_with("/reset") {
            self.state.storage().delete_all().await?;
            return Response::ok("reset");
        }

        let config = match Config::load(&self.env) {
            Ok(config) => config,
            Err(why) => return Response::error(why, 500),
        };
        let api = match Api::new(&config).await {
            Ok(api) => api,
            Err(why) => return Response::error(why, 500),
        };
        match rotate(&self.state.storage(), &api, config.rotation()).await {
            Ok(()) => Response::ok("done"),
            Err(why) => Response::error(why, 500),
        }
    }
}
