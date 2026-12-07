//! The mint ledger: the broker's record of the R2 credentials it has handed
//! out, so the rotator knows when a token is safe to roll.
//!
//! Rolling a Cloudflare token kills every R2 credential it fathered, the
//! instant the roll answers. Those credentials name the token as their
//! `parent_access_key_id`, and there is no endpoint that lists them and none
//! that revokes one, so nothing can ask Cloudflare what is still outstanding.
//! Only the broker knows, and only at the moment it mints. So it says so here.
//!
//! This is the broker's entire part in rotation. It does not read this back,
//! it is not told which token is which, and it goes on working exactly as it
//! did if nobody ever reads it.
//!
//! # The key
//!
//! ```text
//! child:<parent token id>:<expiry, 10 zero-padded digits>:<mint id>
//! ```
//!
//! Written into the same KV namespace as the policy, under a prefix nothing
//! else uses. The value is empty: everything the reader needs is in the name,
//! which is what lets it decide from a `list` without fetching anything.
//!
//! Expiry is seconds since the epoch, zero-padded to a fixed width so that
//! Workers KV's lexicographic key order is also expiry order. The reader walks
//! the listing until the first key that hasn't expired and stops, which is
//! what makes the question cheap.
//!
//! The mint ID only makes the key unique, since two mints can land in the same
//! second. It is also on the `r2.issued` log line, so an operator can tie a
//! key that is holding up a rotation back to the request that made it. No part
//! of a credential goes in the name: key names come back from `list` and are
//! captured in trace attributes.
//!
//! # Why it is written before the mint, and why a failure stops the mint
//!
//! Before, because a record written after a mint is a record that can be lost
//! while the credential it describes is alive, and the rotator would then roll
//! a token still in use. Written first, the worst case is a key for a mint
//! that never happened, which only delays a rotation.
//!
//! And a failure here fails the request. The alternative is minting a
//! credential the rotator cannot see, which it would be free to kill at any
//! moment — an outage for whoever holds it, hours later, with nothing
//! connecting the two. A refused request is the lesser harm, and it says so at
//! the time. On the Workers Free plan this is also the write that caps the
//! broker at 1,000 credentials a day.

use worker::kv::KvStore;

/// What every ledger key starts with, before the parent token's ID.
const KIND: &str = "child";

/// The width expiry is zero-padded to. Ten digits holds every Unix second
/// until November 2286, and a fixed width is what makes lexicographic order
/// and chronological order the same thing.
const WIDTH: usize = 10;

/// How much longer the key lives than the credential it records.
///
/// Only so that a reader whose clock is behind the broker's still sees the
/// key while it might matter. A key that outlives its credential costs
/// nothing: the reader goes by the expiry in the name, not by the key being
/// there.
const SLACK: u64 = 5 * 60;

/// The soonest Workers KV will accept an expiry: strictly more than sixty
/// seconds out. Exactly sixty is refused.
const FLOOR: u64 = 61;

/// An opaque ID that makes one mint's key distinct from another's in the same
/// second.
pub fn mint_id() -> String {
    use worker::{js_sys, wasm_bindgen::JsCast};
    js_sys::global()
        .unchecked_into::<web_sys::WorkerGlobalScope>()
        .crypto()
        .ok()
        .map(|crypto| crypto.random_uuid())
        // A clock reading is a poor unique ID, but this is only ever reached
        // if the runtime has no `crypto`, and a key that collides delays a
        // rotation rather than breaking one: the two mints it conflates have
        // the same expiry, so the one key still says "something lives until
        // then".
        .unwrap_or_else(|| format!("{:.0}", worker::Date::now().as_millis()))
}

/// The key recording that `parent` fathered a credential expiring at
/// `expires_at`, seconds since the epoch.
fn key(parent: &str, expires_at: u64, mint: &str) -> String {
    format!("{KIND}:{parent}:{expires_at:0WIDTH$}:{mint}")
}

/// Records a credential about to be minted from `parent`.
///
/// Call this *before* minting, and don't mint if it fails.
///
/// # Errors
///
/// That Workers KV refused the write, which on the Free plan is what hitting
/// the daily write limit looks like.
pub async fn record(
    kv: &KvStore,
    parent: &str,
    expires_at: u64,
    mint: &str,
    now: u64,
) -> Result<(), String> {
    // The credential's own expiry, plus slack, but never so soon that KV
    // refuses it outright. A very short-lived credential would otherwise be
    // unrecordable.
    let expiration = (expires_at + SLACK).max(now + FLOOR);
    kv.put(&key(parent, expires_at, mint), "")
        .map_err(|why| format!("the mint ledger can't be written: {why}"))?
        .expiration(expiration)
        .execute()
        .await
        .map_err(|why| format!("the mint ledger can't be written: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rotator parses these from a different crate, which cannot share
    /// code with this one — both are `cdylib` Workers. So this pins the exact
    /// bytes, and the rotator's `writes_the_key_the_broker_has_to_write` pins
    /// the same ones. A round-trip test on either side alone would pass on a
    /// format the other doesn't speak.
    #[test]
    fn writes_the_key_the_rotator_has_to_read() {
        assert_eq!(
            key("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1_796_420_997, "01J8Z"),
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1796420997:01J8Z"
        );
        assert_eq!(
            key("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 999_999_999, "x"),
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0999999999:x"
        );
    }

    /// Padding is the whole reason the reader can stop at the first live key.
    #[test]
    fn pads_so_that_sorting_by_name_sorts_by_expiry() {
        let mut keys = [
            key("slot", 1_796_420_997, "c"),
            key("slot", 999_999_999, "a"),
            key("slot", 1_000_000_000, "b"),
        ];
        keys.sort();
        assert_eq!(
            keys,
            [
                key("slot", 999_999_999, "a"),
                key("slot", 1_000_000_000, "b"),
                key("slot", 1_796_420_997, "c"),
            ]
        );
    }

    /// Workers KV refuses an expiry that isn't strictly more than a minute
    /// out, so a short-lived credential still has to produce a usable one.
    #[test]
    fn never_asks_kv_for_an_expiry_it_refuses() {
        let now = 1_796_420_000;
        // A credential expiring in ten seconds: slack alone clears the floor.
        let soon = (now + 10 + SLACK).max(now + FLOOR);
        assert!(soon > now + 60, "{soon} is not far enough out");
        // And one that has somehow already expired.
        let past = (now - 1_000 + SLACK).max(now + FLOOR);
        assert!(past > now + 60, "{past} is not far enough out");
    }
}
