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

/// How much later than this moment R2 may stamp the credential being recorded.
///
/// The expiry in the key has to be one the credential cannot outlive, and the
/// obvious value — the one the caller already computed for the API token —
/// isn't. R2 is asked for a *relative* `ttl_seconds`, and it starts counting
/// when it handles the request, which is after this write, after the
/// `tokens/verify` before it, and after however long the network took. The
/// credential therefore expires a little later than the token does, and a key
/// written with the token's expiry says the slot is drained while a live
/// credential is still out there — the one case that costs a working
/// credential.
///
/// So the caller passes the moment the mint is about to happen and this is
/// added on top. Erring long is free: a key that claims more life than its
/// credential has only delays a rotation, which is the direction this whole
/// design errs in anyway.
pub const MINT_SLACK: u64 = 60;

/// The soonest Workers KV will accept an expiry: strictly more than sixty
/// seconds out. Exactly sixty is refused.
const FLOOR: u64 = 61;

/// The key saying when this deployment started keeping the ledger.
///
/// Written once, never rewritten, and given no expiry. Outside the `child:`
/// prefix so a drain listing never sees it.
const EPOCH: &str = "ledger:epoch";

/// The key saying the broker is *still* keeping the ledger, as of recently.
///
/// [`EPOCH`] says when the records began; this says they haven't stopped. The
/// two answer different questions and both are needed, because an epoch alone
/// cannot survive the broker being replaced by one that records nothing.
///
/// Written fresh on every cron run with a TTL of a few periods, so it is the
/// *absence* of a refresh that carries the meaning. A broker that is current
/// keeps rewriting it; a broker rolled back to a build with no ledger, or one
/// that lost the binding outside Terraform, writes nothing and the key lapses
/// on its own. That is a distinction nothing else in KV can draw: a `child:`
/// listing is empty both for a broker nobody is calling and for a broker that
/// records nothing, which is exactly the pair this tells apart — and it tells
/// them apart because the cron fires on an idle deployment too.
///
/// Keeping the *threshold* in the TTL rather than in a comparison is what
/// stops the two Workers needing to agree on a duration: the broker is the
/// only side that has to know its own cadence.
///
/// # The value is the epoch this heartbeat certifies
///
/// Not a timestamp of its own. The rotator has two questions — how far back do
/// the records reach, and are they still being kept — and reading them from
/// two keys means it can combine an answer to the first with an answer to the
/// second taken at a different instant. That pair can describe a state that
/// never existed: the old settled epoch alongside the heartbeat of the run
/// that just replaced it, which reads as "records complete" at precisely the
/// moment they are not.
///
/// Stating the epoch here makes the two answers one fact written at one
/// instant, so the combination is always a state the broker was actually in.
/// See `reach` in the rotator for the other half of this.
///
/// Outside the `child:` prefix, like [`EPOCH`], so a drain listing never sees
/// it.
const ALIVE: &str = "ledger:alive";

/// Whether a value read back from [`EPOCH`] is a moment to measure from, and
/// which one.
///
/// Anything that isn't a plain count of seconds is not. In particular the
/// Terraform module creates the key holding `unmarked` when rotation is turned
/// on, so that disabling rotation can destroy it — the broker is what turns
/// that placeholder into a real epoch, and the rotator refuses to roll until
/// it has. Reading "there is a key" as "there is an epoch" would leave the
/// placeholder in place forever and stop the rotation ever starting.
fn epoch_of(value: Option<&str>) -> Option<u64> {
    value?.trim().parse::<u64>().ok()
}

/// Whether [`EPOCH`] holds a real moment rather than the placeholder.
fn marked(value: Option<&str>) -> bool {
    epoch_of(value).is_some()
}

/// Records that the ledger was being kept as of `now`, if nothing has yet, and
/// gives back the epoch in force along with whether this call is what set it.
///
/// # Why this exists
///
/// The drain check reads the absence of `child:` keys as "this slot has
/// nothing outstanding". That inference is only sound for credentials minted
/// by a broker that writes them, and a broker from before the ledger did not.
/// Those credentials still name their slot as `parent_access_key_id`, so
/// rolling it still kills them — but Cloudflare lists no R2 temporary
/// credentials, so they cannot be found, counted or backfilled.
///
/// An empty ledger therefore means one of two things, and the difference
/// matters: either nothing is outstanding, or the records were never kept.
/// This key separates them. It says "from this moment on, every mint is
/// recorded" — so once the broker's own 24h ceiling on `max_ttl` has passed
/// since it was written, anything unrecorded has expired on its own and an
/// empty listing means what it appears to mean. The rotator refuses to roll
/// anything before then, and refuses outright while this key is missing.
///
/// Moved only by [`resume`], which is the one event that invalidates what it
/// says. Nothing else rewrites it: a later write would push the safe moment
/// further out and, done routinely, rotation would never start.
///
/// The read happens on every mint rather than being remembered per isolate.
/// Caching it would tie whether the key gets rewritten to how long an isolate
/// happens to live, which is not a thing to reason about for the key the whole
/// rotation safety check hangs off — and if the key is ever lost, this notices
/// on the next mint instead of whenever the isolate recycles. One KV read
/// against a path that already makes several API calls, under a limit of
/// 100,000 a day on the plan where mints are capped at 1,000.
///
/// # Errors
///
/// That Workers KV refused the read, or refused the write and the key still
/// isn't there. The caller logs this and carries on rather than failing the
/// request: an absent marker already stops the rotator from rolling anything,
/// so the unsafe direction is closed, and the next request retries. That is
/// the opposite of the `child:` key, whose absence is what lets a live
/// credential be killed.
async fn mark_epoch(kv: &KvStore, now: u64) -> Result<(u64, bool), String> {
    let seen = kv
        .get(EPOCH)
        .text()
        .await
        .map_err(|why| format!("the ledger epoch can't be read: {why}"))?;
    if let Some(epoch) = epoch_of(seen.as_deref()) {
        return Ok((epoch, false));
    }
    // Several requests can find it unmarked at once and all try to write it.
    // Workers KV takes one write per second to a given key, so under a burst
    // of first requests some of these come back refused.
    //
    // That is a race with no loser worth caring about: whoever wins writes a
    // timestamp within a second of what the others would have, and the only
    // consequence is the first rotation waiting that much longer. So a refused
    // write is re-read rather than reported — if the key is marked now, someone
    // else established it and this request has nothing left to do.
    let put = kv
        .put(EPOCH, now.to_string())
        .map_err(|why| format!("the ledger epoch can't be written: {why}"))?
        .execute()
        .await;
    match put {
        Ok(()) => Ok((now, true)),
        Err(why) => match kv.get(EPOCH).text().await {
            Ok(seen) => epoch_of(seen.as_deref())
                .map(|epoch| (epoch, false))
                .ok_or_else(|| format!("the ledger epoch can't be written: {why}")),
            _ => Err(format!("the ledger epoch can't be written: {why}")),
        },
    }
}

/// Says the ledger is still being kept, as of `now`, for `ttl` seconds.
///
/// Called once per cron run, after [`resume`] and before anything that can
/// fail for its own reasons. The order matters twice over: `resume` has to see
/// the key as the *last* run left it, and this is the only thing in the
/// scheduled handler whose not happening stops a rotation, so it must not sit
/// downstream of a cleanup that might throw.
///
/// Rewritten every time rather than written once, which is the opposite of
/// [`mark_epoch`] and the whole point of it. A key that is only ever created
/// says nothing about whether the broker that created it is still the one
/// running.
///
/// Takes `epoch` rather than the current time: the value is the epoch this run
/// confirmed, which is what lets the rotator read both facts from one key.
///
/// # Errors
///
/// That Workers KV refused the write. The caller logs it and carries on: one
/// missed beat is covered by the TTL spanning several periods, and a run of
/// them should stop rotation, which is what letting the key lapse does.
async fn beat(kv: &KvStore, ttl: u64, epoch: u64) -> Result<(), String> {
    kv.put(ALIVE, epoch.to_string())
        .map_err(|why| format!("the ledger heartbeat can't be written: {why}"))?
        .expiration_ttl(ttl)
        .execute()
        .await
        .map_err(|why| format!("the ledger heartbeat can't be written: {why}"))
}

/// Everything the cron owes the ledger, in the one order that is safe.
///
/// Returns whether this run picked the ledger back up after a gap.
///
/// # Why this is one function and not three calls
///
/// The steps are not independent, and the dependency runs the wrong way for a
/// caller to be trusted with it. [`resume`] decides whether recording was
/// interrupted by looking for a heartbeat the *last* run left, and [`beat`]
/// destroys that evidence. So a caller that beats after a failed `resume`
/// hands the rotator a fresh heartbeat over an epoch still naming a moment
/// long past: the records read as complete, the roll goes ahead against
/// credentials nothing recorded, and every later run skips recovery because
/// the heartbeat it would have looked for is now there. One transient Workers
/// KV error would lose the gap permanently.
///
/// `?` is what rules that out. A `resume` that fails stops the run before the
/// heartbeat is touched, so the key stays absent, the rotator goes on refusing
/// to roll, and the next cron tries the whole thing again. Writing it as three
/// calls at the call site makes the unsafe order just as easy to express as
/// the safe one, which is why it isn't written that way.
///
/// [`mark_epoch`] is last because it is the only step that is a no-op on an
/// established deployment, and because an epoch written before a heartbeat
/// that then fails would start a warm-up nothing is confirming.
///
/// # Errors
///
/// Whichever step Workers KV refused. The caller logs it and goes on to the
/// token cleanup, which has nothing to do with any of this.
pub async fn upkeep(kv: &KvStore, ttl: u64, now: u64) -> Result<bool, String> {
    let resumed = resume(kv, now).await?;
    // The epoch before the heartbeat, because the heartbeat states it. Writing
    // one that certified an epoch this run hadn't established yet would be the
    // same mismatch the value exists to rule out, just manufactured here.
    let (epoch, _) = mark_epoch(kv, now).await?;
    beat(kv, ttl, epoch).await?;
    Ok(resumed)
}

/// Restarts the warm-up when this broker is picking the ledger back up after a
/// gap, and says whether it did.
///
/// # The gap this closes
///
/// [`ALIVE`] lapsing stops the rotator rolling, which is the safe direction
/// while a broker that keeps no ledger is running. But coming *back* is the
/// part that matters: the epoch still names a moment long past, so the first
/// turn after a current broker returns would read the records as complete and
/// roll — while credentials minted during the gap, by a broker that recorded
/// none of them, can still be live for up to [`CEILING`](crate::service) worth
/// of their own lifetime. Detecting the gap and then forgetting it happened
/// would be worse than not detecting it.
///
/// So a run that finds no heartbeat, over an epoch that was already real,
/// moves the epoch to now. The warm-up starts again from the moment recording
/// demonstrably resumed, which is exactly what the epoch is supposed to mean.
///
/// # What it costs when it is wrong
///
/// A broker whose cron simply failed for several periods trips this too, and
/// pays a fresh warm-up for it. That is the conservative direction and it is
/// cheap now: a turn that cannot roll still extends the standby, so a warm-up
/// no longer runs any slot down.
///
/// # What it cannot see
///
/// A gap shorter than the heartbeat's own lifetime never lapses the key, so it
/// leaves no trace for this to find. That residue is the operator's, and the
/// README says how to clear it by hand.
///
/// # Errors
///
/// That Workers KV refused a read or the write. [`upkeep`] stops there rather
/// than going on to the heartbeat, which is what makes the next run try again:
/// while this keeps failing the heartbeat stays absent, so the rotator keeps
/// refusing to roll.
async fn resume(kv: &KvStore, now: u64) -> Result<bool, String> {
    let alive = kv
        .get(ALIVE)
        .text()
        .await
        .map_err(|why| format!("the ledger heartbeat can't be read: {why}"))?;
    if alive.is_some() {
        return Ok(false);
    }
    // No heartbeat and no epoch yet is simply a deployment that hasn't started
    // — `mark_epoch` is what handles that, and moving an epoch that was never
    // set is not a thing to do.
    let epoch = kv
        .get(EPOCH)
        .text()
        .await
        .map_err(|why| format!("the ledger epoch can't be read: {why}"))?;
    if !marked(epoch.as_deref()) {
        return Ok(false);
    }
    kv.put(EPOCH, now.to_string())
        .map_err(|why| format!("the ledger epoch can't be moved: {why}"))?
        .execute()
        .await
        .map_err(|why| format!("the ledger epoch can't be moved: {why}"))?;
    Ok(true)
}

/// Establishes the epoch from the request path, certifying it as it goes.
///
/// # Why this isn't just `mark_epoch`
///
/// [`resume`] reads a missing heartbeat over a real epoch as "a broker that
/// kept records has stopped". An epoch written here without one would be
/// exactly that shape without being that thing: on a fresh opt-in, a request
/// arriving before the broker's first cron would mark the epoch, and the cron
/// would then announce a recovery from a gap that never happened — moving the
/// epoch again and logging `ledger.recording_resumed`, which the README tells
/// operators to read as a rollback.
///
/// So whoever establishes the epoch also certifies it, and the two keys are
/// never seen in that misleading combination. The heartbeat goes first: if it
/// lands and the epoch doesn't, the rotator reads no epoch and waits, which is
/// the harmless order. The other way round is the one that misreports.
///
/// Costs one read on the mint path, as before, and two writes exactly once in
/// a deployment's life.
///
/// # Errors
///
/// That Workers KV refused the read or either write. The caller logs it and
/// carries on: with no epoch established the rotator refuses to roll anything,
/// so the unsafe direction stays closed and the next request tries again.
pub async fn establish(kv: &KvStore, ttl: u64, now: u64) -> Result<(), String> {
    let seen = kv
        .get(EPOCH)
        .text()
        .await
        .map_err(|why| format!("the ledger epoch can't be read: {why}"))?;
    if marked(seen.as_deref()) {
        return Ok(());
    }
    beat(kv, ttl, now).await?;
    mark_epoch(kv, now).await?;
    Ok(())
}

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

/// The expiry to put in the key for a credential minted around `now` and
/// living `ttl` seconds.
fn expires_at(ttl: u64, now: u64) -> u64 {
    now + ttl + MINT_SLACK
}

/// How long the key itself is kept, which is not the same question.
fn expiration(expires_at: u64, now: u64) -> u64 {
    (expires_at + SLACK).max(now + FLOOR)
}

/// Records a credential about to be minted from `parent`, living `ttl` seconds
/// from `now`.
///
/// Takes the TTL and the moment rather than an expiry, deliberately. R2 is
/// asked for a relative TTL and starts counting when it handles the request,
/// so the only expiry that bounds the credential is one measured from a clock
/// reading taken here, just before the mint — plus [`MINT_SLACK`] for the hop
/// itself. Handing this an expiry computed earlier in the request is what put
/// a credential's real end *after* the ledger said the slot was drained.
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
    ttl: u64,
    mint: &str,
    now: u64,
) -> Result<(), String> {
    let expires_at = expires_at(ttl, now);
    // The credential's own expiry, plus slack, but never so soon that KV
    // refuses it outright. A very short-lived credential would otherwise be
    // unrecordable.
    let expiration = expiration(expires_at, now);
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

    /// The epoch key is read by the other crate too, so its exact name is as
    /// much a contract as the `child:` format is, and is pinned on both sides.
    ///
    /// It must also stay outside the `child:` prefix: a drain listing walks
    /// that prefix and treats anything it cannot parse as "not clear", so an
    /// epoch filed under it would stall every rotation forever.
    #[test]
    fn keeps_the_epoch_where_a_drain_listing_wont_trip_over_it() {
        assert_eq!(EPOCH, "ledger:epoch");
        assert!(!EPOCH.starts_with(&format!("{KIND}:")));
    }

    /// The heartbeat is read by the rotator by name, so it is the same kind of
    /// contract the epoch is, and has to stay clear of the drain prefix for
    /// the same reason.
    ///
    /// It must also be distinct from the epoch: the two mean opposite things
    /// about rewriting — the epoch is written once and would stop rotation
    /// forever if it moved, the heartbeat is rewritten every period and would
    /// mean nothing if it didn't.
    #[test]
    fn keeps_the_heartbeat_apart_from_the_epoch_and_the_drain_prefix() {
        assert_eq!(ALIVE, "ledger:alive");
        assert_ne!(ALIVE, EPOCH);
        assert!(!ALIVE.starts_with(&format!("{KIND}:")));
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
        let soon = expiration(expires_at(10, now), now);
        assert!(soon > now + 60, "{soon} is not far enough out");
        // And one asked for no life at all.
        let none = expiration(expires_at(0, now), now);
        assert!(none > now + 60, "{none} is not far enough out");
    }

    /// The expiry in the key has to be one the credential cannot outlive.
    ///
    /// R2 counts `ttl_seconds` from when it handles the request, which is
    /// after this is written — so the credential ends *later* than a naive
    /// `now + ttl`, and a key carrying that would tell the rotator the slot
    /// had drained while the credential still worked. The recorded expiry has
    /// to cover the hop, and erring long only delays a rotation.
    #[test]
    fn records_an_expiry_the_credential_cannot_outlive() {
        let now = 1_796_420_000;
        let ttl = 3_600;

        // However late R2 stamps it, within the slack, the key still says it
        // lives at least that long.
        for delay in 0..=MINT_SLACK {
            let real_end = now + delay + ttl;
            assert!(
                expires_at(ttl, now) >= real_end,
                "a mint {delay}s late ends at {real_end}, past the recorded {}",
                expires_at(ttl, now)
            );
        }

        // And the bug this replaced: the expiry computed before the token was
        // created does *not* cover it.
        let naive = now + ttl;
        assert!(naive < now + 1 + ttl, "a mint one second late outlives it");
    }
}
