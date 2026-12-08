//! The mint ledger: how the rotator tells whether a slot still has live
//! children.
//!
//! Rolling a token kills every R2 credential it fathered, the instant the roll
//! answers — the credentials name it as their `parent_access_key_id`, and they
//! are not enumerable or individually revocable, so there is no way to ask
//! Cloudflare what is outstanding. The broker therefore says so itself: before
//! each mint it appends one key here naming the slot it minted from and when
//! that credential expires.
//!
//! The rotator only ever reads. Workers KV has no read-only binding, so that
//! is a discipline rather than a guarantee, and this module keeps it by
//! exposing nothing that writes.
//!
//! # The key
//!
//! ```text
//! child:<slot token id>:<expiry, 10 zero-padded digits>:<mint id>
//! ```
//!
//! Expiry is seconds since the epoch, zero-padded to a fixed width so that
//! Workers KV's lexicographic key order *is* expiry order. That is what makes
//! the question cheap: the keys come back oldest-expiry-first, so the first
//! one that has not expired settles it and the rest of the listing never has
//! to be read.
//!
//! The mint id only makes the key unique — two mints can land in the same
//! second. It is opaque, and it is also on the broker's `r2.issued` log line,
//! so "what is holding up this rotation?" is answerable without putting any
//! part of a live credential in a key name. Key names come back from `list`
//! and are captured in trace attributes; they are not a place for secrets.
//!
//! # Why a format mismatch stalls rather than breaks
//!
//! The broker writes these and the rotator reads them, from two crates that
//! cannot share code — both are `cdylib` Workers, and the one crate they both
//! depend on is the public client SDK, where an internal rotation detail has
//! no business being. So the format is written out twice.
//!
//! The danger in that is specific: a reader that silently ignored keys it
//! didn't understand would report a draining slot as empty and roll a token
//! the broker is still minting from. So anything found under the prefix that
//! this can't parse makes the answer [`Drain::Unreadable`], which counts as
//! not clear. Drift costs a stalled rotation and a loud log, not a dead
//! credential.

use worker::kv::KvStore;

/// What every ledger key starts with, before the slot's token ID.
const KIND: &str = "child";

/// The key the broker writes once, saying when it started keeping the ledger.
///
/// Must match `ledger::EPOCH` in the broker, which is pinned on both sides by
/// a test for the same reason the `child:` format is.
///
/// # What this key cannot tell you
///
/// It says "records have been complete since this time", and the broker writes
/// it once and never moves it. That holds as long as every broker deployed
/// since has been keeping a ledger, and the two ways that can stop being true
/// are handled very differently.
///
/// Turning rotation *off* takes the broker's ledger binding away, so it mints
/// without recording while this key sits there ageing. That one is closed, and
/// not by anything here: the Terraform module owns the key, so disabling
/// rotation destroys it and re-enabling starts from nothing. See
/// `cloudflare_workers_kv.ledger_epoch`.
///
/// Rolling the broker *back* to a release older than the ledger is closed too,
/// but a step further out: the rotator and the ledger ship from one release
/// tag, so a release with no ledger has no rotator in it either, and the module
/// refuses at plan time to stand this Worker up over one. See
/// `local.rotator_in_release`. A rollback performed through Terraform is a plan
/// error rather than a state anything has to recover from.
///
/// What remains is a broker deployed *outside* Terraform — `wrangler deploy`,
/// the dashboard, a local build — which the module cannot see by definition.
/// That build mints without recording and leaves this key alone, so on its own
/// this key would age into something that looks settled while unrecorded
/// credentials are live.
///
/// [`ALIVE`] is what closes that one, and it closes it here rather than in
/// Terraform: a key the broker has to keep rewriting lapses when the broker
/// that was writing it is gone, whatever deployed the replacement. It is also
/// what makes the old objection — that a broker writing nothing looks exactly
/// like a broker nobody is calling — stop being true, because the hourly cron
/// refreshes it on an idle deployment too.
///
/// A value this can't parse as a count of seconds — including the `unmarked`
/// placeholder the module creates the key with — means the same as the key
/// being absent: no moment to measure from, so nothing can be concluded.
const EPOCH: &str = "ledger:epoch";

/// The key the broker refreshes every cron run to say it is *still* keeping
/// the ledger.
///
/// Must match `ledger::ALIVE` in the broker, pinned on both sides like
/// [`EPOCH`].
///
/// # Why its lifetime is the whole threshold
///
/// The broker writes this with a Workers KV TTL spanning several of its own
/// cron periods, so the staleness threshold lives entirely on the writing
/// side. This crate deliberately holds no duration for it: the broker is the
/// only Worker that knows its own cadence, and a copy of that number here
/// would be a second source of truth that drifts silently the first time the
/// cron changes. The key being there means a broker that keeps a ledger ran
/// recently; the key being gone means one didn't.
///
/// # Why it names an epoch
///
/// Because [`reach`] has two questions and this crate cannot ask them at one
/// instant. Reading [`EPOCH`] and then this key leaves room for the broker to
/// recover in between, which hands back the *old* settled epoch paired with
/// the *new* heartbeat — a combination no broker was ever in, and one that
/// reads as "the records are complete" at precisely the moment a gap has just
/// been found. Carrying the epoch here makes each key self-describing, so
/// `reach` can take the later of the two and refuse anything that disagrees.
///
/// # What it catches that [`EPOCH`] cannot
///
/// The epoch says when records began and is never moved, which makes it blind
/// to the broker being *replaced* by one that records nothing — a rollback
/// deployed outside Terraform, or a binding removed by hand. That broker goes
/// on minting while the epoch sits there ageing into something that looks
/// settled, and the roll it unblocks kills live, unrecorded credentials.
///
/// A key that has to be rewritten cannot be fooled that way, and it separates
/// the two cases the `child:` listing famously cannot: a broker nobody is
/// calling still refreshes this, because the cron fires on an idle deployment.
const ALIVE: &str = "ledger:alive";

/// The broker's own ceiling on `max_ttl`, which it has refused to exceed since
/// before the ledger existed. Nothing an older build minted can outlive the
/// moment it was minted by more than this.
const CEILING: u64 = 24 * 60 * 60;

/// How long after the epoch a request begun on a *previous* version of the
/// broker might still be minting.
///
/// The epoch says when this build started recording. It does not say when the
/// build before it stopped, and those two are not the same instant: a request
/// already in flight when the new version takes over goes on running on the
/// old code, and anything it mints is unrecorded. Such a mint lands after the
/// epoch, so it outlives `epoch + CEILING`, and a roll at exactly that moment
/// would kill it.
///
/// The Terraform module puts one version on 100% of traffic rather than
/// rolling out gradually, so what has to be outlasted is a single request, not
/// a deployment window. Five minutes is far longer than the handful of API
/// calls an exchange makes, and matches the slack the broker already leaves on
/// each ledger key.
///
/// A hand-made *gradual* deployment is the case this does not cover: two
/// versions can then serve side by side for as long as the rollout is
/// configured to take, and the old one goes on minting unrecorded the whole
/// time. Finish such a rollout before enabling rotation.
const OVERLAP: u64 = 5 * 60;

/// How far back an empty listing can be believed, once the epoch is that old.
const SETTLED: u64 = CEILING + OVERLAP;

/// Whether the ledger's records reach far enough back to be trusted.
#[derive(Debug, Eq, PartialEq)]
pub enum Reach {
    /// Everything that could still be live is recorded. An empty listing for a
    /// slot means the slot is genuinely clear.
    Complete,
    /// The broker began keeping the ledger too recently for that. `until` is
    /// when it will be complete.
    Warming { until: u64 },
    /// No epoch at all: nothing has ever been recorded here, so an empty
    /// listing says nothing whatever.
    Unknown,
    /// The records began long enough ago, but the broker keeping them has
    /// stopped checking in, so they cannot be assumed to still be complete.
    Stopped,
}

impl std::fmt::Display for Reach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Complete => write!(f, "complete"),
            Self::Warming { until } => write!(f, "incomplete until {until}"),
            Self::Unknown => write!(f, "never started"),
            Self::Stopped => write!(f, "started but no longer being kept"),
        }
    }
}

/// Whether an empty listing can be believed yet, as of `now`.
///
/// # Why a drain check isn't enough on its own
///
/// [`drain`] answers "is anything recorded still alive for this slot", and the
/// roll depends on reading *no* for that as "nothing is alive". Those differ
/// whenever a credential was minted without being recorded — which is every
/// credential a broker made before this feature existed. They are not in the
/// namespace, Cloudflare lists no R2 temporary credentials, and so they cannot
/// be found or put there. Rolling the slot still kills them.
///
/// The broker writes [`EPOCH`] the first time it records anything, and never
/// moves it. Everything minted after that moment is in the ledger; everything
/// before it is gone within the broker's own 24h ceiling on `max_ttl`. So once
/// the epoch is [`SETTLED`] old, an empty listing means what the roll needs it
/// to mean, and before that it does not.
///
/// A missing epoch is [`Reach::Unknown`] rather than an error: it is the exact
/// state of a deployment that upgraded and switched rotation on before the
/// broker had served a single request, which is a thing to wait out, not a
/// fault.
///
/// # And why the epoch isn't enough on its own
///
/// The epoch is written once and never moved, so it describes the broker that
/// wrote it and not the one running now. Replace that broker with one that
/// keeps no ledger — a rollback deployed outside Terraform, a binding removed
/// by hand — and the epoch goes on ageing into something that looks settled
/// while mints go unrecorded. [`ALIVE`] closes that: the broker has to keep
/// rewriting it, so it lapses on its own when the broker that was keeping the
/// ledger is gone, and the turn stops at [`Reach::Stopped`] instead of rolling
/// a slot whose credentials nothing can enumerate.
///
/// # Errors
///
/// That Workers KV refused the read. Nothing is concluded from a question that
/// wasn't answered.
pub async fn reach(kv: &KvStore, now: u64) -> Result<Reach, String> {
    let epoch = kv
        .get(EPOCH)
        .text()
        .await
        .map_err(|why| format!("the ledger epoch can't be read: {why}"))?;
    let Some(epoch) = epoch else {
        return Ok(Reach::Unknown);
    };
    // An epoch that doesn't parse is the same situation as one that is absent:
    // there is no moment to measure from, so nothing can be concluded.
    let Some(epoch) = parse_epoch(&epoch) else {
        return Ok(Reach::Unknown);
    };
    let alive = kv
        .get(ALIVE)
        .text()
        .await
        .map_err(|why| format!("the ledger heartbeat can't be read: {why}"))?;
    // No heartbeat over a real epoch: a broker that kept records has stopped.
    //
    // Checked before the warm-up rather than after, now that the heartbeat
    // carries its own epoch — a recovery moves the epoch to the present, so
    // this is not the "it hasn't started yet" case the ordering used to guard
    // against. Both outcomes block the turn regardless, so the choice is about
    // which one an operator is told.
    let Some(certified) = alive.as_deref().and_then(parse_epoch) else {
        return Ok(Reach::Stopped);
    };
    // The newer of the two, which is the whole point of the heartbeat stating
    // an epoch at all.
    //
    // These are two reads, and the broker can write between them: a turn can
    // read the epoch from before a recovery and the heartbeat from after it,
    // a pair describing a state that never existed and that reads as "records
    // complete" at exactly the moment they are not. Taking the later epoch
    // makes any such mismatch resolve the safe way — the turn waits out a
    // warm-up it may not have needed, and the next one sees a settled pair.
    let epoch = epoch.max(certified);
    let until = epoch.saturating_add(SETTLED);
    Ok(if now < until {
        Reach::Warming { until }
    } else {
        Reach::Complete
    })
}

/// A value from either ledger key as a count of seconds, if it is one.
fn parse_epoch(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

/// The width expiry is zero-padded to. Ten digits holds every Unix second
/// until November 2286, and a fixed width is what makes lexicographic order
/// and chronological order the same thing.
const WIDTH: usize = 10;

/// How many keys to ask for at once. Workers KV's own ceiling, and the
/// listing is read until the first live key rather than to the end, so a full
/// page costs nothing extra in the normal case.
const PAGE: u64 = 1000;

/// How many pages of entirely-expired keys to walk before giving up.
///
/// There has to be a limit — a turn has a budget of subrequests and a wall
/// clock — but it has to be well clear of what a busy broker legitimately
/// leaves behind. The broker keeps each key for five minutes past the
/// credential's deadline, so the expired keys sitting in front of the live
/// ones are everything it minted in that window: at a thousand per page, this
/// covers twenty thousand of them, or better than sixty mints a second
/// sustained. Past that, saying so is better than guessing.
const MAX_PAGES: usize = 20;

/// What the ledger says about a slot.
#[derive(Debug, Eq, PartialEq)]
pub enum Drain {
    /// Nothing this slot fathered is still alive. It is safe to roll.
    Clear,
    /// Something is. `until` is when the soonest of them expires — the
    /// earliest this *could* come back clear, not when it will.
    Live { until: u64 },
    /// The ledger held something this couldn't read, so nothing can be
    /// concluded from it. Counts as not clear.
    Unreadable { why: String },
}

impl std::fmt::Display for Drain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clear => write!(f, "clear"),
            Self::Live { until } => write!(f, "live until at least {until}"),
            Self::Unreadable { why } => write!(f, "unreadable: {why}"),
        }
    }
}

impl Drain {
    pub fn is_clear(&self) -> bool {
        matches!(self, Self::Clear)
    }
}

/// Every ledger key for `slot` starts with this.
fn prefix(slot: &str) -> String {
    format!("{KIND}:{slot}:")
}

/// The expiry a key carries, in seconds since the epoch, or `None` if it isn't
/// shaped like a ledger key for this slot.
///
/// `key` is expected to start with `prefix` — it came back from a prefixed
/// listing — and what follows is `<WIDTH digits>:<non-empty mint id>`.
fn expires_at(key: &str, prefix: &str) -> Option<u64> {
    let rest = key.strip_prefix(prefix)?;
    let (digits, mint) = rest.split_at_checked(WIDTH)?;
    // Exactly `WIDTH` digits, then the separator, then something. `parse`
    // alone would accept "+000000001" and a shorter run of digits followed by
    // other characters, and either would sort wrong even where it parsed.
    if !digits.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mint = mint.strip_prefix(':')?;
    if mint.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Whether anything the slot minted is still live, as of `now` (seconds since
/// the epoch).
///
/// Walks the listing in expiry order and stops at the first key that hasn't
/// expired, which is almost always on the first page. Expired keys in front of
/// it are skipped rather than taken as an answer: the broker keeps each key
/// for five minutes past its credential's deadline, so a busy one can
/// legitimately leave more than a page of them sitting ahead of the live ones.
/// Refusing to page past them would stall the rotation on exactly the
/// deployments that rotate most.
///
/// # Errors
///
/// That the namespace couldn't be listed. A ledger that answered but said
/// something unexpected is [`Drain::Unreadable`] rather than an error: it is
/// a conclusion about the slot, not a failure to ask.
pub async fn drain(ledger: &KvStore, slot: &str, now: u64) -> Result<Drain, String> {
    let prefix = prefix(slot);
    let mut cursor: Option<String> = None;

    for _ in 0..MAX_PAGES {
        let mut listing = ledger.list().prefix(prefix.clone()).limit(PAGE);
        if let Some(from) = cursor {
            listing = listing.cursor(from);
        }
        let listed = listing
            .execute()
            .await
            .map_err(|why| format!("the mint ledger can't be listed: {why}"))?;

        for key in &listed.keys {
            let Some(expires) = expires_at(&key.name, &prefix) else {
                return Ok(Drain::Unreadable {
                    why: format!("{} isn't shaped like a ledger key", key.name),
                });
            };
            if expires > now {
                // Ascending by expiry, so this is the soonest live one and
                // everything after it lives at least as long. Nothing else in
                // the listing can change the answer.
                return Ok(Drain::Live { until: expires });
            }
            // Expired, and Cloudflare hasn't purged it yet. Keep looking.
        }

        if listed.list_complete {
            return Ok(Drain::Clear);
        }
        // More to come, and everything so far had expired. Follow the cursor.
        match listed.cursor {
            Some(next) => cursor = Some(next),
            // Not complete and nowhere to go: the listing can't be finished,
            // so nothing can be concluded from it.
            None => {
                return Ok(Drain::Unreadable {
                    why: "the ledger said there was more and then gave no cursor".to_string(),
                });
            }
        }
    }

    // Fail closed. "Clear" is the one answer that lets a token be rolled, and
    // a listing this never reached the end of cannot support it.
    Ok(Drain::Unreadable {
        why: format!(
            "more than {} keys for this slot had all expired",
            MAX_PAGES as u64 * PAGE
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn key(expires: u64, mint: &str) -> String {
        format!("{}{expires:0WIDTH$}:{mint}", prefix(SLOT))
    }

    /// The broker writes this name and this crate reads it, and the two share
    /// no code — both are `cdylib` Workers. So the literal is pinned here and
    /// in the broker's `keeps_the_epoch_where_a_drain_listing_wont_trip_over_it`.
    /// Drift would make every deployment look like one that never started
    /// recording, and rotation would never begin.
    #[test]
    fn reads_the_epoch_key_the_broker_has_to_write() {
        assert_eq!(EPOCH, "ledger:epoch");
        assert!(!EPOCH.starts_with(&format!("{KIND}:")));
    }

    /// Pinned against the broker's
    /// `keeps_the_heartbeat_apart_from_the_epoch_and_the_drain_prefix`, for
    /// the same reason as the epoch — except that drift here fails the other
    /// way round and is therefore worse. A heartbeat this crate looks for
    /// under the wrong name is always absent, so every turn reports a broker
    /// that has stopped and rotation never happens; slots then run down to
    /// their expiry, which nothing can undo.
    #[test]
    fn reads_the_heartbeat_key_the_broker_has_to_refresh() {
        assert_eq!(ALIVE, "ledger:alive");
        assert_ne!(ALIVE, EPOCH);
        assert!(!ALIVE.starts_with(&format!("{KIND}:")));
    }

    /// The wait is the broker's own ceiling on `max_ttl`, which bounds how long
    /// an unrecorded credential from an older build can still be alive, plus
    /// room for a request that was already running on that older build when
    /// the epoch was written. Shortening either would let a roll land inside
    /// the window it exists to clear.
    #[test]
    fn waits_out_the_longest_credential_an_old_broker_could_have_minted() {
        const { assert!(CEILING == 24 * 60 * 60) };
        const { assert!(SETTLED > CEILING) };
    }

    /// The format is written out again in the broker, so this pins the exact
    /// bytes rather than only the round trip: a test that only checked
    /// `expires_at(key(n))` would pass just as happily on a format the broker
    /// doesn't write.
    #[test]
    fn writes_the_key_the_broker_has_to_write() {
        assert_eq!(
            key(1_796_420_997, "01J8Z"),
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1796420997:01J8Z"
        );
        // Padded, so a 9-digit expiry still sorts below a 10-digit one.
        assert_eq!(
            key(999_999_999, "x"),
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0999999999:x"
        );
    }

    /// The whole drain check rests on this: the listing comes back in
    /// lexicographic order, and padding is what makes that expiry order.
    #[test]
    fn sorts_the_same_way_lexicographically_and_in_time() {
        let mut keys = [
            key(1_796_420_997, "c"),
            key(999_999_999, "a"),
            key(1_000_000_000, "b"),
        ];
        keys.sort();
        let expiries: Vec<_> = keys
            .iter()
            .map(|k| expires_at(k, &prefix(SLOT)).expect("it parses"))
            .collect();
        assert_eq!(expiries, [999_999_999, 1_000_000_000, 1_796_420_997]);
        assert!(expiries.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn reads_the_expiry_out_of_a_key() {
        assert_eq!(
            expires_at(&key(1_796_420_997, "01J8Z"), &prefix(SLOT)),
            Some(1_796_420_997)
        );
    }

    /// Anything it can't parse has to be refused rather than skipped: a
    /// skipped key is a credential the rotator doesn't know is live.
    #[test]
    fn refuses_a_key_that_isnt_shaped_like_one() {
        let p = prefix(SLOT);
        for bad in [
            // Not this slot's.
            "child:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1796420997:x",
            // Unpadded, which would sort wrong even though it parses.
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:999999999:x",
            // Signed, which `parse` would otherwise take.
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:+999999999:x",
            // No mint id.
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1796420997:",
            // No separator after the digits.
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1796420997",
            // Too short to hold an expiry at all.
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:123",
            // Something else entirely under the same prefix.
            "child:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:whenever:x",
        ] {
            assert_eq!(expires_at(bad, &p), None, "{bad}");
        }
    }

    /// Splitting at a byte index inside a multi-byte character would panic if
    /// this used `split_at`, and a key name is whatever KV hands back.
    #[test]
    fn survives_a_key_that_isnt_ascii() {
        let p = prefix(SLOT);
        assert_eq!(expires_at(&format!("{p}日本語日本語日本:x"), &p), None);
        assert_eq!(expires_at(&format!("{p}日"), &p), None);
    }
}
