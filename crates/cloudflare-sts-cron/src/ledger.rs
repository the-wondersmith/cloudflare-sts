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
