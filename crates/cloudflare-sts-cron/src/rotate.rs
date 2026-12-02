//! Rolling the broker's Cloudflare token.
//!
//! The rotator replaces the token rather than rolling its value in place. A
//! `PUT .../tokens/{id}/value` invalidates the old value the moment it
//! answers, so a Secrets Store write that then failed would leave the broker
//! holding a dead credential nobody can authenticate with to fix. Instead the
//! rotator creates a copy of the broker's token, writes that into the secret
//! the broker's binding reads, and deletes the one it replaced only once the
//! broker is seen to have picked the copy up. Every failure leaves the old
//! token live and the broker serving.
//!
//! The replaced token is deleted no sooner than `overlap` after the broker
//! stops using it, because the R2 credentials the broker hands out name it as
//! their `parent_access_key_id`: deleting it takes them with it.
//!
//! # What it can and can't see
//!
//! The rotator holds its own Cloudflare token, not the broker's, so it can't
//! ask `tokens/verify` which token the broker is. Two things stand in:
//!
//! - **Which token is the broker's** is settled by name. Every token the
//!   rotator makes carries [`broker_prefix`], and the broker's first token is
//!   renamed to carry it before rotation is switched on. Zero matches, or more
//!   than the state can account for, is a turn that changes nothing and says
//!   so.
//! - **Whether the broker has picked up a copy** is settled by `last_used_on`.
//!   The rotator notes what the copy's `last_used_on` was when it checked the
//!   copy worked, and the handover is the moment that value advances: nothing
//!   but the broker holds the copy, so nothing else can move it.
//!
//! `last_used_on` is also what says the replaced token has gone quiet, which
//! is what the overlap is really waiting for. That is a better measure than
//! the handover alone: it is the credentials the old token is still fathering
//! that have to drain, and it goes on fathering them for exactly as long as
//! something is still using it.
//!
//! # What it remembers
//!
//! One Durable Object, with one key. A swap in flight is written before
//! Secrets Store is touched, and kept until the handover shows up. A turn that
//! dies mid-swap leaves a record the next one reconciles. Where the record
//! can't say what happened, the rotator changes nothing and says so: both
//! tokens are valid, so the broker keeps serving either way.

use chrono::{DateTime, Utc};
use cloudflare::v4::{IamCreatePayload, IamTokenBase};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use worker::{Date, Storage};

use crate::{
    cloudflare::{Api, upstream},
    config::{MARGIN_MS, Rotation, Target},
    secrets::NotWritten,
};

/// The one key the state is under, in the rotator's own Durable Object.
const STATE_KEY: &str = "state";

/// What the rotator names the tokens it makes, before the broker's host.
///
/// Deliberately not under `cloudflare-sts:`, the prefix the broker's cleanup
/// and revocation recognize: the broker's own token must not be something a
/// caller can get revoked, or the broker's cron can delete.
const BROKER_PREFIX: &str = "cloudflare-sts-broker:";

/// How much of the broker's host its token names carry. The name is capped at
/// [`NAME_MAX`], and the prefix has to be derived the same way every time or
/// the rotator would stop recognising the tokens it made.
const HOST_MAX: usize = 64;

/// The longest token name Cloudflare takes.
const NAME_MAX: usize = 120;

/// Tokens listed per page.
const PAGE_SIZE: usize = 50;

/// How often the cron that drives this runs, as the Terraform module and
/// `wrangler.toml` set it up. Only used to leave room for another turn before
/// a token runs out, and to decide when a silent handover is worth a warning.
const CRON_PERIOD: i64 = 60 * 60;

/// Room for the calls a swap makes, and for a request that was already holding
/// the replaced token when it was last seen used.
const MARGIN: i64 = (MARGIN_MS / 1000) as i64;

/// How long a stalled handover goes unremarked.
///
/// Secrets Store propagates in seconds to minutes, so a handover still unseen
/// after a couple of turns is a misconfiguration, not slowness — most likely
/// `target` naming a secret the broker isn't bound to. Warning at the overlap
/// instead would sit silent for a day and leave no runway on a token that is
/// also expiring.
const QUIET_HANDOVER: i64 = 2 * CRON_PERIOD;

/// What the rotator remembers between turns.
#[derive(Debug, Default, Deserialize, Serialize)]
pub struct State {
    /// The token the rotator believes the broker holds.
    ///
    /// `None` before the first turn has worked it out from the names, and
    /// never `None` again: it's what keeps the rotator from deleting the
    /// token in use when a list comes back strangely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current: Option<String>,
    /// A swap that was begun: written before Secrets Store is patched, and
    /// kept until the broker is seen to have picked the copy up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Pending>,
    /// The tokens it replaced, waiting to go quiet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retiring: Vec<Retiring>,
    /// A copy the rotator is about to make, by the name it will carry.
    ///
    /// Written before the create, so a create whose answer never came back
    /// still leaves something that knows to go looking. Without it a lost
    /// answer would leave a token with the broker's permissions, no expiry,
    /// and nothing anywhere that knew to collect it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creating: Option<Creating>,
    /// The secret the record is about.
    ///
    /// Everything else here is said in terms of one secret: which token the
    /// broker holds is which token *that* secret holds. Point the settings at
    /// another and none of it carries over, and the rotator can't notice by
    /// looking — a Secrets Store secret's value isn't readable, which is why
    /// the handover is inferred from `last_used_on` rather than read off.
    ///
    /// `None` only in a record written before this was kept, which can't be
    /// compared against and is adopted as-is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<Target>,
}

impl State {
    /// Whether `token_id` is one this state accounts for, and so isn't a token
    /// nothing knows about.
    fn accounts_for(&self, token_id: &str) -> bool {
        self.current.as_deref() == Some(token_id)
            || self.pending.as_ref().is_some_and(|pending| {
                pending.new_token_id == token_id || pending.old_token_id == token_id
            })
            || self.retiring.iter().any(|e| e.token_id == token_id)
    }
}

/// A copy the rotator is about to make, by the name it will carry.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Creating {
    /// The name it will carry, which is how it's found again.
    name: String,
    /// When it was begun, in seconds since the epoch.
    at: i64,
}

/// A swap in flight: the copy that was created, and the token it replaces.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Pending {
    new_token_id: String,
    old_token_id: String,
    /// When it began, in seconds since the epoch.
    at: i64,
    /// What the copy's `last_used_on` was when the rotator checked the copy
    /// worked — which is the rotator's own use of it, and the only one it will
    /// ever make.
    ///
    /// The handover is this value advancing. Comparing against a baseline
    /// rather than against "has it been used at all" is what makes the signal
    /// survive `last_used_on` being coarse: however late the timestamp lands,
    /// it only moves past this when something other than that one check has
    /// used the copy, and only the broker can.
    ///
    /// `None` when Cloudflare hadn't published that check's mark yet, which is
    /// the case the baseline alone can't carry: the first timestamp to appear
    /// may still be the check's own. [`verified_at`](Self::verified_at) is the
    /// floor for that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baseline: Option<DateTime<Utc>>,
    /// When the rotator's check of the copy finished, in seconds since the
    /// epoch.
    ///
    /// Only read when `baseline` is `None`. A `last_used_on` published late
    /// still carries the moment of the use, so a timestamp at or before this
    /// is the rotator's own check however long Cloudflare took to show it, and
    /// only one past it can be the broker's.
    ///
    /// `None` in a record written before this was kept, where `at` stands in:
    /// it is the start of the turn that made the copy, so it is earlier than
    /// the check by however long the create took, and [`MARGIN`] covers that
    /// along with the skew between Cloudflare's clock and the rotator's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_at: Option<i64>,
    /// What became of the write to Secrets Store.
    #[serde(default)]
    attempt: Attempt,
}

/// What became of the write a swap makes, which is what says whether its copy
/// may be thrown away.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Attempt {
    /// It isn't known whether the write applied: it was never made, or it was
    /// made and didn't answer. The safe reading, and so the default for a
    /// record that doesn't say.
    #[default]
    Uncertain,
    /// The secret holds what it held: the write wasn't made yet, or Cloudflare
    /// refused it and said so. The copy is in no one's hands.
    Unused,
    /// Secrets Store took it. The copy is what the secret holds, whether or
    /// not the broker has caught up.
    Taken,
}

/// A replaced token, and the earliest it may be deleted.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Retiring {
    token_id: String,
    /// The earliest this may be deleted, in seconds since the epoch.
    ///
    /// Set the moment the token stops being the broker's — the handover, or
    /// the sweep adopting a stray — to a full overlap from then, and pushed
    /// back from there for as long as the token goes on being used.
    ///
    /// It is the floor that doesn't come from Cloudflare. The broker was
    /// reading this token right up to the handover, so the newest credential
    /// it can be the parent of was issued then, and an overlap from that
    /// moment covers it whatever `last_used_on` says — which matters because
    /// how promptly that field moves is undocumented, and a value stale by
    /// more than a day would otherwise retire a token whose credentials are
    /// still live.
    ///
    /// `None` only in a record written before this was set at the handover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delete_after: Option<i64>,
}

/// A token as the rotator needs it: what the list says, kept so the turn
/// doesn't ask twice.
#[derive(Clone, Debug)]
struct Token {
    id: String,
    name: String,
    issued_on: Option<DateTime<Utc>>,
    expires_on: Option<DateTime<Utc>>,
    last_used_on: Option<DateTime<Utc>>,
}

impl Token {
    fn from(base: IamTokenBase) -> Option<Self> {
        Some(Self {
            id: base.id?,
            name: base.name?,
            issued_on: base.issued_on,
            expires_on: base.expires_on,
            last_used_on: base.last_used_on,
        })
    }
}

/// Rolls the broker's Cloudflare token if it's due, and clears up after the
/// rolls before it.
///
/// # Errors
///
/// What went wrong, for the cron to log. The token the broker holds is live
/// and untouched on every path out of here, so a failure costs a turn, not the
/// broker.
pub async fn rotate(store: &Storage, api: &Api, rotation: &Rotation) -> Result<(), String> {
    let mut state = read_state(store).await?;
    let account_id = api.account_id();
    let client = api.client();
    let now = now_secs();
    let overlap = (rotation.overlap / 1000) as i64;
    let prefix = broker_prefix(&rotation.issuer);

    // The record is about one secret, and the settings now name another. The
    // token it remembers is the one the *old* secret held, so rolling it would
    // write a copy of that token — carrying that token's permissions — into
    // the new secret, over whatever the broker was actually given. Nothing
    // here can tell the difference by looking: a Secrets Store secret's value
    // is not readable, which is the whole reason the handover is inferred
    // rather than read off. So it stops, as it does whenever it would have to
    // guess which token is the broker's.
    if retargeted(&state, &rotation.target) {
        error!(
            event = "rotation.retargeted",
            store_id = %rotation.target.store_id,
            secret = %rotation.target.name,
            message = "`rotation.target` names a different secret than the one the rotator's \
                       record is about, and nothing has been touched. If the broker really was \
                       moved to another secret, clear the rotator's state so it works out from \
                       the names which token that one holds; if the settings are wrong, put \
                       them back",
        );
        return Ok(());
    }

    // Every token the rotator could have made, in one listing. The sweep needs
    // it, the identification needs it, and asking once keeps the turn inside
    // the invocation's subrequest budget.
    let mut mine = Vec::new();
    for page in 1.. {
        // A page with no `result` is not a page with no tokens. Reading it as
        // one would have the turn conclude that tokens it can't see are gone,
        // and the things it does about that are deletions and the forgetting
        // of records.
        let tokens = client
            .accounts_tokens_list_builder(account_id)
            .page(page as f64)
            .per_page(PAGE_SIZE as f64)
            .include_expired(true)
            .send()
            .await
            .map_err(|err| upstream("tokens.list", &err))?
            .result
            .ok_or("Cloudflare: tokens.list returned nothing")?;
        let count = tokens.len();
        for token in tokens.into_iter().filter_map(Token::from) {
            // The prefix carries the broker's host, so another deployment's
            // tokens in the same account are not this one's to touch.
            //
            // A name is the weakest claim on a token, though, and the only one
            // anything outside the rotator can change. The record names IDs
            // outright, so a token it already accounts for is the rotator's
            // whatever it is called now — which is what carries the tokens it
            // knows about across a rename, or across a change of the broker's
            // hostname and so of the prefix itself. A copy the creation intent
            // names counts for the same reason: the rotator wrote that name
            // down itself.
            let intended = state
                .creating
                .as_ref()
                .is_some_and(|it| it.name == token.name);
            if intended || state.accounts_for(&token.id) || token.name.starts_with(&prefix) {
                mine.push(token);
            }
        }
        if count < PAGE_SIZE {
            break;
        }
    }

    // Which token the broker holds. Everything below turns on it, and a
    // handover settled below moves it: the rest of the turn has to be talking
    // about the token the broker is on now, not the one it was on when the
    // turn started.
    let recording = state.current.is_none() || state.target.is_none();
    let mut current_id = match identify(&mut state, &mine, &prefix) {
        Ok(id) => id,
        Err(why) => {
            error!(event = "rotation.unidentified", message = %why);
            return Ok(());
        }
    };
    // Nothing was remembered, so that was settled by name. Written down before
    // anything else happens, and not left to whatever the turn does next: most
    // turns do nothing — the token isn't due — and a record that didn't say
    // would have every one of them ask the names again. The names are the one
    // claim on a token that something outside the rotator can change, and
    // `rotation.adopted` has already said the rotator is taking this one on.
    //
    // The secret it was settled against goes down with it, so a later turn
    // pointed at another one can tell.
    if recording {
        state.target = Some(rotation.target.clone());
        write_state(store, &state).await?;
    }
    let by_id = |id: &str| mine.iter().find(|token| token.id == id).cloned();

    // A listing without the token the rotator believes is the broker's is not
    // one anything can be concluded from — least of all that some *other*
    // token it also doesn't have has been deleted. Checked before the pending
    // swap is settled, because settling is where that conclusion gets drawn:
    // a copy absent from a listing reads as a swap that never took, and
    // voiding it forgets a copy that may be exactly what the secret holds,
    // leaving a token with the broker's permissions and nothing tracking it.
    if by_id(&current_id).is_none() {
        warn!(
            event = "rotation.skipped",
            token_id = %current_id,
            message = "the token the broker holds isn't among the account's tokens, so nothing \
                       was judged from a listing that doesn't have it",
        );
        return Ok(());
    }

    // A swap that didn't finish. Until it's settled nothing else happens:
    // there's an extra token about, and which one the broker holds isn't
    // known.
    if let Some(pending) = state.pending.take() {
        match settle(
            &client,
            account_id,
            &pending,
            &current_id,
            by_id(&pending.new_token_id),
        )
        .await?
        {
            Settled::HandedOver => {
                info!(
                    event = "rotation.handover",
                    new_token_id = %pending.new_token_id,
                    old_token_id = %pending.old_token_id,
                    message = "the broker has picked up the copy; the token it replaced starts \
                               draining",
                );
                state.current = Some(pending.new_token_id.clone());
                // The rest of the turn is about the copy now. Leaving this as
                // the token that was just replaced would have `retire` find it
                // bound, say the broker is on it again and that `target` must
                // name the wrong secret — and hold off draining it for a turn
                // on the strength of that.
                current_id = pending.new_token_id.clone();
                state.retiring.push(Retiring {
                    token_id: pending.old_token_id.clone(),
                    // The broker was reading this one until a moment ago, so
                    // the newest credential it can be the parent of was issued
                    // then. An overlap from here covers it without having to
                    // trust how promptly `last_used_on` moves.
                    delete_after: Some(now + overlap + MARGIN),
                });
                write_state(store, &state).await?;
            }
            // The copy is gone, so the swap can't have taken: the secret can't
            // be holding a token that no longer exists.
            Settled::Void => {
                info!(
                    event = "rotation.voided",
                    new_token_id = %pending.new_token_id,
                    old_token_id = %pending.old_token_id,
                    message = "the copy is gone, so the swap never took",
                );
                write_state(store, &state).await?;
            }
            // The write was taken and the broker hasn't picked it up yet. The
            // record stays: it's what keeps the sweep off the copy the secret
            // holds.
            Settled::Propagating => {
                if now - pending.at > QUIET_HANDOVER {
                    warn!(
                        event = "rotation.waiting",
                        new_token_id = %pending.new_token_id,
                        old_token_id = %pending.old_token_id,
                        waited = now - pending.at,
                        message = "Secrets Store took the copy but the broker is still using the \
                                   token it replaced; check that `rotation.target` names the \
                                   secret the broker is bound to",
                    );
                }
                state.pending = Some(pending);
                return Ok(());
            }
            Settled::Discarded => {
                info!(
                    event = "rotation.voided",
                    new_token_id = %pending.new_token_id,
                    old_token_id = %pending.old_token_id,
                    message = "the copy was never in anyone's hands, and it's gone now",
                );
                write_state(store, &state).await?;
            }
            // Cloudflare refused the write, so the copy is provably in no
            // one's hands, but deleting it didn't work. Nothing is wrong that
            // a later turn can't fix, and nothing is said that would send
            // someone looking at Secrets Store.
            Settled::DiscardFailed => {
                state.pending = Some(pending);
                write_state(store, &state).await?;
                return Ok(());
            }
            Settled::Unsettled => {
                unsettled(&pending, &current_id, now);
                state.pending = Some(pending);
                return Ok(());
            }
        }
    }

    retire(
        &client,
        account_id,
        store,
        &mut state,
        &current_id,
        &mine,
        now,
        overlap,
    )
    .await?;
    sweep(
        &client,
        account_id,
        store,
        &mut state,
        &current_id,
        &mine,
        now,
        overlap,
    )
    .await?;

    // One roll at a time: while a replaced token is still waiting, another
    // copy buys nothing. Nor while an intent is unanswered — a swap writes its
    // own name over it, and that name is the only thing that can find a copy
    // whose age Cloudflare won't give.
    if !state.retiring.is_empty() || state.creating.is_some() {
        return Ok(());
    }

    // Resolved again rather than carried down from the guard above, because a
    // handover settled since then moves `current_id` to the copy. The copy is
    // necessarily in the listing — the handover was read off it — so this is
    // belt and braces, and answers with the same restraint if it ever isn't.
    let Some(current) = by_id(&current_id) else {
        warn!(
            event = "rotation.skipped",
            token_id = %current_id,
            message = "the token the broker holds isn't among the account's tokens",
        );
        return Ok(());
    };

    // Running out: a token given an `expires_on` shorter than `every` would
    // otherwise first fall due once it had already expired, and a token the
    // broker can't authenticate with is one the rotator can't copy either.
    //
    // The lead has to cover more than the drain: another turn of the cron has
    // to fit before the token runs out, and the swap's own calls inside that.
    let lead = overlap + CRON_PERIOD + MARGIN;
    let expiring = current
        .expires_on
        .is_some_and(|at| now + lead >= at.timestamp());
    let age = current.issued_on.map(|at| now - at.timestamp());
    let old_enough = age.is_some_and(|age| age >= (rotation.every / 1000) as i64);

    if !old_enough && !expiring {
        if age.is_none() {
            warn!(
                event = "rotation.skipped",
                token_id = %current_id,
                message = "Cloudflare didn't say when the token was issued and it has no expiry, \
                           so there's nothing to tell whether it's due",
            );
        }
        return Ok(());
    }

    swap(
        api, &client, store, &mut state, &prefix, &current, age, expiring, now, rotation,
    )
    .await
}

/// Whether the record is about a different secret than the settings now name.
///
/// A record that predates the field says nothing, and is taken as being about
/// whatever is configured: there is nothing to compare, and refusing on a
/// `None` would jam a deployment that had changed nothing.
fn retargeted(state: &State, target: &Target) -> bool {
    state.target.as_ref().is_some_and(|known| known != target)
}

/// Which token the broker holds, and why the rotator thinks so.
///
/// The state is believed first: once a swap has been seen through, the rotator
/// knows which token it put there, and a listing that disagrees is not a
/// reason to start deleting things. Only the first turn, which has no state,
/// falls back to the names — and then only if the names say one thing.
fn identify(state: &mut State, mine: &[Token], prefix: &str) -> Result<String, String> {
    if let Some(current) = state.current.clone() {
        return Ok(current);
    }

    // Nothing is remembered yet, so this is the first turn. The broker's token
    // was renamed to carry the prefix before rotation was switched on, and
    // nothing else can have been: the rotator has made no copies.
    let named: Vec<&Token> = mine
        .iter()
        .filter(|token| token.name.starts_with(prefix))
        .collect();
    match named.as_slice() {
        [only] => {
            state.current = Some(only.id.clone());
            info!(
                event = "rotation.adopted",
                token_id = %only.id,
                name = %only.name,
                message = "the broker's token, found by name; the rotator will roll this one",
            );
            Ok(only.id.clone())
        }
        [] => Err(format!(
            "no token in the account is named {prefix}*; rename the token the broker's secret \
             holds to start with that, or the rotator can't tell which token is the broker's"
        )),
        many => Err(format!(
            "{} tokens in the account are named {prefix}*, so which one the broker holds can't \
             be told; leave exactly one and let the rotator make the rest",
            many.len()
        )),
    }
}

/// What a `pending` record turned out to mean.
enum Settled {
    /// The broker has picked the copy up.
    HandedOver,
    /// The copy no longer exists, so the swap never took.
    Void,
    /// The write was taken, and the broker hasn't picked it up yet.
    Propagating,
    /// The copy was never in anyone's hands, and it's gone now.
    Discarded,
    /// The copy was never in anyone's hands, and deleting it didn't work.
    DiscardFailed,
    /// It can't be told from here.
    Unsettled,
}

/// What became of a swap that hasn't been seen through yet.
async fn settle(
    client: &cloudflare::v4::HttpClient,
    account_id: &str,
    pending: &Pending,
    current_id: &str,
    copy: Option<Token>,
) -> Result<Settled, String> {
    // The copy may have been deleted by a rollback whose record of itself
    // didn't survive.
    let Some(copy) = copy else {
        return Ok(Settled::Void);
    };

    // Whether the broker is still on the very token this was replacing decides
    // what the rest means: a third token says something has happened to the
    // secret that the rotator didn't do.
    let replacing = pending.old_token_id == current_id;

    // Settled on the record before any timestamp is read. The write was never
    // made, or was refused and said so, so the secret is as it was and the
    // copy is in no one's hands — which means there is no handover to find,
    // and whatever `last_used_on` the copy carries can only be the rotator's
    // own check showing up late. Reading it as a handover would promote a copy
    // the broker has never held and retire the token it is still on.
    if pending.attempt == Attempt::Unused {
        if !replacing {
            return Ok(Settled::Unsettled);
        }
        // Only a copy Cloudflare says is gone lets its record go with it: a
        // delete that failed would otherwise leave a token with the broker's
        // permissions and nothing that knew of it. Clearing it up here is what
        // gets the rotator going again when the discard that should have done
        // it failed.
        let gone = discard(
            client,
            account_id,
            &pending.new_token_id,
            "the swap was given up on",
        )
        .await;
        return Ok(if gone {
            Settled::Discarded
        } else {
            Settled::DiscardFailed
        });
    }

    // The handover: the copy has been used past the rotator's own check of it.
    // Nothing but the broker holds the copy, so nothing else can have done it.
    if handed_over(pending, copy.last_used_on) {
        return Ok(Settled::HandedOver);
    }

    match pending.attempt {
        // Secrets Store took the write, so the copy is what it holds; the
        // broker simply hasn't picked it up. Nothing is wrong, and nothing is
        // deleted until it has.
        Attempt::Taken if replacing => Ok(Settled::Propagating),
        _ => Ok(Settled::Unsettled),
    }
}

/// Whether `last_used_on` says the broker has picked the copy up.
///
/// The rotator used the copy exactly once, to check it worked. Any use past
/// that one is the broker's, because nothing else has ever held the copy. What
/// "past that one" means depends on whether Cloudflare had published the
/// check's own mark by the time the swap recorded itself:
///
/// - It had, so the mark is in hand and anything later than it is somebody
///   else's.
/// - It hadn't, so the mark is still to come and the first timestamp to appear
///   may be it. Only one past the moment the check finished can be the
///   broker's — `last_used_on` records when the use happened, not when
///   Cloudflare got round to showing it, so lateness moves the publishing and
///   not the value.
fn handed_over(pending: &Pending, last_used_on: Option<DateTime<Utc>>) -> bool {
    let Some(used) = last_used_on else {
        return false;
    };
    match pending.baseline {
        Some(baseline) => used > baseline,
        None => used.timestamp() > pending.verified_at.unwrap_or(pending.at) + MARGIN,
    }
}

/// Says what's known about a swap that can't be settled, and what to do. Both
/// tokens are left alone: one of them is what Secrets Store holds, and from
/// here it can't be told which.
fn unsettled(pending: &Pending, current_id: &str, now: i64) {
    let age = now - pending.at;
    if pending.old_token_id == current_id {
        error!(
            event = "rotation.unsettled",
            new_token_id = %pending.new_token_id,
            old_token_id = %pending.old_token_id,
            bound_token_id = %current_id,
            age,
            message = "a swap was begun and the broker is still on the token it was replacing; \
                       if Secrets Store holds the copy, wait for it to propagate, and if it \
                       still holds the replaced token, delete the copy and clear the rotator's \
                       state. Don't delete the replaced token: it's the one in use, and the R2 \
                       credentials it is the parent of die with it",
        );
        return;
    }
    error!(
        event = "rotation.stuck",
        new_token_id = %pending.new_token_id,
        old_token_id = %pending.old_token_id,
        bound_token_id = %current_id,
        age,
        message = "a swap was begun and the broker is on neither the copy nor the token it was \
                   replacing; see which of the two Secrets Store holds, delete the other once \
                   the R2 credentials it fathered have expired, and clear the rotator's state",
    );
}

/// Deletes the replaced tokens that have gone quiet. One the broker is still
/// using is left alone, however overdue: deleting it would take the broker
/// with it.
#[allow(clippy::too_many_arguments)]
async fn retire(
    client: &cloudflare::v4::HttpClient,
    account_id: &str,
    store: &Storage,
    state: &mut State,
    current_id: &str,
    mine: &[Token],
    now: i64,
    overlap: i64,
) -> Result<(), String> {
    let mut deleted = Vec::new();
    let mut changed = false;
    for entry in &mut state.retiring {
        let seen = mine.iter().find(|token| token.id == entry.token_id);
        match retirement(entry, seen, current_id, now, overlap) {
            Retirement::Bound => {
                if entry.delete_after.is_none_or(|at| now - at > overlap) {
                    warn!(
                        event = "rotation.waiting",
                        token_id = %entry.token_id,
                        message = "the replaced token is the one the broker is on again; check \
                                   that `rotation.target` names the secret the broker is bound to",
                    );
                }
                changed |= entry.delete_after.take().is_some();
            }
            Retirement::Draining(until) => {
                changed |= entry.delete_after.replace(until) != Some(until);
            }
            Retirement::Delete => {
                match client
                    .accounts_tokens_delete(account_id, &entry.token_id)
                    .await
                {
                    Ok(_) => {}
                    // Already gone: nothing to retire.
                    Err(err) if err.api().is_some_and(|api| api.status == 404) => {}
                    Err(err) => return Err(upstream("tokens.delete", &err)),
                }
                info!(event = "rotation.retired", token_id = %entry.token_id);
                deleted.push(entry.token_id.clone());
            }
        }
    }
    if !deleted.is_empty() {
        state.retiring.retain(|e| !deleted.contains(&e.token_id));
        changed = true;
    }
    if changed {
        write_state(store, state).await?;
    }
    Ok(())
}

/// What a turn does with a token that's retiring. The one place this is
/// decided, so there's nowhere for a second opinion to disagree with it.
#[derive(Debug, PartialEq, Eq)]
enum Retirement {
    /// Still the token the broker is on, so it goes on fathering credentials
    /// and its window hasn't begun. Never deleted, however overdue.
    Bound,
    /// Its window runs to this.
    Draining(i64),
    /// Quiet long enough that the credentials it fathered have expired.
    Delete,
}

fn retirement(
    entry: &Retiring,
    seen: Option<&Token>,
    current_id: &str,
    now: i64,
    overlap: i64,
) -> Retirement {
    if entry.token_id == current_id {
        return Retirement::Bound;
    }
    // What has to drain is the credentials the token is still fathering, and
    // it fathers them for exactly as long as something is still using it. So
    // `last_used_on` pushes the window back whenever Cloudflare will say it:
    // used again means more credentials, and another overlap before they have
    // all expired.
    //
    // What it cannot do is bring the window forward. `delete_after` was set to
    // a full overlap from the moment this stopped being the broker's token,
    // off the rotator's own clock, and the broker was reading it right up to
    // then — so the newest credential it can be the parent of was issued then.
    // Taking the later of the two means a `last_used_on` that lags, which
    // Cloudflare documents the existence of but not the promptness of, can
    // only ever delay a delete and never bring one about.
    //
    // A token Cloudflare won't say the last use of rests on the floor alone,
    // and one with no floor — a record written before it was kept — falls back
    // to a full overlap from now.
    let quiet_until = seen
        .and_then(|token| token.last_used_on)
        .map(|at| at.timestamp() + overlap + MARGIN);
    let until = match (quiet_until, entry.delete_after) {
        (Some(quiet), Some(floor)) => quiet.max(floor),
        (Some(quiet), None) => quiet,
        (None, Some(at)) => at,
        (None, None) => now + overlap + MARGIN,
    };
    if until > now {
        Retirement::Draining(until)
    } else {
        Retirement::Delete
    }
}

/// Deletes tokens the rotator named that nothing accounts for.
///
/// A create whose answer was lost, or a turn that died between creating a copy
/// and writing down that it had, leaves a token with the broker's permissions,
/// no expiry, and a name the broker's cleanup is deliberately blind to. Its
/// name is its identity, so it can be found again without anything having been
/// written first.
#[allow(clippy::too_many_arguments)]
async fn sweep(
    client: &cloudflare::v4::HttpClient,
    account_id: &str,
    store: &Storage,
    state: &mut State,
    current_id: &str,
    mine: &[Token],
    now: i64,
    overlap: i64,
) -> Result<(), String> {
    // Only ever when there's an intent to answer. Every way the rotator can
    // leave a copy unaccounted for goes through one, so a turn with no intent
    // has nothing to look for.
    let Some(creating) = state.creating.clone() else {
        return Ok(());
    };

    let mut answered = true;
    let mut adopted = false;
    for token in mine {
        let intended = token.name == creating.name;
        let collectable = intended
            || token
                .issued_on
                .is_some_and(|at| now - at.timestamp() > overlap);
        if !collectable || token.id == current_id || state.accounts_for(&token.id) {
            continue;
        }

        // Only the copy the intent names is deleted outright. That one was
        // never written to the secret — the create is what went unanswered —
        // so nothing can have been minted under it.
        //
        // Anything else carrying the prefix has a past this turn knows nothing
        // about: its age says when it was made, not when it stopped being
        // used. It's taken into `retiring` instead, so whatever it fathered
        // has time to expire.
        if !intended {
            adopted = true;
            warn!(
                event = "rotation.adopted",
                token_id = %token.id,
                message = "a token the rotator made that no record accounted for; it drains \
                           before it's deleted, in case it was in use until just now",
            );
            state.retiring.push(Retiring {
                token_id: token.id.clone(),
                // Its age says when it was made, not when it stopped being
                // used, and nothing here knows the latter. A full overlap from
                // now is the only honest floor.
                delete_after: Some(now + overlap + MARGIN),
            });
            continue;
        }
        match client.accounts_tokens_delete(account_id, &token.id).await {
            Ok(_) => warn!(
                event = "rotation.swept",
                token_id = %token.id,
                message = "the copy an unanswered create left behind, which was never in the \
                           secret, deleted",
            ),
            Err(err) if err.api().is_some_and(|api| api.status == 404) => {}
            Err(err) => {
                // The one token the intent exists for, and it's still there.
                answered = false;
                error!(
                    event = "rotation.swept",
                    token_id = %token.id,
                    detail = %err,
                    message = "the copy couldn't be deleted; the intent naming it is kept so a \
                               later turn can try again",
                );
            }
        }
    }

    // An intent is cleared once it's been answered, not once it's been around
    // a while: a copy Cloudflare doesn't say the age of is never old enough on
    // its own, and clearing on a timer would drop the only record of it.
    if answered {
        state.creating = None;
    }
    if adopted || answered {
        write_state(store, state).await?;
    }
    Ok(())
}

/// Copies the broker's token, writes the copy into the secret its binding
/// reads, and leaves the token it replaced to be retired.
#[allow(clippy::too_many_arguments)]
async fn swap(
    api: &Api,
    client: &cloudflare::v4::HttpClient,
    store: &Storage,
    state: &mut State,
    prefix: &str,
    current: &Token,
    age: Option<i64>,
    expiring: bool,
    now: i64,
    rotation: &Rotation,
) -> Result<(), String> {
    let account_id = api.account_id();
    let target = &rotation.target;

    // The secret is found before anything is created, so a `target` that names
    // nothing costs no token.
    let secret = api
        .find_secret(&target.store_id, &target.name)
        .await
        .map_err(|why| format!("Cloudflare: secrets.list: {why}"))?
        .ok_or_else(|| {
            format!(
                "Cloudflare: store {} has no secret called {}",
                target.store_id, target.name
            )
        })?;

    // The policies, which the listing doesn't carry.
    let full = client
        .accounts_tokens_get(account_id, &current.id)
        .await
        .map_err(|err| upstream("tokens.get", &err))?
        .result
        .ok_or("Cloudflare: tokens.get returned nothing")?;
    let Some(policies) = full.policies else {
        return Err("Cloudflare: tokens.get said nothing about the token's policies".into());
    };
    // A token with no policies grants nothing, and a copy of it would leave
    // the broker unable to do anything at all.
    if policies.is_empty() {
        return Err("Cloudflare: the broker's token has no policies to copy".into());
    }
    // `GET` fills in what the token already has; `POST` is choosing what the
    // new one will have. Cloudflare assigns a policy its own ID and names the
    // permission groups itself, so handing those back is asking it to accept
    // identifiers from another token.
    let policies = policies
        .into_iter()
        .map(|mut policy| {
            policy.id = None;
            for group in &mut policy.permission_groups {
                group.name = None;
                group.meta = None;
            }
            policy
        })
        .collect();

    if full.expires_on.is_some() {
        warn!(
            event = "rotation.expiry_dropped",
            token_id = %current.id,
            message = "the broker's token expires; its replacement won't, because the rotation \
                       period is its lifetime now",
        );
    }

    info!(event = "rotation.started", token_id = %current.id, age = ?age, expiring);

    // Written before the create, so a create whose answer never comes back
    // still leaves the name to find the copy by.
    let name = generation_name(prefix, now);
    state.creating = Some(Creating {
        name: name.clone(),
        at: now,
    });
    write_state(store, state).await?;

    let created = client
        .accounts_tokens_create(
            account_id,
            IamCreatePayload {
                condition: full.condition,
                expires_on: None,
                name,
                not_before: None,
                policies,
            },
        )
        .await
        .map_err(|err| upstream("tokens.create", &err))?
        .result;
    let Some((Some(new_token_id), Some(value))) =
        created.map(|created| (created.id, created.value))
    else {
        return Err("Cloudflare: tokens.create returned nothing".into());
    };

    // Everything after this either finishes the swap or undoes it.
    let undo = |why: String| async {
        discard(client, account_id, &new_token_id, "the swap didn't finish").await;
        Err(why)
    };

    // The copy must work before it's anyone's only credential. This is also
    // the rotator's one and only use of it, which is what makes the
    // `last_used_on` it leaves behind a baseline the handover can be measured
    // against.
    if let Err(err) = api
        .client_as(&value)
        .accounts_tokens_verify(account_id)
        .await
    {
        return undo(upstream("tokens.verify (the copy)", &err)).await;
    }
    // Read back after the check, so the baseline is the timestamp that check
    // left. A copy Cloudflare won't say the last use of leaves `None`, and the
    // handover is then the first timestamp past `verified_at`: the check's own
    // mark may still be on its way, and it can only carry a moment at or
    // before this one.
    let baseline = client
        .accounts_tokens_get(account_id, &new_token_id)
        .await
        .map_err(|err| upstream("tokens.get (the copy)", &err))?
        .result
        .and_then(|token| token.last_used_on);
    let verified_at = now_secs();

    // Written before the secret is patched, so a turn that dies here leaves
    // the next one something to settle.
    state.pending = Some(Pending {
        new_token_id: new_token_id.clone(),
        old_token_id: current.id.clone(),
        at: now,
        baseline,
        verified_at: Some(verified_at),
        // A turn that stops during the patch leaves a record that doesn't
        // claim to know: a record saying the secret is untouched would have a
        // later turn delete a copy the secret may by then be holding.
        attempt: Attempt::Uncertain,
    });
    if let Err(why) = write_state(store, state).await {
        state.pending = None;
        return undo(why).await;
    }

    if let Err(why_not_written) = api
        .put_secret_value(&target.store_id, &secret, &value)
        .await
    {
        let why = format!("Cloudflare: secrets.patch: {why_not_written}");
        return match why_not_written {
            // Refused, and Cloudflare said so: the secret holds what it held,
            // and the copy is in no one's hands. Recorded before the delete is
            // tried, so a turn that stops here leaves a record that says the
            // copy can go rather than one that daren't touch it. The discard
            // is tried whether or not that lands: a record stuck at
            // `uncertain` beside a live copy is a turn that reports
            // `unsettled` for ever.
            NotWritten::Rejected(_) => {
                if let Some(pending) = &mut state.pending {
                    pending.attempt = Attempt::Unused;
                }
                let recorded = write_state(store, state).await;
                discard(client, account_id, &new_token_id, "the write was refused").await;
                match recorded {
                    Ok(()) => Err(why),
                    Err(recording) => Err(format!("{why}; and recording that: {recording}")),
                }
            }
            // It can't be told whether the write applied, which is what the
            // record already says. Nothing to write, and nothing to delete:
            // the next turn settles it on what the broker is using.
            NotWritten::Uncertain(_) => Err(why),
        };
    }

    // Taken. The record stays until the handover shows up: it's the only thing
    // that tells the sweep the copy isn't an orphan.
    if let Some(pending) = &mut state.pending {
        pending.attempt = Attempt::Taken;
    }
    // The record superseded the intent the moment the copy had an ID, so the
    // intent goes.
    state.creating = None;
    // Secrets Store has the copy, so the swap has happened whatever this
    // write does. Said before it, and the write's failure reported as a
    // warning, so a completed swap is never logged as a failure.
    info!(
        event = "rotation.swapped",
        old_token_id = %current.id,
        new_token_id = %new_token_id,
        secret = %secret.name,
        expiring,
    );
    if let Err(why) = write_state(store, state).await {
        warn!(
            event = "rotation.unrecorded",
            new_token_id = %new_token_id,
            detail = %why,
            message = "the swap is done but recording it failed; the next turn settles it on \
                       what the broker is using",
        );
    }
    Ok(())
}

/// Deletes a copy the rotator is giving up on, and says whether it's gone —
/// which is the only thing that lets the record of it go too.
async fn discard(
    client: &cloudflare::v4::HttpClient,
    account_id: &str,
    token_id: &str,
    reason: &str,
) -> bool {
    match client.accounts_tokens_delete(account_id, token_id).await {
        Ok(_) => {
            info!(event = "rotation.discarded", token_id, reason);
            true
        }
        // Already gone is gone.
        Err(err) if err.api().is_some_and(|api| api.status == 404) => true,
        Err(err) => {
            error!(
                event = "rotation.discarded",
                token_id,
                reason,
                detail = %err,
                message = "the copy couldn't be deleted; the record of it is kept so a later \
                           turn can try again",
            );
            false
        }
    }
}

/// What the rotator recognises the broker's tokens by: the prefix, then the
/// broker's host, which is the one thing that tells two deployments in an
/// account apart.
///
/// Tokens are listed account-wide, so a bare `cloudflare-sts-broker:` would
/// have each rotator take the other's live token for an orphan and delete it.
/// The host is cut to [`HOST_MAX`] and anything outside a hostname's alphabet
/// replaced, with a digest of the whole of it so two hosts that differ past
/// the cut still differ here.
pub fn broker_prefix(issuer: &str) -> String {
    let host = issuer
        .split_once("://")
        .map_or(issuer, |(_, rest)| rest)
        .split(['/', ':'])
        .next()
        .unwrap_or_default();
    let readable: String = host
        .chars()
        .take(HOST_MAX)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{BROKER_PREFIX}{readable}.{:08x}:", digest(issuer))
}

/// FNV-1a over `text`, cut to 32 bits. Taken over the whole issuer, so two
/// deployments that differ only past the readable part — a longer host,
/// another port — still differ here.
///
/// Not a cryptographic hash and not asked to be: it only has to keep two
/// hostnames in one account from being taken for each other, and anyone who
/// could choose a hostname to collide with yours can already deploy Workers
/// into the account.
fn digest(text: &str) -> u32 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x100_0000_01b3;
    let hash = text.bytes().fold(OFFSET, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(PRIME)
    });
    (hash >> 32) as u32 ^ hash as u32
}

/// What a token the rotator makes is called.
fn generation_name(prefix: &str, now: i64) -> String {
    let name = format!("{prefix}{now}");
    name.chars().take(NAME_MAX).collect()
}

fn now_secs() -> i64 {
    (Date::now().as_millis() / 1000) as i64
}

/// The state, or a fresh one. A value that can't be read is not overwritten
/// silently: it fails, because it may name a token nothing else knows about.
async fn read_state(store: &Storage) -> Result<State, String> {
    // Only `Ok(None)` is absence: [`Storage::get`] answers that for a key the
    // object has never held. Everything else that isn't a value — a record
    // that won't deserialize, a read that didn't happen — is an error, and
    // reading one as "there is nothing here" would have the turn start from a
    // fresh record and write over whatever is really there.
    store
        .get::<State>(STATE_KEY)
        .await
        .map(Option::unwrap_or_default)
        .map_err(|why| format!("the rotator's state can't be read: {why}"))
}

async fn write_state(store: &Storage, state: &State) -> Result<(), String> {
    store
        .put(STATE_KEY, state)
        .await
        .map_err(|why| format!("the rotator's state can't be written: {why}"))
}

/// What the record still has in flight, in a few words, for the `rotation.done`
/// line that closes a turn.
///
/// A turn that swapped ends with the swap outstanding: the handover is still
/// to come, and the record is what will settle it. So the turn finishing has
/// never said the rotator is between swaps, and `rotation.waiting` doesn't
/// appear until a handover is hours overdue. Anything that needs a quiet
/// moment — deleting the Durable Object's namespace to change its backend is
/// the one that comes up — has to read this.
pub async fn outstanding(store: &Storage) -> Result<String, String> {
    Ok(describe(&read_state(store).await?))
}

/// The record as it stands, as JSON, for the integration tests to assert
/// against: what the rotator believes is most of what a turn's correctness
/// consists of, and inferring it from token listings alone makes for tests
/// that pass for the wrong reasons.
///
/// Only in a `stand-ins` build. A release exports no `fetch` handler at all,
/// so nothing can ask.
#[cfg(feature = "stand-ins")]
pub async fn record(store: &Storage) -> String {
    store
        .get::<serde_json::Value>(STATE_KEY)
        .await
        .ok()
        .flatten()
        .map_or_else(|| "{}".to_string(), |value| value.to_string())
}

/// Puts a record in place, so a test can start a turn from a state a swap
/// only reaches after a day of wall clock — a replaced token whose window has
/// run out being the one that matters, since the window is a full overlap
/// long and nothing can wind the clock on.
///
/// Parsed through [`State`] rather than written as raw JSON, so a test can't
/// seed a shape the rotator would never write.
///
/// Only in a `stand-ins` build, like [`record`].
#[cfg(feature = "stand-ins")]
pub async fn seed(store: &Storage, json: &str) -> Result<(), String> {
    let state: State =
        serde_json::from_str(json).map_err(|why| format!("that isn't a record: {why}"))?;
    write_state(store, &state).await
}

fn describe(state: &State) -> String {
    let mut parts = Vec::new();
    if state.pending.is_some() {
        parts.push("a swap in flight".to_string());
    }
    if state.creating.is_some() {
        parts.push("a copy being made".to_string());
    }
    match state.retiring.len() {
        0 => {}
        1 => parts.push("1 token draining".to_string()),
        n => parts.push(format!("{n} tokens draining")),
    }
    if parts.is_empty() {
        "nothing".to_string()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the broker's own minted tokens are called. The rotator's must not
    /// look like them, or the broker's cleanup would delete them and a caller
    /// could get one revoked.
    const MINTED_PREFIX: &str = "cloudflare-sts:";

    #[test]
    fn names_its_tokens_outside_the_minted_prefix() {
        assert!(!BROKER_PREFIX.starts_with(MINTED_PREFIX));
        let prefix = broker_prefix("https://sts.example.com");
        let name = generation_name(&prefix, 1_800_000_000);
        assert!(
            name.starts_with("cloudflare-sts-broker:sts.example.com."),
            "{name}"
        );
        assert!(name.ends_with(":1800000000"), "{name}");
        assert!(!name.starts_with(MINTED_PREFIX));
        assert!(name.chars().count() <= NAME_MAX);
    }

    /// Tokens are listed account-wide, so the name has to say which
    /// deployment made it: without that, two rotators in one account would
    /// each take the other's live token for an orphan and delete it.
    #[test]
    fn tells_its_tokens_from_another_deployments_in_the_same_account() {
        let mine = broker_prefix("https://sts.example.com");
        let theirs = broker_prefix("https://other-sts.example.com");
        assert_ne!(mine, theirs);
        assert!(!generation_name(&theirs, 1_800_000_000).starts_with(&mine));

        // Derived the same way every time, or a rotator stops recognising the
        // tokens it made between turns.
        assert_eq!(mine, broker_prefix("https://sts.example.com"));

        // The integration tests build token names by hand, so they carry this
        // prefix as a literal. Pinned here so the two can't drift apart in
        // silence: `tests/helper`'s issuer is this one.
        assert_eq!(
            broker_prefix("http://127.0.0.1:8790"),
            "cloudflare-sts-broker:127.0.0.1.de1f5fd1:"
        );

        // The readable part is the host alone, but the digest is over the
        // whole issuer, so two deployments on one host and different ports are
        // still told apart.
        let (bare, ported) = (
            broker_prefix("http://127.0.0.1"),
            broker_prefix("http://127.0.0.1:8790"),
        );
        assert_ne!(bare, ported);

        // Nothing outside a hostname's alphabet survives into a name.
        let odd = broker_prefix("https://a_b~c.example.com");
        assert!(
            odd.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-.:".contains(c)),
            "{odd}"
        );
        // A long host is cut, and the name still fits what Cloudflare takes.
        let long = broker_prefix(&format!("https://{}.example.com", "x".repeat(200)));
        assert!(generation_name(&long, 1_800_000_000).chars().count() <= NAME_MAX);

        // Two hosts that differ only past the cut are still told apart.
        let label = "y".repeat(63);
        assert_ne!(
            broker_prefix(&format!("https://{label}.example.com")),
            broker_prefix(&format!("https://{label}.other.com")),
            "a cut host must not make two deployments one"
        );
    }

    fn token(id: &str, name: &str, last_used_on: Option<i64>) -> Token {
        Token {
            id: id.into(),
            name: name.into(),
            issued_on: DateTime::from_timestamp(1_800_000_000, 0),
            expires_on: None,
            last_used_on: last_used_on.and_then(|at| DateTime::from_timestamp(at, 0)),
        }
    }

    #[test]
    fn finds_the_brokers_token_by_name_on_its_first_turn() {
        let prefix = broker_prefix("https://sts.example.com");
        let mut state = State::default();
        let mine = vec![token("abc", &format!("{prefix}1800000000"), None)];
        assert_eq!(identify(&mut state, &mine, &prefix).expect("found"), "abc");
        // Remembered, so later turns don't go back to guessing from names.
        assert_eq!(state.current.as_deref(), Some("abc"));

        // Once it's remembered, the names no longer get a say: a listing that
        // disagrees is not a reason to start deleting things.
        let mut known = State {
            current: Some("abc".into()),
            ..State::default()
        };
        assert_eq!(
            identify(&mut known, &[], &prefix).expect("remembered"),
            "abc"
        );
    }

    /// Nothing to identify, or too much: the turn changes nothing. Guessing
    /// wrong here means copying the wrong token into the broker's secret.
    #[test]
    fn refuses_to_guess_which_token_is_the_brokers() {
        let prefix = broker_prefix("https://sts.example.com");
        let err = identify(&mut State::default(), &[], &prefix).expect_err("nothing to adopt");
        assert!(err.contains("no token in the account is named"), "{err}");

        let two = vec![
            token("abc", &format!("{prefix}1800000000"), None),
            token("def", &format!("{prefix}1800000001"), None),
        ];
        let err = identify(&mut State::default(), &two, &prefix).expect_err("ambiguous");
        assert!(err.contains("2 tokens in the account are named"), "{err}");
    }

    fn entry(token_id: &str, delete_after: Option<i64>) -> Retiring {
        Retiring {
            token_id: token_id.into(),
            delete_after,
        }
    }

    /// The one deletion that could take the broker down with it: the token it
    /// is still using, however long ago it was replaced.
    #[test]
    fn never_retires_the_token_the_broker_is_using() {
        let now = 1_800_000_000;
        let overlap = 25 * 60 * 60;
        assert_eq!(
            retirement(&entry("old", Some(now - 86_400)), None, "old", now, overlap),
            Retirement::Bound
        );
        assert_eq!(
            retirement(&entry("old", None), None, "old", now, overlap),
            Retirement::Bound
        );
    }

    /// The window runs from the last time anything used the token, not from
    /// the write that replaced it: it goes on fathering credentials for as
    /// long as something is still reading it.
    #[test]
    fn drains_from_the_last_time_the_token_was_used() {
        let now = 1_800_000_000;
        let overlap = 25 * 60 * 60;

        // Never seen used, and no window yet: one starts now.
        assert_eq!(
            retirement(&entry("old", None), None, "new", now, overlap),
            Retirement::Draining(now + overlap + MARGIN)
        );

        // Used recently: the window runs from the use, which is later than a
        // window set on an earlier turn.
        let used = token("old", "whatever", Some(now - 60));
        assert_eq!(
            retirement(
                &entry("old", Some(now + 10)),
                Some(&used),
                "new",
                now,
                overlap
            ),
            Retirement::Draining(now - 60 + overlap + MARGIN)
        );

        // A token already quiet for longer than an overlap when its window is
        // first set doesn't wait out another one: what the window is for has
        // already happened. Only reachable for a record written before the
        // floor was kept — a window is set the moment a token stops being the
        // broker's now.
        let long_quiet = token("old", "whatever", Some(now - overlap - MARGIN - 1));
        assert_eq!(
            retirement(&entry("old", None), Some(&long_quiet), "new", now, overlap),
            Retirement::Delete
        );

        // Quiet for longer than the overlap: the credentials it fathered have
        // expired, so it may go.
        let quiet = token("old", "whatever", Some(now - overlap - MARGIN - 1));
        assert_eq!(
            retirement(
                &entry("old", Some(now - 1)),
                Some(&quiet),
                "new",
                now,
                overlap
            ),
            Retirement::Delete
        );
    }

    /// `last_used_on` can push the window back and must never pull it forward.
    /// How promptly Cloudflare moves it is undocumented, and a value stale by
    /// more than a day would otherwise delete a token the broker had been
    /// reading minutes ago — taking the R2 credentials it is the parent of,
    /// which can have a whole `max_ttl` left to run, with it.
    #[test]
    fn a_stale_last_used_on_cannot_bring_a_delete_forward() {
        let now = 1_800_000_000;
        let overlap = 25 * 60 * 60;

        // The handover was a moment ago, so the floor is nearly a full overlap
        // away. Cloudflare says the token hasn't been touched in a week.
        let floor = now + overlap + MARGIN;
        let stale = token("old", "whatever", Some(now - 7 * 24 * 60 * 60));
        assert_eq!(
            retirement(
                &entry("old", Some(floor)),
                Some(&stale),
                "new",
                now,
                overlap
            ),
            Retirement::Draining(floor),
            "the floor holds: the broker was reading this token until the handover, \
             whatever Cloudflare has got round to saying"
        );

        // Same again with no `last_used_on` at all, which is the other way the
        // field can tell you nothing.
        assert_eq!(
            retirement(
                &entry("old", Some(floor)),
                Some(&token("old", "whatever", None)),
                "new",
                now,
                overlap
            ),
            Retirement::Draining(floor)
        );

        // Once the floor has passed, a stale value no longer keeps it alive:
        // an overlap has gone by since the broker demonstrably stopped.
        assert_eq!(
            retirement(
                &entry("old", Some(now - 1)),
                Some(&stale),
                "new",
                now,
                overlap
            ),
            Retirement::Delete
        );

        // And use after the handover still pushes the window out past the
        // floor, which is the direction the field is trusted in.
        let used_since = token("old", "whatever", Some(now));
        assert_eq!(
            retirement(
                &entry("old", Some(floor)),
                Some(&used_since),
                "new",
                now,
                overlap
            ),
            Retirement::Draining(now + overlap + MARGIN)
        );
    }

    #[test]
    fn keeps_what_it_must_across_a_turn() {
        let state = State {
            current: Some("bound".into()),
            pending: Some(Pending {
                new_token_id: "new".into(),
                old_token_id: "old".into(),
                at: 1_800_000_000,
                baseline: DateTime::from_timestamp(1_800_000_000, 0),
                verified_at: Some(1_800_000_002),
                attempt: Attempt::Taken,
            }),
            retiring: vec![entry("older", Some(1_800_003_600))],
            creating: None,
            target: Some(Target {
                store_id: "0123456789abcdef0123456789abcdef".into(),
                name: "cloudflare-token".into(),
            }),
        };
        let json = serde_json::to_string(&state).expect("it serializes");
        let read: State = serde_json::from_str(&json).expect("it reads back");
        assert_eq!(read.current.as_deref(), Some("bound"));
        assert_eq!(read.pending.expect("pending").attempt, Attempt::Taken);
        assert_eq!(read.retiring[0].delete_after, Some(1_800_003_600));
        assert_eq!(
            read.target.expect("target").name,
            "cloudflare-token",
            "the secret the record is about has to survive the turn, or the next one \
             can't tell it has been pointed somewhere else"
        );

        // An empty state is an empty object, and reads back as one.
        let empty = serde_json::to_string(&State::default()).expect("it serializes");
        assert_eq!(empty, "{}");
        let read: State = serde_json::from_str(&empty).expect("it reads back");
        assert!(read.current.is_none() && read.pending.is_none());
    }

    /// Only a token the rotator named, that nothing accounts for, is ever
    /// swept.
    #[test]
    fn accounts_for_the_tokens_it_knows_about() {
        let state = State {
            current: Some("bound".into()),
            pending: Some(Pending {
                new_token_id: "copy".into(),
                old_token_id: "replaced".into(),
                at: 0,
                baseline: None,
                verified_at: None,
                attempt: Attempt::Unused,
            }),
            retiring: vec![entry("older", None)],
            creating: None,
            target: None,
        };
        for known in ["bound", "copy", "replaced", "older"] {
            assert!(state.accounts_for(known), "{known}");
        }
        assert!(!state.accounts_for("orphan"));
        assert!(!State::default().accounts_for("orphan"));
    }

    /// The handover has to be the broker's use of the copy and not the
    /// rotator's own check of it, however late Cloudflare publishes either.
    /// Reading the check as a handover would promote a copy the broker has
    /// never held, and retire the token it is still serving on.
    #[test]
    fn tells_the_brokers_use_of_the_copy_from_its_own() {
        let verified_at = 1_800_000_002;
        let swap = |baseline: Option<i64>| Pending {
            new_token_id: "copy".into(),
            old_token_id: "replaced".into(),
            at: 1_800_000_000,
            baseline: baseline.and_then(|at| DateTime::from_timestamp(at, 0)),
            verified_at: Some(verified_at),
            attempt: Attempt::Taken,
        };
        let at = |secs: i64| DateTime::from_timestamp(secs, 0);

        // Cloudflare published the check's mark before the swap recorded
        // itself, so the baseline is exact: that mark is the rotator's, and
        // anything past it is the broker's.
        let published = swap(Some(verified_at));
        assert!(!handed_over(&published, None));
        assert!(!handed_over(&published, at(verified_at)));
        assert!(handed_over(&published, at(verified_at + 1)));

        // Cloudflare hadn't published it, so the baseline is `None` and the
        // first timestamp to appear may still be the check's own. It carries
        // the moment of the use whenever it lands, so one at or around the
        // check is the rotator's however many turns later it shows up.
        let late = swap(None);
        assert!(!handed_over(&late, None));
        assert!(!handed_over(&late, at(verified_at)));
        assert!(!handed_over(&late, at(verified_at + MARGIN)));
        assert!(handed_over(&late, at(verified_at + MARGIN + 1)));

        // A record from before `verified_at` was kept falls back to the start
        // of the turn that made the copy, which is earlier than the check by
        // however long creating it took. Still before the check, so the check
        // is still excluded.
        let old_record = Pending {
            verified_at: None,
            ..swap(None)
        };
        assert!(!handed_over(&old_record, at(verified_at)));
        assert!(handed_over(&old_record, at(old_record.at + MARGIN + 1)));
    }

    /// Deleting the Durable Object's namespace — to change its backend — takes
    /// the record with it, and a record lost mid-swap leaves two tokens under
    /// the prefix and a rotator that won't guess between them. The only thing
    /// that says when it is safe is this, so what it says has to be right: a
    /// turn that has just swapped finishes with the swap outstanding, and the
    /// turn finishing says nothing on its own.
    #[test]
    fn says_what_the_record_still_has_in_flight() {
        let swap = Pending {
            new_token_id: "copy".into(),
            old_token_id: "replaced".into(),
            at: 1_800_000_000,
            baseline: None,
            verified_at: Some(1_800_000_002),
            attempt: Attempt::Taken,
        };

        assert_eq!(describe(&State::default()), "nothing");
        assert_eq!(
            describe(&State {
                current: Some("bound".into()),
                ..State::default()
            }),
            "nothing",
            "knowing which token is the broker's is not work in flight"
        );

        // What a turn that swapped leaves behind: the write was taken and the
        // handover is still to come.
        assert_eq!(
            describe(&State {
                current: Some("replaced".into()),
                pending: Some(swap.clone()),
                ..State::default()
            }),
            "a swap in flight"
        );

        assert_eq!(
            describe(&State {
                retiring: vec![entry("old", None)],
                ..State::default()
            }),
            "1 token draining"
        );
        assert_eq!(
            describe(&State {
                pending: Some(swap),
                creating: Some(Creating {
                    name: "copy".into(),
                    at: 1_800_000_000
                }),
                retiring: vec![entry("old", None), entry("older", None)],
                ..State::default()
            }),
            "a swap in flight, a copy being made, 2 tokens draining"
        );
    }

    /// The record's `current` means "the token *that* secret holds". Pointed
    /// at another secret it means nothing, and acting on it would write a copy
    /// of the old secret's token — with the old secret's token's permissions —
    /// over whatever the broker was given in the new one. Nothing can tell by
    /// looking: a Secrets Store value isn't readable.
    #[test]
    fn notices_the_settings_naming_another_secret() {
        let target = |store: &str, name: &str| Target {
            store_id: store.into(),
            name: name.into(),
        };
        let one = target("0123456789abcdef0123456789abcdef", "cloudflare-token");
        let about = |t: Option<Target>| State {
            current: Some("bound".into()),
            target: t,
            ..State::default()
        };

        assert!(!retargeted(&about(Some(one.clone())), &one));
        assert!(
            retargeted(
                &about(Some(one.clone())),
                &target("0123456789abcdef0123456789abcdef", "another-secret")
            ),
            "another secret in the same store is another secret"
        );
        assert!(
            retargeted(
                &about(Some(one.clone())),
                &target("fedcba9876543210fedcba9876543210", "cloudflare-token")
            ),
            "and so is the same name in another store"
        );

        // A record from before the secret was kept has nothing to compare, and
        // refusing on that would jam a deployment that had changed nothing.
        assert!(!retargeted(&about(None), &one));
        assert!(!retargeted(&State::default(), &one));
    }
}
