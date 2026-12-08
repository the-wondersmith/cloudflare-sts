//! One turn of the rotation.
//!
//! Two tokens, made by hand, take turns being the broker's. Only ever one of
//! them is in the secret the broker reads; the other is idle, and preparing it
//! means rolling its value and pushing its expiry out. Then the secret is
//! written and they swap roles. The slot that was active drains, and two
//! periods later it is the one being prepared.
//!
//! ```text
//!    prepare A               prepare B               prepare A
//!       │                       │                       │
//! ──────┼──────── every ────────┼──────── every ────────┼──────▶
//!       │                       │                       │
//!  A  ACTIVE ──────────────▶ draining ────────▶ clear ─▶ ACTIVE
//!  B  clear ───────────────▶ ACTIVE ──────────────────▶ draining
//! ```
//!
//! Rolling is what heals a leak: the old value stops authenticating the
//! instant the roll answers. Extending is what keeps the pair alive without
//! anyone touching them. Both happen to the idle slot, so neither is ever done
//! to the credential the broker is holding.
//!
//! # What it reads before it writes anything
//!
//! - **Which slot is active** — the secret's own comment, written in the same
//!   call as the value. See [`secrets`](crate::secrets) for why nothing else
//!   can answer this.
//! - **Whether the pair still match** — the two tokens' grants. If they have
//!   drifted apart, someone is editing them, and the turn rolls neither.
//! - **Whether the idle slot has drained** — the broker's mint ledger. Rolling
//!   a token kills every R2 credential it fathered, so this is what decides
//!   when it is safe, rather than a timer long enough to cover the worst case.
//!
//! # Why a stale marker can't roll a live token
//!
//! The marker is the one thing here an operator could put out of step, by
//! writing the secret by hand: Secrets Store keeps a comment that a
//! value-only `PATCH` doesn't mention, so the marker would go on naming the
//! slot the rotator last wrote.
//!
//! Nothing extra guards that, because nothing extra has to. If the secret
//! really holds slot A's value, the broker is minting from A, so A's ledger
//! entries are live — and A is exactly the slot a stale marker would have the
//! rotator treat as idle. The drain check refuses it, every turn, and says so.
//! The rotation stalls until a person looks, which is the right outcome for
//! "someone changed this underneath me".
//!
//! It is worth being clear about what this is *not*: it is not a check that
//! the marker is honest. There is no such check. Nothing the tokens API
//! reports distinguishes a flip that completed from one that was interrupted
//! after the roll, and the ledger records a child's expiry rather than when it
//! was minted, so "minted since the flip" isn't a question it can answer
//! either. What there is instead is a guarantee that being wrong costs a
//! stalled rotation rather than a dead credential.

use chrono::{DateTime, TimeDelta, Utc};
use tracing::{info, warn};
use worker::Date;

use crate::{
    cloudflare::Api,
    config::{Config, Rotation},
    ledger::{self, Drain, Reach},
    secrets::Stored,
    tokens::Slot,
};

/// What a turn did, for the line it logs.
#[derive(Debug)]
pub enum Outcome {
    /// The idle slot was rolled, given a new expiry, and written to the
    /// secret. It is the active one now.
    Flipped { to: String, until: DateTime<Utc> },
    /// The active slot hasn't been active for `every` yet.
    NotDue { active: String, due_in: TimeDelta },
    /// It is due, but the idle slot still has credentials outstanding.
    Draining { standby: String, state: Drain },
    /// The two slots don't grant the same things, so neither was rolled.
    ///
    /// The standby may still have been extended — see [`keep_alive`], which
    /// runs before this and every other early return. That moves an expiry
    /// and kills no credential, so "nothing was rolled" is the claim here,
    /// not "nothing was written".
    Frozen { why: String },
    /// Another turn flipped while this one was deciding, so the slot this was
    /// about to roll is the one the broker has just been given. Nothing was
    /// rolled; the standby may still have been extended.
    Superseded { standby: String, active: String },
    /// The ledger does not yet reach back far enough for an empty listing to
    /// mean a slot is clear, so nothing was rolled. The standby may still
    /// have been extended.
    Settling { reach: Reach },
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Flipped { to, until } => write!(f, "flipped to {to}, which now lives to {until}"),
            Self::NotDue { active, due_in } => {
                write!(
                    f,
                    "{active} is active; next rotation in {}m",
                    due_in.num_minutes()
                )
            }
            Self::Draining { standby, state } => write!(f, "{standby} is {state}"),
            Self::Frozen { why } => write!(f, "frozen: {why}"),
            Self::Superseded { standby, active } => write!(
                f,
                "another turn made {active} active while this one was preparing {standby}"
            ),
            Self::Settling { reach } => write!(f, "the mint ledger is {reach}"),
        }
    }
}

/// Runs one turn.
///
/// # Errors
///
/// Anything that leaves the rotation unable to go on: a slot that has expired
/// or been disabled, a secret that doesn't exist or that no turn has ever
/// written, or Cloudflare refusing a call. All of these want a person. None of
/// them touch the broker, which goes on serving the credential it has.
pub async fn turn(config: &Config) -> Result<Outcome, String> {
    let rotation = config.rotation();
    let api = Api::new(config).await?;
    let now = now()?;

    let secret = api
        .find_secret(&rotation.target.store_id, &rotation.target.name)
        .await?
        .ok_or_else(|| {
            format!(
                "there is no secret called {} in store {}",
                rotation.target.name, rotation.target.store_id
            )
        })?;

    let (active, standby) = sides(&api, rotation, &secret).await?;

    // Who the rotator itself is. Rolling its own token would cut it off from
    // Cloudflare mid-turn and nothing could put it back — not the rotator,
    // which would have no working credential, and not an operator, who would
    // have to find the Worker's secret and replace it by hand. Terraform
    // can't catch this: Secrets Store names the token, and its ID is never in
    // Terraform's hands. Here it is one call.
    //
    // Asked about the credential the turn is already holding, not about a
    // fresh read of the binding. Two reads can disagree — the rotator's own
    // token is a Secrets Store secret like any other, and something may be
    // rotating it — and a guard that cleared the token the turn *isn't* using
    // would let the turn roll the one it is.
    let me = api.me().await?;
    if me == active.id || me == standby.id {
        return Err(format!(
            "slot {me} is the rotator's own token; rolling it would leave the rotator unable to \
             authenticate, so give it a token of its own"
        ));
    }

    // Before anything else, and whatever the turn goes on to decide. A slot
    // running out of life means preparations have stopped happening, and the
    // turns where that is true are exactly the ones that return early below —
    // a frozen pair or a slot that never drains will sit here for days
    // otherwise, silently, until a token expires and the rotation is over.
    //
    // The standby only. Writing the active slot would move its `modified_on`,
    // and that timestamp is the rotation's clock: `due_in` below counts
    // `every` from it, and the barrier falls back to it for a secret whose
    // store doesn't date its writes. An upkeep write would reset both on every
    // turn, so the rotation would never come due and the thing meant to stop a
    // slot expiring would stop the rotation instead.
    //
    // Nothing is lost by leaving the active one. It was given a full
    // `lifetime` at its own preparation, and it ceases to be active within a
    // `runway` of that — which `lifetime` is required to exceed. The one slot
    // this cannot cover is a hand-created active slot given too little life to
    // reach the first flip, and that is what the warning is for.
    warn_if_running_out(&active, now, rotation);
    keep_alive(&api, &standby, now, rotation).await;

    if let Some(why) = divergent(&active, &standby)? {
        // Not an error: an operator part-way through changing what the broker
        // may do is a thing that happens, and it rights itself as soon as they
        // finish. The turn declines to touch either slot and says so. Next
        // hour it looks again.
        return Ok(Outcome::Frozen { why });
    }

    // The active slot is never written while it is active, so the last time it
    // was written is the flip that made it active. That is the right clock for
    // the *rate*: it is what `every` is counted from.
    let flipped_at = active
        .modified_on
        .ok_or_else(|| format!("tokens.get {} didn't say when it changed", active.id))?;
    let due_in = (flipped_at + TimeDelta::milliseconds(rotation.due_after() as i64)) - now;

    // And a different clock for the safety barrier. The handover is the
    // secret's write, not the token update that preceded it: the broker goes
    // on minting from the old slot until the new value reaches it, so the
    // interval that has to elapse starts when the secret changed. Anchoring
    // this on `modified_on` would start it early by the length of the rest of
    // the flip — the verify and the write — which is precisely the stretch it
    // exists to cover.
    //
    // A secret that doesn't say falls back to the token, which is where this
    // used to be measured: no worse than before, and the turn says so.
    let handover = secret.modified.unwrap_or_else(|| {
        warn!(
            event = "rotation.handover_undated",
            secret = %secret.name,
            message = "the store didn't say when this secret was last written, so the barrier is \
                       measured from the slot's own timestamp, which runs early",
        );
        flipped_at
    });
    let settled_in = (handover + TimeDelta::milliseconds(rotation.barrier() as i64)) - now;

    // Whichever has longer to run. They answer different questions, so the
    // turn waits for both.
    let wait = due_in.max(settled_in);
    if wait > TimeDelta::zero() {
        return Ok(Outcome::NotDue {
            active: active.id,
            due_in: wait,
        });
    }

    let seconds = now.timestamp().max(0) as u64;

    // Before anything is read about *this* slot: does an empty listing mean
    // anything at all yet? The drain check below infers "nothing outstanding"
    // from "nothing recorded", and that inference is only sound once the
    // ledger reaches back past the longest credential an unrecorded mint could
    // have produced. On a deployment upgraded from a broker that kept no
    // ledger, it does not, and rolling here would kill credentials that are
    // live and unenumerable.
    let reach = ledger::reach(config.ledger(), seconds).await?;
    if reach != Reach::Complete {
        return Ok(Outcome::Settling { reach });
    }

    let state = ledger::drain(config.ledger(), &standby.id, seconds).await?;
    if !state.is_clear() {
        // Expected, not a fault. `every` is a floor on the rotation period,
        // and the period that actually happens is however long the broker's
        // longest credential takes to expire.
        return Ok(Outcome::Draining {
            standby: standby.id,
            state,
        });
    }

    prepare_and_flip(&api, rotation, &secret, &active.id, standby, now).await
}

/// Rolls the idle slot, gives it a fresh lifetime, proves it works, and writes
/// it to the secret.
///
/// Nothing here is undone on failure, and nothing needs to be. Up to the
/// write, every change is to a token nobody is using. After it, the secret and
/// its marker moved together. A turn that dies at any point leaves the next
/// one able to work out where it is from the comment alone.
///
/// # Two turns at once
///
/// Nothing serializes turns. A second one arriving mid-flip sees the same
/// active slot and the same idle slot, rolls it too, and the two writes race:
/// the loser puts a value into the secret that the winner's roll already
/// killed. The broker is then holding a credential that doesn't authenticate,
/// and — because the marker and the tokens all look exactly as they should —
/// the next turn finds nothing wrong and waits a full period before touching
/// anything. A quiet outage, for as long as `every`.
///
/// So the value is checked again *after* the write, and a turn that finds its
/// own write already dead stops and says so, loudly.
///
/// It deliberately does **not** roll again to repair the secret. By the time
/// the loser notices, the winner's value has been the broker's for however
/// long the race took, and the broker may already have minted R2 credentials
/// from this very slot. Rolling it to fix the secret would kill them —
/// permanently, with no way to enumerate what was lost. The ledger cannot
/// rule it out either: those mints are seconds old and Workers KV takes up to
/// a minute to show them.
///
/// That is the trade this whole design makes everywhere else, so it makes it
/// here too: a broker that fails until the next flip is recoverable, a
/// revoked credential is not.
async fn prepare_and_flip(
    api: &Api,
    rotation: &Rotation,
    secret: &Stored,
    active: &str,
    standby: Slot,
    now: DateTime<Utc>,
) -> Result<Outcome, String> {
    let until = now + TimeDelta::milliseconds(rotation.lifetime as i64);

    // One last look at the marker before anything is destroyed.
    //
    // The drain check happened several calls ago. If another turn has flipped
    // in the meantime, the slot about to be rolled is the one it just gave the
    // broker — and the broker may already have minted from it, which no
    // listing can show yet. Rolling would revoke those credentials.
    //
    // This does not close that race; it narrows it from the whole turn to the
    // gap between this read and the roll below. Closing it needs mutual
    // exclusion across instances, which on Workers means a Durable Object —
    // the thing whose removal lets this deploy in one apply. See the README.
    let fresh = api
        .find_secret(&rotation.target.store_id, &secret.name)
        .await?
        .ok_or_else(|| format!("the secret {} has gone", secret.name))?;
    if fresh.active_slot() != secret.active_slot() {
        return Ok(Outcome::Superseded {
            standby: standby.id,
            active: fresh.active_slot().unwrap_or("nothing").to_string(),
        });
    }

    // And one last look at the tokens, for the same reason the marker got one.
    //
    // Everything known about these two was read at the top of the turn, several
    // calls ago, and the extension below does not ask Cloudflare to change one
    // field — it hands over a whole token body. Whatever that body states
    // stale is what an operator editing the slot in the meantime loses: a
    // permission they just removed comes back, an IP range they just added
    // goes away. Re-reading here costs two `GET`s on a path that runs once a
    // period, and it means the body restates what the token is now rather than
    // what it was when the turn started.
    //
    // Deliberately before the roll rather than after it. The window it leaves
    // — this read until the `PUT` — is two calls wide either way, and taking
    // the reading first keeps the new failure point on the side of the roll
    // where failing costs nothing.
    let standby = api.slot(&standby.id).await?;
    let active = api.slot(active).await?;
    if let Some(why) = divergent(&active, &standby)? {
        // The pair was checked at the top of the turn and agreed. Finding them
        // divergent now means the edit landed while this turn was running, and
        // the same reasoning applies: wait for the operator to finish.
        return Ok(Outcome::Frozen { why });
    }
    // The same rule `sides()` applies, applied again to what was just read.
    //
    // Both slots, not just the one about to be rolled. A disabled *active*
    // slot is the broker's credential going dead under an operator's hand, and
    // `sides()` stops the turn for it rather than rotating around it — so a
    // turn that re-reads and finds it disabled has to stop for the same
    // reason. Checking only the standby here would make the re-read a way
    // past the check instead of a repeat of it.
    for slot in [&active, &standby] {
        if !slot.is_usable() {
            return Err(format!(
                "slot {} became {:?} while this turn was running, so nothing was rolled; both \
                 slots have to be replaced by hand",
                slot.id, slot.status
            ));
        }
    }

    // `fresh`, not `secret`. The write is a PATCH that restates the secret's
    // scopes alongside its value, so the same rule the slots get applies here:
    // whatever it states stale is what an operator changing it in the meantime
    // loses. Narrowing a secret's scopes and having the next rotation put the
    // old ones back is an access restriction undone by a turn that had already
    // read the new ones and set them aside.
    let value = write_slot(api, rotation, &fresh, &standby, until).await?;

    // What the broker will actually get when it next reads the secret. Every
    // check before this was of a value nothing else had reason to touch yet;
    // this is the first one taken after it became the broker's.
    if api.still_valid(&value).await?.as_deref() != Some(standby.id.as_str()) {
        return Err(format!(
            "the value just written for slot {} no longer authenticates, so another turn rolled \
             this slot at the same time; the secret holds a value the broker can't use and the \
             next flip is what will repair it. This turn will not roll again: that slot may \
             already have minted credentials for the other turn, and rolling would revoke them",
            standby.id
        ));
    }

    Ok(Outcome::Flipped {
        to: standby.id,
        until,
    })
}

/// Rolls `standby`, extends it to `until`, proves the new value is that slot,
/// and writes it to the secret. Hands back the value it wrote.
async fn write_slot(
    api: &Api,
    rotation: &Rotation,
    secret: &Stored,
    standby: &Slot,
    until: DateTime<Utc>,
) -> Result<String, String> {
    // The old value dies here. Safe only because the ledger said this slot has
    // nothing outstanding.
    let value = api.roll(&standby.id).await?;

    // Its own preparation is the only time a slot is written, and the next one
    // is two periods away, so this has to outlast that gap and the drains
    // inside it. `lifetime` is checked against exactly that when it's read.
    api.extend(standby, until).await?;

    // The last thing between a bad roll and a broker holding a credential that
    // doesn't authenticate. It also proves the roll produced the token it was
    // supposed to: a value that verifies as some *other* token would mean the
    // secret is about to be given a credential with the wrong permissions.
    let rolled = api.whoami(&value).await?;
    if rolled != standby.id {
        return Err(format!(
            "rolling slot {} produced a value that authenticates as {rolled}; the secret was not \
             written",
            standby.id
        ));
    }

    api.put_secret_value(&rotation.target.store_id, secret, &value, &standby.id)
        .await
        .map_err(|why| format!("the secret couldn't be written: {why}"))?;

    Ok(value)
}

/// Reads both slots and works out which is which.
///
/// # Errors
///
/// That either token can't be used, or that the secret doesn't name one of
/// them. Both need a person: an expired token can't be revived, and a secret
/// no turn has written is one whose value nothing here can identify.
async fn sides(api: &Api, rotation: &Rotation, secret: &Stored) -> Result<(Slot, Slot), String> {
    let a = api.slot(&rotation.slots.a).await?;
    let b = api.slot(&rotation.slots.b).await?;

    for slot in [&a, &b] {
        if !slot.is_usable() {
            // An expired token is the end of the line: `PUT` answers "Token
            // not found" for one, while `GET` goes on describing it as
            // expired, so nothing can bring it back.
            return Err(format!(
                "slot {} is {:?} and can't be used; both slots have to be replaced by hand",
                slot.id, slot.status
            ));
        }
    }

    match secret.active_slot() {
        Some(id) if id == a.id => Ok((a, b)),
        Some(id) if id == b.id => Ok((b, a)),
        Some(id) => Err(format!(
            "the secret says slot {id} is active, which is neither {} nor {}",
            a.id, b.id
        )),
        None => Err(format!(
            "the secret {} doesn't say which slot it holds; write it once with one slot's value \
             and the comment `{}` before switching rotation on",
            secret.name,
            crate::secrets::marker(&a.id)
        )),
    }
}

/// Whether the two slots have stopped granting the same things, and in what
/// way.
fn divergent(active: &Slot, standby: &Slot) -> Result<Option<String>, String> {
    let (here, there) = (active.grants()?, standby.grants()?);
    if here == there {
        return Ok(None);
    }
    Ok(Some(format!(
        "slots {} and {} don't grant the same things, so neither was rolled; this clears itself \
         once they match again",
        active.id, standby.id
    )))
}

/// Keeps the standby from expiring while the turn is unable to roll it.
///
/// # Why a turn that can't roll must still extend
///
/// Expiry is the one failure in this design that nothing can repair: once a
/// token expires, `PUT` answers "Token not found" while `GET` still describes
/// it, and the pair has to be rebuilt by hand. Every state that stops a turn
/// early — the ledger warming up, a slot that won't drain, a frozen pair, a
/// broker that stopped keeping records — leaves both slots untouched, so a
/// long enough stall used to run the standby down to exactly that.
///
/// The cold start is the case that made this unavoidable rather than merely
/// prudent. [`Rotation::runway`] budgets the two flips between one preparation
/// of a slot and the next, but the first flip of a deployment's life also
/// waits out the ledger's warm-up, and that wait is in no budget. At
/// `every = 24h` the gap to the second flip runs about an hour past the
/// smallest `lifetime` the module will accept, so the slot prepared second
/// expired before it was ever prepared — and nothing could undo it.
///
/// # Why extending here is safe when rolling isn't
///
/// They are different acts. Rolling replaces a slot's secret, which kills
/// every R2 credential fathered by the old one — which is why it waits for
/// drains, epochs and heartbeats. Extending moves `expires_on` and nothing
/// else: no credential dies, the broker's active token is untouched, and the
/// grants are written back exactly as they were just read. So none of the
/// conditions that forbid a roll have anything to say about it.
///
/// # Why only the standby
///
/// The active slot's `modified_on` is the rotation's clock — see the caller.
/// Writing it for upkeep would reset that clock every turn and the rotation
/// would never come due. The standby's own timestamp is read by nothing.
///
/// The slot is re-read immediately beforehand because [`Api::extend`] states
/// the whole token. Passing the reading from the top of the turn would write
/// back whatever an operator changed while the turn was running.
///
/// A failure is warned about, not returned. The turn has other things it may
/// still do, the next one tries again, and [`warn_if_running_out`] has already
/// said the slot is running out.
async fn keep_alive(api: &Api, slot: &Slot, now: DateTime<Utc>, rotation: &Rotation) {
    if !warn_if_running_out(slot, now, rotation) {
        return;
    }
    let fresh = match api.slot(&slot.id).await {
        Ok(fresh) => fresh,
        Err(why) => {
            warn!(event = "rotation.slot_not_extended", slot = %slot.id, message = %why);
            return;
        }
    };
    // A slot that has been disabled or has already expired is not one to write
    // to: the first is an operator holding it deliberately, and the second
    // cannot be written at all.
    if !fresh.is_usable() {
        warn!(
            event = "rotation.slot_not_extended",
            slot = %slot.id,
            status = ?fresh.status,
            message = "this slot can't be extended in the state it is in, and has to be replaced \
                       by hand",
        );
        return;
    }
    let until = now + TimeDelta::milliseconds(rotation.lifetime as i64);
    match api.extend(&fresh, until).await {
        Ok(()) => info!(event = "rotation.slot_extended", slot = %slot.id, expires_on = %until),
        Err(why) => warn!(event = "rotation.slot_not_extended", slot = %slot.id, message = %why),
    }
}

/// Warns when a slot no longer has enough life to reach its next preparation,
/// and says whether it is in that state.
///
/// Called for both slots — this is the only thing said about the active one,
/// which is deliberately never written for upkeep.
fn warn_if_running_out(slot: &Slot, now: DateTime<Utc>, rotation: &Rotation) -> bool {
    let Some(expires) = slot.expires_on else {
        // A slot with no expiry at all outlives everything, which is not what
        // this design asks for but is not an outage either. Worth saying once
        // a turn; the next preparation gives it one.
        warn!(
            event = "rotation.slot_never_expires",
            slot = %slot.id,
            message = "this slot has no expiry; the next preparation will give it one",
        );
        return false;
    };
    let left = expires - now;
    if left > TimeDelta::milliseconds(rotation.runway() as i64) {
        return false;
    }
    warn!(
        event = "rotation.slot_running_out",
        slot = %slot.id,
        expires_on = %expires,
        hours_left = left.num_hours(),
        message = "this slot no longer has enough life to be sure of reaching its next \
                   preparation; an expired token cannot be revived",
    );
    true
}

/// Now, as the tokens API counts it.
fn now() -> Result<DateTime<Utc>, String> {
    let ms = Date::now().as_millis();
    i64::try_from(ms)
        .ok()
        .and_then(DateTime::from_timestamp_millis)
        .ok_or_else(|| format!("the clock said {ms}, which isn't a time"))
}

/// Logs what a turn came to, at the level it deserves.
pub fn report(outcome: &Outcome) {
    match outcome {
        Outcome::Flipped { to, until } => {
            info!(event = "rotation.flipped", slot = %to, until = %until);
        }
        Outcome::NotDue { active, due_in } => {
            info!(event = "rotation.waiting", slot = %active, due_in_minutes = due_in.num_minutes());
        }
        Outcome::Draining { standby, state } => match state {
            // The normal reason a rotation doesn't happen on the turn it came
            // due, and not worth waking anyone for.
            Drain::Live { until } => {
                info!(event = "rotation.draining", slot = %standby, until = until);
            }
            // This one is: a ledger the rotator can't read is a rotation that
            // has stopped, and the broker and rotator disagreeing about the
            // key format is the way it would happen.
            other => warn!(event = "rotation.ledger_unreadable", slot = %standby, state = %other),
        },
        Outcome::Frozen { why } => warn!(event = "rotation.frozen", message = %why),
        // Not a fault: two turns ran at once and this one noticed in time to
        // leave the other's work alone. The next turn carries on from it.
        Outcome::Superseded { standby, active } => {
            info!(event = "rotation.superseded", slot = %standby, active = %active);
        }
        Outcome::Settling { reach } => match reach {
            // Expected, once, on a deployment that has just switched the
            // ledger on. It clears itself when the epoch is a day old.
            Reach::Warming { until } => {
                info!(event = "rotation.ledger_warming", until = until);
            }
            // The records started and then stopped: a broker that keeps no
            // ledger is running, or the one that does has been down for
            // several of its own cron periods. Rotation is held until it
            // comes back, which is the safe direction but not a quiet one —
            // slots stop being extended too, so this has to be looked at.
            Reach::Stopped => warn!(event = "rotation.ledger_stopped", reach = %reach),
            // The broker has never recorded a mint. Either it has served no
            // request since the upgrade, or it is an older build that doesn't
            // write the ledger at all — and the second of those will never
            // clear on its own.
            other => warn!(event = "rotation.ledger_unstarted", reach = %other),
        },
    }
}
