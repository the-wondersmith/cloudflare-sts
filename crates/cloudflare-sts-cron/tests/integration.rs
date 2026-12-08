//! The rotator end to end, under `wrangler dev`, against a stand-in for
//! Cloudflare's API. Run with `tests/run.sh`.
//!
//! Each scenario sets up a world and drives the rotator one cron turn at a
//! time. Nothing is carried between turns inside the rotator — there is no
//! Durable Object and no state of its own — so a scenario that needs the
//! rotator to "remember" something instead has to leave that something in the
//! world, which is the design being tested.

#![cfg(feature = "integration")]

mod helper;

use helper::*;

/// The whole point, in one turn: the idle slot is rolled, given a fresh
/// lifetime, and written into the secret along with a marker saying it is now
/// the active one.
#[tokio::test]
async fn flips_to_the_idle_slot_when_it_is_due_and_clear() {
    start().await;
    world().ready(now() - 2 * HOUR);
    turn().await;

    let world = world();
    assert_eq!(
        world.bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "the secret should hold the slot that was idle"
    );
    assert_eq!(
        world.marked(),
        Some(marker(SLOT_B)),
        "and should say so, in the same write"
    );

    // Rolled, so the old value is dead: this is what heals a leak.
    assert_eq!(
        world.calls("PUT", &format!("tokens/{SLOT_B}/value")).len(),
        1,
        "the idle slot should have been rolled exactly once"
    );
    assert_ne!(
        world.token(SLOT_B).value,
        "slot-b-value",
        "its old value should no longer work"
    );

    // And given a lifetime that reaches well past its next preparation.
    let expires = world.token(SLOT_B).expires_on.expect("an expiry");
    assert!(
        (expires - (now() + LIFETIME)).abs() < 5 * MINUTE,
        "slot B should expire about a lifetime out, not at {expires}"
    );
}

/// The active slot is never written. That is what makes its `modified_on` mean
/// "when it was flipped to", which is the only thing the rotation's due date
/// is read from.
#[tokio::test]
async fn never_touches_the_slot_the_broker_is_using() {
    start().await;
    world().ready(now() - 2 * HOUR);
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_A).is_empty(),
        "nothing should have been written to the active slot: {:?}",
        world.writes_to(SLOT_A)
    );
    assert_eq!(
        world.token(SLOT_A).value,
        "slot-a-value",
        "the active slot's value should be untouched"
    );
}

/// `every` is a floor. A slot that was flipped to minutes ago is left alone.
#[tokio::test]
async fn leaves_everything_alone_until_the_period_is_up() {
    start().await;
    world().ready(now() - 5 * MINUTE);
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "nothing should be prepared before the period is up"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "and the secret should not be written"
    );
}

/// Rolling a token kills every R2 credential it fathered. While the ledger
/// says the idle slot still has some, the rotation waits — however overdue it
/// is.
#[tokio::test]
async fn waits_while_the_idle_slot_still_has_credentials_outstanding() {
    start().await;
    world().ready(now() - 7 * DAY);
    ledger(&[ledger_key(SLOT_B, now() + HOUR, "still-live")]).await;
    turn().await;

    let world = world();
    assert!(
        world
            .calls("PUT", &format!("tokens/{SLOT_B}/value"))
            .is_empty(),
        "a slot with live children must not be rolled"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "and the secret should not be written"
    );
}

/// The reader goes by the expiry written into the key, not by the key still
/// being there. Workers KV purges expired keys promptly, but promptly is not
/// a guarantee, and a rotation that stalled on an unpurged key would stall for
/// no reason.
#[tokio::test]
async fn ignores_ledger_entries_that_have_already_expired() {
    start().await;
    world().ready(now() - 2 * HOUR);
    ledger(&[
        ledger_key(SLOT_B, now() - 2 * DAY, "long-gone"),
        ledger_key(SLOT_B, now() - HOUR, "gone"),
    ])
    .await;
    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "expired entries should not hold up a rotation"
    );
}

/// Credentials against the *active* slot say nothing about whether the idle
/// one can be rolled. They are the normal state of a working deployment.
#[tokio::test]
async fn is_not_held_up_by_credentials_against_the_active_slot() {
    start().await;
    world().ready(now() - 2 * HOUR);
    ledger(&[ledger_key(SLOT_A, now() + 12 * HOUR, "busy")]).await;
    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "the active slot's own children are not the idle slot's problem"
    );
}

/// A key under the prefix that doesn't parse means the reader and the writer
/// disagree about the format. Skipping it would report a draining slot as
/// empty and roll a token still in use, so it counts as not clear instead.
#[tokio::test]
async fn refuses_to_conclude_anything_from_a_ledger_it_cant_read() {
    start().await;
    world().ready(now() - 2 * HOUR);
    ledger(&[format!("child:{SLOT_B}:whenever:nonsense")]).await;
    turn().await;

    let world = world();
    assert!(
        world
            .calls("PUT", &format!("tokens/{SLOT_B}/value"))
            .is_empty(),
        "an unreadable ledger must not be taken for an empty one"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "and the secret should not be written"
    );
}

/// Someone is editing the pair. Neither slot is touched until they match
/// again, and no state is kept about it: the next turn simply looks.
#[tokio::test]
async fn refuses_to_touch_either_slot_while_their_grants_disagree() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.tokens.get_mut(SLOT_B).expect("slot B").policies = serde_json::json!([{
            "id": "pol-on-b",
            "effect": "allow",
            "permission_groups": [{ "id": "pg-something-else", "name": "Workers KV Write", "meta": {} }],
            "resources": { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*" },
        }]);
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_A).is_empty() && world.writes_to(SLOT_B).is_empty(),
        "a divergent pair should leave both slots alone"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// And it clears itself. Nothing had to be unwound, because nothing was done.
#[tokio::test]
async fn starts_rotating_again_once_the_grants_match() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.tokens.get_mut(SLOT_B).expect("slot B").policies = serde_json::json!([{
            "id": "pol-on-b",
            "effect": "allow",
            "permission_groups": [{ "id": "pg-something-else", "meta": {}, "name": "Other" }],
            "resources": { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*" },
        }]);
    }
    turn().await;
    assert!(world().calls("PATCH", "secrets").is_empty(), "frozen");

    // The operator finishes what they were doing.
    {
        let mut world = world();
        let matching = world.token(SLOT_A).policies.clone();
        world.tokens.get_mut(SLOT_B).expect("slot B").policies = matching;
        world.requests.clear();
    }
    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "the rotation should resume on its own"
    );
}

/// Two tokens with the same grants carry different policy IDs, and nothing
/// says they list them in the same order. Treating either as divergence would
/// freeze every deployment permanently on its first turn.
#[tokio::test]
async fn sees_past_policy_ids_and_ordering() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // Same grant, different policy ID, groups listed the other way round.
        world.tokens.get_mut(SLOT_B).expect("slot B").policies = serde_json::json!([{
            "id": "a-completely-different-policy-id",
            "effect": "allow",
            "permission_groups": [{ "id": "pg-r2-write", "name": "Workers R2 Storage Write", "meta": {} }],
            "resources": { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*" },
        }]);
    }
    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "a different policy ID is not a different grant"
    );
}

/// The case the marker exists for. The write landed and the answer was lost,
/// so the rotator has no idea whether it happened — and doesn't need one. The
/// next turn reads the comment and carries on from the truth.
#[tokio::test]
async fn picks_up_from_the_marker_after_a_write_whose_answer_was_lost() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.patch_unanswered = true;
    }
    turn().await;

    // It landed, despite the turn failing.
    {
        let world = world();
        assert_eq!(world.bound().map(|t| t.id), Some(SLOT_B.to_string()));
        assert_eq!(world.marked(), Some(marker(SLOT_B)));
    }

    // The next turn must treat B as active and A as the idle one — and must
    // not roll B, which is now the credential the broker is holding.
    {
        let mut world = world();
        world.patch_unanswered = false;
        world.requests.clear();
    }
    turn().await;

    let world = world();
    assert!(
        world
            .calls("PUT", &format!("tokens/{SLOT_B}/value"))
            .is_empty(),
        "the slot the secret now holds must not be rolled"
    );
    assert_eq!(
        world.bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "and the secret should still hold it"
    );
}

/// A refusal is proof the secret is unchanged. The rolled value is simply
/// lost — nobody ever had it — and the next turn rolls again. Nothing needs
/// undoing, which is why there is no undo.
#[tokio::test]
async fn leaves_the_broker_on_the_old_slot_when_the_write_is_refused() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.patch_refuses = true;
    }
    turn().await;

    {
        let world = world();
        assert_eq!(
            world.bound().map(|t| t.id),
            Some(SLOT_A.to_string()),
            "the broker should still be on the slot that works"
        );
        assert_eq!(world.marked(), Some(marker(SLOT_A)));
    }

    // And the next turn simply tries again.
    {
        let mut world = world();
        world.patch_refuses = false;
        world.requests.clear();
    }
    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "the retry should go through"
    );
}

/// A roll that answered with someone else's value would put a credential with
/// the wrong permissions into the secret. It is checked before the write, not
/// after.
#[tokio::test]
async fn doesnt_write_a_value_that_isnt_the_slot_it_rolled() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.roll_returns_a_stranger = true;
    }
    turn().await;

    let world = world();
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "a value that verifies as another token must not reach the secret"
    );
    assert_eq!(world.bound().map(|t| t.id), Some(SLOT_A.to_string()));
}

/// Nothing serializes turns, so two can prepare the same slot at once: the
/// loser writes a value the winner's roll has already killed, and the broker
/// is left holding a credential that doesn't authenticate. Every other signal
/// looks right — the marker names the slot that is really active, both tokens
/// are active and match — so the next turn would find nothing wrong and wait
/// a whole period. Checking the value again *after* the write is what catches
/// it.
///
/// And then it stops. Rolling again to repair the secret would be rolling a
/// slot the other turn has already published, which the broker may have
/// minted from in the meantime — killing those credentials permanently, for
/// an outage that heals itself at the next flip. The ledger can't rule it out
/// either: mints that new aren't visible yet.
#[tokio::test]
async fn stops_rather_than_rolling_a_slot_another_turn_may_have_published() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.steals_the_value_after = 1;
    }
    turn().await;

    let world = world();
    assert_eq!(
        world.calls("PUT", &format!("tokens/{SLOT_B}/value")).len(),
        1,
        "the slot must not be rolled a second time to repair the secret: the other turn has \
         published it, and the broker may have minted from it since"
    );
    assert_eq!(
        world.calls("PATCH", "secrets").len(),
        1,
        "and the secret must not be written again either"
    );
}

/// The barrier is about how long the broker has had the *new* value, so it
/// runs from the secret's write. The token is updated before that write, so
/// measuring from the token starts the clock early by the rest of the flip —
/// and the whole point of the interval is to cover that stretch.
#[tokio::test]
async fn measures_the_barrier_from_the_write_not_from_the_token() {
    start().await;
    {
        let mut world = world();
        // Due on the period, and the token says the flip was long ago...
        world.ready(now() - 2 * HOUR);
        // ...but the secret was written moments ago, which is when the broker
        // actually changed hands.
        world
            .secrets
            .values_mut()
            .for_each(|s| s.modified = Some(now() - 5));
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty() && world.calls("PATCH", "secrets").is_empty(),
        "a handover five seconds old is inside the barrier, however old the token looks"
    );
}

/// And the same world, once the barrier has run out.
#[tokio::test]
async fn flips_once_the_write_is_old_enough_to_have_reached_the_broker() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world
            .secrets
            .values_mut()
            .for_each(|s| s.modified = Some(now() - 10 * MINUTE));
    }
    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "past the barrier and clear of the ledger, the flip should happen"
    );
}

/// The broker keeps each ledger key for five minutes past its credential's
/// deadline, so a busy one leaves a pile of expired keys sitting in front of
/// the live ones — more than a single page of them, at any real rate. Stopping
/// at the end of page one and refusing to conclude anything would stall the
/// rotation on exactly the deployments that rotate most, so the listing is
/// followed past them.
#[tokio::test]
async fn pages_past_expired_keys_to_find_the_live_one() {
    start().await;
    world().ready(now() - 2 * HOUR);

    // A page and a half of keys that have already expired, then one that
    // hasn't. Only the last one is an answer.
    let mut keys: Vec<String> = (0..1500)
        .map(|n| ledger_key(SLOT_B, now() - 300 + n % 60, &format!("expired-{n:04}")))
        .collect();
    keys.push(ledger_key(SLOT_B, now() + HOUR, "still-live"));
    ledger(&keys).await;

    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty() && world.calls("PATCH", "secrets").is_empty(),
        "a live credential on the second page still has to stop the roll"
    );
}

/// And the other way: a pile of expired keys and nothing live behind them is
/// a drained slot, not an unreadable ledger.
#[tokio::test]
async fn pages_past_expired_keys_to_find_nothing() {
    start().await;
    world().ready(now() - 2 * HOUR);

    let keys: Vec<String> = (0..1500)
        .map(|n| ledger_key(SLOT_B, now() - 300 + n % 60, &format!("expired-{n:04}")))
        .collect();
    ledger(&keys).await;

    turn().await;

    assert_eq!(
        world().bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "every key had expired, however many pages they took: the slot is clear"
    );
}

/// The drain check happens several calls before the roll. If another turn
/// flips in between, the slot this one is about to roll is the one the broker
/// has just been handed — and may already have minted from, which no listing
/// can show yet. The marker is read once more, immediately before anything is
/// destroyed, and a turn that has been overtaken leaves well alone.
#[tokio::test]
async fn leaves_the_slot_alone_when_another_turn_flipped_first() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // The other turn got there first: the secret already holds B.
        world.flips_to_b_before_the_roll = true;
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "the slot the other turn just published must not be rolled"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "and nothing should be written over it"
    );
}

/// The expiry has to be out before the value goes in: a secret holding a
/// credential that expires in an hour is worse than one holding the old one.
#[tokio::test]
async fn doesnt_write_the_secret_when_the_expiry_cant_be_extended() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.extend_fails = true;
    }
    turn().await;

    let world = world();
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "the secret should not be written when the slot couldn't be given a lifetime"
    );
    assert_eq!(world.bound().map(|t| t.id), Some(SLOT_A.to_string()));
}

/// An expired token cannot be revived — `PUT` answers "Token not found" while
/// `GET` goes on describing it. There is nothing to do but stop and say so.
#[tokio::test]
async fn stops_when_a_slot_has_expired() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.tokens.get_mut(SLOT_B).expect("slot B").status = "expired".into();
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty() && world.calls("PATCH", "secrets").is_empty(),
        "an expired slot should stop the turn before it changes anything"
    );
}

/// Same for a slot someone disabled: not something to roll through.
#[tokio::test]
async fn stops_when_a_slot_has_been_disabled() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.tokens.get_mut(SLOT_A).expect("slot A").status = "disabled".into();
    }
    turn().await;

    assert!(world().calls("PATCH", "secrets").is_empty());
}

/// A secret no turn has ever written holds a value nothing here can identify,
/// and guessing means a one-in-two chance of rolling the live credential. It
/// refuses, and the README says what to write.
#[tokio::test]
async fn refuses_a_secret_that_doesnt_say_which_slot_it_holds() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.secrets.get_mut("sec-1").expect("the secret").comment = None;
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_A).is_empty() && world.writes_to(SLOT_B).is_empty(),
        "neither slot should be touched when the secret can't be identified"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// A comment naming something that isn't one of the two slots is the same
/// problem wearing a hat.
#[tokio::test]
async fn refuses_a_marker_that_names_neither_slot() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.secrets.get_mut("sec-1").expect("the secret").comment =
            Some(marker("dddddddddddddddddddddddddddddddd"));
    }
    turn().await;

    let world = world();
    assert!(world.writes_to(SLOT_A).is_empty() && world.writes_to(SLOT_B).is_empty());
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// A marker left behind by someone writing the secret by hand points at the
/// wrong slot. Nothing detects that directly — but *while the broker is
/// minting*, the slot the marker calls idle is the one the credentials are
/// coming from, so the ledger shows it busy and the rotation stalls instead of
/// killing a live credential.
///
/// The qualifier is load-bearing. See the test below for what happens without
/// it.
#[tokio::test]
async fn stalls_rather_than_rolling_a_live_slot_behind_a_stale_marker() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // Someone pasted slot B's value in by hand. The comment still says A.
        let b = world.token(SLOT_B).value;
        world.secrets.get_mut("sec-1").expect("the secret").value = b;
    }
    // So the broker is minting from B, and the ledger says so.
    ledger(&[ledger_key(SLOT_B, now() + 6 * HOUR, "really-in-use")]).await;
    turn().await;

    let world = world();
    assert!(
        world
            .calls("PUT", &format!("tokens/{SLOT_B}/value"))
            .is_empty(),
        "the slot actually in use must not be rolled, whatever the marker says"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// The ledger only protects a stale marker while there is something in it.
///
/// A broker that hasn't minted recently — new, quiet, or idle for longer than
/// a credential lifetime plus the five minutes the keys are kept — leaves no
/// `child:` keys at all. The drain check then clears the slot the marker
/// wrongly calls idle, which is the one the broker is actually holding, and
/// the roll kills it.
///
/// A turn that gets all the way through heals this: it writes the slot it just
/// rolled into the secret, and the marker with it, so the broker gets the new
/// value and the desync is gone. The damage needs the rest of the flip to fail
/// — here the extension does — which leaves the secret holding a value the
/// roll has already invalidated and the broker unable to authenticate at all.
///
/// This is pinned rather than fixed. The rotator cannot tell which token is in
/// the secret: Secrets Store never gives a value back, which is the whole
/// reason the marker exists. Nor would the slots' own `last_used_on` help — a
/// broker quiet enough to empty the ledger is by definition one that hasn't
/// used its token either. See the limitations in the README.
#[tokio::test]
async fn cannot_save_a_stale_marker_from_an_empty_ledger() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // Same hand-written secret as above: B's value, A's comment.
        let b = world.token(SLOT_B).value;
        world.secrets.get_mut("sec-1").expect("the secret").value = b;
        // The flip fails after the roll, so nothing repairs the secret.
        world.extend_fails = true;
    }
    // But this broker has minted nothing the ledger still remembers.
    ledger(&[]).await;
    turn().await;

    let world = world();
    assert_eq!(
        world.calls("PUT", &format!("tokens/{SLOT_B}/value")).len(),
        1,
        "with nothing in the ledger the drain check clears B, and B is rolled — this is the \
         gap, and the point of the test is that it is known"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "the failed extension stops the flip before the secret is written"
    );
    assert!(
        world.bound().is_none(),
        "so the secret is left holding a value no token has any more: the broker cannot \
         authenticate until a later turn completes a flip"
    );
}

/// The whole drain check rests on "nothing recorded" meaning "nothing alive",
/// and that is only true for credentials a broker recorded. One upgraded from
/// a build with no ledger has outstanding credentials that are in no listing
/// and cannot be put in one — Cloudflare lists no R2 temporary credentials.
///
/// So until the ledger has been kept for longer than the longest credential
/// such a broker could have minted, an empty listing proves nothing and
/// nothing may be rolled.
#[tokio::test]
async fn wont_roll_against_a_ledger_younger_than_a_credential() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    // The broker started recording an hour ago. Anything it minted before
    // that could still have 23 hours to run.
    seed(&[], Some(now() - HOUR)).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "a ledger that doesn't reach back past a credential's life cannot clear a slot"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// The epoch says when *this* build started recording, not when the one before
/// it stopped. A request already in flight when the new version took over goes
/// on running the old code, and anything it mints is unrecorded — landing
/// after the epoch, so outliving `epoch + max_ttl`.
///
/// An epoch exactly a day old is therefore still too young to roll against.
#[tokio::test]
async fn wont_roll_the_instant_a_days_worth_of_credentials_could_have_expired() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed(&[], Some(now() - 24 * HOUR)).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "a request still running on the previous build could have minted after \
         this epoch was written, so a day alone isn't enough"
    );
}

/// And once it does reach back that far, the same scenario rotates.
///
/// Without this the test above would pass just as well against a rotator that
/// had stopped rotating altogether.
#[tokio::test]
async fn rolls_once_the_ledger_reaches_back_past_a_credential() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed(&[], Some(now() - 25 * HOUR)).await;
    turn().await;

    let world = world();
    assert_eq!(
        world.calls("PUT", &format!("tokens/{SLOT_B}/value")).len(),
        1,
        "a settled ledger with nothing outstanding should flip"
    );
    assert_eq!(world.bound().map(|t| t.id), Some(SLOT_B.to_string()));
}

/// No epoch at all: the broker has never recorded a mint. That is a deployment
/// which has served nothing since the upgrade, or one still running a build
/// that keeps no ledger — and the second never clears on its own, so this is
/// the case worth a warning rather than an info line.
#[tokio::test]
async fn wont_roll_when_the_broker_has_never_recorded_anything() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed(&[], None).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "an empty ledger with no epoch says nothing about what is outstanding"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// The epoch gates the *roll*, so it has to be read before the drain check
/// rather than after: a slot whose ledger looks clear is exactly the one an
/// unsettled ledger is lying about.
#[tokio::test]
async fn checks_the_epoch_even_when_the_slot_looks_clear() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    // Nothing outstanding for either slot, which before the epoch existed was
    // the green light to roll.
    seed(&[], Some(now() - HOUR)).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_A).is_empty() && world.writes_to(SLOT_B).is_empty(),
        "neither slot should be touched while the ledger is still warming"
    );
}

/// Rolling its own token would leave the rotator holding a credential it
/// cannot authenticate with, and nothing — not it, not an operator without
/// going to the dashboard — could put it back.
#[tokio::test]
async fn refuses_to_run_when_a_slot_is_its_own_token() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // The rotator's binding now authenticates as slot B.
        world.tokens.get_mut(SLOT_B).expect("slot B").value = ROTATOR_TOKEN.into();
        world.tokens.remove(ROTATOR_TOKEN_ID);
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "the rotator must not roll the token it is calling with"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// The scopes the secret already had are named back, so a patch that replaces
/// what it names can't drop them. A secret that lost `workers` would stop
/// reaching the broker entirely.
#[tokio::test]
async fn keeps_the_scopes_the_secret_already_had() {
    start().await;
    world().ready(now() - 2 * HOUR);
    turn().await;

    let world = world();
    let patch = world.calls("PATCH", "secrets");
    assert_eq!(patch.len(), 1, "one write");
    assert_eq!(
        patch[0].body["scopes"],
        serde_json::json!(["workers"]),
        "the write should name the scopes back"
    );
    assert_eq!(
        world.secrets["sec-1"].scopes,
        Some(vec!["workers".to_string()])
    );
}

/// Value and marker go in one call. Two calls could come apart, and the window
/// between them is exactly where a turn that died would leave the next one
/// unable to tell what happened.
#[tokio::test]
async fn writes_the_value_and_the_marker_in_the_same_call() {
    start().await;
    world().ready(now() - 2 * HOUR);
    turn().await;

    let world = world();
    let patch = world.calls("PATCH", "secrets");
    assert_eq!(patch.len(), 1, "exactly one write, not two");
    assert!(
        patch[0].body["value"].is_string(),
        "it should carry the value"
    );
    assert_eq!(
        patch[0].body["comment"].as_str(),
        Some(marker(SLOT_B).as_str()),
        "and the marker, in the same body"
    );
}

/// Back and forth: A to B, then B to A, with the ledger draining in between.
/// Each slot is written only at its own preparation, which is what the
/// lifetime has to outlast.
#[tokio::test]
async fn alternates_between_the_two_slots() {
    start().await;
    world().ready(now() - 2 * HOUR);
    turn().await;
    assert_eq!(world().bound().map(|t| t.id), Some(SLOT_B.to_string()));

    // A period passes. Slot A has drained, and the handover that made B
    // active is long enough ago for the broker to have it — both clocks have
    // to move, because the turn judges the rate from the token and the
    // barrier from the write.
    {
        let mut world = world();
        world.tokens.get_mut(SLOT_B).expect("slot B").modified_on = now() - 2 * HOUR;
        world
            .secrets
            .values_mut()
            .for_each(|s| s.modified = Some(now() - 2 * HOUR));
        world.requests.clear();
    }
    turn().await;

    let world = world();
    assert_eq!(
        world.bound().map(|t| t.id),
        Some(SLOT_A.to_string()),
        "it should come back to the first slot"
    );
    assert_eq!(world.marked(), Some(marker(SLOT_A)));
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "and leave the one it just left alone"
    );
}

/// An IP restriction is part of what a slot grants, so a pair where only one
/// of them has one is a pair mid-edit. Flipping it would hand the broker a
/// credential usable from anywhere, which is a widening nobody asked for.
#[tokio::test]
async fn wont_flip_to_a_slot_that_isnt_confined_the_way_the_active_one_is() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // The operator has confined the live slot and not yet the other.
        world.tokens.get_mut(SLOT_A).expect("slot A").condition = Some(serde_json::json!({
            "request_ip": { "in": ["203.0.113.0/24"] }
        }));
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_A).is_empty() && world.writes_to(SLOT_B).is_empty(),
        "a pair confined on one side only should be left alone"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "and the secret should not have been written"
    );
}

/// The other half: once both slots carry the same restriction, the rotation
/// runs again — and the extension hands the restriction back rather than
/// dropping it. Cloudflare does not document what `PUT` does with a field the
/// body omits, so a body that omitted it would be betting an operator's IP
/// allow-list on the answer.
#[tokio::test]
async fn keeps_the_ip_restriction_on_the_slot_it_extends() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        let confined = serde_json::json!({
            "request_ip": { "in": ["203.0.113.0/24"], "not_in": ["198.51.100.7/32"] }
        });
        for slot in [SLOT_A, SLOT_B] {
            world.tokens.get_mut(slot).expect("a slot").condition = Some(confined.clone());
        }
    }
    turn().await;

    let world = world();
    assert_eq!(
        world.bound().map(|t| t.id),
        Some(SLOT_B.to_string()),
        "an evenly confined pair should rotate normally"
    );

    let extend = world
        .calls("PUT", &format!("tokens/{SLOT_B}"))
        .into_iter()
        .find(|call| call.body.get("expires_on").is_some())
        .expect("the extension");
    assert_eq!(
        extend.body["condition"],
        serde_json::json!({
            "request_ip": { "in": ["203.0.113.0/24"], "not_in": ["198.51.100.7/32"] }
        }),
        "the extension must restate the restriction, not drop it: {}",
        extend.body
    );
}

/// The extension states a whole token, not one field, so whatever it states
/// stale is what an operator editing the slot at the same time loses. The turn
/// re-reads both slots immediately before it rolls, so a permission removed
/// while the turn was running stays removed rather than being written back.
#[tokio::test]
async fn doesnt_write_back_a_grant_the_operator_removed_mid_turn() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // Both slots lose a permission group the moment the turn reads the
        // secret for the second time — which is the last thing it does before
        // it rolls, and so lands between the turn's first reading and its
        // write.
        world.edits_both_slots_before_the_roll = Some(serde_json::json!([{
            "id": "pol-trimmed",
            "effect": "allow",
            "permission_groups": [{ "id": "pg-r2-read", "name": "Workers R2 Read", "meta": {} }],
            "resources": { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*" },
        }]));
    }
    turn().await;

    let world = world();
    let extend = world
        .calls("PUT", &format!("tokens/{SLOT_B}"))
        .into_iter()
        .find(|call| call.body.get("expires_on").is_some())
        .expect("the extension");
    let groups = &extend.body["policies"][0]["permission_groups"];
    assert_eq!(
        groups,
        &serde_json::json!([{ "id": "pg-r2-read", "name": "Workers R2 Read", "meta": {} }]),
        "the extension should state the trimmed policy, not the one the turn \
         read before the edit: {}",
        extend.body
    );
}

/// The Terraform module creates the epoch key holding `unmarked`, so that
/// disabling rotation can destroy it and re-enabling can start from nothing.
/// Between that create and the broker's next cron the key exists but names no
/// moment, and reading "there is a key" as "the records are complete" would
/// roll a slot on the strength of a placeholder.
#[tokio::test]
async fn wont_roll_against_the_placeholder_terraform_creates_the_epoch_with() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed_raw(&[], Some("unmarked".into())).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "an epoch that names no moment says nothing about what is outstanding"
    );
    assert!(world.calls("PATCH", "secrets").is_empty());
}

/// A settled epoch says the records *began* long enough ago. It cannot say
/// they are still being kept, because the broker writes it once and never
/// moves it — so it survives that broker being replaced by one with no ledger
/// at all, deployed outside Terraform where the module can't refuse it.
///
/// The heartbeat is what closes that. The broker rewrites it every cron run
/// with a TTL spanning several, so it lapses on its own once a broker that
/// keeps no ledger is the one running. Without this the empty listing below
/// reads as "the slot is clear" and the roll kills live, unrecorded
/// credentials.
#[tokio::test]
async fn wont_roll_when_the_broker_has_stopped_keeping_the_ledger() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    // Everything the roll normally wants: a long-settled epoch and nothing
    // outstanding. Only the heartbeat is missing.
    seed_full(&[], Some((now() - 25 * HOUR).to_string()), false).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "a broker that stopped checking in can be minting credentials it isn't recording, so an \
         empty listing says nothing"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "nothing should be published"
    );
}

/// And it has to block the *extension* as well as the roll.
///
/// Extending is the quieter half of a turn, and letting it through would be
/// the rotator pushing a slot's expiry out on the strength of records nothing
/// is keeping — the same bad inference, just without the immediate kill.
#[tokio::test]
async fn wont_extend_when_the_broker_has_stopped_keeping_the_ledger() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed_full(&[], Some((now() - 25 * HOUR).to_string()), false).await;
    turn().await;

    let world = world();
    assert!(
        world.calls("PUT", "tokens").is_empty(),
        "no slot should have its expiry moved while the ledger's upkeep is in doubt"
    );
}

/// The heartbeat is only consulted once the epoch has settled, and that order
/// matters for the first turns after rotation is switched on: Terraform
/// creates the epoch key, the broker's first cron is up to an hour away, and
/// reporting a broker that *stopped* when it simply hasn't started yet would
/// send an operator looking for a rollback that never happened.
#[tokio::test]
async fn reports_warming_rather_than_stopped_during_the_first_day() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    // An epoch minutes old, and no heartbeat yet — exactly the state between
    // the apply and the broker's next cron.
    seed_full(&[], Some((now() - 5 * 60).to_string()), false).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "the warm-up blocks the roll on its own"
    );
}

/// The cold start: a pair created with the smallest `lifetime` the module
/// accepts, on a deployment whose ledger is still warming up.
///
/// `runway` budgets the two flips between one preparation of a slot and the
/// next, but the first flip of a deployment's life waits out the warm-up as
/// well, and that wait is in no budget. At `every = 24h` the gap to the second
/// flip runs about an hour past the minimum lifetime — so the slot that is
/// prepared second expired before it was ever prepared, and an expired token
/// cannot be revived.
///
/// The turn cannot roll here, and must not: the ledger hasn't settled. What it
/// must do instead is keep the pair alive, because extending moves `expires_on`
/// and kills nothing.
#[tokio::test]
async fn extends_a_slot_running_out_while_the_ledger_is_still_warming() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        // Close enough to expiry to be inside the runway.
        world.expires_at(SLOT_B, now() + 2 * HOUR);
    }
    // An epoch minutes old: no roll is possible for another day.
    seed(&[], Some(now() - 5 * 60)).await;
    turn().await;

    let world = world();
    // Not `writes_to`: the extension is itself a `PUT` to the slot. What the
    // warm-up forbids is the *roll*, which is the value changing.
    assert_eq!(
        world.token(SLOT_B).value,
        "slot-b-value",
        "the warm-up must still forbid the roll"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "nothing should be published"
    );
    let expires = world.token(SLOT_B).expires_on.expect("an expiry");
    assert!(
        (expires - (now() + LIFETIME)).abs() < 5 * MINUTE,
        "the standby should have been extended about a lifetime out, not left at {expires}"
    );
}

/// The active slot is never written for upkeep, however close to expiry it is.
///
/// Its `modified_on` is the rotation's clock — `due_in` counts `every` from
/// it, and the barrier falls back to it for a secret whose store doesn't date
/// its writes. An upkeep write would reset both every turn, so the rotation
/// would never come due and the thing meant to stop a slot expiring would stop
/// the rotation instead.
///
/// It does not need the help. It was given a full `lifetime` at its own
/// preparation and stops being active within a `runway` of that, which
/// `lifetime` is required to exceed.
#[tokio::test]
async fn never_extends_the_active_slot_even_when_it_is_running_out() {
    start().await;
    let flipped_at = now() - 2 * HOUR;
    {
        let mut world = world();
        world.ready(flipped_at);
        world.expires_at(SLOT_A, now() + 2 * HOUR);
    }
    seed(&[], Some(now() - 5 * 60)).await;
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_A).is_empty(),
        "the active slot must not be written for upkeep: its timestamp is the rotation's clock"
    );
    assert_eq!(
        world.token(SLOT_A).modified_on,
        flipped_at,
        "the active slot's modified_on is when it was flipped to, and must stay that"
    );
}

/// And the same while the broker has stopped keeping the ledger, which is the
/// stall with no clock on it: nothing clears it until someone puts a recording
/// broker back. Letting the pair run down during it would turn a recoverable
/// misconfiguration into a pair that has to be rebuilt by hand.
#[tokio::test]
async fn extends_a_slot_running_out_while_the_broker_has_stopped_recording() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.expires_at(SLOT_B, now() + 2 * HOUR);
    }
    seed_full(&[], Some((now() - 25 * HOUR).to_string()), false).await;
    turn().await;

    let world = world();
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "a stopped ledger must still forbid the roll"
    );
    let expires = world.token(SLOT_B).expires_on.expect("an expiry");
    assert!(
        (expires - (now() + LIFETIME)).abs() < 5 * MINUTE,
        "slot B should have been extended rather than left to expire at {expires}"
    );
}

/// A slot with life to spare is left alone. The extension exists to stop an
/// expiry, not to rewrite both tokens on every turn — each one is a whole-object
/// write against the Cloudflare API.
#[tokio::test]
async fn doesnt_touch_slots_that_arent_running_out() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed(&[], Some(now() - 5 * 60)).await;
    turn().await;

    let world = world();
    assert!(
        world.calls("PUT", "tokens").is_empty(),
        "no slot should be written while both have plenty of life left"
    );
}

/// A recovery landing between the turn's two ledger reads.
///
/// `reach` reads the epoch and then the heartbeat, and the broker can write
/// both in between: `upkeep` finds a gap, moves the epoch to now, and writes a
/// fresh heartbeat. The turn would then hold the *old* settled epoch next to
/// the *new* heartbeat — a pair no broker was ever in, reading as "the records
/// are complete" at exactly the moment a gap has just been found. Rolling on
/// it kills credentials the broker that was running never recorded.
///
/// The heartbeat naming its own epoch is what makes the mismatch visible, and
/// taking the later of the two is what makes it resolve the safe way.
#[tokio::test]
async fn wont_roll_when_the_heartbeat_certifies_a_newer_epoch_than_the_key() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    // The epoch key still holds the long-settled value the turn would read
    // first; the heartbeat is the one a recovery just wrote.
    seed_certified(
        &[],
        Some((now() - 25 * HOUR).to_string()),
        true,
        Some(now().to_string()),
    )
    .await;
    turn().await;

    let world = world();
    assert_eq!(
        world.token(SLOT_B).value,
        "slot-b-value",
        "a heartbeat certifying a fresh epoch means the warm-up has restarted, whatever the \
         epoch key still says"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "nothing should be published"
    );
}

/// And the mismatch the other way round, which is the same read race with the
/// staleness on the other key: a heartbeat still naming the pre-recovery epoch
/// against an epoch key the recovery has already moved.
#[tokio::test]
async fn wont_roll_when_the_epoch_key_is_newer_than_the_heartbeat() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed_certified(
        &[],
        Some(now().to_string()),
        true,
        Some((now() - 25 * HOUR).to_string()),
    )
    .await;
    turn().await;

    let world = world();
    assert_eq!(
        world.token(SLOT_B).value,
        "slot-b-value",
        "the later epoch governs, so a stale heartbeat cannot vouch for records that restarted"
    );
}

/// The ordinary case the two above are departures from: both keys agree on a
/// long-settled epoch, so the turn rolls.
#[tokio::test]
async fn rolls_when_both_keys_agree_the_records_are_settled() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
    }
    seed_certified(
        &[],
        Some((now() - 25 * HOUR).to_string()),
        true,
        Some((now() - 25 * HOUR).to_string()),
    )
    .await;
    turn().await;

    let world = world();
    assert_ne!(
        world.token(SLOT_B).value,
        "slot-b-value",
        "a settled epoch both keys agree on should roll"
    );
}

/// `sides()` stops the turn when either slot is unusable, and the re-read
/// before the roll has to repeat that rule rather than be a way past it.
///
/// The active slot going disabled is the broker's own credential dying under
/// an operator's hand. Rotating around it — publishing the standby because the
/// two still grant the same things — would be the turn deciding to finish
/// something the operator is in the middle of.
#[tokio::test]
async fn stops_when_the_active_slot_is_disabled_after_the_turn_has_started() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.disables_the_active_slot_before_the_roll = true;
    }
    turn().await;

    let world = world();
    assert!(
        world.writes_to(SLOT_B).is_empty(),
        "the standby should not have been rolled: {:?}",
        world.writes_to(SLOT_B)
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "and the secret should not have been written"
    );
}

/// The write is a PATCH that restates the secret's scopes next to its value,
/// so the turn has to state the ones the secret has now rather than the ones
/// it had when the turn started. An operator narrowing them mid-turn and
/// having the rotation put the old ones back is an access restriction undone
/// by the very turn that read the new ones.
#[tokio::test]
async fn doesnt_widen_secret_scopes_the_operator_narrowed_mid_turn() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 2 * HOUR);
        world.narrows_the_secret_scopes_before_the_roll = Some(vec!["workers_builds".into()]);
    }
    turn().await;

    let world = world();
    let patch = world
        .calls("PATCH", "secrets")
        .into_iter()
        .next_back()
        .expect("the secret write");
    assert_eq!(
        patch.body["scopes"],
        serde_json::json!(["workers_builds"]),
        "the write should carry the scopes the secret has now: {}",
        patch.body
    );
    assert_eq!(
        world.secrets_scopes(),
        Some(vec!["workers_builds".to_string()]),
        "and must not have widened them back"
    );
}
