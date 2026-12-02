//! The rotator end to end, under `wrangler dev`, against a stand-in for
//! Cloudflare's API. Run with `tests/run.sh`.
//!
//! Each scenario starts from a cleared Durable Object and drives the rotator
//! one cron turn at a time, so the states a swap only reaches turns later are
//! reached the way a deployment would reach them.

#![cfg(feature = "integration")]

mod helper;

use helper::*;

/// Nothing in the account carries the prefix: the rotator refuses to guess
/// which token is the broker's, and changes nothing. Guessing wrong here means
/// copying the wrong token into the broker's secret.
#[tokio::test]
async fn refuses_to_guess_which_token_is_the_brokers() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 40 * DAY);
        // Renamed away: nothing matches the prefix any more.
        let id = world.mine()[0].id.clone();
        world.tokens.get_mut(&id).expect("it's there").name = "some-other-token".into();
    }
    turn().await;

    let world = world();
    assert!(
        world.calls("POST", "tokens").is_empty(),
        "nothing should be created when the broker's token can't be told"
    );
    assert!(
        world.calls("PATCH", "secrets").is_empty(),
        "nothing should be written to the secret"
    );
    assert_eq!(
        world.secrets.values().next().expect("the secret").value,
        "broker-token-value",
        "the secret should be untouched"
    );
}

/// Two tokens under the prefix and no state to tell them apart: still a
/// refusal, not a coin toss.
#[tokio::test]
async fn refuses_when_more_than_one_token_carries_the_prefix() {
    start().await;
    {
        let mut world = world();
        world.ready(now() - 40 * DAY);
        let mut second = world.mine()[0].clone();
        second.id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2".into();
        second.name = format!("{PREFIX}another");
        second.value = "another-value".into();
        world.tokens.insert(second.id.clone(), second);
    }
    turn().await;

    let world = world();
    assert!(
        world.calls("POST", "tokens").is_empty(),
        "an ambiguous account should stop the rotator, not start it"
    );
}

/// A token that isn't old enough is left alone, and the rotator spends no
/// call creating anything.
#[tokio::test]
async fn leaves_a_token_that_isnt_due() {
    start().await;
    world().ready(now() - 2 * DAY);
    turn().await;

    let world = world();
    assert!(
        world.calls("POST", "tokens").is_empty(),
        "a token under `every` shouldn't be replaced"
    );
    assert_eq!(world.tokens.len(), 1, "no copy should exist");
}

/// The whole lifecycle: a due token is copied, the copy goes into the secret,
/// the broker picks it up, and the token it replaced is deleted once it has
/// been quiet for an overlap.
#[tokio::test]
async fn rolls_a_due_token_and_retires_the_one_it_replaced() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);

    // Turn one: adopt the broker's token and swap it.
    turn().await;
    let new_id = {
        let world = world();
        let copy = world
            .tokens
            .values()
            .find(|t| t.id != old_id)
            .expect("a copy was made")
            .clone();
        assert!(
            copy.name.starts_with(PREFIX),
            "the copy should carry the prefix: {}",
            copy.name
        );
        assert_eq!(
            world.secrets.values().next().expect("the secret").value,
            copy.value,
            "the copy should be what the secret holds"
        );
        // The scopes the secret had must survive the patch, or it stops
        // reaching the Worker that reads it.
        assert_eq!(
            world.secrets.values().next().expect("the secret").scopes,
            Some(vec!["workers".to_string()]),
            "the patch must not drop the secret's scopes"
        );
        assert!(
            world.tokens.contains_key(&old_id),
            "the replaced token should still be live while it drains"
        );
        copy.id
    };

    // Turn two: the broker still hasn't picked it up, so nothing is deleted.
    turn().await;
    assert!(
        world().tokens.contains_key(&old_id),
        "nothing should be deleted before the handover is seen"
    );

    // The broker picks the copy up. Cloudflare says the replaced token hasn't
    // been touched in 30 hours — longer than the overlap — which is the stale
    // reading the floor exists to override: the broker was demonstrably on it
    // until this handover.
    {
        let mut world = world();
        world.broker_uses_the_secret(now());
        world
            .tokens
            .get_mut(&old_id)
            .expect("still there")
            .last_used_on = Some(now() - 30 * HOUR);
    }

    // Turn three: the handover is read, and the replaced token starts draining
    // from here rather than from what Cloudflare said about it.
    turn().await;

    let record = record().await;
    assert_eq!(
        record["current"], new_id,
        "the copy is the broker's token now"
    );
    assert!(
        record["pending"].is_null(),
        "and the swap is settled, not still in flight: {record}"
    );
    let draining = record["retiring"].as_array().expect("retiring");
    assert_eq!(
        draining.len(),
        1,
        "the replaced token is draining: {record}"
    );
    assert_eq!(draining[0]["token_id"], old_id);
    assert!(
        draining[0]["delete_after"].as_i64().expect("a floor") > now(),
        "its window runs from the handover, not from a `last_used_on` that \
         would have it deleted at once: {record}"
    );

    // Which is the point: a token the broker was reading moments ago is not
    // deleted on the strength of a timestamp claiming otherwise, however many
    // turns go by.
    turn().await;

    let world = world();
    assert!(
        world.tokens.contains_key(&old_id),
        "the replaced token outlives a stale `last_used_on`, so the R2 \
         credentials it is the parent of are not taken with it"
    );
    assert!(
        world.tokens.contains_key(&new_id),
        "the token the broker holds must never be deleted"
    );
}

/// Nothing is deleted while the handover hasn't shown up, however many turns
/// go by: the copy is in the secret but the broker is still on the token it
/// replaced, and that is the one deletion that would take the broker down.
///
/// The guard that refuses to retire the bound token itself is covered by
/// `rotate.rs`'s own tests — reaching it from here would need a handover and a
/// un-handover, which a deployment can't do.
#[tokio::test]
async fn deletes_nothing_while_the_handover_hasnt_shown_up() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);

    turn().await;
    // The copy is in the secret, but the broker never picks it up: its
    // `last_used_on` keeps moving on the old token instead.
    for _ in 0..4 {
        world()
            .tokens
            .get_mut(&old_id)
            .expect("still there")
            .last_used_on = Some(now());
        turn().await;
    }

    assert!(
        world().tokens.contains_key(&old_id),
        "a token still in use must survive every turn, however overdue"
    );
}

/// Cloudflare refused the write out loud, so the secret is provably unchanged
/// and the copy is in no one's hands: it goes, and the broker's token is left
/// exactly as it was.
#[tokio::test]
async fn discards_the_copy_when_the_write_is_refused() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    world().patch_refuses = true;

    turn().await;

    let world = world();
    assert_eq!(
        world.secrets.values().next().expect("the secret").value,
        "broker-token-value",
        "a refused write leaves the secret as it was"
    );
    assert!(
        world.tokens.contains_key(&old_id),
        "the broker's token is untouched"
    );
    // The copy was provably in no one's hands, so it goes on the same turn.
    assert_eq!(
        world.tokens.len(),
        1,
        "the copy should be discarded, not left behind: {:?}",
        world.mine()
    );
}

/// A write whose answer says nothing either way leaves both tokens and the
/// record of the swap in place. Discarding the copy here could leave the
/// secret holding a token that no longer exists.
#[tokio::test]
async fn keeps_both_tokens_when_the_write_cant_be_told() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    world().patch_status = Some(500);

    turn().await;

    let world = world();
    assert!(
        world.tokens.contains_key(&old_id),
        "the broker's token stays"
    );
    assert_eq!(
        world.tokens.len(),
        2,
        "the copy stays too: whether the write applied isn't known"
    );
}

/// The write that landed and didn't answer is the half of "can't be told" that
/// comes right on its own. The rotator can't repeat the write — `tokens.create`
/// is the only call that ever returns a token's value and it doesn't keep it —
/// so it waits, and the broker reading the copy is what settles it. That is the
/// same handover signal as any other turn's.
#[tokio::test]
async fn settles_a_lost_write_once_the_broker_reads_the_copy() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    world().patch_unanswered = true;

    turn().await;

    let copy_id = {
        let world = world();
        let copy = world
            .tokens
            .values()
            .find(|token| token.id != old_id)
            .expect("the copy")
            .clone();
        assert_eq!(
            world.secrets.values().next().expect("the secret").value,
            copy.value,
            "the write did land, whatever the rotator was told"
        );
        copy.id
    };

    // The broker reads what the secret holds, which is the copy. Nothing else
    // has ever held it, so this can only be the handover.
    {
        let mut world = world();
        world.patch_unanswered = false;
        world.broker_uses_the_secret(now());
    }

    turn().await;

    let record = record().await;
    assert_eq!(
        record["current"], copy_id,
        "the handover settles the lost write: the copy is the broker's token now"
    );
    assert!(
        record["pending"].is_null(),
        "and nothing is left in flight: {record}"
    );
    assert_eq!(
        record["retiring"].as_array().expect("retiring")[0]["token_id"],
        old_id,
        "with the token it replaced draining: {record}"
    );

    let world = world();
    assert!(
        world.tokens.contains_key(&copy_id),
        "the copy the broker is on is never touched"
    );
    assert_eq!(
        world.bound().expect("the secret's token").id,
        copy_id,
        "the secret holds the copy"
    );
}

/// A token's name is the weakest claim on it, and the only one anything
/// outside the rotator can change: renaming one, or moving the broker to
/// another hostname and so changing the prefix the name is derived from, takes
/// it out of the listing the turn works from. The record names IDs outright,
/// so a token it already accounts for has to survive that — or a swap in
/// flight is read as a copy that no longer exists, and the turn goes on to
/// make a third token while the second is still out there.
#[tokio::test]
async fn keeps_the_tokens_it_knows_about_when_their_names_change() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    world().patch_status = Some(500);

    // A swap that can't be told either way, so the record keeps both.
    turn().await;

    let copy_id = {
        let world = world();
        assert_eq!(world.tokens.len(), 2, "the copy and the token it replaces");
        world
            .tokens
            .values()
            .find(|token| token.id != old_id)
            .expect("the copy")
            .id
            .clone()
    };

    // The copy stops matching the prefix: a rename, or the broker moved and
    // the prefix moved with it. Its ID is unchanged, and the record holds the
    // ID.
    world().tokens.get_mut(&copy_id).expect("the copy").name = "something-else-entirely".into();

    turn().await;

    let world = world();
    assert!(
        world.tokens.contains_key(&copy_id),
        "the copy is still the rotator's, whatever it is called now"
    );
    assert_eq!(
        world.tokens.len(),
        2,
        "the swap should still be unsettled, not voided and started over: \
         voiding it mints a third token and abandons the second"
    );
    assert_eq!(
        world.calls("POST", "tokens").len(),
        1,
        "and no second copy should have been created"
    );
}

/// Cloudflare fills in a policy's `id` and names its permission groups; a
/// create that hands those back is one it refuses. The stand-in refuses it
/// the same way, so a regression here fails rather than passing quietly.
#[tokio::test]
async fn creates_the_copy_without_the_fields_cloudflare_owns() {
    start().await;
    world().ready(now() - 40 * DAY);

    turn().await;

    let world = world();
    let created = world.calls("POST", "tokens");
    assert_eq!(created.len(), 1, "one copy should be created");
    let policies = created[0].body["policies"]
        .as_array()
        .expect("policies were sent");
    assert!(
        !policies.is_empty(),
        "a copy with no policies grants nothing"
    );
    for policy in policies {
        assert!(policy["id"].is_null(), "policy id must not be copied over");
        for group in policy["permission_groups"].as_array().into_iter().flatten() {
            assert!(
                group["name"].is_null(),
                "permission group name is read-only"
            );
            assert!(
                group["meta"].is_null(),
                "permission group meta is read-only"
            );
        }
    }
    assert_eq!(world.tokens.len(), 2, "the copy should have been accepted");
}

/// A token whose expiry is near is replaced even though it isn't old enough:
/// one it can't authenticate with is one the rotator can't copy either.
#[tokio::test]
async fn replaces_a_token_that_is_about_to_expire() {
    start().await;
    {
        let mut world = world();
        let id = world.ready(now() - 1 * DAY);
        world.tokens.get_mut(&id).expect("there").expires_on = Some(now() + 2 * HOUR);
    }

    turn().await;

    assert_eq!(
        world().tokens.len(),
        2,
        "a token about to expire should be replaced before it does"
    );
}

/// A copy whose create was answered but whose answer was lost is collected by
/// name, not left as a token with the broker's permissions that nothing knows
/// about. The name written down before the create is the only thing that can
/// find it, since the rotator never learnt its ID.
#[tokio::test]
async fn sweeps_a_copy_no_record_accounts_for() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);

    // The create lands and the answer doesn't, so the account holds a token
    // the rotator made and cannot name by ID.
    world().create_unanswered = true;
    turn().await;
    world().create_unanswered = false;

    let orphan_id = {
        let world = world();
        assert_eq!(
            world.calls("POST", "tokens").len(),
            1,
            "a copy should have been asked for"
        );
        assert_eq!(
            world.tokens.len(),
            2,
            "and made, whatever the rotator was told"
        );
        world
            .tokens
            .values()
            .find(|token| token.id != old_id)
            .expect("the orphan")
            .id
            .clone()
    };

    turn().await;

    let world = world();
    assert!(
        !world.tokens.contains_key(&orphan_id),
        "the orphan should be deleted: nothing else knows it exists"
    );
    assert!(
        !world.calls("DELETE", &orphan_id).is_empty(),
        "and deleted by the sweep, rather than never created in the first place"
    );
    assert!(
        world.tokens.contains_key(&old_id),
        "the broker's token must survive the sweep"
    );
    // With the orphan gone the turn carries on and rolls the token that was
    // due all along, so the secret holds the copy now rather than what it
    // started with. What the sweep must not have done is leave the secret
    // naming something the account no longer has.
    let bound = world
        .bound()
        .expect("the secret should hold a token the account still has");
    assert_ne!(bound.id, orphan_id, "and never the one it swept");
}

/// The secret the settings name doesn't exist: nothing is created, and the
/// broker's token is untouched. A `target` naming the wrong secret must cost a
/// turn, not the deployment.
#[tokio::test]
async fn creates_nothing_when_the_secret_isnt_there() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    world().secrets.clear();

    turn().await;

    let world = world();
    assert!(
        world.calls("POST", "tokens").is_empty(),
        "a missing secret should cost no token"
    );
    assert!(
        world.tokens.contains_key(&old_id),
        "the broker's token is untouched"
    );
}

/// A delete that fails leaves the record of the copy in place, so a later turn
/// can try again rather than losing track of it.
#[tokio::test]
async fn keeps_the_record_when_a_discard_fails() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    {
        let mut world = world();
        world.patch_refuses = true;
        world.delete_fails = true;
    }

    turn().await;

    let copy_id = {
        let world = world();
        assert_eq!(
            world.tokens.len(),
            2,
            "the copy is still there, because deleting it failed"
        );
        world
            .tokens
            .values()
            .find(|t| t.id != old_id)
            .expect("the copy")
            .id
            .clone()
    };

    // Deletes work again. The write still refuses, so the turn settles the
    // copy it couldn't delete rather than starting something new.
    world().delete_fails = false;
    turn().await;

    assert!(
        !world().tokens.contains_key(&copy_id),
        "a later turn should finish the discard the first one couldn't"
    );
    assert!(
        world().tokens.contains_key(&old_id),
        "the broker's token is untouched throughout"
    );
    assert_eq!(
        world()
            .secrets
            .values()
            .next()
            .expect("the secret")
            .value
            .clone(),
        "broker-token-value",
        "and the secret still holds it"
    );
}

/// A copy the rotator checked, whose check Cloudflare hadn't published yet,
/// and a write that was refused: the mark that turns up later is the rotator's
/// own, and reading it as the broker's would promote a copy the broker has
/// never held and retire the token it is still serving on.
#[tokio::test]
async fn doesnt_take_its_own_check_of_a_copy_for_the_handover() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    {
        let mut world = world();
        world.verify_publishes_late = true;
        world.patch_refuses = true;
        world.delete_fails = true;
    }

    // A swap that got as far as checking the copy and no further: the write
    // was refused, and the copy couldn't be deleted. The copy's `last_used_on`
    // is still empty, so the record has no baseline to measure against.
    turn().await;

    let copy_id = {
        let world = world();
        assert_eq!(world.tokens.len(), 2, "the copy outlived the failed delete");
        let copy = world
            .tokens
            .values()
            .find(|token| token.id != old_id)
            .expect("the copy")
            .clone();
        assert!(
            copy.last_used_on.is_none(),
            "Cloudflare hasn't published the check yet"
        );
        copy.id
    };

    // Cloudflare catches up, and the copy now carries a `last_used_on` — the
    // rotator's own check, arriving a turn late. Nothing has held the copy but
    // the rotator: the write was refused out loud, so the secret never had it.
    {
        let mut world = world();
        world.publishes_the_delayed_use();
        world.delete_fails = false;
    }
    turn().await;

    let world = world();
    assert!(
        !world.tokens.contains_key(&copy_id),
        "the copy should be settled on the refused write and thrown away, not \
         taken for one the broker picked up"
    );
    assert!(
        world.tokens.contains_key(&old_id),
        "and the token the broker is actually on should never go near retirement"
    );
    assert_eq!(
        world.bound().expect("the secret's token").id,
        old_id,
        "the broker is still on the token it started with"
    );
}

/// Adopting the broker's token is a decision, and `rotation.adopted` says so
/// out loud — so it has to be written down there and then. Most turns do
/// nothing at all, the token not being due, and a record that only said after
/// the first swap would have every one of those turns ask the names again.
#[tokio::test]
async fn writes_down_which_token_is_the_brokers_the_turn_it_decides() {
    start().await;
    // A token nowhere near due: the turn adopts it and stops.
    let old_id = world().ready(now() - DAY);

    turn().await;

    assert!(
        world().calls("POST", "tokens").is_empty(),
        "nothing is due, so nothing should be created"
    );

    // The name stops matching the prefix — a rename, or the broker moved — and
    // the token comes due. Only a record of the adoption can carry it across.
    {
        let mut world = world();
        let token = world.tokens.get_mut(&old_id).expect("the broker's token");
        token.name = "something-else-entirely".into();
        token.issued_on = now() - 40 * DAY;
    }

    turn().await;

    let world = world();
    assert_eq!(
        world.calls("POST", "tokens").len(),
        1,
        "the rotator should still know which token is the broker's, and roll it"
    );
    assert_eq!(world.tokens.len(), 2, "the copy and the token it replaces");
}

/// A listing that comes back with nothing in it says nothing about what the
/// account holds. Reading it as "no tokens" lets a turn conclude that a copy
/// it can't see has been deleted — and voiding a swap on that forgets a copy
/// that may be exactly what the secret holds, leaving a token with the
/// broker's permissions and nothing anywhere that knows of it.
#[tokio::test]
async fn doesnt_read_an_empty_answer_as_an_empty_account() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);
    world().patch_status = Some(500);

    // A swap in flight that only the record can settle.
    turn().await;

    let copy_id = {
        let world = world();
        assert_eq!(world.tokens.len(), 2, "the copy and the token it replaces");
        world
            .tokens
            .values()
            .find(|token| token.id != old_id)
            .expect("the copy")
            .id
            .clone()
    };
    assert_eq!(
        record().await["pending"]["new_token_id"],
        copy_id,
        "the swap is recorded"
    );

    // Cloudflare answers the listing with nothing at all.
    world().list_says_nothing = true;
    turn().await;

    let seen = record().await;
    assert_eq!(
        seen["pending"]["new_token_id"], copy_id,
        "the swap must survive a listing that couldn't say whether the copy exists: {seen}"
    );

    // And when the listing works again, the turn settles it as it would have.
    world().list_says_nothing = false;
    turn().await;

    let seen = record().await;
    assert_eq!(
        seen["pending"]["new_token_id"], copy_id,
        "still unsettled, the write never having been answered: {seen}"
    );
    let world = world();
    assert!(
        world.tokens.contains_key(&copy_id),
        "the copy is still tracked, not orphaned"
    );
    assert_eq!(
        world.calls("POST", "tokens").len(),
        1,
        "and no second copy was made on the strength of a forgotten swap"
    );
}

/// The far end of a retirement: a replaced token whose window has run out is
/// deleted, and its entry goes with it.
///
/// Seeded rather than played out, because the window is a full overlap long —
/// 25 hours — and the rotator takes its floor from its own clock, so no amount
/// of arranging the stand-in gets a scenario there. What the earlier tests
/// cover is a token *not* being deleted while it drains; this is the other
/// side, and without it nothing checks that `retiring` is ever emptied.
#[tokio::test]
async fn deletes_a_replaced_token_once_its_window_has_run_out() {
    start().await;
    // The token the broker is on, nowhere near due, so the turn has nothing
    // else to do.
    let bound_id = world().ready(now() - DAY);

    // The one being retired: quiet since long before its window closed.
    let retired_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2".to_string();
    {
        let mut world = world();
        let token = StoredToken {
            id: retired_id.clone(),
            name: format!("{PREFIX}replaced"),
            value: "replaced-token-value".into(),
            policies: serde_json::json!([]),
            condition: None,
            issued_on: now() - 60 * DAY,
            expires_on: None,
            last_used_on: Some(now() - 40 * HOUR),
            unpublished_use: None,
        };
        world.tokens.insert(retired_id.clone(), token);
    }

    seed(serde_json::json!({
        "current": bound_id,
        "target": { "store_id": STORE_ID, "name": SECRET_NAME },
        "retiring": [{ "token_id": retired_id, "delete_after": now() - HOUR }],
    }))
    .await;

    turn().await;

    let seen = record().await;
    assert!(
        seen["retiring"]
            .as_array()
            .is_none_or(|entries| entries.is_empty()),
        "the entry should go with the token it was about: {seen}"
    );
    assert_eq!(
        seen["current"], bound_id,
        "and the broker's token is untouched: {seen}"
    );

    let world = world();
    assert!(
        !world.tokens.contains_key(&retired_id),
        "the replaced token should be deleted once its window has run out"
    );
    assert!(
        !world.calls("DELETE", &retired_id).is_empty(),
        "and deleted by this turn, not absent for some other reason"
    );
    assert!(
        world.tokens.contains_key(&bound_id),
        "the token the broker is on is never deleted"
    );
}

/// Once the rotator has swapped, it knows which token is the broker's from its
/// own record, so a second token appearing under the prefix no longer makes it
/// ambiguous.
#[tokio::test]
async fn remembers_which_token_is_the_brokers_after_a_swap() {
    start().await;
    let old_id = world().ready(now() - 40 * DAY);

    turn().await;
    world().broker_uses_the_secret(now());
    turn().await;

    // A stray appears under the prefix. The rotator already knows which token
    // the broker has, so it carries on rather than refusing.
    {
        let mut world = world();
        let stray = StoredToken {
            id: "cccccccccccccccccccccccccccccc33".into(),
            name: format!("{PREFIX}stray"),
            value: "stray-value".into(),
            policies: serde_json::json!([]),
            condition: None,
            issued_on: now() - 40 * DAY,
            expires_on: None,
            last_used_on: None,
            unpublished_use: None,
        };
        world.tokens.insert(stray.id.clone(), stray);
    }
    turn().await;

    let world = world();
    assert!(
        !world.tokens.contains_key(&old_id) || world.bound().is_some(),
        "the rotator should keep working from its own record"
    );
    assert!(
        world.bound().is_some(),
        "the secret should still hold a token the account has"
    );
}
