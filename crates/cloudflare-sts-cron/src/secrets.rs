//! Cloudflare Secrets Store: the two calls the rotator makes to write the
//! broker's Cloudflare token back.
//!
//! By hand, over `fetch`, because the generated client's Secrets Store product
//! is twelve operations for the two used here. A Secrets Store binding can
//! only be read, so a new value goes in over the API, which needs the secret's
//! ID, and the settings only name its store and its name.
//!
//! # The comment is the record
//!
//! The rotator writes the active slot's ID into the secret's comment, in the
//! same `PATCH` as the value. That one field is what replaces a Durable
//! Object full of state.
//!
//! The question a turn has to answer before it touches anything is which
//! slot's value the secret currently holds, and it can't read the value to
//! find out — Secrets Store doesn't hand values back, which is the point of
//! it. Everything else that could stand in is ambiguous in exactly the window
//! that matters. The ledger only moves when the broker mints, so after a flip
//! with no mint since it still names the old slot. `modified_on` on the tokens
//! says which slot was prepared last, which is the *new* slot from the moment
//! it is rolled — before the secret has been written. Either one, trusted
//! alone, rolls the live credential.
//!
//! A comment written in the same call as the value is not ambiguous. Secrets
//! Store applies the two together or neither: a `PATCH` it refuses moves
//! nothing, comment included. So a turn that dies anywhere leaves a secret
//! whose comment names whichever value is actually in it, and the next turn
//! reads it and carries on with no memory of its own.
//!
//! What this does not survive is someone writing the secret by hand. A
//! `PATCH` carrying only a value keeps the comment it finds, so a value put
//! there by an operator leaves the marker pointing at the wrong slot. The
//! ledger is the cross-check for that — see [`rotate`](crate::rotate) — and
//! the marker text says it shouldn't be edited.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use worker::Method;

use crate::{
    cloudflare::{Api, Failure, failure},
    config::is_id,
};

/// Secrets listed per page while the rotator looks for the broker's by name.
const PAGE_SIZE: usize = 50;

/// How many pages it looks through before giving up. `search` narrows the list
/// to the name, so the secret is on the first page of any sane store.
const MAX_PAGES: usize = 10;

/// What the marker starts with, before the slot's token ID.
const MARKER: &str = "active slot ";

/// The comment the rotator writes beside a value, recording the slot that
/// value came from.
pub fn marker(slot: &str) -> String {
    format!("{MARKER}{slot} — written with the value by cloudflare-sts-cron, do not edit")
}

/// The slot ID a comment records, or `None` if it doesn't record one.
///
/// Anything that isn't a marker reads as `None` rather than as an error: a
/// comment an operator wrote by hand is a secret this rotator has never
/// written, which is a thing a turn has to recognise and refuse, not a
/// malformed answer.
pub fn active_slot(comment: Option<&str>) -> Option<&str> {
    let rest = comment?.strip_prefix(MARKER)?;
    let id = rest.get(..32)?;
    is_id(id).then_some(id)
}

/// A secret as it's listed. Never its value: Secrets Store doesn't hand that
/// back, which is the point of it — and the reason the rotator can't read the
/// broker's token to see which slot it is.
#[derive(Debug, Deserialize)]
pub struct Stored {
    pub id: String,
    pub name: String,
    /// The services allowed to use it, `workers` among them for a secret bound
    /// to a Worker.
    ///
    /// `None` for a secret that doesn't say, which the schema allows: the
    /// field isn't required. It is never turned into an empty list, because
    /// writing that back would be writing "no service may use this" over the
    /// secret the broker reads.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Which slot's value this holds, as the last write recorded it.
    #[serde(default)]
    pub comment: Option<String>,
    /// When the secret was last written.
    ///
    /// This is the handover itself — the moment the broker's credential
    /// changed — which is what the rotator measures its visibility barrier
    /// from. The token's own `modified_on` is set by the update that precedes
    /// this write, so it runs early by however long the rest of the flip took.
    ///
    /// Not trusted to the millisecond, and it doesn't have to be: the read
    /// path lags the write by a couple of hundred milliseconds in either
    /// direction, against a barrier measured in minutes. A different design
    /// that compared two readings of this for equality was abandoned for
    /// exactly that lag; measuring elapsed time against it is fine.
    #[serde(default)]
    pub modified: Option<DateTime<Utc>>,
}

impl Stored {
    /// The slot this secret's value came from, if the rotator wrote it.
    pub fn active_slot(&self) -> Option<&str> {
        active_slot(self.comment.as_deref())
    }
}

/// Why a write didn't go through, and whether Cloudflare said so for certain.
///
/// The difference decides what the caller may undo. A refusal is proof the
/// secret still holds what it held. Anything else — a request that never
/// arrived, an answer that never came back, a `500` — cannot tell a refusal
/// from a write that took and whose answer was lost, and a caller that treats
/// the two alike will eventually delete the token the secret now holds.
#[derive(Debug)]
pub enum NotWritten {
    /// Cloudflare refused it: the secret is as it was.
    Rejected(Failure),
    /// Whether it applied isn't known.
    Uncertain(Failure),
}

impl std::fmt::Display for NotWritten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(why) => write!(f, "{why}"),
            Self::Uncertain(why) => write!(f, "{why} (whether it applied isn't known)"),
        }
    }
}

impl Api {
    fn secrets_path(&self, store_id: &str) -> String {
        format!(
            "/accounts/{}/secrets_store/stores/{store_id}/secrets",
            self.account_id()
        )
    }

    /// The secret called `name` in `store_id`, or `None` if the store has no
    /// such secret. Matched exactly: `search` only narrows the pages.
    ///
    /// The settings hold `name` to a character set that goes in a query string
    /// as it is, so it isn't escaped here.
    ///
    /// # Errors
    ///
    /// What Cloudflare answered, that it didn't, or that the store has more
    /// pages of matches than this will look through.
    pub async fn find_secret(&self, store_id: &str, name: &str) -> Result<Option<Stored>, Failure> {
        for page in 1..=MAX_PAGES {
            let path = format!(
                "{}?page={page}&per_page={PAGE_SIZE}&search={name}",
                self.secrets_path(store_id)
            );
            let (status, body) = self
                .call(Method::Get, &path, None)
                .await
                .map_err(|err| err.to_string())?;
            if !(200..300).contains(&status) || body["success"] != true {
                return Err(failure(status, &body));
            }
            // Not `unwrap_or_default`: a page that can't be read is not a page
            // with nothing on it, and reporting the secret missing would send
            // the caller down the "there's no such secret" path over what is
            // really a shape the rotator didn't expect.
            let secrets: Vec<Stored> = serde_json::from_value(body["result"].clone())
                .map_err(|why| format!("secrets.list returned a page it couldn't read: {why}"))?;
            let count = secrets.len();
            if let Some(found) = secrets.into_iter().find(|secret| secret.name == name) {
                return Ok(Some(found));
            }
            if count < PAGE_SIZE {
                return Ok(None);
            }
        }
        // Every page was full and none of them held it. That is a store this
        // won't page through, not a store without the secret: saying "no such
        // secret" here would have the caller report a missing secret to an
        // operator who can see it in the dashboard.
        Err(format!(
            "secrets.list: more than {} secrets match {name}; the one to write to can't be \
             told apart",
            MAX_PAGES * PAGE_SIZE
        ))
    }

    /// Writes `value` to `secret` and records `slot` as where it came from,
    /// in one call.
    ///
    /// One call is the whole point. Secrets Store applies a `PATCH` or
    /// refuses it whole — a rejected one was measured to move neither the
    /// comment nor `modified` — so the value and the record of which slot it
    /// is can't come apart. Two calls could, and the window between them is
    /// exactly where a turn that died would leave the next one unable to tell
    /// a flip that landed from one that didn't.
    ///
    /// The comment is overwritten rather than carried over. It belongs to the
    /// rotator; anything else found there was not written by a turn.
    ///
    /// The scopes it already has are named back, so a patch that replaces
    /// what it names can't drop them. A secret that lost `workers` would stop
    /// reaching the broker that reads it; one whose scopes this didn't come
    /// back with is left unnamed, which is the only thing that can't make
    /// them worse.
    ///
    /// # `secret` must be a reading taken moments ago
    ///
    /// Not the one from the top of the turn. Because the scopes are named
    /// back, this call states them — so it writes whatever it was handed,
    /// including scopes an operator narrowed while the turn was running. The
    /// same contract [`Api::extend`](crate::cloudflare::Api) has, for the same
    /// reason, and the two are the only whole-object writes in the rotator: a
    /// caller passing an older snapshot to either is silently undoing whatever
    /// changed in between.
    ///
    /// # Errors
    ///
    /// [`NotWritten`], which says whether Cloudflare refused the write or
    /// whether that can't be told. Only a refusal means the secret is
    /// unchanged — and under this design neither needs undoing, because the
    /// next turn reads the comment and re-derives everything.
    pub async fn put_secret_value(
        &self,
        store_id: &str,
        secret: &Stored,
        value: &str,
        slot: &str,
    ) -> Result<(), NotWritten> {
        let mut body = json!({ "value": value, "comment": marker(slot) });
        if let Some(scopes) = &secret.scopes {
            body["scopes"] = scopes.as_slice().into();
        }
        let path = format!("{}/{}", self.secrets_path(store_id), secret.id);
        // A request that didn't come back says nothing about whether it
        // arrived.
        let (status, body) = self
            .call(Method::Patch, &path, Some(&body))
            .await
            .map_err(|err| NotWritten::Uncertain(err.to_string()))?;
        match status {
            200..=299 if body["success"] == true => Ok(()),
            // Refused, and said so in as many words: Cloudflare doesn't
            // half-apply a patch it answers for.
            200..=299 if body["success"] == false => {
                Err(NotWritten::Rejected(failure(status, &body)))
            }
            // A timeout is not a refusal. `408` and Cloudflare's own `499` say
            // the request stopped, not that it was turned down, so they can't
            // be read as proof the secret is unchanged.
            408 | 499 => Err(NotWritten::Uncertain(failure(status, &body))),
            400..=499 => Err(NotWritten::Rejected(failure(status, &body))),
            // Everything else says nothing either way. A `2xx` whose body
            // couldn't be read is most likely a write that took — `call`
            // hands back a null body for one it couldn't parse — and a `5xx`
            // may be the store's answer to a write it took as well.
            _ => Err(NotWritten::Uncertain(failure(status, &body))),
        }
    }
}
