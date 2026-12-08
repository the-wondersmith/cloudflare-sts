//! The two slot tokens: reading them, rolling them, and giving the one being
//! prepared a new expiry.
//!
//! All three calls go through the generated client. None of them creates or
//! deletes a token, and that is not an omission: a token may not grant
//! "Account API Tokens Write" to a token it creates, so a rotator that made
//! its own successors could never give them the permission to go on rotating.
//! Rolling in place never grants anything — the policies come along
//! untouched — which is what makes a rotator with only two permissions
//! possible at all.

use chrono::{DateTime, SubsecRound, Utc};
use cloudflare::v4::{IamCondition, IamTokenBase, IamTokenBody, IamTokenPolicies, IamTokenStatus};

use crate::cloudflare::{Api, upstream};

/// A slot token, as a turn needs to see it.
#[derive(Debug)]
pub struct Slot {
    pub id: String,
    pub name: String,
    pub status: Option<IamTokenStatus>,
    pub expires_on: Option<DateTime<Utc>>,
    /// When the token was last changed.
    ///
    /// Only the slot being prepared is ever written, so this is the time of
    /// that slot's last preparation and nothing else. It is not what decides
    /// which slot is active — the secret's own comment says that — but it is
    /// what a log needs to explain why a turn did or didn't act.
    pub modified_on: Option<DateTime<Utc>>,
    policies: IamTokenPolicies,
    /// The token's IP restrictions, exactly as Cloudflare returned them.
    ///
    /// Kept for two reasons, and neither is cosmetic. It goes into
    /// [`Grants`], so tightening one slot's allow-list freezes the rotation
    /// instead of being published around; and it goes back out in
    /// [`expiry_body`], so an extension restates it rather than betting on
    /// what `PUT` does with a field it wasn't given.
    condition: Option<IamCondition>,
    /// The token's "not valid before", same deal as `condition`.
    not_before: Option<DateTime<Utc>>,
}

/// The grants a slot holds, in a form two slots can be compared by.
///
/// Deliberately not the policies as they came back. Every token's policies
/// carry their own `id`, and two tokens holding identical grants have
/// different ones, so comparing the raw shapes would call every pair
/// divergent and freeze the rotation forever. A permission group's `id` is
/// the account-wide one — the same string on both tokens for the same
/// grant — so that is what survives into here.
///
/// Order is thrown away too, at both levels. Nothing about a policy list
/// means anything by its order, and two slots set up by hand have no reason
/// to agree on it.
///
/// The IP restriction is part of this, because it is part of what a slot
/// grants. A pair where only the active slot is confined to an office range
/// is a pair where flipping would hand the broker a credential usable from
/// anywhere — a widening the operator never asked for, and exactly the kind
/// of half-finished edit the freeze exists to wait out.
#[derive(Debug, Eq, PartialEq)]
pub struct Grants {
    policies: Vec<String>,
    /// The canonical form of `condition`, from [`Slot::restriction`].
    restriction: String,
}

impl Slot {
    fn new(id: &str, base: IamTokenBase) -> Result<Self, String> {
        Ok(Self {
            id: id.to_string(),
            name: base
                .name
                .ok_or_else(|| format!("tokens.get {id} returned a token with no name"))?,
            status: base.status,
            expires_on: base.expires_on,
            modified_on: base.modified_on,
            policies: base
                .policies
                .ok_or_else(|| format!("tokens.get {id} returned a token with no policies"))?,
            condition: base.condition,
            not_before: base.not_before,
        })
    }

    /// Whether the token is one the broker could authenticate with right now.
    ///
    /// A status the API didn't send counts as not usable. This is the check
    /// that stands between the rotator and rolling a token the broker can't
    /// use, and "the field was missing" is not evidence that it is fine.
    pub fn is_usable(&self) -> bool {
        matches!(self.status, Some(IamTokenStatus::Active))
    }

    /// The slot's IP restriction, in the one form two slots can be compared
    /// by.
    ///
    /// Every way of saying "unrestricted" collapses to the same string: no
    /// `condition` at all, a `condition` with no `request_ip`, a `request_ip`
    /// with neither list, and empty lists all mean a token nothing confines,
    /// and a comparison that told them apart would freeze a rotation over a
    /// difference that isn't one.
    ///
    /// The CIDR lists are sorted for the same reason the permission groups
    /// are: two operators typing the same ranges in a different order have
    /// written the same restriction.
    fn restriction(&self) -> String {
        let ip = self
            .condition
            .as_ref()
            .and_then(|condition| condition.request_ip.as_ref());
        let mut allowed: Vec<&str> = ip
            .and_then(|ip| ip.r#in.as_deref())
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .collect();
        let mut denied: Vec<&str> = ip
            .and_then(|ip| ip.not_in.as_deref())
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .collect();
        allowed.sort_unstable();
        denied.sort_unstable();
        serde_json::json!({ "in": allowed, "not_in": denied }).to_string()
    }

    /// What the slot grants, for comparing against the other slot.
    ///
    /// # Errors
    ///
    /// That a policy held something that couldn't be read back as JSON, which
    /// means the comparison can't be made rather than that it failed.
    pub fn grants(&self) -> Result<Grants, String> {
        let mut out = Vec::with_capacity(self.policies.len());
        for policy in &self.policies {
            let mut groups: Vec<&str> = policy
                .permission_groups
                .iter()
                .map(|group| group.id.as_str())
                .collect();
            groups.sort_unstable();
            let effect = serde_json::to_value(&policy.effect)
                .map_err(|why| format!("a policy's effect can't be read: {why}"))?;
            let resources = serde_json::to_value(&policy.resources)
                .map_err(|why| format!("a policy's resources can't be read: {why}"))?;
            out.push(
                serde_json::json!({
                    "effect": effect,
                    "permission_groups": groups,
                    "resources": resources,
                })
                .to_string(),
            );
        }
        out.sort_unstable();
        Ok(Grants {
            policies: out,
            restriction: self.restriction(),
        })
    }
}

/// The body that moves a slot's expiry to `until`, restating what it already
/// has.
///
/// `until` is truncated to whole seconds, and that is not cosmetic.
/// Cloudflare takes `2005-12-30T01:02:03Z` and refuses anything carrying a
/// fraction — `expires_on must be a valid date/time in the format
/// "2005-12-30T01:02:03Z"`, with a `400`. `chrono` serializes a
/// `DateTime<Utc>` with its subsecond part whenever that part is non-zero,
/// and `now + lifetime` has one about 999 times in 1000. So without this the
/// rotation fails almost every time, and passes in any test whose clock
/// happens to land on a whole second.
///
/// `condition` and `not_before` are restated too, and that is the point. Both
/// are constraints an operator added to narrow a token, and Cloudflare does
/// not document what `PUT /accounts/{id}/tokens/{id}` does with a field the
/// body omits. Restating them is correct under either answer: if the API
/// keeps what it isn't told, sending them back changes nothing, and if it
/// replaces the token with the body, sending them back is the only thing
/// that stops every extension quietly stripping an IP allow-list. They are
/// not retyped from configuration — they are the bytes the `GET` just
/// returned, handed straight back — so there is nothing here to get wrong.
fn expiry_body(slot: &Slot, until: DateTime<Utc>) -> IamTokenBody {
    let mut body = IamTokenBody::new(slot.name.clone(), slot.policies.clone());
    body.expires_on = Some(until.trunc_subsecs(0));
    body.condition = slot.condition.clone();
    body.not_before = slot.not_before;
    body
}

/// Cloudflare's code for "Invalid API Token", which is what a value that has
/// been rolled away answers.
const INVALID_TOKEN: i64 = 1000;

/// Whether Cloudflare refused the credential itself, rather than failing to
/// answer at all.
///
/// Only this counts as a value being dead. A transport failure says nothing
/// about the credential, and a caller that read it as "dead" would roll a slot
/// the broker is using.
fn rejected<E: std::fmt::Debug>(err: &cloudflare::v4::ApiOpError<E>) -> bool {
    err.api().is_some_and(|api| refused(api.status, &api.body))
}

/// The same question, as a status and a body, so it can be tested without
/// building one of the client's errors.
fn refused(status: u16, body: &str) -> bool {
    status == 401
        || serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|body| {
                body.pointer("/errors/0/code")
                    .and_then(serde_json::Value::as_i64)
            })
            .is_some_and(|code| code == INVALID_TOKEN)
}

impl Api {
    /// Reads a slot token.
    ///
    /// # Errors
    ///
    /// What Cloudflare said, or that it answered without a token in it.
    pub async fn slot(&self, id: &str) -> Result<Slot, String> {
        let got = self
            .client()
            .accounts_tokens_get(self.account_id(), id)
            .await
            .map_err(|err| upstream(&format!("tokens.get {id}"), &err))?;
        let base = got
            .result
            .ok_or_else(|| format!("tokens.get {id} returned no token"))?;
        Slot::new(id, base)
    }

    /// Rolls a slot's value and hands back the new one.
    ///
    /// The old value stops authenticating the moment this answers, and every
    /// R2 credential the token fathered dies with it. Only ever called on the
    /// slot the ledger says has drained.
    ///
    /// The new value is returned once and never again: Cloudflare will not
    /// repeat it, and there is no way to ask what a token's value is. A turn
    /// that loses it has to roll again rather than recover it, which is safe
    /// precisely because the slot being rolled is not the one in use.
    ///
    /// # Errors
    ///
    /// What Cloudflare said, or that it answered without a value in it.
    pub async fn roll(&self, id: &str) -> Result<String, String> {
        let rolled = self
            .client()
            .accounts_tokens_roll(self.account_id(), id)
            .await
            .map_err(|err| upstream(&format!("tokens.roll {id}"), &err))?;
        rolled
            .result
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("tokens.roll {id} returned no value"))
    }

    /// Moves a slot's expiry out to `until`, restating the name, policies,
    /// IP restriction and "not valid before" it already has.
    ///
    /// Restating is not granting: the rule that stops a token handing out
    /// "Account API Tokens Write" is about escalation, and a policy the
    /// target already holds is refused by nothing. Measured against the live
    /// API rather than reasoned about — the same call adding a permission the
    /// target lacks is refused with `1001`.
    ///
    /// `slot` must be a reading taken moments ago, not one from the top of the
    /// turn. The body says what the token is to become, so whatever it leaves
    /// out or states stale is what an operator editing the token at the same
    /// time stands to lose.
    ///
    /// # Errors
    ///
    /// What Cloudflare said. Of these, `Token not found` for a token that
    /// `GET` still describes means it has expired, which nothing can undo.
    pub async fn extend(&self, slot: &Slot, until: DateTime<Utc>) -> Result<(), String> {
        self.client()
            .accounts_tokens_update(self.account_id(), &slot.id, expiry_body(slot, until))
            .await
            .map_err(|err| upstream(&format!("tokens.update {}", slot.id), &err))?;
        Ok(())
    }

    /// Which token the rotator itself is authenticating as.
    ///
    /// Asks about the credential [`Api`] actually holds, which is the whole
    /// point: the binding it came from can answer differently on a second
    /// read, and the question that matters is what *this* turn's calls are
    /// being made with.
    ///
    /// # Errors
    ///
    /// What Cloudflare said, or that it answered without an ID.
    pub async fn me(&self) -> Result<String, String> {
        self.whoami(self.credential()).await
    }

    /// Proves a value authenticates, by asking Cloudflare as that value, and
    /// says which token it is.
    ///
    /// Between rolling and writing the secret, this is the only thing
    /// standing between a bad roll and a broker holding a credential that
    /// doesn't work.
    ///
    /// # Errors
    ///
    /// What Cloudflare said to the value, or that it answered without an ID.
    pub async fn whoami(&self, value: &str) -> Result<String, String> {
        let verified = self
            .client_as(value)
            .accounts_tokens_verify(self.account_id())
            .await
            .map_err(|err| upstream("tokens.verify", &err))?;
        verified
            .result
            .map(|token| token.id)
            .ok_or_else(|| "tokens.verify returned no token".to_string())
    }

    /// Which token `value` authenticates as, or `None` if Cloudflare rejects
    /// it outright.
    ///
    /// The difference from [`whoami`](Self::whoami) is the whole point: a
    /// value that has been rolled away answers "Invalid API Token", and the
    /// caller needs to tell that apart from a request that never arrived.
    /// Treating a transport failure as a dead value would have the rotator
    /// roll a slot the broker has just started using, which is the one thing
    /// the whole design exists to avoid — so only Cloudflare saying so counts.
    ///
    /// # Errors
    ///
    /// Anything other than Cloudflare refusing the credential: a transport
    /// failure, a different status, or an answer with no token in it.
    pub async fn still_valid(&self, value: &str) -> Result<Option<String>, String> {
        match self
            .client_as(value)
            .accounts_tokens_verify(self.account_id())
            .await
        {
            Ok(verified) => verified
                .result
                .map(|token| Some(token.id))
                .ok_or_else(|| "tokens.verify returned no token".to_string()),
            Err(err) if rejected(&err) => Ok(None),
            Err(err) => Err(upstream("tokens.verify", &err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use cloudflare::v4::{
        IamEffect, IamPermissionGroup, IamPolicyWithPermissionGroupsAndResources, IamRequestIp,
        IamResources, IamResourcesTypeObjectString,
    };

    use super::*;

    fn group(id: &str) -> IamPermissionGroup {
        IamPermissionGroup {
            id: id.to_string(),
            meta: None,
            name: None,
        }
    }

    fn resources(key: &str) -> IamResources {
        let mut map = IamResourcesTypeObjectString::default();
        map.additional_properties
            .insert(key.to_string(), "*".to_string());
        IamResources::IamResourcesTypeObjectString(map)
    }

    fn slot(id: &str, policies: IamTokenPolicies) -> Slot {
        Slot {
            id: id.to_string(),
            name: format!("slot {id}"),
            status: Some(IamTokenStatus::Active),
            expires_on: None,
            modified_on: None,
            policies,
            condition: None,
            not_before: None,
        }
    }

    /// A token confined to `allowed`, denied `denied`.
    fn confined(allowed: &[&str], denied: &[&str]) -> Option<IamCondition> {
        Some(IamCondition {
            request_ip: Some(IamRequestIp {
                r#in: (!allowed.is_empty())
                    .then(|| allowed.iter().copied().map(str::to_string).collect()),
                not_in: (!denied.is_empty())
                    .then(|| denied.iter().copied().map(str::to_string).collect()),
            }),
        })
    }

    fn policy(policy_id: Option<&str>, groups: &[&str], resource: &str) -> IamTokenPolicies {
        vec![IamPolicyWithPermissionGroupsAndResources {
            effect: IamEffect::Allow,
            id: policy_id.map(str::to_string),
            permission_groups: groups.iter().copied().map(group).collect(),
            resources: resources(resource),
        }]
    }

    /// The reason this type exists. Two tokens with identical grants carry
    /// different policy IDs, and a comparison that noticed would freeze the
    /// rotation permanently the first time it ran.
    #[test]
    fn ignores_the_policy_id_that_differs_between_two_tokens() {
        let a = slot("a", policy(Some("policy-on-a"), &["group-1"], "account"));
        let b = slot("b", policy(Some("policy-on-b"), &["group-1"], "account"));
        assert_eq!(a.grants().unwrap(), b.grants().unwrap());
    }

    /// Order is not meaning, at either level, and two slots set up by hand
    /// have no reason to agree on it.
    #[test]
    fn ignores_the_order_the_grants_came_back_in() {
        let a = slot("a", policy(None, &["group-1", "group-2"], "account"));
        let b = slot("b", policy(None, &["group-2", "group-1"], "account"));
        assert_eq!(a.grants().unwrap(), b.grants().unwrap());

        let mut two = policy(None, &["group-1"], "account");
        two.extend(policy(None, &["group-2"], "zone"));
        let mut flipped = policy(None, &["group-2"], "zone");
        flipped.extend(policy(None, &["group-1"], "account"));
        assert_eq!(
            slot("a", two).grants().unwrap(),
            slot("b", flipped).grants().unwrap()
        );
    }

    /// And the half that matters: a real difference has to show, or the
    /// freeze never fires and the rotator mutates a slot mid-edit.
    #[test]
    fn notices_a_grant_that_really_did_change() {
        let base = slot("a", policy(None, &["group-1"], "account"));
        for other in [
            // A different permission group.
            slot("b", policy(None, &["group-2"], "account")),
            // One more of them.
            slot("b", policy(None, &["group-1", "group-2"], "account")),
            // The same group over a different resource.
            slot("b", policy(None, &["group-1"], "zone")),
            // Nothing at all.
            slot("b", vec![]),
        ] {
            assert_ne!(
                base.grants().unwrap(),
                other.grants().unwrap(),
                "{:?}",
                other.policies
            );
        }
    }

    /// Cloudflare refuses an `expires_on` carrying a fraction of a second,
    /// with a `400`, and `chrono` writes one whenever the instant has a
    /// non-zero subsecond part — which `now + lifetime` almost always does.
    /// This is checked on the serialized body rather than on the field,
    /// because what the API objects to is the text.
    #[test]
    fn asks_for_an_expiry_in_whole_seconds() {
        let slot = slot("a", policy(None, &["group-1"], "account"));
        let odd = DateTime::from_timestamp_millis(1_796_420_997_515).expect("a time");
        let body = expiry_body(&slot, odd);
        let wire = serde_json::to_value(&body).expect("it serializes");
        let expires = wire["expires_on"].as_str().expect("an expiry");
        assert_eq!(
            expires, "2026-12-04T21:49:57Z",
            "whole seconds, no fraction"
        );
        assert!(!expires.contains('.'), "{expires}");

        // A whole second is left exactly as it is.
        let whole = DateTime::from_timestamp_millis(1_796_420_997_000).expect("a time");
        assert_eq!(
            serde_json::to_value(expiry_body(&slot, whole)).expect("it serializes")["expires_on"],
            serde_json::json!("2026-12-04T21:49:57Z")
        );
    }

    /// An IP restriction is part of what a slot grants. Confining the active
    /// slot to an office range and leaving the standby open to the world is a
    /// half-finished edit, and flipping it would widen what the broker holds
    /// without anyone asking. The freeze has to see it.
    #[test]
    fn notices_an_ip_restriction_on_only_one_of_the_pair() {
        let mut restricted = slot("a", policy(None, &["group-1"], "account"));
        restricted.condition = confined(&["203.0.113.0/24"], &[]);
        let open = slot("b", policy(None, &["group-1"], "account"));
        assert_ne!(restricted.grants().unwrap(), open.grants().unwrap());

        // And a denial on one side only, which narrows just as really.
        let mut denied = slot("a", policy(None, &["group-1"], "account"));
        denied.condition = confined(&[], &["198.51.100.7/32"]);
        assert_ne!(denied.grants().unwrap(), open.grants().unwrap());

        // Two different allow-lists are different too, even though both are
        // restrictions: a pair mid-edit is a pair the turn must not touch.
        let mut elsewhere = slot("b", policy(None, &["group-1"], "account"));
        elsewhere.condition = confined(&["192.0.2.0/24"], &[]);
        assert_ne!(restricted.grants().unwrap(), elsewhere.grants().unwrap());
    }

    /// The other half, and the one that would freeze the rotation forever if
    /// it were wrong: every way of writing "the same restriction" has to
    /// compare equal, including the four separate ways of saying "none".
    #[test]
    fn reads_the_same_restriction_written_differently_as_the_same() {
        let same = policy(None, &["group-1"], "account");

        // Order is not meaning here either.
        let mut a = slot("a", same.clone());
        a.condition = confined(&["203.0.113.0/24", "192.0.2.0/24"], &["198.51.100.7/32"]);
        let mut b = slot("b", same.clone());
        b.condition = confined(&["192.0.2.0/24", "203.0.113.0/24"], &["198.51.100.7/32"]);
        assert_eq!(a.grants().unwrap(), b.grants().unwrap());

        // Four spellings of "nothing confines this token".
        let unconfined = [
            None,
            Some(IamCondition { request_ip: None }),
            Some(IamCondition {
                request_ip: Some(IamRequestIp {
                    r#in: None,
                    not_in: None,
                }),
            }),
            Some(IamCondition {
                request_ip: Some(IamRequestIp {
                    r#in: Some(vec![]),
                    not_in: Some(vec![]),
                }),
            }),
        ];
        let plain = slot("plain", same.clone()).grants().unwrap();
        for condition in unconfined {
            let mut other = slot("other", same.clone());
            other.condition = condition;
            assert_eq!(
                plain,
                other.grants().unwrap(),
                "{:?} means unrestricted",
                other.condition
            );
        }
    }

    /// Cloudflare does not document what `PUT` does with a field the body
    /// leaves out, so an extension restates the constraints rather than
    /// betting on it. If this body ever stops carrying them, an operator's IP
    /// allow-list is one rotation away from being silently dropped.
    #[test]
    fn hands_the_tokens_own_constraints_back_when_it_extends_one() {
        let mut slot = slot("a", policy(None, &["group-1"], "account"));
        slot.condition = confined(&["203.0.113.0/24"], &["198.51.100.7/32"]);
        slot.not_before = Some(DateTime::from_timestamp(1_796_000_000, 0).expect("a time"));

        let wire = serde_json::to_value(expiry_body(
            &slot,
            DateTime::from_timestamp(1_796_420_997, 0).expect("a time"),
        ))
        .expect("it serializes");

        assert_eq!(
            wire["condition"],
            serde_json::json!({
                "request_ip": { "in": ["203.0.113.0/24"], "not_in": ["198.51.100.7/32"] }
            }),
        );
        assert_eq!(
            wire["not_before"],
            serde_json::json!("2026-11-30T00:53:20Z")
        );

        // A token with neither says nothing about them, rather than sending a
        // null that an API replacing the token would read as "clear it".
        let plain = slot_without_constraints();
        let wire = serde_json::to_value(expiry_body(
            &plain,
            DateTime::from_timestamp(1_796_420_997, 0).expect("a time"),
        ))
        .expect("it serializes");
        assert!(wire.get("condition").is_none(), "{wire}");
        assert!(wire.get("not_before").is_none(), "{wire}");
    }

    fn slot_without_constraints() -> Slot {
        slot("a", policy(None, &["group-1"], "account"))
    }

    /// A missing status is not an active one. This is the check that stands
    /// between the rotator and rolling a token the broker can't authenticate
    /// with.
    #[test]
    fn treats_a_status_it_didnt_get_as_unusable() {
        let mut s = slot("a", policy(None, &["group-1"], "account"));
        assert!(s.is_usable());
        for status in [
            None,
            Some(IamTokenStatus::Disabled),
            Some(IamTokenStatus::Expired),
        ] {
            s.status = status;
            assert!(!s.is_usable(), "{:?}", s.status);
        }
    }

    /// Only Cloudflare refusing the credential means the credential is dead.
    ///
    /// This decides whether a turn concludes that another turn rolled the slot
    /// out from under it and rolls again. Reading a failure that isn't an
    /// answer — a transport error, a 500, a rate limit — as "dead" would have
    /// the rotator roll the slot the broker has just been given, which is the
    /// one thing the design exists to prevent.
    #[test]
    fn counts_only_a_refusal_as_a_value_being_dead() {
        let invalid = r#"{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}"#;
        assert!(refused(401, invalid));
        assert!(refused(401, ""), "a 401 is enough on its own");
        // Cloudflare has answered this one with a 400 as well as a 401, so the
        // code in the body has to count too.
        assert!(refused(400, invalid));

        // Everything that is not Cloudflare saying the credential is no good.
        for (status, body) in [
            (500u16, ""),
            (
                429,
                r#"{"errors":[{"code":10000,"message":"rate limited"}]}"#,
            ),
            (503, "<html>upstream</html>"),
            (
                403,
                r#"{"errors":[{"code":9109,"message":"not permitted"}]}"#,
            ),
            (200, ""),
        ] {
            assert!(!refused(status, body), "{status} {body}");
        }
    }
}
