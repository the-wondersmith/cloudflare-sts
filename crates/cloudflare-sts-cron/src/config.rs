//! What the rotator is configured with: its bindings, and the `rotation`
//! settings var.
//!
//! The settings are the Worker's own, not the broker's authz policy. The
//! rotator never reads the policy namespace — it is a different Worker with a
//! different token, and the only thing it shares with the broker is the
//! Secrets Store secret it writes to.
//!
//! # Not read leniently
//!
//! In the broker, the `rotation` table was parsed leniently: a value nobody
//! had switched on had no business refusing a policy and taking every public
//! request down with it. This Worker serves no requests, so there is nothing
//! to protect. A setting it can't read fails the turn, loudly, and the
//! broker goes on serving regardless — which is the whole point of the split.
//!
//! Being deployed at all is the opt-in, so there is no `enabled` flag: the
//! Terraform module creates this Worker only when `token_rotation.enabled`.

use serde::{Deserialize, Serialize};
use worker::{Env, Error, ObjectNamespace, SecretStore};

/// The account the tokens live in.
const ACCOUNT_KEY: &str = "CLOUDFLARE_STS_CRON_ACCOUNT_ID";

/// The rotator's own Cloudflare token: "Account API Tokens Write" and
/// "Secrets Store Write", plus whatever the broker's token holds, since a copy
/// can't grant what its creator lacks.
///
/// Deliberately not the broker's token. The point of this Worker is that the
/// credential which may write Secrets Store is never the one read on a public
/// request.
const TOKEN_KEY: &str = "CLOUDFLARE_STS_CRON_CLOUDFLARE_TOKEN";

/// The settings, as one JSON var.
const ROTATION_KEY: &str = "CLOUDFLARE_STS_CRON_ROTATION";

/// The Durable Object the state lives in.
pub const STATE_BINDING: &str = "CLOUDFLARE_STS_CRON_STATE";

/// Where Cloudflare's API is, unless a `stand-ins` build says otherwise.
const CLOUDFLARE_URL: &str = "https://api.cloudflare.com/client/v4";

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// The longest TTL the broker's policy will hand out, as its own `MAX_TTL`
/// caps it.
///
/// The rotator can't read the policy, and shouldn't have to: this is the
/// ceiling for *any* policy the broker will load, so an overlap that outlives
/// it outlives the longest-lived R2 credential the replaced token could be the
/// parent of, whatever the profiles say. The Terraform module knows the actual
/// profiles and checks the tighter bound at plan time.
const MAX_TTL: u64 = 24 * HOUR;

/// Room for the calls a swap makes, and for a request already holding the
/// replaced token when the handover was seen.
pub const MARGIN_MS: u64 = 5 * MINUTE;

/// The shortest overlap: longer than the longest credential the replaced token
/// could father, with room for the turn that sees the handover.
const MIN_OVERLAP: u64 = MAX_TTL + MARGIN_MS;

/// The shortest and longest rotation periods.
///
/// The floor follows from the overlap: `overlap` must be at least
/// [`MIN_OVERLAP`] and at most half of `every`, so `every` can't be under
/// ~48h10m. 3d is the clean floor above that, and rolling a credential every
/// deployment depends on more often than that churns more than it buys.
const MIN_EVERY: u64 = 3 * DAY;
const MAX_EVERY: u64 = 365 * DAY;

/// A Cloudflare ID as the API writes them: 32 lowercase hex characters.
///
/// One definition for store IDs and token IDs alike, so the check and the
/// message it produces can't disagree about whether uppercase counts.
fn is_id(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// What the Worker was deployed with.
pub struct Config {
    account_id: String,
    token: SecretStore,
    url: String,
    rotation: Rotation,
}

impl Config {
    /// Reads the bindings and the settings var.
    ///
    /// # Errors
    ///
    /// Which binding or setting is missing or wrong. The turn fails; the
    /// broker is untouched.
    pub fn load(env: &Env) -> Result<Self, String> {
        let var = |key: &str| env.var(key).map(|value| value.to_string()).ok();

        let account_id = var(ACCOUNT_KEY)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| format!("{ACCOUNT_KEY} must be set"))?;

        // Secrets Store only, as the broker insists for its own: a plain
        // `wrangler secret` would put the value through Terraform's state.
        let token = env
            .secret_store(TOKEN_KEY)
            .map_err(|_| format!("{TOKEN_KEY} must be a Secrets Store binding"))?;

        let raw = var(ROTATION_KEY)
            .filter(|raw| !raw.trim().is_empty())
            .ok_or_else(|| format!("{ROTATION_KEY} must be set"))?;
        let rotation: Rotation = serde_json::from_str(&raw)
            .map_err(|why| format!("{ROTATION_KEY} can't be read: {why}"))?;
        rotation.check(ROTATION_KEY)?;

        #[cfg(feature = "stand-ins")]
        let url =
            var("CLOUDFLARE_STS_CRON_CLOUDFLARE_URL").unwrap_or_else(|| CLOUDFLARE_URL.to_string());
        #[cfg(not(feature = "stand-ins"))]
        let url = CLOUDFLARE_URL.to_string();

        Ok(Self {
            account_id,
            token,
            url,
            rotation,
        })
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn rotation(&self) -> &Rotation {
        &self.rotation
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// The rotator's own Cloudflare token, read now.
    pub async fn token(&self) -> Result<String, String> {
        match self.token.get().await {
            Ok(Some(value)) if !value.is_empty() => Ok(value),
            Ok(_) => Err(format!("{TOKEN_KEY} is empty")),
            Err(why) => Err(format!("{TOKEN_KEY} can't be read: {why}")),
        }
    }
}

/// How the rotator rolls the broker's Cloudflare token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    /// How old the broker's token may get before it's replaced, as a duration
    /// such as `30d`.
    #[serde(deserialize_with = "duration")]
    pub every: u64,
    /// How long the replaced token stays alive after the broker's binding is
    /// seen to hand over its replacement: long enough for the R2 credentials
    /// it fathered to expire, since deleting it takes them with it.
    #[serde(deserialize_with = "duration")]
    pub overlap: u64,
    /// The broker's issuer URL. Only an identity: it's what the rotator's
    /// token names carry, so two deployments in one account don't collect each
    /// other's tokens.
    pub issuer: String,
    /// The secret the broker's binding reads, and the token in it to start
    /// from.
    pub target: Target,
}

impl Rotation {
    fn check(&self, at: &str) -> Result<(), String> {
        if self.every < MIN_EVERY {
            return Err(format!(
                "{at}.every must be a duration of at least 3d, such as 30d"
            ));
        }
        if self.every > MAX_EVERY {
            return Err(format!("{at}.every must be at most 365d"));
        }
        if self.overlap < MIN_OVERLAP {
            return Err(format!(
                "{at}.overlap must be a duration of at least 24h5m, longer than the longest \
                 credential the replaced token can be the parent of, such as 25h"
            ));
        }
        if self.overlap > self.every / 2 {
            return Err(format!("{at}.overlap must be at most half of {at}.every"));
        }
        if self.issuer.is_empty() {
            return Err(format!("{at}.issuer must be the broker's URL"));
        }
        self.target.check(&format!("{at}.target"))
    }
}

/// The secret the broker's binding reads, said again because the rotator
/// writes to it over the API: a Secrets Store binding can only be read.
///
/// There is no token ID here. Which token is the broker's is settled by its
/// name — see [`rotate`](crate::rotate) — so a setting that named the wrong
/// token can't exist to be mistyped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub store_id: String,
    pub name: String,
}

impl Target {
    fn check(&self, at: &str) -> Result<(), String> {
        if !is_id(&self.store_id) {
            return Err(format!("{at}.store_id must be 32 lowercase hex characters"));
        }
        let ok = (1..=255).contains(&self.name.len())
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        if !ok {
            return Err(format!("{at}.name must be 1-255 of [A-Za-z0-9_.-]"));
        }
        Ok(())
    }
}

/// The Durable Object the state lives in.
pub fn state_namespace(env: &Env) -> Result<ObjectNamespace, Error> {
    env.durable_object(STATE_BINDING)
}

fn duration<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = String::deserialize(deserializer)?;
    parse_duration(&value).ok_or_else(|| {
        serde::de::Error::custom(format!("{value} must be a duration such as 30d or 25h"))
    })
}

/// `90s`, `25h`, `30d`, `1d12h` in milliseconds, or `None` for anything else,
/// zero included. Each unit at most once, largest first.
fn parse_duration(value: &str) -> Option<u64> {
    let mut units = [('d', DAY), ('h', HOUR), ('m', MINUTE), ('s', SECOND)].into_iter();
    let mut rest = value;
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .filter(|&at| at > 0)?;
        let count: u64 = rest[..digits].parse().ok()?;
        let unit = rest[digits..].chars().next()?;
        let (_, ms) = units.find(|(name, _)| *name == unit)?;
        total = total.checked_add(count.checked_mul(ms)?)?;
        rest = &rest[digits + 1..];
    }
    (total > 0).then_some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: &str = "0123456789abcdef0123456789abcdef";

    fn rotation() -> serde_json::Value {
        serde_json::json!({
            "every": "30d",
            "overlap": "25h",
            "issuer": "https://sts.example.com",
            "target": { "store_id": STORE, "name": "cloudflare-token" },
        })
    }

    fn check(value: &serde_json::Value) -> Result<(), String> {
        let rotation: Rotation =
            serde_json::from_value(value.clone()).map_err(|why| why.to_string())?;
        rotation.check("rotation")
    }

    #[test]
    fn reads_the_settings_it_was_deployed_with() {
        let rotation: Rotation = serde_json::from_value(rotation()).expect("it reads");
        assert_eq!(rotation.every, 30 * DAY);
        assert_eq!(rotation.overlap, 25 * HOUR);
        assert_eq!(rotation.target.name, "cloudflare-token");
        assert!(rotation.check("rotation").is_ok());
    }

    #[test]
    fn parses_the_durations_it_takes_and_no_others() {
        for (value, ms) in [
            ("90s", 90 * SECOND),
            ("25h", 25 * HOUR),
            ("30d", 30 * DAY),
            ("1d12h", DAY + 12 * HOUR),
        ] {
            assert_eq!(parse_duration(value), Some(ms), "{value}");
        }
        // Each unit once, largest first.
        for value in [
            "", "0s", "600", "m", "1m1h", "1h1h", "1d1d", "1h1d", "1m1d", " 1m", "-1m",
        ] {
            assert_eq!(parse_duration(value), None, "{value}");
        }
    }

    /// Nothing is read leniently here: unlike the broker's policy, a setting
    /// this Worker can't read costs a turn, not every request.
    #[test]
    fn refuses_a_rotation_it_cant_roll_safely() {
        type Spoil = fn(&mut serde_json::Value);
        let cases: [(Spoil, &str); 8] = [
            (
                |r| r["every"] = serde_json::json!("2d"),
                "rotation.every must be a duration of at least 3d",
            ),
            (
                |r| r["every"] = serde_json::json!("400d"),
                "rotation.every must be at most 365d",
            ),
            (
                |r| r["overlap"] = serde_json::json!("2h"),
                "rotation.overlap must be a duration of at least 24h5m",
            ),
            (
                |r| r["overlap"] = serde_json::json!("20d"),
                "rotation.overlap must be at most half of rotation.every",
            ),
            (
                |r| r["target"]["store_id"] = serde_json::json!("nope"),
                "rotation.target.store_id must be 32 lowercase hex characters",
            ),
            (
                // Uppercase is not a Cloudflare ID, and the message says so:
                // the check and its wording share one definition.
                |r| r["target"]["store_id"] = serde_json::json!(STORE.to_uppercase()),
                "rotation.target.store_id must be 32 lowercase hex characters",
            ),
            (
                |r| r["target"]["name"] = serde_json::json!("a secret"),
                "rotation.target.name must be 1-255 of [A-Za-z0-9_.-]",
            ),
            (
                |r| r["extra"] = serde_json::json!(1),
                "unknown field `extra`",
            ),
        ];
        for (spoil, expected) in cases {
            let mut value = rotation();
            spoil(&mut value);
            let err = check(&value).expect_err("it is refused");
            assert!(err.contains(expected), "{err}\nshould contain\n{expected}");
        }
    }

    /// The overlap has to outlive the longest credential the broker can hand
    /// out, which its own policy caps at 24h. The rotator can't read that
    /// policy, so the ceiling is what it checks against.
    #[test]
    fn keeps_the_overlap_longer_than_any_credential_the_broker_can_mint() {
        assert!(MIN_OVERLAP > MAX_TTL);
        // And `every` has to leave room for an overlap at its floor.
        assert!(MIN_EVERY >= 2 * MIN_OVERLAP);
    }
}
