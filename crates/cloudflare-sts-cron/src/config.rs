//! What the rotator is configured with: its bindings, and the `rotation`
//! settings var.
//!
//! The settings are the Worker's own, not the broker's authz policy. The
//! rotator never reads that policy — it is a different Worker with a different
//! token. It shares exactly two things with the broker: the Secrets Store
//! secret it writes, and the KV namespace it reads the mint ledger out of.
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
use worker::{Env, SecretStore, kv::KvStore};

/// The account the tokens live in.
const ACCOUNT_KEY: &str = "CLOUDFLARE_STS_CRON_ACCOUNT_ID";

/// The rotator's own Cloudflare token: "Account API Tokens Write" and
/// "Secrets Store Write".
///
/// Deliberately not the broker's token. The point of this Worker is that the
/// credential which may write Secrets Store is never the one read on a public
/// request.
///
/// Note what it does *not* need: the broker's own permissions. The old design
/// copied the broker's token, and a copy can't grant what its creator lacks,
/// so the rotator had to hold everything the broker held. Rolling a token in
/// place changes only its value — the policies come along untouched — so this
/// token now needs nothing but the two groups above.
const TOKEN_KEY: &str = "CLOUDFLARE_STS_CRON_CLOUDFLARE_TOKEN";

/// The settings, as one JSON var.
const ROTATION_KEY: &str = "CLOUDFLARE_STS_CRON_ROTATION";

/// The Workers KV namespace the broker records its mints in.
///
/// The same namespace the broker keeps its policy in, read here under the
/// `child:` prefix. Nothing in this Worker writes to it. That is a discipline
/// rather than a guarantee — Workers KV has no read-only binding — so the one
/// module that touches it exposes no way to write, and this is the only place
/// the binding is taken.
const LEDGER_KEY: &str = "CLOUDFLARE_STS_CRON_LEDGER_KV";

/// Where Cloudflare's API is, unless a `stand-ins` build says otherwise.
const CLOUDFLARE_URL: &str = "https://api.cloudflare.com/client/v4";

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// The longest TTL the broker's policy will hand out, as its own `MAX_TTL`
/// caps it.
///
/// The rotator can't read that policy, and shouldn't have to: this is the
/// ceiling for *any* policy the broker will load. It bounds how long a slot
/// can take to drain after it stops being the active one, which is what makes
/// it the term in the `lifetime` check below.
const MAX_TTL: u64 = 24 * HOUR;

/// Room for the calls a preparation makes, and for a request that was already
/// in flight when the drain check read the ledger.
pub const MARGIN_MS: u64 = 5 * MINUTE;

/// A sanity floor on `every`. Nothing about correctness rests on it: the drain
/// check refuses to prepare a slot that still has live children whatever this
/// says, so a short `every` means "as often as draining allows", not "unsafe".
/// Below a minute is a typo.
const MIN_EVERY: u64 = MINUTE;

/// The longest a slot may be given, and the longest it may be asked to last.
const MAX_LIFETIME: u64 = 365 * DAY;

/// How long a ledger key may take to show up in a listing taken elsewhere.
///
/// Workers KV is eventually consistent, and the figure Cloudflare publishes is
/// "up to 60 seconds **or more**" — a typical case, not a bound. Worse for
/// this reader than for most: visibility is slowest in a location that
/// recently read an earlier version, *including* a read that found nothing,
/// and a rotator that lists the same prefix every turn and finds it empty is
/// doing exactly that. `list` is cached like `get` — its responses carry a
/// `cache_status` — so the listing a turn gets is not necessarily the ledger
/// as it stands.
///
/// See [`Rotation::barrier`] for what is done about it, and the rotator's
/// README for what is not.
const KV_VISIBILITY: u64 = 60 * SECOND;

/// How long after a flip the broker may still be minting from the slot that
/// has just gone idle.
///
/// The flip writes Secrets Store; the broker reads that secret through its own
/// binding, and the new value does not reach it instantly. Until it does, the
/// broker goes on minting children on the slot the rotator now calls idle.
///
/// This is an assumption, not a documented figure: Cloudflare publishes no
/// propagation bound for a Secrets Store secret reaching a Worker's binding.
/// A minute is generous against what was measured by hand, and the cost of it
/// being too small is the same as [`KV_VISIBILITY`] being too small.
const PROPAGATION: u64 = 60 * SECOND;

/// A Cloudflare ID as the API writes them: 32 lowercase hex characters.
///
/// One definition for store IDs, token IDs, and the slot ID read back out of
/// the secret's comment, so the checks and the messages they produce can't
/// disagree about whether uppercase counts.
pub fn is_id(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// What the Worker was deployed with.
pub struct Config {
    account_id: String,
    token: SecretStore,
    ledger: KvStore,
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

        let ledger = env
            .kv(LEDGER_KEY)
            .map_err(|why| format!("{LEDGER_KEY} must be a Workers KV binding: {why}"))?;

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
            ledger,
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

    /// The KV namespace the broker's mints are recorded in.
    pub fn ledger(&self) -> &KvStore {
        &self.ledger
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
    /// How long to leave the active slot alone before preparing the other one,
    /// as a duration such as `30m`.
    ///
    /// A floor on the rotation period, not the period itself. A slot can only
    /// be prepared once it has drained, which takes up to the broker's longest
    /// TTL after it stops being active, so the period that actually happens is
    /// `max(every, max_ttl)`. Setting this below the broker's `max_ttl` is a
    /// way of saying "as often as draining allows" — the turn says so in its
    /// log rather than treating it as a fault.
    #[serde(deserialize_with = "duration")]
    pub every: u64,
    /// How long a slot is given to live when it is prepared, as a duration
    /// such as `7d`.
    ///
    /// Each slot is written once every two periods — preparations alternate —
    /// so this has to outlast that gap with room to spare. The room is the
    /// point: an expired token cannot be revived. `PUT` answers `Token not
    /// found` for one, while `GET` still reports it as `expired`, so a slot
    /// that lapses has to be replaced by hand. What this really buys is how
    /// long the rotator may be *dead* before that happens.
    ///
    /// It is not the leak-healing knob. A leaked slot value dies when that
    /// slot is next rolled, within two periods, however long this is.
    #[serde(deserialize_with = "duration")]
    pub lifetime: u64,
    /// The secret the broker's binding reads, and which this writes over.
    pub target: Target,
    /// The two tokens the rotator alternates between.
    pub slots: Slots,
}

impl Rotation {
    /// The least that must pass between the *handover* and the next flip for
    /// the drain check to mean anything.
    ///
    /// The ledger is the one thing standing between a roll and a live R2
    /// credential, and it is read from an eventually consistent store. Two
    /// delays stack up behind a key the check needs to see:
    ///
    /// 1. the handover has to reach the broker before it stops minting on the
    ///    slot that just went idle ([`PROPAGATION`]), and
    /// 2. the key that last mint wrote has to become visible to the rotator
    ///    ([`KV_VISIBILITY`]).
    ///
    /// Rolling before both have elapsed means rolling against a listing that
    /// could not have shown the mint even if it happened.
    ///
    /// Measured from the secret's own `modified`, not from the token's — the
    /// token is updated before the secret is written, so anchoring there
    /// starts the clock early by the length of the rest of the flip, which is
    /// exactly the interval this is meant to cover.
    ///
    /// This narrows the window; it does not close it. Cloudflare's figure is
    /// "60 seconds or more", and the propagation term is an assumption. See
    /// the rotator's README.
    pub fn barrier(&self) -> u64 {
        PROPAGATION + KV_VISIBILITY
    }

    /// How long after a flip the next one may happen.
    ///
    /// A little less than `every`, and that slack is load-bearing. The cron is
    /// generated from `every`, so turns arrive one period apart — and a turn
    /// that arrived a few seconds early would find the flip not quite due,
    /// skip, and wait a whole further period. The effective rate would halve,
    /// for a jitter of seconds.
    ///
    /// Leaning early costs nothing here, because this is only the *rate*: the
    /// drain check and [`barrier`] are what decide whether a flip is safe,
    /// and they are judged separately and against a different clock.
    ///
    /// [`barrier`]: Self::barrier
    pub fn due_after(&self) -> u64 {
        self.every - (self.every / 2).min(MARGIN_MS)
    }

    /// How much life a slot needs left on it to be sure of reaching its next
    /// preparation.
    ///
    /// A slot is written at its own preparation and not again until the next
    /// one, and the gap between those two is **two** flips, each of which can
    /// wait for a drain:
    ///
    /// ```text
    ///      prepare A              prepare B              prepare A
    ///          │                      │                      │
    ///          ├──── B must drain ────┤──── A must drain ────┤
    ///          │                      │                      │
    ///          └──────────── what A's lifetime must cover ────┘
    /// ```
    ///
    /// Each of those waits is up to [`MAX_TTL`], the ceiling the broker's
    /// policy cannot exceed, and each is then rounded up to the next turn, so
    /// each gap is up to `every + MAX_TTL`. Budgeting one drain for both gaps
    /// is the mistake worth naming, because it passes the settings that break:
    /// at `every = 30m` with 24h credentials it would accept a 26h `lifetime`
    /// for a slot that must survive about 49h, and a slot that runs out cannot
    /// be revived.
    ///
    /// Used twice, which is why it is one function: `lifetime` has to exceed
    /// it, and a slot whose remaining life drops below it is a slot that is no
    /// longer being rotated and will eventually expire unrecoverably.
    pub fn runway(&self) -> u64 {
        2 * (self.every + MAX_TTL) + MARGIN_MS
    }

    fn check(&self, at: &str) -> Result<(), String> {
        if self.every < MIN_EVERY {
            return Err(format!(
                "{at}.every must be a duration of at least 1m, such as 30m"
            ));
        }
        if self.lifetime > MAX_LIFETIME {
            return Err(format!("{at}.lifetime must be at most 365d"));
        }
        let needed = self.runway();
        if self.lifetime <= needed {
            return Err(format!(
                "{at}.lifetime must outlast the two rotations between one preparation of a slot \
                 and the next, each of which can wait a full credential lifetime for the other \
                 slot to drain: more than {} for this {at}.every, such as 7d",
                describe(needed)
            ));
        }
        self.target.check(&format!("{at}.target"))?;
        self.slots.check(&format!("{at}.slots"))
    }
}

/// The secret the broker's binding reads, said again because the rotator
/// writes to it over the API: a Secrets Store binding can only be read.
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

/// The two tokens the rotator alternates between, by ID.
///
/// Both are made by hand, once, and the rotator never creates or deletes
/// either. It can't: a token may not grant "Account API Tokens Write" to a
/// token it creates, so a rotator that made its own successors could never
/// give them the permission to go on rotating. Rolling in place sidesteps
/// that entirely — the policies are never restated, so nothing is being
/// granted — which is why there are exactly two of these and why they are
/// settings rather than something discovered.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Slots {
    pub a: String,
    pub b: String,
}

impl Slots {
    fn check(&self, at: &str) -> Result<(), String> {
        for (which, id) in [("a", &self.a), ("b", &self.b)] {
            if !is_id(id) {
                return Err(format!("{at}.{which} must be 32 lowercase hex characters"));
            }
        }
        // Two names for one token would read as a working rotation right up
        // until the first preparation rolled the live credential.
        if self.a == self.b {
            return Err(format!("{at}.a and {at}.b must be different tokens"));
        }
        Ok(())
    }
}

/// A duration in milliseconds, worded the way the settings take it, for a
/// message that can be pasted back into the setting it is complaining about.
fn describe(ms: u64) -> String {
    let mut rest = ms;
    let mut out = String::new();
    for (unit, size) in [('d', DAY), ('h', HOUR), ('m', MINUTE), ('s', SECOND)] {
        let count = rest / size;
        if count > 0 {
            out.push_str(&format!("{count}{unit}"));
            rest -= count * size;
        }
    }
    if out.is_empty() {
        "0s".to_string()
    } else {
        out
    }
}

fn duration<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = String::deserialize(deserializer)?;
    parse_duration(&value).ok_or_else(|| {
        serde::de::Error::custom(format!("{value} must be a duration such as 30m or 7d"))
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
    const SLOT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SLOT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn rotation() -> serde_json::Value {
        serde_json::json!({
            "every": "30m",
            "lifetime": "7d",
            "target": { "store_id": STORE, "name": "cloudflare-token" },
            "slots": { "a": SLOT_A, "b": SLOT_B },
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
        assert_eq!(rotation.every, 30 * MINUTE);
        assert_eq!(rotation.lifetime, 7 * DAY);
        assert_eq!(rotation.target.name, "cloudflare-token");
        assert_eq!(rotation.slots.a, SLOT_A);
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
                |r| r["every"] = serde_json::json!("30s"),
                "rotation.every must be a duration of at least 1m",
            ),
            (
                |r| r["lifetime"] = serde_json::json!("400d"),
                "rotation.lifetime must be at most 365d",
            ),
            (
                // Shorter than the two drains it has to outlast.
                |r| r["lifetime"] = serde_json::json!("2h"),
                "rotation.lifetime must outlast the two rotations",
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
                |r| r["slots"]["b"] = serde_json::json!("nope"),
                "rotation.slots.b must be 32 lowercase hex characters",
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

    /// One token under two names would read as a working rotation right up
    /// until the first preparation rolled the credential the broker is using.
    #[test]
    fn refuses_two_slots_that_are_one_token() {
        let mut value = rotation();
        value["slots"]["b"] = serde_json::json!(SLOT_A);
        let err = check(&value).expect_err("it is refused");
        assert!(err.contains("must be different tokens"), "{err}");
    }

    /// The failure this guards is unrecoverable by hand, so the message has to
    /// name a duration that would work rather than only the one that didn't.
    #[test]
    fn says_what_lifetime_would_have_been_long_enough() {
        let mut value = rotation();
        value["lifetime"] = serde_json::json!("1d");
        let err = check(&value).expect_err("it is refused");
        // 2 * (30m + 24h) + 5m: both drains, not one.
        assert!(err.contains("2d1h5m"), "{err}");
    }

    /// Held at compile time: these are relations between constants, so a
    /// change that broke one should fail the build, not a test run.
    #[test]
    fn leaves_room_for_two_drains_at_the_floor() {
        const { assert!(MAX_LIFETIME > 2 * (MIN_EVERY + MAX_TTL) + MARGIN_MS) };
    }

    /// A slot's life has to cover the gap to its *next* preparation, which is
    /// two flips away, and either of them can sit waiting for the other slot
    /// to drain. Budgeting one drain is what accepted the settings that break.
    #[test]
    fn budgets_a_drain_for_each_of_the_two_flips_in_between() {
        let runway = |every: &str| {
            let mut value = rotation();
            value["every"] = serde_json::json!(every);
            let r: Rotation = serde_json::from_value(value).expect("it reads");
            r.runway()
        };
        // Two drains at the ceiling, two periods, and room for the calls.
        assert_eq!(runway("30m"), 2 * (30 * MINUTE + MAX_TTL) + MARGIN_MS);
        // Which is more than a day longer than budgeting one drain would be.
        assert!(runway("30m") > 2 * 30 * MINUTE + MAX_TTL + MARGIN_MS + MAX_TTL - MINUTE);

        // The case that gave it away: 26h passes a one-drain budget at this
        // period, for a slot that can need about 49h.
        const { assert!(26 * HOUR > 2 * 30 * MINUTE + MAX_TTL + MARGIN_MS) };
        let mut value = rotation();
        value["lifetime"] = serde_json::json!("26h");
        check(&value).expect_err("26h passed the old bound and is refused now");
    }

    /// The cron fires one `every` apart, so a turn that insisted on the full
    /// period would skip whenever it arrived a moment early — and wait another
    /// whole period, halving the rate.
    #[test]
    fn comes_due_a_little_before_the_cron_that_carries_it() {
        let at = |every: &str, lifetime: &str| {
            let mut value = rotation();
            value["every"] = serde_json::json!(every);
            value["lifetime"] = serde_json::json!(lifetime);
            let r: Rotation = serde_json::from_value(value).expect("it reads");
            r.due_after()
        };
        // Comfortably inside the period, so jitter can't cost a turn...
        assert_eq!(at("30m", "7d"), 30 * MINUTE - MARGIN_MS);
        assert_eq!(at("1h", "7d"), HOUR - MARGIN_MS);
        // ...and never more than halfway, so two turns in quick succession
        // still can't rotate twice.
        for every in ["30m", "1h", "12h"] {
            let after = at(every, "30d");
            let period = parse_duration(every).unwrap();
            assert!(after >= period / 2 && after < period, "{every}");
        }
    }

    /// The barrier is a property of the stores involved, not of the period,
    /// so it doesn't move with `every` — and it is judged against the
    /// secret's own `modified` in [`crate::rotate`], not folded into
    /// [`Rotation::due_after`]. Folding it in there would measure it from the
    /// token's timestamp, which is written before the secret is, and so would
    /// start the clock early by exactly the stretch it exists to cover.
    #[test]
    fn holds_the_ledger_barrier_apart_from_the_period() {
        let at = |every: &str| {
            let mut value = rotation();
            value["every"] = serde_json::json!(every);
            let r: Rotation = serde_json::from_value(value).expect("it reads");
            (r.due_after(), r.barrier())
        };
        let (_, barrier) = at("30m");
        assert_eq!(barrier, 2 * MINUTE, "a minute each for the two delays");
        for every in ["1m", "2m", "30m", "1h", "12h"] {
            assert_eq!(at(every).1, barrier, "{every} should not move it");
        }
        // And it outlasts the shortest period anyone can ask for, which is
        // why it has to be its own check rather than a floor on the rate.
        assert!(barrier > MIN_EVERY);
    }
}
