# cloudflare-sts Terraform module

> The Terraform / OpenTofu half of [cloudflare-sts](../..): deploys the released
> broker, a Rust Worker, to Cloudflare, with its bindings, hourly cleanup cron, and
> a workers.dev URL (or, optionally, a custom domain). No `wrangler` or local
> build is needed.

```hcl
module "cloudflare_sts_api" {
  source = "git::https://github.com/cf-contrib/cloudflare-sts.git//deployment/terraform?ref=v0.23.2" # x-release-please-version

  account_id              = var.account_id
  hostname                = "cloudflare-sts-api.example.workers.dev"
  cloudflare_token_secret = { secret_store_id = var.secret_store_id, secret_name = "cloudflare-sts-cloudflare-token" }

  oidc_providers = [
    {
      name   = "com.github.actions"
      issuer = "https://token.actions.githubusercontent.com"
    },
  ]

  profiles = [
    {
      name = "example-org/app:ci.deploy"
      token = { policies = [{
        permissions = ["Workers Scripts Write"]
        resources   = { "com.cloudflare.api.account.${var.account_id}" = "*" }
      }] }
    },
  ]

  # Who gets what: a permit for every provider (pinning your org) and profile.
  cedar_policy = file("${path.module}/policy.cedar")
}

output "cloudflare_sts_api_url" {
  value = module.cloudflare_sts_api.url
}
```

The module is released with the action and the broker from the same tag, and
by default deploys the broker of the release its `ref` points to.

## Prerequisites

- Terraform or OpenTofu >= 1.9.
- The **Cloudflare token**, an account-owned API token with
  **Account API Tokens Write** (see the [broker's README](../../crates/cloudflare-sts-api#deploy)),
  stored in [Secrets Store](https://developers.cloudflare.com/secrets-store/) (open beta).
  If any profile has a `bucket`, the token also needs R2 permissions
  covering what it delegates: it creates their credentials and is
  their parent (see [Buckets](../../crates/cloudflare-sts-api#buckets)).
  If any profile has an `access`, it also needs **Access: Service Tokens Write**
  (see [Access service tokens](../../crates/cloudflare-sts-api#access-service-tokens)).
- A separate API token for *deploying*, exported as `CLOUDFLARE_API_TOKEN`, with:
  - **Account → Workers Scripts: Edit**
  - **Account → Secrets Store: Edit**, to bind the Cloudflare token's secret
  - **Account → Workers KV Storage: Edit**, for the namespace that holds the policy (the
    `config` and `policy` keys): without it the apply fails with `Authentication error`
    (code `10000`) creating the namespace
  - **Zone → Workers Routes: Edit** on the broker's zone, only for a custom domain (not tested yet)

  The first two were enough for a workers.dev deploy in testing, before the policy moved to KV.
- (Optional) `GITHUB_TOKEN` if you hit anonymous GitHub API rate limits.

## Usage

```sh
# Store the Cloudflare token once. Wrangler prompts for the value.
wrangler secrets-store store list --remote     # note the store ID
wrangler secrets-store secret create <store-id> --name cloudflare-sts-cloudflare-token --scopes workers --remote

$EDITOR main.tf                                # oidc_providers and profiles; see Policy below

export CLOUDFLARE_API_TOKEN=...                # deploy token, not the broker's Cloudflare token
tofu init
tofu apply
curl -fsS "$(tofu output -raw cloudflare_sts_api_url)/health/ready"   # 500 if the policy is wrong, 503 if a secret can't be read
```

Terraform only references the secret by store ID and name. The token's value
never enters Terraform state or the plan. Rotate it by replacing the secret in
Secrets Store; the broker reads it on every request.

### Checking it's ready

The module doesn't check the broker itself. To have every plan and apply warn
when it isn't ready, add
[terraform-http-check](https://github.com/tf-contrib/terraform-http-check)
beside it:

```hcl
module "cloudflare_sts_api_ready" {
  source = "git::https://github.com/tf-contrib/terraform-http-check.git?ref=v0.1.0"

  url  = "${module.cloudflare_sts_api.url}/health/ready"
  hint = "503 if a secret can't be read, 500 if a binding or the policy is wrong. Workers Logs says why (event unready or misconfigured)."
}
```

A secret Secrets Store won't hand over then shows up in your apply, not in the
first job that asks for a token. It's a warning, never an error, and gives up
within about 25s on a broker it can't reach. Leave it out where plans can't
reach the broker, such as runners whose egress is allowlisted.


## URL

`hostname` decides where the broker is served. It's bare and lowercase: no
scheme, port or path.

- A `*.workers.dev` hostname serves it on workers.dev. It must be
  `<worker_name>.<subdomain>.workers.dev`, with your account's subdomain: find it
  in the dashboard under Workers & Pages, or with
  `GET /accounts/<account_id>/workers/subdomain`. Leave `zone_id` unset.
- Any other hostname is a custom domain and needs `zone_id`. The broker is then
  served on that domain only, and workers.dev is disabled.

Either way the broker is reachable on exactly one URL, the `url` output, which is also the OIDC audience.

## Policy

The policy is three variables and a Cedar file (see the [broker's
README](../../crates/cloudflare-sts-api#policy)): what the broker trusts and
hands out, as HCL, and who gets it, as Cedar.

- `oidc_providers`: the OIDC issuers the broker trusts. Typed, and checked at
  plan time. `audience` defaults to the broker's URL, which is what the action
  asks for. For people signing in through Cloudflare Access, see
  [People](#people).
- `profiles`: what callers may get. Untyped, because a token policy's
  `resources` are flat in one profile and nested in another, as Cloudflare
  takes them; the plan checks each has a name, and the broker checks the rest.
  `forward_claims` names the caller's claims the audit log shows.
- `defaults`: the TTLs of profiles that don't set their own.
- `cedar_policy`: who gets what, as Cedar text. It must permit
  `Admit::Action::"<provider>"` for every provider, pinning your organization,
  and `Profile::Action::"<name>"` for every profile, each policy with an `@id`.
  The broker refuses a policy that leaves one out, so a typo in a name is an
  error, not a silent deny.

The module fills in the rest: the configuration's `version`, and its `issuer`,
the broker's URL.

```hcl
  oidc_providers = [{
    name   = "com.github.actions"
    issuer = "https://token.actions.githubusercontent.com"
  }]

  profiles = [
    {
      name = "example-org/app:ci.deploy"
      token = { policies = [{
        permissions = ["Workers Scripts Write"]
        resources   = { "com.cloudflare.api.account.${var.account_id}" = "*" }
      }] }
    },
    {
      name = "terraform-state" # every repo gets its own prefix in one shared bucket
      bucket = {
        name       = "org-terraform-state"
        permission = "object-read-write"
        prefixes   = ["{repository_owner_id}/{repository_id}/"] # filled in by the broker, per job
      }
    },
  ]

  cedar_policy = file("${path.module}/policy.cedar")
```

with `policy.cedar` next to it, a plain Cedar file your editor and `cedar
validate` can read, and whose diff is the review:

```cedar
@id("admit-github")
permit (principal, action == Admit::Action::"com.github.actions", resource)
when { context.repository_owner_id == "100000001" };               // your org's numeric ID

@id("app-deploy")
permit (principal, action == Profile::Action::"example-org/app:ci.deploy", resource)
when { context.repository_id == "200000003" && context.ref == "refs/heads/main" };   // example-org/app

@id("state-from-main")
permit (principal, action == Profile::Action::"terraform-state", resource)
when { context.ref == "refs/heads/main" };
```

IDs rarely change, so writing them in the file is usually best. To take them
from data sources instead, use `templatefile` and wrap each value in
`jsonencode`, so it's a properly escaped Cedar string and can't change what
the policy means:

```hcl
  cedar_policy = templatefile("${path.module}/policy.cedar.tftpl", {
    owner_id = data.github_organization.org.id
  })
```

```cedar
when { context.repository_owner_id == ${jsonencode(tostring(owner_id))} };
```

A profile's name must match between `profiles` and the Cedar policy. The
broker checks it when it loads the policy, not Terraform when it plans, so a
typo fails closed (`500`, `/health/ready` says why) after the apply.

Bucket prefixes use the broker's own `{claim}` placeholders, which HCL leaves
alone. Don't write `${repository}`: Terraform would try to fill it in and fail
the plan.

The configuration is compact JSON under the key `config` of a Workers KV
namespace the module creates, and the Cedar policy is under `policy`, bound as
`CLOUDFLARE_STS_API_POLICY_KV`. It has no size
limit to speak of, so 50 repos' profiles fit. A policy change updates the key
and creates no Worker version, and takes effect within about two minutes: the
Worker holds it for a minute, and KV's edge cache can add another. It doesn't
roll back with the Worker. To cut off access at once, revoke the Cloudflare
token. See the [broker's README](../../crates/cloudflare-sts-api#bindings).

## People

People sign in with [cf-vault](https://github.com/cf-contrib/cf-vault) through an
identity provider that issues them an ID token. For Cloudflare Access, the
[`saas-oidc`](https://github.com/tf-contrib/terraform-cloudflare-access/tree/main/modules/saas-oidc)
module of terraform-cloudflare-access creates the application, a public client
with PKCE, and the policy that says who may sign in. Give the broker a provider
for it:

```hcl
module "cloudflare_access_saas_oidc" {
  source = "git::https://github.com/tf-contrib/terraform-cloudflare-access.git//modules/saas-oidc?ref=v0.1.0"

  account_id    = var.account_id
  team_name     = "example" # example.cloudflareaccess.com
  name          = "cloudflare-sts"
  redirect_uris = ["http://127.0.0.1:8250/callback"] # where cf-vault listens
  emails        = ["alice@example.com", "bob@example.com"]
}

module "cloudflare_sts_api" {
  # ...
  oidc_providers = [
    # ... CI's providers
    {
      name     = "com.cloudflare.access"
      issuer   = module.cloudflare_access_saas_oidc.issuer
      audience = module.cloudflare_access_saas_oidc.client_id # people's ID tokens' audience: the client they sign in as
    },
  ]

  profiles = [
    {
      name     = "infra-admins:tofu-plan"
      provider = "com.cloudflare.access"
      max_ttl  = "1h"
      bucket   = { name = "org-terraform-state", permission = "object-read-only" }
    },
  ]
}
```

In the Cedar policy, the provider's `Admit` permit pins the application's own
issuer (`context.iss`), and the profile's permit names the people, by `email`
(`["alice@example.com", "bob@example.com"].contains(context.email)`). Then, on
each person's machine:

```toml
# ~/.config/cf-vault/config.toml
[people]
type = "oauth2"
account_id = "<account id>"

[people.oauth2]
# Where to sign in: the same issuer as the broker's provider, and the client.
issuer    = "https://example.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client id>"
client_id = "<client id>"
# Access accepts offline_access (a refresh token) but does not list it
scopes = ["openid", "email", "offline_access"]

[people.oauth2.exchange]
token_endpoint      = "https://cloudflare-sts-api.example.com/oauth/token"
revocation_endpoint = "https://cloudflare-sts-api.example.com/oauth/revoke"
scopes              = ["infra-admins:tofu-plan"]
```

```sh
cf-vault login -p people
cf-vault exec -p people -- tofu plan
```

Access decides who can sign in; the broker's profiles decide what each person
gets. Keep people's profiles to what they need locally, such as read-only
state, and leave applies to CI.

Upgrading from the Access module that was in this repo (before v0.18.0):

- Switch its `source` to the one above.
- Add `name = "cloudflare-sts"` and
  `redirect_uris = ["http://127.0.0.1:8250/callback"]`, which were its
  defaults.
- Replace `module.<name>.provider` with the provider above.
- If you rename the module block, add a `moved` block from its old address, so
  the application, and with it its client ID and issuer, stays.

## Upgrading and pinning

The module's `ref` pins the broker too: `?ref=vX.Y.Z` deploys that release's
Worker. To upgrade, bump the `ref`, run `tofu init -upgrade`, then `apply` to
upload a new Worker version and shift all traffic to it. Keep the action's
version in your workflows on the same release.

A release has the Worker's two modules, `index.js` and the wasm (as base64 text,
`index_bg.wasm.base64`), and a `SHA256SUMS` of them. The plan
fails if a download doesn't match `SHA256SUMS`. To pin the artifacts too, set
`checksums_sha256` to the SHA-256 of the release's `SHA256SUMS`:

```sh
curl -fsSL https://github.com/cf-contrib/cloudflare-sts/releases/download/v0.23.2/SHA256SUMS | sha256sum # x-release-please-version
```

Set `release_tag = "latest"` to track the newest release instead.

With `token_rotation` set, `release_tag` must name a release that carries the
rotator. The rotator and the broker's mint ledger ship from one tag, so a
release without the rotator is also a broker that records none of the R2
credentials it mints — and rotation reads exactly those records to decide when
a slot is safe to roll. The module checks the release's assets by name and
fails the plan if they aren't there, so rolling the broker back under a live
rotator is refused rather than silently unsafe.

Upgrading from 0.22: the Worker no longer has a signing key, so delete any
`signing_key_secret` you passed and the secret it named, and drop `audience`
from profiles (use `access` to reach an application behind Access). A provider
for people has no `client_id`: its `audience` is the client ID. See the
[broker's README](../../crates/cloudflare-sts-api#migration-from-022).

Upgrading from cf-sts (before v0.18.0): the Worker's bindings are now
`CLOUDFLARE_STS_API_*` (were `CF_STS_API_*`), minted tokens are named
`cloudflare-sts:…`, and the R2 token type is
`urn:cloudflare-sts:params:oauth:token-type:r2_credentials`. Nothing takes the
old names. `worker_name` now defaults to `cloudflare-sts-api`: if you relied on
the default, set `worker_name = "cf-sts"` to keep the Worker, and with it its
workers.dev URL, which is the OIDC audience. Revoke and the cleanup no longer
touch `cf-sts:*` tokens; the ones left expire on their own, or delete them in
the dashboard. From cf-oidc-exchange (before v0.14.0), the same holds for its
`CF_OIDC_EXCHANGE_API_*` bindings, `cf-oidc:*` tokens and
`worker_name = "cf-oidc-exchange"`.

To deploy a build of your own (an unreleased branch, a fork), build the Worker
and set `worker_dir` to the result. Nothing is downloaded then:

```sh
cd crates/cloudflare-sts-api
worker-build --release   # worker_dir = ".../crates/cloudflare-sts-api/build"
```

With `token_rotation` set, build the rotator too. `rotator_worker_dir` defaults
to the same build directory under the sibling crate — `worker_dir` of
`.../crates/cloudflare-sts-api/build` makes it
`.../crates/cloudflare-sts-cron/build` — so a pair built in place needs nothing
said about it:

```sh
cd crates/cloudflare-sts-cron
worker-build --release
```

## Inputs

| Variable | Required | Default | Description |
|---|---|---|---|
| `account_id` | yes | | Cloudflare account ID. The broker runs here and mints tokens for it. |
| `hostname` | yes | | `<worker_name>.<subdomain>.workers.dev`, or a custom domain. |
| `zone_id` | for a custom domain | `null` | Zone ID of the zone holding a custom-domain `hostname`. |
| `cloudflare_token_secret` | yes | | `{ secret_store_id, secret_name }` of the Secrets Store secret holding the Cloudflare token. With a profile's `bucket`, the token also needs R2 permissions covering what it delegates. |
| `oidc_providers` | yes | | The OIDC issuers the broker trusts: `{ name, issuer, audience?, jwks_uri?, typ? }` each. `audience` defaults to the broker's URL; for [people](../../crates/cloudflare-sts-api#people) it is the client they sign in as. See [Policy](#policy). |
| `profiles` | yes | | What callers may get, in the configuration's format: `name`, `provider`, `forward_claims`, `token`, `bucket`, `access`, `ttl`, `max_ttl`, `enabled`. See [Policy](#policy). |
| `cedar_policy` | yes | | Who gets what: Cedar text with a permit for `Admit::Action::"<provider>"` for every provider, pinning your org, and `Profile::Action::"<name>"` for every profile, each with an `@id`. See [Policy](#policy). |
| `defaults` | no | `{}` | `{ ttl?, max_ttl? }`: the TTLs of profiles that don't set their own. |
| `worker_dir` | no | `null` | A local build (`index.js`, `index_bg.wasm`) to deploy instead of a release. |
| `release_tag` | no | the module's release | Release to deploy, or `latest`. |
| `checksums_sha256` | no | `null` | Expected SHA-256 of the release's `SHA256SUMS`. |
| `worker_name` | no | `cloudflare-sts-api` | Worker script name. |
| `worker_compatibility_date` | no | `2026-08-15` | Workers compatibility date. |
| `token_rotation` | no | `null` | Roll the broker's Cloudflare token, with a second cron-only Worker. `{ every?, lifetime?, accept_overlapping_turns?, slots, rotator_token_secret }`. See [Rotating the broker's token](#rotating-the-brokers-token). |
| `rotator_worker_name` | no | `cloudflare-sts-cron` | Worker script name for the rotator. |
| `rotator_worker_dir` | no | the same build directory under `cloudflare-sts-cron` | A local build of the rotator to deploy instead of a release. |

## Rotating the broker's token

The broker's Cloudflare token is its one credential with no end. Set
`token_rotation` and the module deploys a second Worker, the **rotator**, which
alternates the broker between two tokens you create. Leave it `null` and
nothing is deployed and nothing changes.

```hcl
token_rotation = {
  every    = "30m" # how often the active token is replaced; the cron is generated from this
  lifetime = "7d"  # how long each one is given when it is prepared

  # Two tokens you create by hand, once. See below.
  slots = {
    a = "<token-id>"
    b = "<token-id>"
  }

  # The rotator's own token. NOT the broker's, and neither slot.
  rotator_token_secret = {
    secret_store_id = "<secrets-store-id>"
    secret_name     = "cloudflare-sts-rotator-token"
  }
}
```

### Why two tokens, and why you make them

Only one is in the secret at a time. The rotator rolls the *idle* one, pushes
its expiry out, writes it into the secret, and they swap. The token the broker
is holding is never written to.

You create them because nothing else can. A Cloudflare token may not grant
**Account API Tokens Write** to a token it creates, so a rotator that minted its
own successors could never give them the permission to go on rotating. Rolling
in place avoids the problem completely: the policies come along untouched, so
nothing is ever being granted.

Both must carry exactly the permissions the broker needs, and **both must grant
the same things as each other**. The rotator refuses to touch either while they
differ — that's what makes editing them safe — but a pair that never matches
never rotates.

### It gets its own token, on purpose

Writing Secrets Store needs **Secrets Store Write**, and the point of a
separate Worker is that the permission doesn't land on the credential the
broker reads on every public request. `rotator_token_secret` must therefore be
a different secret from `cloudflare_token_secret`; the module refuses a plan
where they're the same.

The rotator's token needs **Account API Tokens Write** and **Secrets Store
Write**, and nothing else. It does *not* need the broker's own permissions:
rolling a token in place never restates its policies.

```sh
wrangler secrets-store secret create "$STORE_ID" \
  --name cloudflare-sts-rotator-token --scopes workers --remote
```

It must also not *be* either slot — rolling the token it is calling with would
cut it off from Cloudflare with nothing able to put it back. The module can't
check that, because Secrets Store names the token and its ID is never in
Terraform's hands, so the rotator asks `tokens/verify` who it is and refuses
the turn itself.

### Write the secret once, with a comment

This is a one-time step, and rotation won't start without it.

The rotator cannot read a secret's value — Secrets Store doesn't hand values
back, which is the point of it. So the secret's **comment** is how it knows
which of the two slots the broker is currently using:

```
active slot <slot id> — written with the value by cloudflare-sts-cron, do not edit
```

Put one slot's value into `cloudflare_token_secret`, and set that comment naming
the slot you used. For a secret that doesn't exist yet:

```sh
wrangler secrets-store secret create "$STORE_ID" \
  --name cloudflare-sts-cloudflare-token --scopes workers --remote \
  --comment "active slot $SLOT_A_ID — written with the value by cloudflare-sts-cron, do not edit"
```

or, for one that does — `secret list` gives you the `--secret-id`:

```sh
wrangler secrets-store secret update "$STORE_ID" --secret-id "$SECRET_ID" --remote \
  --comment "active slot $SLOT_A_ID — written with the value by cloudflare-sts-cron, do not edit"
```

Leave `--value` off both and wrangler prompts for it, which keeps the token out
of your shell history.

Until the comment is there, the rotator changes nothing and says so every turn —
it will not guess, because guessing wrong is a one-in-two chance of rolling the
live credential.

From then on the rotator writes that comment itself, in the same `PATCH` as the
value. Secrets Store applies a patch whole or refuses it whole, so the value
and the record of which slot it came from can never come apart. That one field
is why the rotator keeps no state of its own.

> If you later write the secret by hand, set the comment too. A `PATCH`
> carrying only a value keeps the comment it finds, leaving the marker naming
> the wrong slot. Nothing detects that directly — but the slot it wrongly calls
> idle is the one the broker is really minting from, so the drain check refuses
> it and the rotation stalls rather than killing a live credential.

### The mint ledger

Rolling a token kills every R2 credential it fathered, immediately, and
Cloudflare offers no way to list or revoke those credentials. So the broker
records each one before it mints, in the KV namespace it already keeps its
policy in, and the rotator reads those records to tell when a slot is safe to
roll.

This is the broker's only part in rotation, and the only change turning it on
makes to the broker at all. Leaving `token_rotation` unset leaves the broker
exactly as it was: the module adds the `CLOUDFLARE_STS_API_LEDGER_KV` binding
only when rotation is configured, and a broker without it keeps no ledger, so
neither of the costs below is charged to a deployment that didn't ask for
rotation. Setting `token_rotation` adds the binding in the same apply that
creates the rotator, so the two never disagree about whether a ledger is being
kept.

Alongside it the module binds `CLOUDFLARE_STS_API_LEDGER_HEARTBEAT`, the
lifetime of the `ledger:alive` key the broker refreshes on each hourly cron to
say it is still keeping records. The value is derived from the broker's own
cron period rather than configured — three periods, so two runs can be missed
before it lapses — because a lifetime that didn't follow the cadence refreshing
it would either expire under a healthy broker or outlive a dead one. The broker
refuses to start if this is missing while the namespace is bound.

**Turning rotation off and on again is safe, and needs nothing from you.** The
module owns the `ledger:epoch` key — the marker saying how far back the
broker's records reach — so disabling rotation destroys it along with the
rotator. That matters because a broker without the ledger binding goes on
minting R2 credentials and recording none of them: an epoch that survived the
disabled interval would tell a re-enabled rotator its records were complete
across a stretch where nothing was written, and it would roll a slot whose
credentials from that stretch are still live. Destroying the key means
re-enabling always starts the 24-hour warm-up over, with no threshold to tune
and nothing to remember.

Two things follow:

- **A failed ledger write fails the request.** A credential the rotator can't
  see is one it's free to kill at any moment.
- **On the Workers Free plan this caps the broker at 1,000 R2 credentials a
  day** — one KV write each, against a 1,000/day limit that resets at 00:00
  UTC. On a paid plan it's 1M/month included, then $5/million.

### Bounds

Mirrored from the rotator's own guardrails, so a bad setting is a plan error
rather than a Worker that refuses its settings an hour later:

- `every` at least `1m`, and at least `15m` unless
  `accept_overlapping_turns` is set.
- `lifetime` more than `2 × (every + 24h) + 5m`, and at most `365d`.
- `slots.a` and `slots.b` are token IDs, and are not the same token.

The `lifetime` bound is the one that matters. Each slot is written only at its
own preparation, and **two** flips sit between one preparation and the next —
the other slot's, then its own. Either can sit waiting for a drain before it
can happen, and the `24h` is the broker's own cap on a profile's `max_ttl`,
which bounds that wait. So both waits have to be paid for, not one: at a
half-hour period that is about 49 hours, and a 26h `lifetime` — which clears a
one-drain budget comfortably — leaves a slot expiring before anything can write
to it again.

A slot that runs out in between **expires, and an expired token cannot be
revived** — `PUT` answers `Token not found` while `GET` still describes it — so
both would have to be built again by hand.

The error message names a duration that would have worked.

### The 15-minute floor, and how to go below it

Nothing serializes rotation turns. Two running at once can both decide to
prepare the same slot, and the dangerous part is the *roll*: if the other turn
published that slot first and the broker has minted from it, the roll revokes
those credentials.

What rules that out is the platform, not this module. A Cron Trigger
invocation is capped at **fifteen minutes of wall time** — the runtime ends
the turn there whatever it was doing — so a second turn cannot start while the
first is still alive. At `every` of 15m or more, including the 30m default,
two turns never overlap and the race is unreachable rather than merely narrow.

Below fifteen minutes it is reachable again, so the module refuses the plan
unless you say you know:

```hcl
token_rotation = {
  every                    = "10m"
  accept_overlapping_turns = true
  # ...
}
```

Check first that it buys anything. The rate that actually happens is the
longer of `every`, your longest `max_ttl`, and the two-minute ledger barrier,
so a shorter `every` does nothing at all unless your credentials are
short-lived too. Where it is a real setting — a small `max_ttl` and a genuine
need to roll faster — this is how to ask for it.

### `every` is the cron

The cron trigger is generated from `every`, so there is no second place for the
period to be written and no way for the two to disagree. `every = "30m"`
produces `7,37 * * * *`; `"1h"` produces `37 * * * *`; `"6h"` produces
`37 0,6,12,18 * * *`. The `:37` offset keeps it clear of the broker's hourly
cleanup at `:17`.

That constrains what `every` can be: a whole number of minutes dividing an hour
(`1m`, `2m`, `5m`, `10m`, `15m`, `20m`, `30m`) or of hours dividing a day (`1h`,
`2h`, `3h`, `4h`, `6h`, `8h`, `12h`, `24h`). Anything else is refused at plan
time rather than quietly rounded to whatever the trigger happened to say.

It remains a **ceiling, not a promise**. A slot can only be rolled once every
credential it fathered has expired, which takes up to your longest `max_ttl`
after it stops being active, and no flip happens within two minutes of the
previous handover regardless — the ledger is eventually consistent, and that
is how long a mint made just before that handover may take to become visible.
So the period that actually happens is `max(every, max_ttl, 2m)`, and setting
`every` below either is a way of saying "as often as draining allows" — the
rotator logs the deferral rather than treating it as a fault.

### Changing which secret the broker uses

Nothing special. The rotator keeps no record of which secret it was pointed at,
because it keeps no records at all — it reads the secret the settings name, and
acts on what the comment says. Point `cloudflare_token_secret` somewhere else
and the next turn simply reads the new one.

The new secret does need the comment, as above. A secret with no marker is one
the rotator refuses rather than guesses at.

### Watch for this one line

```
{"event":"rotation.slot_running_out","slot":"...","hours_left":...}
```

A slot that is no longer being rotated will eventually expire, and that is
unrecoverable. This fires on every turn where it's true — including frozen and
draining ones, which is exactly when it creeps up — and a full rotation-runway
before the token actually dies, so at normal settings it's days of warning.

### Upgrading an existing deployment

Two applies, in this order:

```sh
tofu apply                             # upgrade the broker, token_rotation still null
tofu apply -var-file=rotation.tfvars   # then add token_rotation
```

The first is only needed if you're also moving to a release that ships the
rotator; after that, adding `token_rotation` is a single apply. The rotator has
no Durable Object, so it deploys in one step — a Worker that binds one can't,
because the class has to exist before a version can bind it.

Turning rotation on changes nothing about the broker: no new binding, no new
setting. It records its mints into the namespace it already has, whether or not
a rotator is reading them — which is why the Free-plan write limit above
applies either way.

> [!NOTE]
> **The first rotation after an upgrade waits a day, by itself.**
>
> The ledger only knows about mints made by a broker that writes it. If either
> slot was used by the *previous* version, the credentials it handed out are
> not in the namespace, and nothing can put them there — they are
> unenumerable. An empty ledger from such a broker is indistinguishable from a
> drained slot.
>
> This is handled rather than left to you. The broker writes a `ledger:epoch`
> key and never moves it — on each recorded mint, and on its hourly cron, so a
> deployment serving no requests still gets one. The rotator refuses to
> **roll** anything until that key is 24 hours and five minutes old: the
> broker's own ceiling on `max_ttl`, plus room for a request still running on
> the previous version when the key was written. Slots are still kept from
> expiring while it waits — a turn that cannot roll extends either slot that
> comes within a rotation's runway of its expiry.
>
> Counted from the apply that enabled rotation, add however long the broker
> takes to replace the placeholder this module plants — its next exchange or
> its next hourly cron — so budget about 25 hours. The wait shows up as
> `rotation.ledger_warming` and ends on its own.
>
> The `lifetime` bound below governs the expiry the rotator *sets*, not the one
> the hand-made pair starts with, and nothing is extending them during the
> warm-up. Create them with at least `lifetime` on the clock, or they can
> expire before the first rotation — which cannot be undone.
>
> This assumes the module's own deployment, which puts one version on 100% of
> traffic. A hand-made gradual rollout leaves the old version minting
> unrecorded for as long as it lasts; finish one before enabling rotation.
>
> You can still skip it the old way — give the rotation two tokens the
> upgraded broker has used and the old one never did — but you no longer have
> to time anything.

See the [rotator's README](../../crates/cloudflare-sts-cron) for what it logs
and what it can't do.

## Outputs

| Output | Description |
|---|---|
| `url` | The broker's URL: use it as the action's `url`. It's the policy's `issuer`, and providers' `audience` unless they name another. |
| `worker_name` | The Worker's script name. |
| `release_tag` | The release deployed, or `local` with `worker_dir`. |
| `worker_modules_sha256` | SHA-256 of each module the Worker version uploads, `index.js` and `index_bg.wasm` (of the wasm's base64 text). The plan shows the modules themselves only as `(sensitive value)`: this says which one changed. |

## Notes

- Workers Logs is enabled so the audit log is kept. Add Logpush if you need it
  for longer.
- Worker bindings are reset on every version upload, so every binding the broker
  needs is declared here.
- `tofu test` plans the module with mocked providers (no credentials needed) and
  checks the bindings (the Cloudflare token's),
  both URL modes and the `hostname` and `zone_id` checks, local artifacts,
  checksums, and the policy built from its variables: what it fills in, what it
  leaves out, and its size.

## Tests

```sh
cd deployment/terraform
tofu init && tofu test      # 41 passed
```

Everything is `command = plan` against mocked providers, so no Cloudflare
credentials are involved and nothing is created.

### A test that only passes under OpenTofu

`tofu test` passes all 41. `terraform test` fails exactly one —
`rotator_is_its_own_worker_with_its_own_token` — and it is worth knowing why,
because the failure says nothing about the module.

That run has four assertions. The one that fails checks the rotator's ledger
binding points at the *same* KV namespace the broker uses:

```hcl
condition = anytrue([
  for b in cloudflare_worker_version.rotator[0].bindings :
  b.name == "CLOUDFLARE_STS_CRON_LEDGER_KV" && b.type == "kv_namespace" &&
  b.namespace_id == cloudflare_workers_kv_namespace.policy.id
])
```

Terraform (checked on 1.9.8 and 1.17.3) refuses it:

```
Error: Unknown condition value
  │ cloudflare_worker_version.rotator[0].bindings is list of object with 4 elements
  │ cloudflare_workers_kv_namespace.policy.id is a string

Condition expression could not be evaluated at this time. This means you have
executed a `run` block with `command = plan` and one of the values your
condition depended on is not known until after the plan has been applied.
```

Which is correct, and the honest reading is that OpenTofu is the lenient one
here rather than Terraform being wrong. The namespace does not exist yet at
plan time, so its `id` is unknown; the binding's `namespace_id` is therefore
unknown too, and `anytrue` over a list whose only candidate element is unknown
is itself unknown. Terraform treats an unknown condition as un-evaluable and
fails the run. OpenTofu 1.13.11 lets it through.

**So: run the suite with `tofu`.** Under `terraform` expect `24 passed, 1
failed, 16 skipped` — the 16 skips are the runs after the failure, not
separate problems.

What it would take to fix rather than document: give the KV namespace a known
`id` at plan time with an `override_resource` block, so the comparison has two
known operands. That is a change to the test, not to the module, and it has
not been made — the assertion is pulling its weight under OpenTofu, which is
what CI runs.

The module itself declares a floor of Terraform/OpenTofu >= 1.9 and is not
affected: this is a test-harness difference, reachable only by `terraform
test`, never by `terraform plan` or `apply`.
