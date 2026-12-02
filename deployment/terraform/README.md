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
| `token_rotation` | no | `null` | Roll the broker's Cloudflare token on a period, with a second cron-only Worker. `{ every?, overlap?, rotator_token_secret }`. See [Rotating the broker's token](#rotating-the-brokers-token). |
| `rotator_worker_name` | no | `cloudflare-sts-cron` | Worker script name for the rotator. |
| `rotator_worker_dir` | no | the same build directory under `cloudflare-sts-cron` | A local build of the rotator to deploy instead of a release. |
| `rotator_state_backend` | no | `sqlite` | Storage backend for the rotator's Durable Object class: `sqlite` or `key_value`. Fixed at the first apply. See [State backend](#state-backend). |

## Rotating the broker's token

The broker's Cloudflare token is its one credential with no end. Set
`token_rotation` and the module deploys a second Worker, the **rotator**, which
replaces that token on a period. Leave it `null` and nothing is deployed and
nothing changes.

```hcl
token_rotation = {
  every   = "30d" # how old the broker's token may get
  overlap = "25h" # how long the one it replaces stays alive after it goes quiet

  # The rotator's own token. NOT the broker's.
  rotator_token_secret = {
    secret_store_id = "<secrets-store-id>"
    secret_name     = "cloudflare-sts-rotator-token"
  }
}
```

### It gets its own token, on purpose

Writing Secrets Store needs **Secrets Store Write**, and the point of a
separate Worker is that the permission doesn't land on the credential the
broker reads on every public request. `rotator_token_secret` must therefore be
a different secret from `cloudflare_token_secret`; the module refuses a plan
where they're the same.

The rotator's token needs **Account API Tokens Write**, **Secrets Store
Write**, and whatever the broker's token holds — a token can't grant what its
creator lacks, and the rotator's job is to make copies of the broker's.

```sh
wrangler secrets-store secret create "$STORE_ID" \
  --name cloudflare-sts-rotator-token --scopes workers --remote
```

### Rename the broker's token first

This is a one-time step, and rotation won't start without it.

The rotator can't ask Cloudflare "which token is the broker's" — `tokens/verify`
answers "the token I am", and the rotator is a different token. It settles the
question by name: the broker's token must be named with the prefix the rotator
derives from the broker's URL.

Deploy with `token_rotation` set, let one cron turn run, and read the prefix
out of the `rotation.unidentified` line in Workers Logs. Rename the token in
`cloudflare_token_secret` to start with it. Renaming doesn't invalidate a
token. Until exactly one token matches, the rotator changes nothing and says so
every hour — it will not guess, because guessing wrong means copying the wrong
token into the broker's secret.

### Changing which secret the broker uses

The rotator writes down the secret its record is about. Everything else it
remembers is said in terms of that one — "the token the broker holds" means
the token *that* secret holds — so moving `cloudflare_token_secret` to a
different store or name makes the rest of the record meaningless: the token it
remembers belongs to the old secret, and rolling it would write a copy of that
token, carrying that token's permissions, over whatever the broker was given
in the new one.

It cannot notice by looking. A Secrets Store secret's value is not readable,
which is the same reason the handover has to be inferred from `last_used_on`.
So it compares against what it wrote down, and a turn whose secret has changed
logs `rotation.retargeted` and touches nothing.

Changing the secret on purpose therefore takes two steps: apply the change,
then clear the rotator's state so it identifies from the names which token the
new secret holds — which means the new token has to carry the prefix too. The
steps for clearing it are under [State backend](#state-backend); renaming the
`cloudflare_token_secret` *value*, or changing which token that secret holds,
is not this — only the store and name the module points at.

### Bounds

Mirrored from the rotator's own guardrails, so a bad period is a plan error
rather than a Worker that refuses its settings an hour later:

- `every` between `3d` and `365d`.
- `overlap` at least `24h5m` and at most half of `every`.

`overlap` has to outlive the longest-lived R2 credential the replaced token is
the parent of, because deleting it takes them with it; `24h` is the broker's
own cap on a profile's `max_ttl`.

### State backend

The rotator's state is a Durable Object. `rotator_state_backend` picks which
backend its class is created with:

| Value | When |
|---|---|
| `sqlite` (default) | Everyone. Available on the Workers Free plan, and the only backend a new namespace can normally be created with. |
| `key_value` | Only useful on an account that already has a key-value-backed namespace, which is the only kind permitted to create another. |

The rotator behaves identically on either. It uses only the key-value storage
API, which both backends serve, and never reaches for `storage.sql`.

> **Chosen once, at the first apply.** Cloudflare's storage type is immutable
> once the namespace exists: changing this afterwards is refused with
> `storage_type_mismatch`. Crossing over means deleting the namespace — and the
> rotator's record of what it is in the middle of — and re-provisioning. If you
> have no reason to pick, leave it alone.

If you do have to cross over, do it when the rotator has nothing in flight.
Every `rotation.done` line in Workers Logs carries an `outstanding` field
saying what the record still holds; the moment to act is when it reads
`nothing`.

```
{"event":"rotation.done","outstanding":"nothing"}                      ← safe
{"event":"rotation.done","outstanding":"a swap in flight"}             ← not
{"event":"rotation.done","outstanding":"a swap in flight, 1 token draining"}
```

`rotation.done` on its own does not say this, and neither does the absence of
`rotation.waiting`: a turn that has just swapped finishes with the swap
outstanding, because the handover is still to come, and `rotation.waiting`
doesn't appear until a handover is two hours overdue.

The cron can fire while you work, so take the rotator down first rather than
racing it — `token_rotation = null` and an apply removes the Worker and its
cron, and nothing can start a swap after that.

If the record is lost mid-swap anyway, nothing breaks and the broker keeps
serving on whichever token the secret holds — but rotation stops. The rotator
falls back to the names, finds the copy and the token it was replacing both
under the prefix, and refuses to guess, logging `rotation.unidentified` every
turn. Leave exactly one: see which one the secret holds, delete the other once
whatever R2 credentials it fathered have expired, and the next turn adopts it.

### Upgrading an existing deployment

Two applies, in this order:

```sh
tofu apply                        # upgrade the broker, with token_rotation still null
tofu apply -var-file=rotation.tfvars   # then add token_rotation
```

The first is only needed if you're also moving to a release that ships the
rotator; after that, adding `token_rotation` is a single apply. The broker is
not modified by turning rotation on — it gains no binding and no setting.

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
