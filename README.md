# cloudflare-sts

> A Security Token Service for Cloudflare. Keyless Cloudflare API access from
> GitHub Actions: a job trades its GitHub OIDC token for a short-lived,
> least-privilege Cloudflare API token, so no workflow stores a
> `CLOUDFLARE_API_TOKEN` secret.

[![CI](https://github.com/cf-contrib/cloudflare-sts/actions/workflows/ci.yml/badge.svg)](https://github.com/cf-contrib/cloudflare-sts/actions/workflows/ci.yml)
[![Rust (edition 2024)](https://img.shields.io/badge/Rust-2024-black?logo=rust)](https://www.rust-lang.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Nix Flake](https://img.shields.io/badge/Nix-Flake-5277C3?logo=nixos&logoColor=white)](https://wiki.nixos.org/wiki/Flakes)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> [!NOTE]
> **Pre-1.0.** The policy format and the broker API may still change between
> minor versions. cloudflare-sts fills a gap until Cloudflare trusts GitHub's OIDC
> issuer natively. When it does, swap the action and delete the broker.

```yaml
permissions:
  id-token: write

steps:
  - uses: cf-contrib/cloudflare-sts@v0.23.2 # x-release-please-version
    with:
      url: https://cloudflare-sts-api.example.com
      scopes: example-org/app:ci.deploy # one or more profiles, space-separated
  - run: npx wrangler deploy # CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID are set
```

| | Ships as | What it is |
|---|---|---|
| [`action`](action) | `uses: cf-contrib/cloudflare-sts@<version>` | The GitHub Action, in JavaScript with no runtime dependencies. Gets the job's OIDC token, exports the minted Cloudflare token, and revokes it at job end. |
| [`crates/cloudflare-sts-api`](crates/cloudflare-sts-api) | `index.js` + `index_bg.wasm.base64` in [Releases](https://github.com/cf-contrib/cloudflare-sts/releases) | The broker, a Cloudflare Worker written in Rust, in your account. Checks the OIDC token against your policy, and mints the Cloudflare token, R2 credentials or an Access service token. |
| [`crates/cloudflare-sts-sdk`](crates/cloudflare-sts-sdk) | A Rust crate in this workspace; not published | The broker's HTTP API: its [TypeSpec](crates/cloudflare-sts-sdk/openapi/sts/v1/stsv1.tsp), the OpenAPI document compiled from it, and the types, server traits and client generated from it; hand-written beside them, the health endpoints. The Worker builds on it. |
| [`deployment/terraform`](deployment/terraform) | `//deployment/terraform?ref=<version>` | Deploys the released Worker with your policy, its bindings and its cron. |

The action and the broker, with its Terraform module, are released together from one tag, so deploy the broker from the release whose action you use. The action talks only to the broker, never to the Cloudflare API.

**Upgrading from 0.22:** the action's `profile` input is now `scopes`, and the broker no longer issues tokens of its own or lists sign-in providers. See the [migration table](crates/cloudflare-sts-api#migration-from-022).

People on their own machines use [cf-vault](https://github.com/cf-contrib/cf-vault): it signs in through your identity provider, trades the ID token at this broker, runs a command with the credentials and revokes the token when it exits. This repository no longer ships a command-line client.

The broker takes OIDC tokens from any issuer you list: GitHub Actions, GitLab CI, HCP Terraform, or, for people, an identity provider such as [Cloudflare Access](crates/cloudflare-sts-api#people). Who gets what is in a [Cedar](https://www.cedarpolicy.com) policy, and what each profile hands out in a TOML configuration.

## How it works

```mermaid
sequenceDiagram
    participant Job as GitHub Actions job
    participant OIDC as GitHub's OIDC issuer
    participant Broker as cloudflare-sts-api (Worker)
    participant CF as Cloudflare API

    Job->>OIDC: 1. request an OIDC token (aud = the action's url)
    OIDC-->>Job: JWT
    Job->>Broker: 2. POST /oauth/token (RFC 8693, the JWT as subject_token, the profiles as scope)
    Broker->>OIDC: metadata and keys (cached)
    Broker->>Broker: 3. verify the JWT, check the Cedar policy, pick the profile
    Broker->>CF: 4. look up permission groups, create the token (expires_on)
    CF-->>Broker: token
    Broker-->>Job: access_token, token_id, account_id
    Note over Job: 5. mask and export CLOUDFLARE_API_TOKEN<br/>and CLOUDFLARE_ACCOUNT_ID for later steps
    Job->>Broker: 6. POST /oauth/revoke (RFC 7009, the post step)
    Broker->>CF: verify it, check it's a cloudflare-sts token, delete it
    Note over Broker,CF: an hourly cron deletes expired cloudflare-sts:* tokens
```

The only long-lived credential is the broker's **Cloudflare token**: an account-owned token with **Account API Tokens Write**, plus R2 permissions if profiles hand out [prefix-limited R2 credentials](crates/cloudflare-sts-api#buckets), and **Access: Service Tokens Write** if they hand out [Access service tokens](crates/cloudflare-sts-api#access-service-tokens) (e.g. one shared Terraform-state bucket, each repo limited to its own prefix). It lives in Cloudflare Secrets Store, bound to the Worker, so it never passes through Terraform or CI and never leaves the Worker.

## Do you need it?

A stored `CLOUDFLARE_API_TOKEN` never expires unless someone rotates it. It's usually over-scoped, anyone who can run a workflow that reads it can exfiltrate it, and nothing links a job to what the token did.

| Approach | Secret in GitHub | Token lifetime | Notes |
|---|---|---|---|
| API token as a GitHub secret | yes | long-lived | The status quo |
| Token in AWS/GCP Secret Manager, read via their OIDC | no | long-lived | Fine if you already use AWS/GCP; the Cloudflare token is still long-lived |
| [bounded-systems/cf-oidc-token-broker](https://github.com/bounded-systems/cf-oidc-token-broker) | no | short-lived | Same idea. The policy is code you edit and redeploy |
| **cloudflare-sts** | **no** | **short-lived** | Declarative policy, prebuilt release, automatic revoke |

If a stored secret is acceptable to you, it's less to run.

## Quick start

1. **Create the Cloudflare token.** In the Cloudflare dashboard, create an account-owned API token with **Account API Tokens Write** (plus R2 permissions for [buckets](crates/cloudflare-sts-api#buckets)), and store it in Secrets Store.
2. **Write a policy** that says which repos, branches and environments get which permissions. See the [broker's README](crates/cloudflare-sts-api#policy).
3. **Deploy the broker** with the [Terraform module](deployment/terraform), on workers.dev (a custom domain is optional), then check that `<url>/health/ready` returns `200`: the policy was accepted and the secrets can be read.
4. **Add the action** to a job with `permissions: id-token: write`. See the [action's README](action).

## Upgrading to a release with the mint ledger

**If you don't use token rotation, nothing changes.** The broker is bound to
the mint ledger only when the Terraform module's `token_rotation` is set, and
without that binding it keeps no ledger: no extra Workers KV reads or writes,
no request that can fail for a reason that didn't exist before, and nothing
taken out of the Free plan's write allowance. Rotation is additive on both
sides — opting in is what turns the ledger on, exactly as deploying the
rotator at all is what turns rotation on.

The rest of this section is about deployments that do opt in.

Token rotation decides a slot is safe to roll by reading the *mint ledger*: a
Workers KV key the broker writes before each R2 mint. Only brokers from this
release onward write it, and a credential handed out by an older one is
recorded nowhere — Cloudflare lists no R2 temporary credentials, so it cannot
be found or backfilled.

**You do not have to time anything.** Enabling rotation creates the
`ledger:epoch` key holding a placeholder; the broker turns that into a real
timestamp and leaves it alone — on each recorded mint, and on its hourly cron,
so even a deployment serving no requests gets one.

The rotator then refuses to **roll** any slot until that timestamp is 24 hours
and five minutes old: the broker's own ceiling on `max_ttl`, and so the longest
an unrecorded credential can still be alive, plus room for a request that was
still running on the previous version.

Counted from your `apply`, the wait is that plus however long the broker takes
to mark the key — the next exchange it serves, or its next hourly cron,
whichever comes first. So budget about 25 hours, not 24. The first rotation
just waits, logging `rotation.ledger_warming` until it clears.

**The idle slot won't expire while it waits.** A turn that cannot roll still
*extends* the standby when it comes within a rotation's runway of expiring,
logging `rotation.slot_extended` — extending moves `expires_on` and kills
nothing, so none of the reasons a roll is held back apply to it. That matters
because the warm-up sits in front of a deployment's very first flip and no
lifetime budget accounts for it: at `every = 24h` a pair created with exactly
the minimum `lifetime` would otherwise have its second slot expire about an
hour before it was ever prepared, and an expired token cannot be revived.

The *active* slot is deliberately never written for upkeep — its timestamp is
the clock the whole rotation rate is counted from — so **give the token the
secret currently holds enough life to reach the first flip**, roughly the
warm-up plus one `every`. Using the `lifetime` you configure is the simple
answer. Both slots get a full lifetime from their first preparation onward, and
`rotation.slot_running_out` warns a whole runway before any of it matters.

> [!IMPORTANT]
> **Rolling the broker back through Terraform is refused, not survived.** The
> rotator and the mint ledger ship from one release tag, so a release old
> enough to keep no ledger is also a release with no rotator in it. Point
> `release_tag` at one with `token_rotation` set and the plan fails before
> anything is deployed, naming the assets the release is missing.
>
> **Deploying the broker outside Terraform is caught too, just later.** A
> `wrangler deploy`, a dashboard upload or a local build can put a pre-ledger
> broker under a live rotator, and the module cannot see any of them. What
> notices is the broker's hourly cron: a current broker refreshes a
> `ledger:alive` key that lives for three periods, and a broker that keeps no
> ledger doesn't, so the key lapses within about three hours. The rotator then
> declines to roll and logs `rotation.ledger_stopped` every turn until a broker
> that keeps records is back.
>
> Putting a current broker back is handled as well, and that half matters more:
> the first cron run that finds no heartbeat over a real epoch moves the epoch
> to now and logs `ledger.recording_resumed`, so the warm-up starts again from
> the moment recording demonstrably resumed. Without that, recovery would read
> the old settled epoch as "records are complete" and roll against credentials
> the rolled-back broker never recorded.
>
> That is also why rotation stalls if the broker is simply *down* for several
> hours — the same signal, the same safe direction, and it costs a fresh
> warm-up on the way back. It is a stall, so `rotation.ledger_stopped` is worth
> an alert. The standby doesn't run down while it lasts: a stalled turn still
> extends it.
>
> **A gap shorter than three hours leaves no trace, and that one is yours.** If
> a pre-ledger broker served requests for less time than the heartbeat's own
> lifetime, the key never lapses and nothing can tell it happened. Delete the
> epoch by hand to restart the warm-up:
>
> ```sh
> npx wrangler kv key delete --remote --namespace-id <the ledger namespace> ledger:epoch
> ```
>
> `--remote` is not optional. Wrangler v4 made `--local` the default for every
> `kv key` command, so without it this deletes a key in local storage, reports
> success, and leaves production exactly as it was — which here means the
> rotator still believes records nobody kept.
>
> **Turning rotation off and on again needs none of this either.** The module
> owns `ledger:epoch`, so disabling rotation destroys the key and re-enabling
> starts the warm-up over.

Once you have opted in, the broker writes one KV key per R2 mint, and **a
failed write fails the request**. On the Workers Free plan that spends from the
1,000-writes-a-day allowance, capping the broker at 1,000 R2 credentials a day.
It also writes one `ledger:alive` key an hour from its cron — 24 a day, which
is noise against that allowance but is counted here for completeness. On a paid
plan the whole thing is noise. This is the price of rotation, and it is charged
only to deployments that asked for it.

## Development

Everything runs inside the dev shell: `nix develop`, or the Dev Container.

```sh
(cd action && npm ci && npm run lint && npm run typecheck && npm test)   # the action
(cd crates/cloudflare-sts-sdk/openapi && npm ci && npm run generate)   # the OpenAPI document, after editing the .tsp
cargo fmt --all --check && cargo test                                    # the crates' unit tests
crates/cloudflare-sts-api/tests/run.sh                                 # the broker end to end, under wrangler dev
crates/cloudflare-sts-cron/tests/run.sh                                # the rotator end to end, under wrangler dev
(cd deployment/terraform && tofu test)                                   # the Terraform module
```

Releases are cut by release-please from Conventional Commits. Each release is tagged `vX.Y.Z` and attaches the broker's `index.js` and `index_bg.wasm.base64`, the rotator's as `cron-index.js` and `cron-index_bg.wasm.base64`, and one `SHA256SUMS` over all four. Pin the action to a release tag or its commit SHA: before 1.0 there is no floating major tag, because minor releases may break.

## License

[MIT](LICENSE)
