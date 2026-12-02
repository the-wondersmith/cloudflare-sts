# cloudflare-sts-cron

The rotator: a companion Worker that rolls the broker's Cloudflare token on a
period. It runs on a cron, serves no requests, and is deployed only if you ask
for it.

## Why it isn't part of the broker

Replacing the token means writing Secrets Store, and that needs **Secrets Store
Write** on whatever token makes the call. Doing it inside `cloudflare-sts-api`
would put that permission on the credential the broker reads on every public
request.

Here it sits on a token of its own that nothing public ever touches. The
broker's token keeps exactly the permissions it had, and the broker knows
nothing about any of this: no new binding, no new setting, no code path. The
two Workers share one thing — the Secrets Store secret, which the broker reads
and the rotator writes.

## What it needs

A Cloudflare token of its own, in its own Secrets Store secret, with:

- **Account API Tokens Write** — to copy and delete tokens.
- **Secrets Store Write** — to write the copy into the secret the broker reads.
- Whatever the broker's token holds. A token can't grant what its creator
  lacks, so the rotator has to be at least as privileged as the thing it
  copies.

That makes the rotator *more* privileged than the broker, which is the point:
the privilege is concentrated in a Worker with no public surface instead of
spread onto one with a public surface.

> The "can't grant what its creator lacks" rule is how Cloudflare's token API
> is understood to behave, but it isn't stated in the API reference. Confirm it
> against your account before relying on a narrower rotator token.

## Switching it on

**Rename the broker's token first.** The rotator can't ask `tokens/verify`
which token the broker is — that answers "the token I am", and the rotator is
a different token. It settles the question by name instead: the broker's token
must be named with the prefix the rotator derives from the broker's URL.

```
cloudflare-sts-broker:<broker host>.<digest>:<anything>
```

The exact prefix for your deployment is in the `rotation.unidentified` log
line, which is what the rotator emits until it finds exactly one match. Run it
once, read the prefix out of the log, rename the token in the dashboard to
start with it, and the next turn adopts it.

Renaming doesn't invalidate a token — the name is metadata. If the rotator
finds no match, or more than one it can't account for, it changes nothing and
says so. It will not guess: guessing wrong means copying the wrong token into
the broker's secret.

The name settles the question once. After that the record names IDs, and a
token it accounts for stays the rotator's whatever it is called — so a rename,
or moving the broker to another hostname and changing the prefix with it,
doesn't lose track of the token in use or of a swap in flight. The prefix still
has to be right for a rotator starting from nothing, and for keeping two
deployments in one account out of each other's tokens.

Then set `token_rotation` in the Terraform module; see
`deployment/terraform/README.md`.

### Checking it against your own account

The tests here run against a stand-in for Cloudflare's API, written to the
behaviour documented and observed. They establish that the rotator does the
right thing given an API that behaves that way; they can't establish that your
account's does. Three things are worth confirming before the first rotation
comes round, because all are load-bearing and none are contractual.

**That `last_used_on` moves for your traffic.** The handover rests entirely on
it: the rotator decides the broker has picked a copy up when the copy's
`last_used_on` passes its own check of it. Note the broker token's last-used
time in the dashboard, send a request through the broker, and look again. If
it doesn't move, nothing is damaged — the rotator will log `rotation.waiting`
and delete nothing — but rotation never completes, and you will be looking at
a swap that sits in flight for ever.

Cloudflare's schema says only "Last time the token was used", with nothing
about how promptly. Everything here is measured in hours, so lag of minutes
doesn't matter; lag of days would. Note that a retirement no longer depends on
it in the dangerous direction — the window's floor comes from the handover, on
the rotator's own clock — so a lagging value delays a delete rather than
causing one.

**That the rotator's token can grant what the broker's holds.** A token can't
create one with permissions it lacks. The rotator only finds this out at the
`tokens.create`, which is the first thing a rotation does — so a rotator token
that is too narrow shows up as `rotation.failed` on the first turn a rotation
is due, which may be a month after you switched it on. Nothing is broken when
it does: the copy is never made, the broker's token is untouched, and the turn
is retried hourly. It is still better found on purpose.

**That a Secrets Store write reaches the broker.** The two Workers meet at the
secret and nowhere else: the rotator writes it over the API, and the broker
reads it through a binding, in another Worker, with its own isolates and its
own idea of when to re-read. How long that takes is not documented, and it is
the one step of a rotation neither Worker can observe — which is exactly why
the rotator waits for `last_used_on` to move rather than assuming the write
was enough.

Nothing has to be done about a slow one; the swap simply sits in flight until
it lands, and `rotation.waiting` says so after two hours. What that warning
usually means in practice is not slowness but a mismatch — `rotation.target`
naming a secret that isn't the one the broker's binding reads. Confirming the
two name the same store and secret costs nothing and is worth doing before the
first rotation rather than after it.

The first turn after switching on tells you the rest. Watch for:

| What you see | What it means |
| --- | --- |
| `rotation.adopted` naming your token | The rename took. This is the one it will roll. |
| `rotation.unidentified` | It isn't sure which token is the broker's, and has touched nothing. The message carries the prefix to rename to. |
| `rotation.skipped` | It knows which token is the broker's, but can't act: Cloudflare won't say when it was issued, or it isn't in the account's listing at all. The `message` says which. |
| `rotation.done` with `outstanding: nothing` | Adopted, nothing due, nothing in flight. The steady state. |

Rotation itself first happens `every` after the token was issued, not after
you switch the rotator on, so a token already older than `every` rolls on the
first turn. That is the turn to watch: `rotation.started`, `rotation.swapped`,
then `rotation.handover` on a later turn, then `rotation.retired`.

## How it rolls the token

It **replaces** the token rather than rolling the value in place.
`PUT /tokens/{id}/value` invalidates the old value the moment it answers, so a
Secrets Store write that then failed would leave the broker holding a dead
credential nobody can authenticate with to fix. Instead the rotator:

1. Copies the broker's token — same policies, same `condition`, no expiry.
2. Checks the copy works.
3. Writes the copy into the secret the broker's binding reads.
4. Deletes the token it replaced, once that token has gone quiet.

Every failure path leaves the old token live and the broker serving.

### How it knows the broker has picked up the copy

By `last_used_on`. The rotator notes what the copy's `last_used_on` was after
its own one-and-only use of it — the check in step 2 — and the handover is that
value advancing. Nothing but the broker holds the copy, so nothing else can
move it. Comparing against a baseline rather than against "has it been used at
all" is what makes this survive `last_used_on` being coarse or late.

When Cloudflare hasn't published that check by the time the rotator looks,
there is no baseline to compare against, and the first timestamp to appear may
still be the check's own. The rotator holds the moment the check finished for
that case: `last_used_on` records when a token was used and not when Cloudflare
got round to showing it, so a mark at or around the check is the rotator's
however many turns late it lands. Only one past it can be the broker's.

A write the secret refused outright settles on the record and never looks at a
timestamp at all: the secret kept what it had, so the broker has never held the
copy and there is no handover to find.

A deployment with no traffic still makes progress: the broker's own hourly
cleanup cron uses its token, so `last_used_on` advances regardless of request
volume.

### How long the replaced token lives

`overlap` from the handover, and longer if it goes on being used. The R2
credentials the broker hands out name the token as their
`parent_access_key_id`, so deleting it takes them with it, and it goes on
fathering them for as long as anything is still reading it.

The handover is the floor because it is the one timestamp the rotator takes
from its own clock: the broker was reading that token right up to the moment
it picked up the copy, so the newest credential it can be the parent of was
issued then. `last_used_on` pushes the window out from there whenever it shows
a later use, and can never bring it in — which is what keeps a field whose
refresh rate Cloudflare doesn't document from deleting a token whose
credentials are still live.

`overlap` must be at least **24h5m**: 24h is the broker's own cap on a
profile's `max_ttl`, so that is the longest-lived credential the replaced token
can be the parent of. The rotator never reads the broker's policy, so it checks
against that ceiling; the Terraform module knows the actual profiles and checks
the tighter bound at plan time.

**The token the broker is using is never deleted**, however overdue. A
`target` naming the wrong secret jams visibly rather than taking the broker
down.

## What it remembers

One Durable Object, `Rotator`, with one key. It holds the token it believes the
broker has, a swap in flight, the tokens waiting to go quiet, and the name of a
copy it is about to make.

A Durable Object rather than Workers KV because the turn has to read the
record, act, and write it back with nothing interleaving. KV is eventually
consistent and takes one write per key per second, which a swap exceeds
whenever Cloudflare answers quickly — a turn that couldn't record itself would
have to undo itself.

That gets the rotator strongly-consistent storage, but not a turn to itself:
a Durable Object's input gates hold events back around a storage operation, not
around the calls to Cloudflare a turn spends most of its life awaiting. The
object keeps a flag for that, and a cron firing that arrives while a turn is
running is dropped — the turn already in flight does everything the second
would.

The class is SQLite-backed by default, which is what keeps this on the Workers
Free plan and is the only backend a new namespace can normally be created with.
The Terraform module's `rotator_state_backend` can ask for the key-value
backend instead, which is only creatable on an account that already has one.
The rotator is the same either way: it uses only the key-value storage API,
which both backends serve, and never reaches for `storage.sql`. The choice is
fixed at the first deploy — Cloudflare's storage type is immutable once the
namespace exists.

A turn that dies mid-swap leaves a record the next one reconciles. Where the
record can't say what happened, the rotator changes nothing and says so: both
tokens are valid, so the broker keeps serving either way.

The record also holds the secret it is about. Everything else in it is said in
terms of one secret — "the token the broker holds" means the token *that*
secret holds — so pointing the settings at another makes the rest meaningless.
The rotator can't notice by looking, a Secrets Store value not being readable,
so it compares against what it wrote down: a turn whose `target` names a
different secret changes nothing and logs `rotation.retargeted`. Move the
broker to another secret deliberately and you have to clear the rotator's
state, so it works out from the names which token the new one holds.

## What it logs

Every line is JSON, with `event` naming what happened.

| Event | Meaning |
| --- | --- |
| `rotation.done` | The turn finished, with `outstanding` saying what the record still holds: `nothing`, or some of a swap in flight, a copy being made, and tokens draining. A turn that swapped finishes with the swap outstanding, so this is what says whether the rotator is between swaps — the event alone doesn't. |
| `rotation.failed` | The turn didn't, with `message`. Nothing was left broken. |
| `rotation.unidentified` | Which token is the broker's can't be told. Nothing was touched; the message carries the prefix to rename to. |
| `rotation.retargeted` | The settings name a different secret than the record is about. Nothing was touched. |
| `rotation.adopted` | A token the rotator has taken responsibility for — the broker's, found by name, or a stray it made earlier. |
| `rotation.started` | A swap is beginning. |
| `rotation.swapped` | The copy is in the secret. |
| `rotation.handover` | The broker has picked the copy up; the replaced token starts draining. |
| `rotation.retired` | A replaced token that went quiet has been deleted. |
| `rotation.waiting` | A handover hasn't shown up. Usually `target` naming a secret the broker isn't bound to. |
| `rotation.voided` | A swap that never took, cleared. |
| `rotation.discarded` | A copy given up on. |
| `rotation.swept` | A copy an unanswered create left behind, deleted. |
| `rotation.unsettled` | A swap that can't be settled from here, with what to do. |
| `rotation.stuck` | The broker is on neither the copy nor the token it replaced. |
| `rotation.expiry_dropped` | The token being replaced had an expiry; its replacement doesn't. |
| `rotation.unrecorded` | The swap succeeded but recording it didn't. The next turn settles it. |
| `rotation.overlapped` | A cron firing arrived while a turn was running, and was dropped. |
| `rotation.skipped` | The turn knows which token is the broker's and can't act on it: Cloudflare said nothing to judge its age by, or it isn't in the account's listing. |

## Limitations

- **The replacement has a new ID and no expiry.** Anything naming the broker's
  token by ID needs updating, and a token you gave an `expires_on` is replaced
  by one that doesn't expire — the rotation period is its lifetime now.
- **The overlap is only as good as the policy it was checked against.**
  Credentials issued under a `max_ttl` that has since been shortened can
  outlive it.
- **`last_used_on`'s refresh rate is undocumented.** Cloudflare's schema says
  only "Last time the token was used." Everything here is measured in hours, so
  lag of minutes doesn't matter, but nothing should be built on it being
  prompt — and nothing is. It can push a retirement back and cannot pull one
  forward: the window a replaced token drains for starts at the handover, off
  the rotator's own clock, because the broker was demonstrably reading that
  token right up to then. A `last_used_on` that lags, by a day or by a week,
  only ever delays a delete.

  What it still governs is the other direction. A token that goes on being
  read after the handover has its window pushed out again, and that is the
  part Cloudflare has to report for the rotator to see it.

- **A write whose answer is lost stops rotation until someone looks.** If
  Secrets Store neither applies the write nor refuses it out loud — a timeout,
  a dropped connection — the rotator cannot tell which happened, and the two
  readings call for opposite actions: delete the copy, or leave it because it
  is what the broker is about to read.

  It can't settle this by trying again. `tokens.create` is the only call that
  ever returns a token's value, and the rotator doesn't keep it: a live
  credential in Durable Object storage is exactly what this Worker exists to
  avoid. `tokens.get` won't give it back, so the write can't be repeated.

  So it stops, and `rotation.unsettled` says which two tokens are involved and
  what to check. One case does clear itself: if the write *did* apply, the
  broker picks the copy up, `last_used_on` moves, and the next turn reads a
  handover like any other. It is the write that didn't apply that waits — the
  copy is never used, so nothing ever moves. Either way both tokens stay live
  and the broker keeps serving.

- **Nothing rotates the rotator's own token.** It is the credential with no
  end, now with fewer things able to reach it.

## Tests

```sh
cargo test -p cloudflare-sts-cron       # the guardrails, naming, and the retirement decision
crates/cloudflare-sts-cron/tests/run.sh # end to end, under wrangler dev
```
