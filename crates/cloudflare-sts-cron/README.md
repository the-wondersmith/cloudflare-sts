# cloudflare-sts-cron

The rotator: a companion Worker that rolls the broker's Cloudflare token. It
runs on a cron, serves no requests, and is deployed only if you ask for it.

## Why it isn't part of the broker

Replacing the token means writing Secrets Store, and that needs **Secrets Store
Write** on whatever token makes the call. Doing it inside `cloudflare-sts-api`
would put that permission on the credential the broker reads on every public
request.

Here it sits on a token of its own that nothing public ever touches. The
broker's token keeps exactly the permissions it had, and the broker's own
behaviour is unchanged: it serves the same requests the same way, and the one
thing it gained is a line in a ledger each time it mints.

## How it works

Two tokens — *slots* — take turns being the broker's. Only one of them is in
the secret at a time; the other is idle. Preparing the idle slot means rolling
its value and pushing its expiry out. Then the secret is written and they swap
roles.

```
   prepare A               prepare B               prepare A
      │                       │                       │
──────┼──────── every ────────┼──────── every ────────┼──────▶
      │                       │                       │
 A  ACTIVE ──────────────▶ draining ────────▶ clear ─▶ ACTIVE
 B  clear ───────────────▶ ACTIVE ──────────────────▶ draining
```

Rolling is what heals a leak: the old value stops authenticating the instant
the roll answers. Extending is what keeps the pair alive without anyone
touching them. Both happen to the **idle** slot, so neither is ever done to the
credential the broker is holding.

**You create the two tokens by hand, once.** Nothing else can: a Cloudflare
token may not grant **Account API Tokens Write** to a token it creates, so a
rotator that minted its own successors could never give them the permission to
go on rotating. Rolling in place sidesteps that entirely — the policies come
along untouched, so nothing is ever being granted.

## What it needs

A Cloudflare token of its own, in its own Secrets Store secret, with exactly:

- **Account API Tokens Write** — to roll the slots and move their expiry.
- **Secrets Store Write** — to write the active slot into the secret the broker
  reads.

That's all. It does **not** need the broker's own permissions: rolling a token
in place never restates its policies, so the rotator never grants anything. (The
old replace-and-copy design did need them, because a copy can't grant what its
creator lacks.)

It also binds the broker's KV namespace, read-only in practice, to see what the
broker has minted.

## Switching it on

**Write the secret once, with a comment saying which slot is in it.** The
rotator cannot read a secret's value — Secrets Store doesn't hand values back,
which is the point of it — so the comment is how it knows which of the two
slots the broker is currently using. It refuses to run rather than guess:
guessing wrong is a one-in-two chance of rolling the live credential.

```
active slot <slot id> — written with the value by cloudflare-sts-cron, do not edit
```

So: create both tokens, put one of their values into the broker's secret, and
set that comment naming the slot whose value you used. The exact string the
rotator expects is in the `rotation.failed` log line it emits until you do.

**Give those two tokens at least `lifetime` on the clock.** They are the only
pair nothing is managing yet: the rotator takes over their expiry at the first
flip, and until then — through the roughly 25-hour ledger warm-up described
below, during which it declines to extend as well as to roll — their expiry is
whatever you set. A pair created with a day on it can expire before the first
rotation ever runs, and an expired slot token cannot be revived. You will see
`rotation.slot_running_out` for a long time before that happens.

Then set `token_rotation` in the Terraform module; see
`deployment/terraform/README.md`.

> Both slots must grant the same things. The rotator refuses to touch either
> while they differ, which is what makes editing them safe — but it also means
> a pair that never matches never rotates.

> [!NOTE]
> **On a deployment upgraded from a broker that kept no ledger, the first
> rotation waits a day. That is deliberate and you need do nothing.**
>
> Credentials minted before the ledger existed aren't in the namespace and
> can't be put there — Cloudflare lists no R2 temporary credentials, so they're
> unenumerable. An empty listing from such a broker looks exactly like a
> drained slot.
>
> So the broker writes one more key, `ledger:epoch`, and leaves it where it is
> for as long as it keeps recording. The
> rotator refuses to **roll** anything until that marker is 24 hours
> and five minutes old: the broker's own ceiling on `max_ttl`, which bounds how long an
> unrecorded credential can still be alive, plus room for a request that was
> still running on the previous version when the marker was written. Until
> then it logs `rotation.ledger_warming` with the time it clears.
>
> The marker is written both when a mint is recorded and on the broker's
> hourly cron, so a deployment that serves no requests at all still gets one.
>
> Waiting costs the standby nothing. A turn that cannot roll still extends it
> when it comes within a rotation's runway of expiring — extending moves
> `expires_on` and kills no credential, so none of the reasons a roll is held
> back apply to it. Without that, a deployment's second flip could arrive after
> the slot it was going to prepare had already expired, since the warm-up sits
> in front of the first flip and no lifetime budget accounts for it.
>
> The active slot is never written for upkeep. Its `modified_on` is what `every`
> is counted from, and what the barrier falls back to for a secret whose store
> doesn't date its writes, so an upkeep write would reset the rotation's clock
> every turn and nothing would ever come due. It doesn't need the help: it was
> given a full `lifetime` at its own preparation and stops being active within
> a runway of that. The exception is a hand-created active slot given too little
> life to reach the first flip, which is what `rotation.slot_running_out` is for.
>
> If there is no marker, the rotator logs `rotation.ledger_unstarted`. On a
> current build that clears within the hour. If it persists, the broker is an
> older build that keeps no ledger — which is worth knowing.
>
> `ledger:epoch` says when the records *began*, and a broker that keeps
> recording never rewrites it — so on its own it cannot say they are still
> being kept, because it outlives the broker that wrote it. So the broker refreshes a second key, `ledger:alive`, on every hourly
> cron, with a lifetime of three periods. A broker that keeps no ledger stops
> refreshing it and it lapses on its own within about three hours, whereupon
> the rotator declines to roll and logs `rotation.ledger_stopped`.
>
> That is what catches a broker rolled back by `wrangler deploy` or the
> dashboard, which Terraform cannot see. It also means a broker that is simply
> *down* for a few hours stops rotation — the same signal, the same safe
> direction, but a stall, so `rotation.ledger_stopped` deserves an alert.
>
> The key's value is the epoch it certifies, and that matters: the rotator
> reads the two keys separately, so a recovery landing in between would
> otherwise pair the old settled epoch with the new heartbeat — a state no
> broker was ever in, reading as "records complete" at the moment a gap has
> just been found. Each key naming its own epoch lets the rotator take the
> later of the two, so any mismatch resolves into a warm-up rather than a roll.
>
> The staleness threshold still lives entirely in the key's TTL, on the
> broker's side. The rotator holds no duration for it,
> which is what keeps the two Workers from needing to agree on a number that
> the Terraform module derives from the broker's cron anyway.
>
> **One case this does not cover:** a hand-made *gradual* deployment, with two
> versions serving side by side. The old one goes on minting unrecorded for as
> long as the rollout lasts, which can outlast the five minutes. The Terraform
> module puts a single version on 100% of traffic, so this only arises if you
> roll out by hand — finish the rollout before enabling rotation.

## What decides when it acts

A turn reads four things and writes nothing until all of them agree.

**Which slot is active** — the secret's comment. Written in the same `PATCH` as
the value, so the two cannot come apart: Secrets Store applies a patch whole or
refuses it whole. This is what replaces the Durable Object the rotator used to
have. A turn that dies anywhere leaves a secret whose comment names whichever
value is actually in it, and the next turn reads it and carries on.

**Whether the pair still match** — the two tokens' grants, compared ignoring
policy IDs and ordering. Two tokens with identical permissions carry different
policy IDs, so a naive comparison would freeze every deployment on its first
turn.

**Whether it's due** — the active slot's `modified_on`. The active slot is
never written while active, so that timestamp *is* the flip that made it
active. And separately, **how long ago the handover was** — the secret's own
`modified`, which is the moment the broker's credential actually changed. The
first decides the rate; the second decides whether the ledger can be believed
yet. They are different clocks and the turn waits for both.

**Whether the idle slot has drained** — the mint ledger, below.

## The mint ledger

Rolling a token kills every R2 credential it fathered, the instant the roll
answers. Those credentials name the token as their `parent_access_key_id`, and
Cloudflare offers no way to list them and no way to revoke one. Only the broker
knows they exist — so it says so, writing one key before each mint:

```
child:<parent token id>:<expiry, 10 zero-padded digits>:<mint id>
```

into the same KV namespace it already keeps its policy in. The value is empty;
everything the rotator needs is in the name. Expiry is zero-padded so that KV's
lexicographic key order is also expiry order, which lets the rotator stop at the
first key that hasn't expired instead of reading the whole listing.

Keys are kept for five minutes past their deadline, so there can be a lot of
expired ones sitting in front of the live ones on a busy broker — more than a
single page. The rotator follows the listing past them rather than concluding
anything from one page, and gives up only after twenty, which is better than
sixty mints a second sustained.

The mint ID only makes the key unique. It's also on the broker's `r2.issued` log
line, so you can tie a key that's holding up a rotation back to the request that
made it. No part of a credential goes in a key name — names come back from
`list` and are captured in trace attributes.

The expiry in the key is measured from a clock reading taken immediately before
the mint, plus a minute. It is deliberately not the expiry the broker computed
for the API token earlier in the same request: R2 is asked for a *relative*
`ttl_seconds` and starts counting when it handles the call, so the credential
outlives that earlier figure by however long the calls in between took. A key
carrying it would tell the rotator a slot had drained while the credential was
still good. Erring long only delays a rotation.

This replaces guessing. The old design waited out a fixed `overlap` long enough
to cover the worst case, which meant a floor of about three days on the rotation
period. Now it rolls as soon as the ledger says nothing is outstanding.

**Two consequences worth knowing**, both of which apply only once rotation is
turned on — the broker is bound to the ledger namespace only when
`token_rotation` is set, and without that binding it keeps no ledger and the
costs below are not charged at all:

- The write happens *before* the mint, and **a failure fails the request**. A
  credential the rotator can't see is one it's free to kill at any moment, hours
  later, with nothing connecting the two. A refused request is the lesser harm.
- On the **Workers Free plan** that's one KV write per credential, against a
  limit of **1,000 writes a day** (resetting at 00:00 UTC). That caps the broker
  at 1,000 R2 credentials a day. On a paid plan it's 1M/month included and then
  $5/million, which is noise. If the free-tier cap ever bites, the fix is to
  bucket the keys by rounding expiry up to a few minutes, making writes
  proportional to time rather than to traffic.
- The rotator spends from a **separate** Free-plan quota: **1,000 list
  requests a day**, and each page of a drain check is one of them. A turn only
  lists once it is past the barrier and due, so at the 30m default that is
  about 48 drains a day and a page or two each — far inside the limit, and in
  any case a broker with enough keys to need many pages has already hit the
  1,000-write cap above. It is worth knowing about only if you set `every`
  very low: at `every = "1m"` roughly half the turns reach a drain, which is
  some 720 list requests a day before paging. Exceeding the quota makes
  further lists fail, and a failed list fails the whole turn with
  `rotation.failed` — nothing is rolled on a drain check that didn't answer.
  One more reason the 15m floor is defaulted on.

## Settings

| | |
|---|---|
| `every` | How often the active slot is replaced. The cron trigger is **generated from this**, so the two are one knob rather than two that can disagree — which means it has to be a period a cron can name: whole minutes dividing an hour, or whole hours dividing a day. A ceiling, not a promise: a slot can only be rolled once its credentials have expired and once the ledger can be believed, so what actually happens is `max(every, your longest max_ttl, 2m)`. |
| `lifetime` | How long a slot is given when prepared. **Not** the leak-healing knob — a leaked value dies when its slot is next rolled, whatever this is. It's how long the rotator may be *dead* before a slot expires. |
| `slots.a`, `slots.b` | The two token IDs. |
| `target` | The secret the broker reads. |

`lifetime` has to outlast the gap from one preparation of a slot to the next.
That gap is **two** flips — the other slot's, then its own — and *either* can
sit waiting a full credential lifetime for the other slot to drain:

```
     prepare A              prepare B              prepare A
         │                      │                      │
         ├──── B must drain ────┤──── A must drain ────┤
         │                      │                      │
         └──────────── what A's lifetime must cover ────┘
```

So the bound is `2 × (every + your longest max_ttl)` plus room for the calls,
not one drain's worth. Both the Worker and the Terraform module check it, and
say what would have been long enough. At a half-hour period with 24h
credentials that is about 49 hours, so the 7d default has plenty of room —
but a 26h `lifetime` would have looked fine against a one-drain budget and
left a slot expiring before anything could write to it again.

The reason the margin matters: **an expired token cannot be revived.** `PUT`
answers `Token not found` for one while `GET` still describes it as `expired`.
A slot that lapses means building both of them again by hand. 7d is a sensible
default — at a 30m period that's about five days of outage budget.

## What it logs

One line per turn, as JSON.

| event | meaning |
|---|---|
| `rotation.flipped` | A slot was rolled, extended, and written to the secret. |
| `rotation.waiting` | Not due yet. |
| `rotation.draining` | Due, but the idle slot still has credentials outstanding. Normal. |
| `rotation.frozen` | The two slots don't grant the same things. Nothing was touched. Clears itself. |
| `rotation.superseded` | Another turn flipped while this one was deciding, so it left the slot alone. Normal when two turns overlap. |
| `rotation.handover_undated` | The store didn't say when the secret was last written, so the barrier is measured from the slot token instead, which runs early. |
| `rotation.ledger_warming` | The ledger doesn't yet reach back past the longest credential an unrecorded mint could have made. Nothing is rolled. Normal for a day after an upgrade, and it says when it clears. |
| `rotation.ledger_unstarted` | The broker has never recorded a mint, so an empty ledger says nothing. Either it has served no request yet, or it's a build that keeps no ledger. |
| `rotation.ledger_stopped` | The records started and then stopped: `ledger:alive` has lapsed, so either a broker that keeps no ledger is running, or the one that does has missed several hourly crons. Nothing is rolled until it comes back, though the standby is still kept from expiring. Worth an alert — this one does not clear itself, and recovery costs a fresh 24h warm-up because the broker moves the epoch to the moment recording resumed (`ledger.recording_resumed` on the broker's side). |
| `rotation.ledger_unreadable` | A key under the prefix didn't parse — the broker and rotator disagree about the format. Rotation has stopped. |
| `rotation.slot_running_out` | A slot no longer has enough life to reach its next preparation. The standby is extended; the active slot is only warned about, because writing it would reset the rotation's clock. **This is the one that matters.** |
| `rotation.slot_extended` | The standby was running out and had its expiry pushed back to a full `lifetime`. Paired with the line above. |
| `rotation.slot_not_extended` | That extension failed, or the slot can't take one. The next turn retries; if this persists the pair has to be rebuilt by hand. |
| `rotation.failed` | The turn stopped, and it may have changed something first. See below. |

`rotation.slot_running_out` fires on every turn including frozen and draining
ones — those are exactly the turns where a slot would quietly run down — and it
fires a whole rotation-runway before the token actually expires, so at normal
settings that's days of notice. Those same turns now extend the slot rather
than only warning about it, so the warning is a report of repair work rather
than a countdown. What still needs looking at is *why* the turns are not
rolling; `rotation.slot_not_extended` is the one that means the repair itself
isn't working.

### What `rotation.failed` does and doesn't promise

It does **not** mean nothing happened. It is emitted for any error anywhere in
a turn, and a turn can fail after it has already changed something: the roll
and the expiry update and the secret write are three separate calls, and the
second or third can fail once the first has landed.

What it does promise is that **the broker's live credential was never the
thing touched.** Only the idle slot is ever rolled or written, and which one
that is comes from the secret itself, so a failure part-way through leaves the
broker authenticating with exactly what it had. In order:

| Failed at | What changed | What to do |
|---|---|---|
| Anything before the roll | Nothing | Nothing. The next turn looks again. |
| The roll itself | Nothing — the old value either died or didn't | Nothing. |
| Extending the expiry, or verifying the new value | The idle slot's old value is dead. Nobody was using it, and the slot isn't in the secret | Nothing. The next turn re-prepares the slot from scratch. |
| Writing the secret | As above; the secret still names the old active slot | Nothing. |
| The check *after* the secret was written | The secret holds a new value, and another turn may have killed it | Read the message. It says so explicitly, and says the next flip is what repairs it. |

So: self-healing in every row but the last, and the last says so in its own
words rather than leaving you to infer it from `rotation.failed`. The one
thing to watch regardless is `rotation.slot_running_out` — a rotation that
keeps failing is one that has stopped preparing slots, and that is the failure
no log line can undo once a token expires.

## Limitations

- **The ledger is eventually consistent, and that is not fully closed.** The
  drain check is the one thing standing between a roll and a live R2
  credential, and it reads Workers KV, where a write "may take up to 60 seconds
  **or more**" to be visible elsewhere. Worse for this reader than for most:
  visibility is slowest in a location that recently read an earlier version
  *including a read that found nothing*, and a rotator listing the same prefix
  every turn and finding it empty is doing exactly that. `list` is cached like
  `get` — its responses carry a `cache_status`.

  What the rotator does about it: **no flip happens within two minutes of the
  previous handover** — one minute for that write to reach the broker, one for
  the last mint it made on the old slot to become visible. The two minutes run
  from the secret's own `modified`, not from the slot token's: the token is
  updated before the secret is written, so measuring there would start the
  clock early by exactly the stretch this is meant to cover.

  That covers the published window and nothing beyond it. It does not *prove*
  anything, because "or more" is not a bound, and because `PROPAGATION` is an
  assumption — Cloudflare publishes no figure for Secrets Store reaching a
  Worker's binding.

  **This is an accepted limitation, not an oversight.** What it costs when it
  fires: one R2 credential starts answering 403 before its stated expiry, and
  whoever held it asks the broker for another. No data is lost and nothing is
  granted that wasn't before. The bad case is a long job holding a 24h
  credential that dies partway.

  The only thing Cloudflare documents as a way out is Durable Objects — the KV
  docs say outright that stronger consistency guarantees are what they are
  for. Reading the ledger over the REST API instead is a plausible-sounding
  alternative, and an earlier draft of this file asserted it would work; the
  documentation does not actually say so. KV is described as eventually
  consistent without qualification, and the REST API is discussed only for its
  rate limits. Treat that route as unverified rather than as the cheap fix it
  looks like.

- **Both slots are yours to create and to replace.** The rotator never creates
  or deletes a token. If both expire, rotation is over until you rebuild them.

- **Nothing serializes turns.** Two turns at once can both decide to prepare
  the same slot. The dangerous version is not the write — it's the *roll*: if
  the other turn publishes that slot first and the broker mints from it, the
  roll revokes those credentials, and no listing can show them yet.

  Two things narrow it. The marker is read once more immediately before
  anything is destroyed, so a turn that has been overtaken leaves well alone
  and logs `rotation.superseded`. And the value is checked again after the
  write, so a turn whose write was already dead says so instead of leaving the
  broker quietly broken — it stops there rather than rolling again, because by
  then the slot may be the broker's.

  Neither closes the race. What would is mutual exclusion across instances,
  and on Workers that means a Durable Object — the thing whose removal lets
  this deploy in one apply instead of two, with no migration. Note that this
  is the *same* Durable Object the ledger-consistency limitation above points
  at: the two aren't separate problems with separate fixes.

  **But the window is bounded by the platform, and at the default it is
  shut.** Two turns can only overlap if one is still running when the next
  fires, and a Cron Trigger invocation has a hard wall-time limit of fifteen
  minutes — the runtime ends the turn there whatever it was doing. So at any
  `every` of fifteen minutes or more, including the 30m default, a second turn
  cannot start while the first is alive, and this race is unreachable rather
  than merely narrow.

  That leaves it live only for `every` of 1, 2, 3, 4, 5, 6, 10 or 12 minutes
  — the divisors of an hour below fifteen — and only then if a turn hangs for
  longer than the whole period, against an API it normally finishes with in
  seconds. The Terraform module refuses those periods unless
  `token_rotation.accept_overlapping_turns` is set, so reaching this race
  takes saying so. Check first that a shorter period buys anything: the rate
  that actually happens is the longer of `every`, your longest `max_ttl`, and
  the two-minute barrier, so it does nothing at all unless your credentials
  are short-lived too.

- **A hand-written secret desyncs the marker.** Secrets Store keeps a comment
  that a value-only `PATCH` doesn't mention, so writing the secret yourself
  leaves the marker naming the wrong slot. Nothing detects that directly —
  there is no check that the marker is honest, and there cannot be one: the
  rotator can't read a secret's value, which is the whole reason the marker
  exists.

  **While the broker is minting**, being wrong costs a stalled rotation rather
  than a dead credential: the slot a stale marker calls idle is the one the
  broker is really using, so the ledger shows it busy, the drain check refuses
  it every turn, and nothing is touched until someone looks.

  That qualifier is the whole of the protection, and it is worth being plain
  about what it excludes. A broker that has minted nothing the ledger still
  remembers — newly deployed, quiet, or idle for longer than a credential
  lifetime plus the five minutes keys are kept — has an empty ledger, and an
  empty ledger clears the slot the marker wrongly calls idle. The roll then
  kills the credential the broker is holding.

  A turn that completes repairs this by accident: it writes the slot it just
  rolled into the secret, marker and all, so the broker picks up the new value
  and the desync is gone. The harm needs the rest of the flip to fail after the
  roll, which leaves the secret holding a value that no longer authenticates
  and the broker unable to call Cloudflare at all, until a later turn gets all
  the way through. `cannot_save_a_stale_marker_from_an_empty_ledger` pins it.

  There is no cheap guard to add. The rotator cannot learn which token the
  secret holds, and the slots' own `last_used_on` is no help either — a broker
  quiet enough to empty the ledger has not used its token either, so the
  signal is absent in exactly the case that needs it. **So: write the secret
  through the rotator, or fix the comment when you don't.**

- **The key format is written out twice**, once in each Worker, because both
  are `cdylib` and the only crate they share is the public client SDK. A reader
  that silently skipped keys it didn't understand would report a draining slot
  as empty, so anything unparseable under the prefix counts as *not* clear
  instead. Each side pins the same literal bytes in a test.

- **`every` below your `max_ttl` does nothing**, and neither does `every` below
  two minutes. The drain check and the visibility barrier are the real
  limiters. The turn logs the deferral rather than treating it as a fault.

- **`every` has to be a period a cron can name** — whole minutes dividing an
  hour, or whole hours dividing a day. The cron is generated from it, so
  anything else is refused at plan time rather than quietly rounded to
  whatever the trigger happened to say.

- **New cron triggers take about ten minutes to start firing.** Measured at
  9m17s, 9m44s and ~9m30s from creation. Give it ten minutes before concluding
  anything is wrong.

## Tests

Unit tests with `cargo test -p cloudflare-sts-cron`.

The integration tests run the real Worker under `wrangler dev` against a
stand-in for Cloudflare's API:

```sh
crates/cloudflare-sts-cron/tests/run.sh
```

The rotator keeps no state of its own, so a scenario is set up entirely in the
world: the stand-in holds the tokens and the secret, and the mint ledger goes
into local KV over a `fetch` handler that only a `stand-ins` build has. A
release is built without that feature and exports no `fetch` handler at all.
