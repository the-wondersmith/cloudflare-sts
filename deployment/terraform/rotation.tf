# The rotator: a second Worker that rolls the broker's Cloudflare token on a
# cron. Opt-in, and absent unless `token_rotation` is set — being deployed is
# the whole of the opt-in, so there is no `enabled` flag anywhere.
#
# It serves no requests: no route, no custom domain, no `fetch` handler. The
# only thing that reaches it is its own cron trigger.
#
# Its token is not the broker's. That is the point of the split: "Secrets
# Store Write" sits on a credential nothing public ever touches, and the
# broker's token keeps exactly the permissions it had.
#
# It has no Durable Object, and so it deploys in one step. What a turn needs
# to know — which of the two slots the broker is currently using — is recorded
# in the target secret's own comment, written in the same call as the value.
# A Worker that binds a Durable Object can't be created in a single apply:
# the class has to exist before a version can bind it, which meant uploading a
# throwaway version first and migrating. None of that is needed now.

locals {
  rotation = var.token_rotation != null

  # The broker's own cron, and the period it implies.
  #
  # Offset to :17 so the broker's token cleanup isn't contending with the
  # rotator's turn at :40. Not operator-configurable: nothing about the
  # broker's housekeeping is a knob, and making it one would mean a second
  # period to keep in step with the rotator's.
  broker_cron           = "17 * * * *"
  broker_cron_is_hourly = can(regex("^[0-9]+ \\* \\* \\* \\*$", local.broker_cron))
  broker_period_seconds = 3600

  # How long the broker's "still recording" key is written to live.
  #
  # The broker refreshes it once per cron run, so this has to span several runs
  # or an ordinary missed beat — a deploy landing on the hour, a cron that
  # didn't fire, Workers KV refusing one write — would read as a broker that
  # had stopped keeping the ledger, and hold up a rotation for no reason.
  #
  # Derived from the period rather than written beside it, which is the same
  # treatment `rotation_cron` gets and for the same reason: a duration and the
  # cadence it is supposed to outlast are one fact, and writing them twice is
  # what lets them disagree. The tolerance is the only number chosen here, and
  # it is a count of missed runs rather than a time, so changing the cron
  # carries it along.
  #
  # Two misses is a little over three hours. The upper bound that matters is
  # the broker's own 24h ceiling on `max_ttl`: a heartbeat outliving that would
  # let an unrecorded credential expire before the key announcing the broker
  # was gone, which would defeat the point. Three hours is comfortably inside
  # it, and comfortably outside an hourly cadence.
  broker_beat_misses  = 2
  broker_beat_seconds = local.broker_period_seconds * (local.broker_beat_misses + 1)

  # Durations in seconds, for the bounds the Worker also checks. No user
  # functions: the module has to plan under Terraform as well as OpenTofu.
  rotation_seconds = local.rotation ? {
    for key, value in {
      every    = var.token_rotation.every
      lifetime = var.token_rotation.lifetime
      } : key => (
      tonumber(try(regex("([0-9]+)d", value)[0], 0)) * 86400 +
      tonumber(try(regex("([0-9]+)h", value)[0], 0)) * 3600 +
      tonumber(try(regex("([0-9]+)m", value)[0], 0)) * 60 +
      tonumber(try(regex("([0-9]+)s", value)[0], 0))
    )
  } : {}

  rotation_every_seconds    = try(local.rotation_seconds.every, 0)
  rotation_lifetime_seconds = try(local.rotation_seconds.lifetime, 0)
  rotation_every_minutes    = local.rotation_every_seconds / 60
  rotation_every_hours      = local.rotation_every_seconds / 3600

  # The cron is *generated* from `every` rather than written beside it, so the
  # two cannot drift apart. They are the same knob.
  #
  # Before this, `every` was a floor the Worker checked and the cron was a
  # separate constant, and nothing stopped them disagreeing: `every = "30m"`
  # against an hourly cron gave a half-hour setting that could only ever
  # happen hourly. Deriving one from the other makes that unrepresentable.
  #
  # Which means `every` has to be a period a cron can express: a whole number
  # of minutes dividing an hour, or a whole number of hours dividing a day.
  # Anything else is refused at plan time rather than silently rounded.
  rotation_cron_ok = (
    local.rotation_every_seconds % 60 == 0 &&
    (
      local.rotation_every_seconds < 3600
      ? 60 % local.rotation_every_minutes == 0
      : local.rotation_every_seconds % 3600 == 0 && 24 % local.rotation_every_hours == 0
    )
  )

  # Anchored so the sub-hour case stays clear of the broker's cleanup at :17.
  #
  # The minutes are `anchor % every + i * every`, so the broker's minute turns
  # up in the list exactly when `every` divides `anchor - 17`. An anchor of 37
  # made that difference 20, which is divisible by 1, 2, 4, 5, 10 and 20 — so
  # six of the eleven periods a cron can express collided, including 20m, which
  # needs no opt-in to reach.
  #
  # 40 makes the difference 23. Nothing divides a prime that size except 1, so
  # the only period that can still coincide is `every = "1m"`, where a rotator
  # firing every minute must share one with anything else. That case already
  # requires `accept_overlapping_turns`.
  #
  # Taking the anchor modulo the step makes the list ascending without
  # wrapping, so it needs no sorting and carries no leading zeros.
  rotation_cron = (
    !local.rotation ? null :
    local.rotation_every_seconds < 3600
    ? format("%s * * * *", join(",", [
      for i in range(60 / local.rotation_every_minutes) :
      tostring(40 % local.rotation_every_minutes + i * local.rotation_every_minutes)
    ]))
    : local.rotation_every_seconds == 3600
    ? "40 * * * *"
    : format("40 %s * * *", join(",", [
      for i in range(24 / local.rotation_every_hours) :
      tostring(i * local.rotation_every_hours)
    ]))
  )

  # How much life a slot needs to be sure of reaching its next preparation.
  #
  # A slot is written at its own preparation and not again until the next one,
  # and **two** flips sit in between — the other slot's, then its own — each of
  # which waits for a drain before it can happen. Each wait is up to 24h, the
  # broker's own ceiling on a profile's max_ttl, and each is then rounded up to
  # the next turn, so each gap is up to `every + 24h`.
  #
  # Budgeting one drain rather than two is the mistake worth naming, because it
  # accepts exactly the settings that break: at every = 30m with 24h
  # credentials it would pass a 26h lifetime for a slot that has to survive
  # about 49h, and a slot that runs out cannot be revived.
  #
  # The Worker computes the same number from the same parts and refuses its
  # settings if `lifetime` doesn't clear it.
  rotation_runway_seconds = 2 * (local.rotation_every_seconds + 24 * 3600) + 300

  # The settings the rotator reads, as one JSON string. A string rather than a
  # `json` binding so wrangler.toml and Terraform mean the same thing, and the
  # Worker has one shape to parse.
  #
  # `target` is the same secret as the broker's binding, from the same
  # variable, so the two can't come to name different secrets.
  rotation_settings = local.rotation ? jsonencode({
    every    = var.token_rotation.every
    lifetime = var.token_rotation.lifetime
    target = {
      store_id = var.cloudflare_token_secret.secret_store_id
      name     = var.cloudflare_token_secret.secret_name
    }
    slots = {
      a = var.token_rotation.slots.a
      b = var.token_rotation.slots.b
    }
  }) : ""
}

# The ledger's epoch key, owned by Terraform so that it cannot outlive the
# opt-in.
#
# The key says "the broker's records have been complete since this time", and
# the rotator reads it to decide whether an empty drain listing means anything.
# The broker writes it once and never moves it, which is right while the broker
# is keeping a ledger — and wrong the moment it stops.
#
# Turning rotation off takes the ledger binding away, so the broker goes on
# minting R2 credentials and recording none of them. Nothing in Workers KV
# changes, so an epoch written months ago survives. Turn rotation back on and
# the rotator finds that epoch long past its warm-up, concludes the records are
# complete, and rolls a slot whose unrecorded credentials are still live.
#
# Making it a resource is what closes that, and it closes it by construction
# rather than by a threshold: `count` destroys the key when rotation is
# disabled, so re-enabling always starts from no epoch and the broker marks a
# fresh one. No heuristic about how long a gap is long enough, no false alarm
# from a broker that was merely down, and nothing for an operator to remember.
#
# `ignore_changes` is what lets both own it: Terraform decides whether the key
# exists, the broker decides what it says. Without it, every apply would reset
# the epoch to the sentinel and restart the warm-up.
#
# The sentinel is deliberately not a number. The rotator reads anything it
# can't parse as "no moment to measure from" and refuses to roll, so the window
# between Terraform creating the key and the broker's next cron marking it is
# safe by the same rule that covers the key being absent.
resource "cloudflare_workers_kv" "ledger_epoch" {
  count = local.rotation ? 1 : 0

  account_id   = var.account_id
  namespace_id = cloudflare_workers_kv_namespace.policy.id
  key_name     = "ledger:epoch"
  value        = "unmarked"

  lifecycle {
    ignore_changes = [value]
  }
}

resource "cloudflare_worker" "rotator" {
  count = local.rotation ? 1 : 0

  account_id = var.account_id
  name       = local.rotator_name

  # No workers.dev URL: there is nothing to reach.
  subdomain = {
    enabled = false
  }

  observability = {
    enabled = true
    logs = {
      enabled         = true
      invocation_logs = false
    }
  }
}

resource "cloudflare_worker_version" "rotator" {
  count = local.rotation ? 1 : 0

  account_id         = var.account_id
  worker_id          = cloudflare_worker.rotator[0].id
  compatibility_date = var.worker_compatibility_date
  main_module        = "index.js"

  lifecycle {
    precondition {
      condition     = local.rotator_release_ok
      error_message = "The rotator's files don't match its SHA256SUMS, or SHA256SUMS doesn't match checksums_sha256."
    }

    # The bounds the Worker checks for itself, so a bad period is a plan
    # error rather than a Worker that refuses its settings an hour later.
    precondition {
      condition     = local.rotation_every_seconds >= 60
      error_message = "token_rotation.every must be at least 1m."
    }

    # The cron that carries the rotation is generated from `every`, so the two
    # can never disagree — but that only works for periods a cron can express.
    precondition {
      condition     = local.rotation_cron_ok
      error_message = "token_rotation.every must be a whole number of minutes dividing an hour (1m, 2m, 5m, 10m, 15m, 20m, 30m) or of hours dividing a day (1h, 2h, 3h, 4h, 6h, 8h, 12h, 24h). The cron trigger is generated from it, so the rotation can only run on a period a cron can name."
    }

    # Nothing serializes rotation turns, so two can in principle run at once
    # and the second's roll can revoke credentials the first just published.
    # What rules that out is the platform rather than this module: a Cron
    # Trigger invocation is capped at fifteen minutes of wall time, so a
    # second turn cannot start while the first is still alive unless the
    # period is shorter than that cap.
    #
    # `||` is safe here where it isn't in variables.tf: this resource only
    # exists when rotation is set, so neither side can reach a null.
    precondition {
      condition     = local.rotation_every_seconds >= 900 || var.token_rotation.accept_overlapping_turns
      error_message = "token_rotation.every below 15m lets two rotation turns overlap, and a turn that is overtaken can roll a slot the other one has already published, revoking live R2 credentials. A Cron Trigger invocation is capped at 15 minutes, which is what keeps turns apart at 15m and above. Set token_rotation.accept_overlapping_turns = true to take that risk deliberately — but check first that a shorter period buys anything, since the real rotation rate is already the longer of every, your longest max_ttl, and the two-minute ledger barrier."
    }

    # The failure this guards is the one nothing can repair: an expired token
    # answers "Token not found" to every write, so a slot that lapses means
    # building both of them again by hand.
    precondition {
      condition     = local.rotation_lifetime_seconds > local.rotation_runway_seconds
      error_message = "token_rotation.lifetime must outlast the two rotations between one preparation of a slot and the next, each of which can wait a full credential lifetime for the other slot to drain. A slot that runs out in between expires, and an expired token cannot be revived."
    }

    precondition {
      condition     = local.rotation_lifetime_seconds <= 365 * 86400
      error_message = "token_rotation.lifetime must be at most 365d."
    }

    # Neither slot may be the rotator's own token — rolling it would cut the
    # rotator off from Cloudflare with no way back — but that can't be checked
    # here: Secrets Store names the token, and its ID is never in Terraform's
    # hands. The rotator asks `tokens/verify` who it is and refuses the turn
    # itself.

    # The rotator's own token must not be the broker's. Sharing it would put
    # "Secrets Store Write" back on the credential every public request
    # reads, which is the one thing this Worker exists to avoid.
    precondition {
      condition = !(
        var.token_rotation.rotator_token_secret.secret_store_id == var.cloudflare_token_secret.secret_store_id &&
        var.token_rotation.rotator_token_secret.secret_name == var.cloudflare_token_secret.secret_name
      )
      error_message = "token_rotation.rotator_token_secret must not be the same secret as cloudflare_token_secret: the rotator needs its own token, or \"Secrets Store Write\" lands on the token the broker reads on every request."
    }

    # And the rotator must not be the broker. A Worker is addressed by its
    # script name, so two resources naming the same one are two descriptions
    # of a single Worker: both versions upload to it and both deployments
    # promote to 100%, so which build ends up serving is whichever applied
    # last. The broker losing that race is an outage rather than a muddle —
    # a release rotator has no `fetch` handler at all, by design, so every
    # request to the broker's hostname would fail — and the rotator's cron
    # would be firing on the broker meanwhile.
    #
    # Nothing downstream catches it: the names are strings, the API upserts,
    # and Terraform has no reason to think two resources mean one object.
    precondition {
      condition     = var.rotator_worker_name != var.worker_name
      error_message = "rotator_worker_name must not be worker_name: they address the same Cloudflare Worker by script name, so the two deployments would overwrite each other and the broker could end up serving the rotator's build, which answers no requests."
    }
  }

  modules = [
    {
      name           = "index.js"
      content_type   = "application/javascript+module"
      content_base64 = sensitive(base64encode(local.rotator_index_js))
    },
    {
      name           = "index_bg.wasm"
      content_type   = "application/wasm"
      content_base64 = sensitive(local.rotator_wasm_base64)
    },
  ]

  bindings = [
    {
      name = "CLOUDFLARE_STS_CRON_ACCOUNT_ID"
      type = "plain_text"
      text = var.account_id
    },
    {
      name = "CLOUDFLARE_STS_CRON_ROTATION"
      type = "plain_text"
      text = local.rotation_settings
    },
    {
      # The rotator's own token. Only ever from Secrets Store, so it never
      # enters Terraform state.
      name        = "CLOUDFLARE_STS_CRON_CLOUDFLARE_TOKEN"
      type        = "secrets_store_secret"
      store_id    = var.token_rotation.rotator_token_secret.secret_store_id
      secret_name = var.token_rotation.rotator_token_secret.secret_name
    },
    {
      # The broker's policy namespace, where the broker also records each
      # credential it mints. The rotator reads those records to tell when a
      # slot has drained and is safe to roll, and never writes here —
      # Workers KV has no read-only binding, so that is kept in the Worker.
      name         = "CLOUDFLARE_STS_CRON_LEDGER_KV"
      type         = "kv_namespace"
      namespace_id = cloudflare_workers_kv_namespace.policy.id
    },
  ]
}

resource "cloudflare_workers_deployment" "rotator" {
  count = local.rotation ? 1 : 0

  account_id  = var.account_id
  script_name = cloudflare_worker.rotator[0].name
  strategy    = "percentage"

  versions = [
    {
      percentage = 100
      version_id = cloudflare_worker_version.rotator[0].id
    },
  ]
}

# Generated from `token_rotation.every`, so the period the settings ask for and
# the period the rotation actually runs on are one thing rather than two that
# have to be kept in step.
#
# Offset from the broker's cleanup at :17 so the two aren't contending for the
# same account's token listings.
#
# It is still a ceiling rather than a promise: a turn acts only when the idle
# slot has drained, which takes up to the longest `max_ttl` in the policy. A
# deferral is logged, not treated as a fault.
resource "cloudflare_workers_cron_trigger" "rotator" {
  count = local.rotation ? 1 : 0

  account_id  = var.account_id
  script_name = cloudflare_worker.rotator[0].name
  schedules   = [{ cron = local.rotation_cron }]

  depends_on = [cloudflare_workers_deployment.rotator]
}
