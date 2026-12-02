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

locals {
  rotation = var.token_rotation != null

  # Which backend the Durable Object class is created with. SQLite unless the
  # deployment asks otherwise, because a new key-value-backed namespace can
  # only be created on an account that already has one.
  rotator_sqlite = var.rotator_state_backend == "sqlite"

  # Durations in seconds, for the bounds the Worker also checks. No user
  # functions: the module has to plan under Terraform as well as OpenTofu.
  rotation_seconds = local.rotation ? {
    for key, value in {
      every   = var.token_rotation.every
      overlap = var.token_rotation.overlap
      } : key => (
      tonumber(try(regex("([0-9]+)d", value)[0], 0)) * 86400 +
      tonumber(try(regex("([0-9]+)h", value)[0], 0)) * 3600 +
      tonumber(try(regex("([0-9]+)m", value)[0], 0)) * 60 +
      tonumber(try(regex("([0-9]+)s", value)[0], 0))
    )
  } : {}

  rotation_every_seconds   = try(local.rotation_seconds.every, 0)
  rotation_overlap_seconds = try(local.rotation_seconds.overlap, 0)

  # The settings the rotator reads, as one JSON string. A string rather than a
  # `json` binding so wrangler.toml and Terraform mean the same thing, and the
  # Worker has one shape to parse.
  #
  # `target` is the same secret as the broker's binding, from the same
  # variable, so the two can't come to name different secrets.
  rotation_settings = local.rotation ? jsonencode({
    every   = var.token_rotation.every
    overlap = var.token_rotation.overlap
    issuer  = local.broker_url
    target = {
      store_id = var.cloudflare_token_secret.secret_store_id
      name     = var.cloudflare_token_secret.secret_name
    }
  }) : ""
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
      condition     = local.rotation_every_seconds >= 3 * 86400
      error_message = "token_rotation.every must be at least 3d: the overlap has to outlive the longest credential the broker hands out, and be at most half of every."
    }

    precondition {
      condition     = local.rotation_every_seconds <= 365 * 86400
      error_message = "token_rotation.every must be at most 365d."
    }

    # 24h is the broker's own cap on a profile's max_ttl, and the replaced
    # token is the parent of the R2 credentials a profile hands out:
    # deleting it takes them with it.
    precondition {
      condition     = local.rotation_overlap_seconds >= 24 * 3600 + 300
      error_message = "token_rotation.overlap must be at least 24h5m, longer than the longest credential the replaced token can be the parent of."
    }

    precondition {
      condition     = local.rotation_overlap_seconds <= local.rotation_every_seconds / 2
      error_message = "token_rotation.overlap must be at most half of token_rotation.every."
    }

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

  # The state is a Durable Object, not Workers KV: the turn has to read the
  # record, act, and write it back with nothing interleaving, and KV is
  # eventually consistent and takes one write per key per second.
  #
  # The backend is `rotator_state_backend`'s, SQLite unless told otherwise.
  # Whichever it is, the rotator only ever uses the key-value storage API,
  # which both backends serve; nothing here reaches for `storage.sql`.
  #
  # Chosen once, at the first apply: Cloudflare's storage type "is immutable
  # once a namespace exists", and flipping a provisioned one is refused with
  # `storage_type_mismatch`.
  migrations = {
    new_tag            = "v1"
    new_sqlite_classes = local.rotator_sqlite ? ["Rotator"] : null
    new_classes        = local.rotator_sqlite ? null : ["Rotator"]
  }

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
      name       = "CLOUDFLARE_STS_CRON_STATE"
      type       = "durable_object_namespace"
      class_name = "Rotator"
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

# Offset from the broker's cleanup at :17 so the two aren't contending for the
# same account's token listings.
resource "cloudflare_workers_cron_trigger" "rotator" {
  count = local.rotation ? 1 : 0

  account_id  = var.account_id
  script_name = cloudflare_worker.rotator[0].name
  schedules   = [{ cron = "37 * * * *" }]

  depends_on = [cloudflare_workers_deployment.rotator]
}
