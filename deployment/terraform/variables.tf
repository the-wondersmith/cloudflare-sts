variable "account_id" {
  type        = string
  description = "Cloudflare account ID. The broker runs here and mints tokens for this account."
}

variable "hostname" {
  type        = string
  description = "The broker's hostname, which is also the OIDC audience: <worker_name>.<subdomain>.workers.dev, or a custom domain such as cloudflare-sts-api.example.com (needs zone_id)."

  validation {
    condition     = can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", var.hostname))
    error_message = "hostname must be a bare lowercase hostname, without a scheme, port or path."
  }

  validation {
    condition     = !endswith(var.hostname, ".workers.dev") || (startswith(var.hostname, "${var.worker_name}.") && length(split(".", var.hostname)) == 4)
    error_message = "A workers.dev hostname must be ${var.worker_name}.<subdomain>.workers.dev: Cloudflare serves the Worker under its name."
  }
}

variable "zone_id" {
  type        = string
  description = "Zone ID of the zone that holds a custom-domain hostname. Not used for workers.dev."
  default     = null

  validation {
    condition     = (var.zone_id == null) == endswith(var.hostname, ".workers.dev")
    error_message = "Set zone_id for a custom domain, and not for a workers.dev hostname."
  }
}

variable "cloudflare_token_secret" {
  type = object({
    secret_store_id = string
    secret_name     = string
  })
  description = "Secrets Store secret holding the Cloudflare token: an account-owned token with \"Account API Tokens Write\", plus R2 permissions covering what profiles' buckets delegate (it creates those credentials and is their parent), plus \"Access: Service Tokens Write\" if any profile has an `access`. Terraform only references it; the value never enters state."
}

variable "oidc_providers" {
  type = list(object({
    name     = string
    issuer   = string
    audience = optional(string)
    jwks_uri = optional(string)
    typ      = optional(string)
  }))
  description = "The OIDC issuers whose tokens the broker takes: the policy's providers. Each has a name for profiles to refer to, its issuer, the audience its tokens must have (the broker's URL by default, which is what the action asks for), optionally where its keys are, and the typ its tokens must have (such as at+jwt). For one people sign in with, the audience is the client they sign in as. Which of a provider's tokens get in is the `cedar_policy`'s: it must admit every provider. See the broker's README."

  validation {
    condition     = length(var.oidc_providers) > 0
    error_message = "Name at least one provider."
  }
}

variable "profiles" {
  # Untyped: a token policy's resources are flat or nested maps, as Cloudflare
  # takes them, and no one Terraform type holds both. The broker checks them.
  type        = any
  description = "What callers may get: the policy's profiles. A list of objects, each with a name, optionally the forward_claims to show in the audit log, and a token, a bucket, an access (an Access service token), or a mix, as the broker's README describes. Who gets each is the `cedar_policy`'s."

  validation {
    condition     = try(length(var.profiles) > 0 && alltrue([for profile in var.profiles : length(profile.name) > 0]), false)
    error_message = "profiles must be a list of objects, each with a name."
  }
}

variable "cedar_policy" {
  type        = string
  description = "Who gets what, as a Cedar policy: a permit for `Admit::Action::\"<provider>\"` for every provider, pinning your organization, and a permit for `Profile::Action::\"<name>\"` for every profile, each policy with an @id. Usually file(\"$${path.module}/policy.cedar\"). The broker refuses a policy that leaves a provider or a profile without one. See the broker's README."

  validation {
    condition     = trimspace(var.cedar_policy) != ""
    error_message = "cedar_policy must not be empty: without a permit, nobody gets anything."
  }
}

variable "defaults" {
  type = object({
    ttl     = optional(string)
    max_ttl = optional(string)
  })
  description = "The TTLs of profiles that don't set their own, as durations such as 15m or 1h. Otherwise the broker's own: 15m, and at most 1h."
  default     = {}
}

variable "release_tag" {
  type        = string
  description = "cloudflare-sts release to deploy, e.g. v1.2.3, or \"latest\". Defaults to the release this module comes from."
  default     = "v0.23.2" # x-release-please-version
}

variable "worker_dir" {
  type        = string
  description = "Path to a locally built Worker: a directory with index.js and index_bg.wasm, as worker-build --release writes them. Deploys it instead of downloading a release."
  default     = null
}

variable "checksums_sha256" {
  type        = string
  description = "Expected SHA-256 of the release's SHA256SUMS, which every downloaded file is checked against. Set it to pin the artifacts."
  default     = null
}

variable "worker_name" {
  type        = string
  description = "Cloudflare Worker script name."
  default     = "cloudflare-sts-api"
}

variable "rotator_worker_name" {
  type        = string
  description = "Cloudflare Worker script name for the rotator, when token_rotation is set."
  default     = "cloudflare-sts-cron"
}

variable "rotator_worker_dir" {
  type        = string
  description = "Path to a locally built rotator: a directory with index.js and index_bg.wasm, as worker-build --release writes them. Deploys it instead of downloading a release. Defaults, when worker_dir is set, to the same build directory under the sibling crate: a worker_dir of .../crates/cloudflare-sts-api/build makes this .../crates/cloudflare-sts-cron/build."
  default     = null
}

variable "worker_compatibility_date" {
  type        = string
  description = "Workers runtime compatibility date."
  default     = "2026-08-15"
}

variable "token_rotation" {
  type = object({
    every                    = optional(string, "30m")
    lifetime                 = optional(string, "7d")
    accept_overlapping_turns = optional(bool, false)
    slots = object({
      a = string
      b = string
    })
    rotator_token_secret = object({
      secret_store_id = string
      secret_name     = string
    })
  })
  description = <<-EOT
    Roll the broker's Cloudflare token, with a second Worker that runs on a cron and serves no requests. Leave it null and nothing is deployed and nothing changes.

    `slots` are the IDs of two Cloudflare API tokens you create by hand, once. The rotator alternates between them: whichever one the broker is using is left strictly alone, and the idle one is rolled, given a fresh expiry, and written into `cloudflare_token_secret`. Both must carry exactly the permissions the broker needs, and they must grant the same things as each other — the rotator refuses to touch either while they differ, so that editing them is safe.

    You create them by hand because nothing else can: a Cloudflare token may not grant "Account API Tokens Write" to a token it creates, so a rotator that minted its own successors could never give them the permission to go on rotating.

    `every` is a floor on how often the active slot is replaced, not a promise. A slot can only be rolled once every R2 credential it fathered has expired, which takes up to the longest `max_ttl` in your policy, so the period that actually happens is the longer of the two. Setting `every` below that is a way of saying "as often as draining allows".

    `lifetime` is how long each slot is given when it is prepared. It is not the leak-healing knob — a leaked value dies when its slot is next rolled, whatever this is — it is how long the rotator may be *dead* before a slot expires. An expired token cannot be revived, and both slots would have to be replaced by hand, so leave plenty of room.

    `accept_overlapping_turns` is refused unless you need `every` below 15m. Nothing serializes rotation turns, so two can in principle run at once and the second's roll can revoke credentials the first just published. A Cron Trigger invocation is capped at fifteen minutes of wall time, so at `every` of 15m or more a second turn cannot start while the first is still alive and that race is unreachable. Below fifteen minutes it is reachable again, and this is how you say you know. It is worth asking first whether a shorter period buys anything: the real rotation rate is already the longer of `every`, your longest `max_ttl`, and the two-minute ledger barrier.

    `rotator_token_secret` is a Secrets Store secret holding the rotator's own Cloudflare token — deliberately not the broker's. It needs "Account API Tokens Write" and "Secrets Store Write", and nothing else: rolling a token in place never restates its policies, so the rotator never needs the broker's own permissions. Keeping it separate is the point, so the credential that may write Secrets Store is never the one read on a public request.

    Before switching this on, write one slot's value into `cloudflare_token_secret` with the comment the rotator's README gives. That comment is how it knows which slot the secret holds, and it refuses to run rather than guess.
  EOT
  default     = null

  # Shape only. The numeric bounds are preconditions on the rotator's Worker
  # version, where the parsed durations are in hand: a validation block may
  # only refer to its own variable.
  #
  # Every one of these is written `var.token_rotation == null ? true : ...`
  # rather than `var.token_rotation == null || ...`, and that is not a style
  # choice. `||` does not short-circuit on Terraform 1.9, the floor this module
  # declares: both operands are evaluated, so the right-hand side reaches
  # `.slots` on a null and the plan dies with "Attempt to get attribute from
  # null value" — on the *default*, breaking every deployment that never asked
  # for rotation at all. The conditional operator does short-circuit there, on
  # 1.9 and since. Some of these would survive `||` anyway, because `can` and
  # `try` swallow the error, but relying on that leaves the next validation
  # someone copies into here a plan-breaking bug.
  validation {
    condition = var.token_rotation == null ? true : can(regex(
      "^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$", var.token_rotation.every
    ))
    error_message = "token_rotation.every must be a duration such as 30m or 1h."
  }

  validation {
    condition = var.token_rotation == null ? true : can(regex(
      "^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$", var.token_rotation.lifetime
    ))
    error_message = "token_rotation.lifetime must be a duration such as 7d."
  }

  validation {
    condition     = var.token_rotation == null ? true : try(trimspace(var.token_rotation.every) != "", false)
    error_message = "token_rotation.every must not be empty."
  }

  validation {
    condition     = var.token_rotation == null ? true : try(trimspace(var.token_rotation.lifetime) != "", false)
    error_message = "token_rotation.lifetime must not be empty."
  }

  validation {
    condition = var.token_rotation == null ? true : alltrue([
      for id in [var.token_rotation.slots.a, var.token_rotation.slots.b] :
      can(regex("^[0-9a-f]{32}$", id))
    ])
    error_message = "token_rotation.slots.a and .b must be Cloudflare token IDs: 32 lowercase hex characters."
  }

  # Two names for one token would read as a working rotation right up until
  # the first preparation rolled the token the broker is using.
  validation {
    condition     = var.token_rotation == null ? true : var.token_rotation.slots.a != var.token_rotation.slots.b
    error_message = "token_rotation.slots.a and .b must be two different tokens."
  }
}
