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

variable "rotator_state_backend" {
  type        = string
  description = <<-EOT
    Storage backend for the rotator's Durable Object class: "sqlite" or "key_value".

    Leave it alone unless you know you want the other one. "sqlite" is the default because a new key-value-backed namespace can only be created on an account that already has one, and because SQLite-backed Durable Objects are available on the Workers Free plan where key-value-backed ones are not. The rotator itself works the same on either: it only uses the key-value storage API, which both backends serve.

    Chosen once, at the first apply. Cloudflare's storage type is immutable once the namespace exists, and changing this afterwards is refused with `storage_type_mismatch` — crossing over means deleting the namespace and its state and re-provisioning.
  EOT
  default     = "sqlite"

  validation {
    condition     = contains(["sqlite", "key_value"], var.rotator_state_backend)
    error_message = "rotator_state_backend must be \"sqlite\" or \"key_value\"."
  }
}

variable "worker_compatibility_date" {
  type        = string
  description = "Workers runtime compatibility date."
  default     = "2026-08-15"
}

variable "token_rotation" {
  type = object({
    every   = optional(string, "30d")
    overlap = optional(string, "25h")
    rotator_token_secret = object({
      secret_store_id = string
      secret_name     = string
    })
  })
  description = <<-EOT
    Roll the broker's Cloudflare token on a period, with a second Worker that runs on a cron and serves no requests. Leave it null and nothing is deployed and nothing changes.

    `rotator_token_secret` is a Secrets Store secret holding the rotator's own Cloudflare token — deliberately not the broker's. It needs "Account API Tokens Write" and "Secrets Store Write", plus whatever the broker's token holds, since a token can't grant what its creator lacks. Keeping it separate is the point: the credential that may write Secrets Store is never the one read on a public request.

    Before switching this on, rename the token in `cloudflare_token_secret` so its name starts with the prefix in the rotator's README. That is how it tells which token is the broker's, and it refuses to run rather than guess.
  EOT
  default     = null

  # Shape only. The numeric bounds are preconditions on the rotator's Worker
  # version, where the parsed durations are in hand: a validation block may
  # only refer to its own variable.
  validation {
    condition = var.token_rotation == null || can(regex(
      "^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$", var.token_rotation.every
    ))
    error_message = "token_rotation.every must be a duration such as 30d or 720h."
  }

  validation {
    condition = var.token_rotation == null || can(regex(
      "^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$", var.token_rotation.overlap
    ))
    error_message = "token_rotation.overlap must be a duration such as 25h."
  }

  validation {
    condition     = var.token_rotation == null || try(trimspace(var.token_rotation.every) != "", false)
    error_message = "token_rotation.every must not be empty."
  }

  validation {
    condition     = var.token_rotation == null || try(trimspace(var.token_rotation.overlap) != "", false)
    error_message = "token_rotation.overlap must not be empty."
  }
}
