# Plans the module with mocked providers: no credentials or network needed.
# Covers the Cloudflare token binding, URL modes, the release and local artifacts, their
# checksums, and the policy the module builds from its variables: what it fills
# in, what it leaves out, and that it's kept in KV, so its size is no limit.
mock_provider "cloudflare" {}
mock_provider "github" {}
mock_provider "http" {} # the release downloads, overridden below

override_data {
  target = data.github_release.this
  values = {
    assets = [
      {
        name                 = "index.js"
        browser_download_url = "https://example.com/index.js"
        content_type         = "application/octet-stream"
        created_at           = "2026-10-02T00:00:00Z"
        id                   = 2
        label                = ""
        node_id              = "RA_test2"
        size                 = 1
        updated_at           = "2026-10-02T00:00:00Z"
        url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/2"
      },
      {
        name                 = "index_bg.wasm.base64"
        browser_download_url = "https://example.com/index_bg.wasm.base64"
        content_type         = "application/octet-stream"
        created_at           = "2026-10-02T00:00:00Z"
        id                   = 3
        label                = ""
        node_id              = "RA_test3"
        size                 = 1
        updated_at           = "2026-10-02T00:00:00Z"
        url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/3"
      },
      {
        name                 = "SHA256SUMS"
        browser_download_url = "https://example.com/SHA256SUMS"
        content_type         = "application/octet-stream"
        created_at           = "2026-10-02T00:00:00Z"
        id                   = 4
        label                = ""
        node_id              = "RA_test4"
        size                 = 1
        updated_at           = "2026-10-02T00:00:00Z"
        url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/4"
      },
      {
        name                 = "cron-index.js"
        browser_download_url = "https://example.com/cron-index.js"
        content_type         = "application/octet-stream"
        created_at           = "2026-10-02T00:00:00Z"
        id                   = 5
        label                = ""
        node_id              = "RA_test5"
        size                 = 1
        updated_at           = "2026-10-02T00:00:00Z"
        url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/5"
      },
      {
        name                 = "cron-index_bg.wasm.base64"
        browser_download_url = "https://example.com/cron-index_bg.wasm.base64"
        content_type         = "application/octet-stream"
        created_at           = "2026-10-02T00:00:00Z"
        id                   = 6
        label                = ""
        node_id              = "RA_test6"
        size                 = 1
        updated_at           = "2026-10-02T00:00:00Z"
        url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/6"
      },
    ]
  }
}

# A release whose files match its SHA256SUMS.
override_data {
  target = data.http.index_js
  values = { response_body = "export default {};" }
}

override_data {
  target = data.http.index_bg_wasm
  values = { response_body = "AGFzbQEAAAA=" }
}

# The rotator ships in the same release, under names of its own. The same
# bodies as the broker's, so the same two hashes stand for both.
override_data {
  target = data.http.rotator_index_js
  values = { response_body = "export default {};" }
}

override_data {
  target = data.http.rotator_index_bg_wasm
  values = { response_body = "AGFzbQEAAAA=" }
}

override_data {
  target = data.http.sha256sums
  values = {
    response_body = <<-EOT
      9f085b1079ab38f776bbb3930dfd067a838ca3e0483aff8625f88837e8ed964c  index.js
      037e64cdc23d28f2d300b10174f8398968910e7520c8e68ad5eaa581f05a0137  index_bg.wasm.base64
      9f085b1079ab38f776bbb3930dfd067a838ca3e0483aff8625f88837e8ed964c  cron-index.js
      037e64cdc23d28f2d300b10174f8398968910e7520c8e68ad5eaa581f05a0137  cron-index_bg.wasm.base64
    EOT
  }
}

variables {
  cedar_policy            = <<-EOT
    @id("admit-github") permit (principal, action == Admit::Action::"github", resource) when { context.repository_owner_id == "100000001" };
    @id("allow-workers-deploy") permit (principal, action == Profile::Action::"workers-deploy", resource);
  EOT
  cloudflare_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-cloudflare-token" }
  account_id              = "0123456789abcdef0123456789abcdef"
  hostname                = "cloudflare-sts-api.example.workers.dev"
  oidc_providers = [
    { name = "github", issuer = "https://token.actions.githubusercontent.com" },
  ]
  profiles = [
    {
      name = "workers-deploy"
      token = { policies = [{
        permissions = ["Workers Scripts Write"]
        resources   = { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef" = "*" }
      }] }
    },
  ]
}

run "secrets_store_binding" {
  command = plan


  assert {
    condition = anytrue([
      for b in cloudflare_worker_version.this.bindings :
      b.name == "CLOUDFLARE_STS_API_CLOUDFLARE_TOKEN" && b.type == "secrets_store_secret" && b.secret_name == "cloudflare-sts-cloudflare-token"
    ])
    error_message = "the Cloudflare token should be a Secrets Store binding"
  }

  assert {
    condition     = length([for b in cloudflare_worker_version.this.bindings : b if b.type == "secret_text"]) == 0
    error_message = "no secret_text binding should be created"
  }
}

run "policy_is_built_from_the_variables" {
  command = plan

  assert {
    condition = anytrue([
      for b in cloudflare_worker_version.this.bindings :
      b.name == "CLOUDFLARE_STS_API_POLICY_KV" && b.type == "kv_namespace"
    ])
    error_message = "the policy should be bound as a KV namespace"
  }

  assert {
    condition     = cloudflare_workers_kv.config.key_name == "config" && cloudflare_workers_kv.config.value == local.config_json
    error_message = "the configuration should be stored under the key `config`, as JSON"
  }

  assert {
    condition     = cloudflare_workers_kv.policy.key_name == "policy" && strcontains(cloudflare_workers_kv.policy.value, "Admit::Action::\"github\"")
    error_message = "the Cedar policy should be stored as given, under the key `policy`"
  }

  assert {
    condition     = jsondecode(local.config_json).version == 4 && jsondecode(local.config_json).profiles[0].name == "workers-deploy"
    error_message = "the policy should be version 4, with the profiles as given"
  }

  assert {
    condition     = !contains(keys(jsondecode(local.config_json).providers[0]), "jwks_uri") && !contains(keys(jsondecode(local.config_json).providers[0]), "typ") && !contains(keys(jsondecode(local.config_json)), "defaults")
    error_message = "unset fields should be left out, not null: the broker refuses a null"
  }
}

run "takes_a_providers_own_audience_jwks_uri_typ_and_defaults" {
  command = plan

  variables {
    oidc_providers = [
      { name = "gitlab", issuer = "https://gitlab.com", audience = "https://cloudflare-sts-api.example.com/", jwks_uri = "https://gitlab.com/oauth/discovery/keys", typ = "at+jwt" },
    ]
    defaults = { ttl = "10m" }
  }

  assert {
    condition     = jsondecode(local.config_json).providers[0].audience == "https://cloudflare-sts-api.example.com/" && jsondecode(local.config_json).providers[0].jwks_uri == "https://gitlab.com/oauth/discovery/keys"
    error_message = "a provider's own audience and jwks_uri should be kept"
  }

  assert {
    condition     = jsondecode(local.config_json).providers[0].typ == "at+jwt"
    error_message = "a provider's typ should reach the policy"
  }

  assert {
    condition     = jsondecode(local.config_json).defaults == { ttl = "10m" }
    error_message = "defaults should hold only what's set"
  }
}

run "rejects_an_empty_cedar_policy" {
  command = plan

  variables {
    cedar_policy = "  \n"
  }

  expect_failures = [var.cedar_policy]
}

run "rejects_a_profile_without_a_name" {
  command = plan

  variables {
    profiles = [{ name = "" }]
  }

  expect_failures = [var.profiles]
}

run "accepts_a_policy_over_5_kb" {
  command = plan

  variables {
    profiles = [
      for i in range(40) : {
        name = "repo-${i}"
        token = { policies = [{
          permissions = ["Workers Scripts Write"]
          resources   = { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef" = "*" }
        }] }
      }
    ]
  }

  assert {
    condition     = length(local.config_json) > 5120
    error_message = "the test policy should be over what a Worker variable holds"
  }
}

run "workers_dev" {
  command = plan

  assert {
    condition     = length(cloudflare_workers_custom_domain.this) == 0 && cloudflare_worker.this.subdomain.enabled
    error_message = "a workers.dev deploy should have no custom domain"
  }

  assert {
    condition     = output.url == "https://cloudflare-sts-api.example.workers.dev"
    error_message = "url should be the workers.dev URL"
  }

  assert {
    condition     = jsondecode(local.config_json).issuer == "https://cloudflare-sts-api.example.workers.dev" && jsondecode(local.config_json).providers[0].audience == "https://cloudflare-sts-api.example.workers.dev"
    error_message = "the policy's issuer and the provider's audience should be the broker's URL"
  }
}

run "custom_domain" {
  command = plan

  variables {
    hostname = "cloudflare-sts-api.example.com"
    zone_id  = "fedcba9876543210fedcba9876543210"
  }

  assert {
    condition     = length(cloudflare_workers_custom_domain.this) == 1 && !cloudflare_worker.this.subdomain.enabled
    error_message = "a custom domain deploy should disable workers.dev"
  }

  assert {
    condition     = output.url == "https://cloudflare-sts-api.example.com"
    error_message = "url should be the custom domain"
  }
}

run "workers_dev_follows_worker_name" {
  command = plan

  variables {
    worker_name = "auth"
    hostname    = "auth.example.workers.dev"
  }

  assert {
    condition     = output.url == "https://auth.example.workers.dev"
    error_message = "a workers.dev hostname matching worker_name should be accepted"
  }
}

run "rejects_a_workers_dev_name_mismatch" {
  command = plan

  variables {
    hostname = "auth.example.workers.dev"
  }

  expect_failures = [var.hostname]
}

run "rejects_a_url" {
  command = plan

  variables {
    hostname = "https://cloudflare-sts-api.example.workers.dev"
  }

  expect_failures = [var.hostname]
}

run "rejects_a_custom_domain_without_zone_id" {
  command = plan

  variables {
    hostname = "cloudflare-sts-api.example.com"
  }

  expect_failures = [var.zone_id]
}

run "rejects_zone_id_on_workers_dev" {
  command = plan

  variables {
    zone_id = "fedcba9876543210fedcba9876543210"
  }

  expect_failures = [var.zone_id]
}

run "uploads_the_release" {
  command = plan

  assert {
    condition     = cloudflare_worker_version.this.main_module == "index.js"
    error_message = "index.js should be the main module"
  }

  assert {
    condition = alltrue([
      for name, type in {
        "index.js"      = "application/javascript+module"
        "index_bg.wasm" = "application/wasm"
      } : anytrue([for m in cloudflare_worker_version.this.modules : m.name == name && m.content_type == type])
    ])
    error_message = "index.js and index_bg.wasm should be uploaded"
  }

  assert {
    condition     = anytrue([for m in cloudflare_worker_version.this.modules : m.name == "index_bg.wasm" && m.content_base64 == "AGFzbQEAAAA="])
    error_message = "the release's base64 wasm should be uploaded as the wasm module"
  }
}

run "pins_the_release" {
  command = plan

  variables {
    checksums_sha256 = "11ca0271b9b662dfe75a5a8e5a00771ae8e3a0106150099b4e813d618ed9a1ba"
  }
}

run "rejects_a_checksum_mismatch" {
  command = plan

  variables {
    checksums_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
  }

  expect_failures = [cloudflare_worker_version.this]
}

# The rotator's guard has to catch a replaced manifest on its own, not lean on
# the broker's. Both read their expected hashes out of SHA256SUMS, so a swapped
# manifest with artifacts to match passes every per-file comparison — only the
# pin on the manifest itself refuses it. And a plan narrowed to the rotator
# with `-target` never evaluates the broker's precondition, which is exactly
# the deployment where it matters: this is the Worker that holds "Secrets Store
# Write".
#
# Listing both resources is the assertion. `expect_failures` requires every
# resource named to fail, so this passes only if the rotator's own guard
# refuses the plan.
run "rejects_a_checksum_mismatch_on_the_rotator_too" {
  command = plan

  variables {
    checksums_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [
    cloudflare_worker_version.this,
    cloudflare_worker_version.rotator,
  ]
}

# A release from before token rotation existed carries no rotator, and its
# broker keeps no mint ledger. The two ship from one tag, so the module can
# tell the second from the first and refuse before anything is deployed.
#
# This is what makes a pre-ledger rollback a plan error rather than something
# an operator has to remember: rotation cannot be stood up over a broker that
# records none of the credentials the rotator would be reading records for.
run "rejects_a_release_from_before_the_rotator" {
  command = plan

  override_data {
    target = data.github_release.this
    values = {
      assets = [
        {
          name                 = "index.js"
          browser_download_url = "https://example.com/index.js"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 2
          label                = ""
          node_id              = "RA_test2"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/2"
        },
        {
          name                 = "index_bg.wasm.base64"
          browser_download_url = "https://example.com/index_bg.wasm.base64"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 3
          label                = ""
          node_id              = "RA_test3"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/3"
        },
        {
          name                 = "SHA256SUMS"
          browser_download_url = "https://example.com/SHA256SUMS"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 4
          label                = ""
          node_id              = "RA_test4"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/4"
        },
      ]
    }
  }

  variables {
    release_tag = "v0.23.2"
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [
    data.http.index_js,
    data.http.rotator_index_js,
    data.http.rotator_index_bg_wasm,
  ]
}

# The same release is fine with rotation left unset: the broker alone is all
# those assets were ever meant to carry.
run "takes_a_release_from_before_the_rotator_without_rotation" {
  command = plan

  override_data {
    target = data.github_release.this
    values = {
      assets = [
        {
          name                 = "index.js"
          browser_download_url = "https://example.com/index.js"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 2
          label                = ""
          node_id              = "RA_test2"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/2"
        },
        {
          name                 = "index_bg.wasm.base64"
          browser_download_url = "https://example.com/index_bg.wasm.base64"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 3
          label                = ""
          node_id              = "RA_test3"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/3"
        },
        {
          name                 = "SHA256SUMS"
          browser_download_url = "https://example.com/SHA256SUMS"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 4
          label                = ""
          node_id              = "RA_test4"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/4"
        },
      ]
    }
  }

  variables {
    release_tag = "v0.23.2"
  }

  assert {
    condition     = length(data.http.rotator_index_js) == 0 && length(cloudflare_workers_kv.ledger_epoch) == 0
    error_message = "without token_rotation there should be no rotator download and no epoch key"
  }
}

# The same refusal when only the *rotator* is built locally.
#
# This is the combination the rotator's own preconditions cannot catch: with
# `rotator_worker_dir` set, both rotator downloads have `count = 0`, so a
# downloaded pre-ledger broker would sail through on their silence and leave a
# stale `ledger:epoch` under a rotator that believes records were kept. The
# check belongs on the broker's download, where the provenance that matters is.
run "rejects_a_pre_rotator_release_even_with_a_local_rotator" {
  command = plan

  override_data {
    target = data.github_release.this
    values = {
      assets = [
        {
          name                 = "index.js"
          browser_download_url = "https://example.com/index.js"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 2
          label                = ""
          node_id              = "RA_test2"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/2"
        },
        {
          name                 = "index_bg.wasm.base64"
          browser_download_url = "https://example.com/index_bg.wasm.base64"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 3
          label                = ""
          node_id              = "RA_test3"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/3"
        },
        {
          name                 = "SHA256SUMS"
          browser_download_url = "https://example.com/SHA256SUMS"
          content_type         = "application/octet-stream"
          created_at           = "2026-10-02T00:00:00Z"
          id                   = 4
          label                = ""
          node_id              = "RA_test4"
          size                 = 1
          updated_at           = "2026-10-02T00:00:00Z"
          url                  = "https://api.github.com/repos/cf-contrib/cloudflare-sts/releases/assets/4"
        },
      ]
    }
  }

  variables {
    release_tag        = "v0.23.2"
    rotator_worker_dir = "tests/fixtures/crates/cloudflare-sts-cron/out"
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [data.http.index_js]
}

run "rejects_a_file_that_doesnt_match_sha256sums" {
  command = plan

  override_data {
    target = data.http.index_js
    values = { response_body = "export default { tampered: true };" }
  }

  expect_failures = [cloudflare_worker_version.this]
}

run "local_worker_dir" {
  command = plan

  variables {
    worker_dir = "tests/fixtures/worker"
  }

  assert {
    condition     = length(data.github_release.this) == 0 && length(data.http.index_js) == 0
    error_message = "a local worker_dir should skip the release download"
  }

  assert {
    condition     = anytrue([for m in cloudflare_worker_version.this.modules : m.name == "index_bg.wasm" && m.content_base64 == filebase64("tests/fixtures/worker/index_bg.wasm")])
    error_message = "the local wasm should be uploaded"
  }

  assert {
    condition     = output.release_tag == "local"
    error_message = "release_tag should say local"
  }
}

# `worker_dir` is a crate's build directory, so the rotator's is the same leaf
# under the sibling crate — not a directory under the broker's own build. The
# fixtures are laid out as the repository is, and a wrong derivation fails the
# plan outright when `file()` goes looking. Their leaf is `out` rather than
# `build` only because the repository ignores every `build` directory; that it
# is carried across at all is half of what this pins.
run "rotator_built_beside_the_broker" {
  command = plan

  variables {
    worker_dir = "tests/fixtures/crates/cloudflare-sts-api/out"
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = length(data.http.rotator_index_js) == 0 && length(data.http.rotator_index_bg_wasm) == 0
    error_message = "a local build should skip the rotator's release download too"
  }

  assert {
    condition     = anytrue([for m in cloudflare_worker_version.rotator[0].modules : m.name == "index_bg.wasm" && m.content_base64 == filebase64("tests/fixtures/crates/cloudflare-sts-cron/out/index_bg.wasm")])
    error_message = "the rotator should be uploaded from its own crate's build, not the broker's"
  }

  # The two are separate builds, so uploading the broker's twice would be the
  # mistake this is here to catch.
  assert {
    condition     = !anytrue([for m in cloudflare_worker_version.rotator[0].modules : m.name == "index_bg.wasm" && m.content_base64 == filebase64("tests/fixtures/crates/cloudflare-sts-api/out/index_bg.wasm")])
    error_message = "the rotator should not be the broker's build under another name"
  }
}

# Naming the rotator's build outright overrides the derivation.
run "rotator_dir_named_outright" {
  command = plan

  variables {
    worker_dir         = "tests/fixtures/worker"
    rotator_worker_dir = "tests/fixtures/crates/cloudflare-sts-cron/out"
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = anytrue([for m in cloudflare_worker_version.rotator[0].modules : m.name == "index_bg.wasm" && m.content_base64 == filebase64("tests/fixtures/crates/cloudflare-sts-cron/out/index_bg.wasm")])
    error_message = "rotator_worker_dir should be taken as given"
  }
}

run "profiles_of_any_shape" {
  command = plan

  # A bucket's prefixes with the broker's {claim} placeholders, which HCL leaves alone, and
  # token resources flat in one profile and nested in another.
  variables {
    profiles = [
      {
        name = "terraform-state"
        ttl  = "30m"
        bucket = {
          name       = "org-terraform-state"
          permission = "object-read-write"
          prefixes   = ["github.com/{repository}/"]
        }
      },
      {
        name = "deploy-with-state"
        token = { policies = [{
          permissions = ["Workers Scripts Write"]
          resources   = { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef" = "*" }
        }] }
        bucket = {
          name       = "org-terraform-state"
          permission = "object-read-write"
          prefixes   = ["{repository_owner_id}/{repository_id}/"]
        }
      },
      {
        name = "every-zone"
        token = { policies = [{
          permissions = ["DNS Write"]
          resources   = { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef" = { "com.cloudflare.api.account.zone.*" = "*" } }
        }] }
      },
    ]
  }

  assert {
    condition     = jsondecode(local.config_json).profiles[0].bucket.prefixes == ["github.com/{repository}/"]
    error_message = "a single-claim placeholder should reach the policy unchanged"
  }

  assert {
    condition     = jsondecode(local.config_json).profiles[1].bucket.prefixes == ["{repository_owner_id}/{repository_id}/"]
    error_message = "multi-claim placeholders should reach the policy unchanged"
  }

  assert {
    condition     = jsondecode(local.config_json).profiles[2].token.policies[0].resources["com.cloudflare.api.account.0123456789abcdef0123456789abcdef"]["com.cloudflare.api.account.zone.*"] == "*"
    error_message = "nested resources should reach the policy beside flat ones"
  }
}

run "profile_with_an_access" {
  command = plan

  # An Access service token for an application, beside a token, or alone.
  variables {
    profiles = [
      {
        name   = "nix"
        access = { audience = "https://nix.example.com" }
      },
      {
        name = "deploy-and-nix"
        token = { policies = [{
          permissions = ["Workers Scripts Write"]
          resources   = { "com.cloudflare.api.account.0123456789abcdef0123456789abcdef" = "*" }
        }] }
        access = { audience = "https://nix.example.com" }
      },
    ]
  }

  assert {
    condition     = jsondecode(local.config_json).profiles[0].access.audience == "https://nix.example.com"
    error_message = "an access should reach the policy unchanged"
  }

  assert {
    condition     = jsondecode(local.config_json).profiles[1].access.audience == "https://nix.example.com" && length(jsondecode(local.config_json).profiles[1].token.policies) == 1
    error_message = "an access should reach the policy beside a token"
  }
}

# The rotator: a second Worker, deployed only when token_rotation is set.
run "no_rotator_without_token_rotation" {
  command = plan

  assert {
    condition     = length(cloudflare_worker.rotator) == 0 && length(cloudflare_worker_version.rotator) == 0
    error_message = "leaving token_rotation unset should deploy no rotator at all"
  }

  assert {
    condition     = length(cloudflare_workers_cron_trigger.rotator) == 0
    error_message = "no rotation means no rotation cron"
  }

  assert {
    condition     = length(data.http.rotator_index_js) == 0
    error_message = "the rotator's artifacts shouldn't be downloaded when it isn't deployed"
  }
}

# NOTE: this run passes under OpenTofu and fails under Terraform, on the
# ledger assertion below. It is a difference between the two test harnesses,
# not a fault in the module — see "A test that only passes under OpenTofu" in
# the README.
run "rotator_is_its_own_worker_with_its_own_token" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = cloudflare_worker.rotator[0].name == "cloudflare-sts-cron"
    error_message = "the rotator should be a Worker of its own"
  }

  # Nothing public: no workers.dev URL, and the module never gives it a route
  # or a custom domain.
  assert {
    condition     = cloudflare_worker.rotator[0].subdomain.enabled == false
    error_message = "the rotator should have no workers.dev URL: it serves no requests"
  }

  assert {
    condition = anytrue([
      for b in cloudflare_worker_version.rotator[0].bindings :
      b.name == "CLOUDFLARE_STS_CRON_CLOUDFLARE_TOKEN" && b.type == "secrets_store_secret" && b.secret_name == "cloudflare-sts-rotator-token"
    ])
    error_message = "the rotator's own token should be a Secrets Store binding, not the broker's token"
  }

  # The ledger: the broker's own policy namespace, which it also records each
  # mint into. One namespace, named from one resource, so the two Workers
  # cannot come to read and write different ones.
  assert {
    condition = anytrue([
      for b in cloudflare_worker_version.rotator[0].bindings :
      b.name == "CLOUDFLARE_STS_CRON_LEDGER_KV" && b.type == "kv_namespace" &&
      b.namespace_id == cloudflare_workers_kv_namespace.policy.id
    ])
    error_message = "the rotator should read the same KV namespace the broker writes its mints to"
  }

  # No Durable Object, and so no migration and no two-phase upload. This is
  # what lets the rotator be created in a single apply: a version can only
  # bind a Durable Object class that already exists, so a Worker that had one
  # needed a throwaway version uploaded first to create it.
  assert {
    condition     = cloudflare_worker_version.rotator[0].migrations == null
    error_message = "the rotator should need no Durable Object migration"
  }

  assert {
    condition     = length([for b in cloudflare_worker_version.rotator[0].bindings : b if b.type == "durable_object_namespace"]) == 0
    error_message = "the rotator should bind no Durable Object"
  }

  # Generated from `every`, so the two can't disagree. At 30m that is twice an
  # hour, still holding the :40 phase that keeps it off the broker's cleanup.
  assert {
    condition     = cloudflare_workers_cron_trigger.rotator[0].schedules[0].cron == "10,40 * * * *"
    error_message = "the cron should be generated from token_rotation.every"
  }

  # The settings name the same secret as the broker's own binding, from the
  # same variable, so the two can't come to disagree.
  assert {
    condition = anytrue([
      for b in cloudflare_worker_version.rotator[0].bindings :
      b.name == "CLOUDFLARE_STS_CRON_ROTATION" &&
      jsondecode(b.text).target.name == "cloudflare-sts-cloudflare-token" &&
      jsondecode(b.text).every == "30m" &&
      jsondecode(b.text).lifetime == "7d" &&
      jsondecode(b.text).slots.a == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" &&
      jsondecode(b.text).slots.b == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    ])
    error_message = "the rotator's settings should name the broker's secret and both slots"
  }

  # The broker is untouched: no new binding, and nothing about rotation.
  assert {
    condition     = length([for b in cloudflare_worker_version.this.bindings : b if strcontains(b.name, "CRON")]) == 0
    error_message = "the broker should know nothing about the rotator"
  }
}

run "rejects_a_rotation_period_that_is_too_short" {
  command = plan

  variables {
    token_rotation = {
      every                = "30s"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# Each slot is written only at its own preparation, and the next one is two
# periods away. A lifetime that doesn't cover that gap, plus the longest
# credential the broker can father, is a slot that expires between
# preparations — and an expired token cannot be revived.
run "rejects_a_lifetime_that_doesnt_reach_the_next_preparation" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "2h"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# Between one preparation of a slot and the next there are *two* flips, and
# either can sit waiting a full credential lifetime for the other slot to
# drain. Budgeting one drain accepted exactly this: 26h clears 2*30m + 24h +
# 5m, for a slot that can need about 49h. A slot that runs out cannot be
# revived, so this is the bound worth pinning by example.
run "rejects_a_lifetime_that_budgets_only_one_drain" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "26h"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# And the other side of it: a lifetime that does clear both drains plans.
run "accepts_a_lifetime_that_covers_both_drains" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "50h"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = local.rotation_runway_seconds == 2 * (1800 + 86400) + 300
    error_message = "the runway must budget a drain for each of the two flips in between"
  }
}

# The bound moves with `every`, rather than being a constant: a lifetime that
# is plenty at a half-hour period is not at a three-day one.
run "rejects_a_lifetime_that_a_longer_period_outgrew" {
  command = plan

  variables {
    token_rotation = {
      every                = "3d"
      lifetime             = "5d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# Two names for one token would read as a working rotation right up until the
# first preparation rolled the token the broker is using.
run "rejects_two_slots_that_are_one_token" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [var.token_rotation]
}

run "rejects_a_slot_that_isnt_a_token_id" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "not-a-token-id" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [var.token_rotation]
}

# Sharing the token would put "Secrets Store Write" back on the credential the
# broker reads on every public request, which is the one thing the split is
# for.
run "rejects_sharing_the_brokers_token" {
  command = plan

  variables {
    token_rotation = {
      every                = "30m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-cloudflare-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

run "rejects_a_period_that_isnt_a_duration" {
  command = plan

  variables {
    token_rotation = {
      every                = "1 month"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [var.token_rotation]
}

# The period the settings ask for and the period the rotation runs on are one
# knob. These pin the generated cron for each shape it can take.
run "generates_the_cron_from_the_period" {
  command = plan

  variables {
    token_rotation = {
      every                = "15m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = cloudflare_workers_cron_trigger.rotator[0].schedules[0].cron == "10,25,40,55 * * * *"
    error_message = "a quarter-hour period should fire four times an hour, on the :40 phase"
  }
}

run "generates_an_hourly_cron" {
  command = plan

  variables {
    token_rotation = {
      every                = "1h"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = cloudflare_workers_cron_trigger.rotator[0].schedules[0].cron == "40 * * * *"
    error_message = "an hourly period should be the plain hourly cron"
  }
}

run "generates_a_multi_hour_cron" {
  command = plan

  variables {
    token_rotation = {
      every                = "6h"
      lifetime             = "30d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = cloudflare_workers_cron_trigger.rotator[0].schedules[0].cron == "40 0,6,12,18 * * *"
    error_message = "a six-hourly period should fire four times a day"
  }
}

# A period no cron can name would otherwise be silently rounded to whatever
# the trigger happened to say.
run "rejects_a_period_no_cron_can_express" {
  command = plan

  variables {
    token_rotation = {
      every                = "7m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

run "rejects_a_period_that_isnt_whole_minutes" {
  command = plan

  variables {
    token_rotation = {
      every                = "90s"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# A Cron Trigger invocation is capped at fifteen minutes of wall time, so at
# 15m and above a second turn cannot start while the first is still alive and
# two turns can never overlap. Below that they can, and an overtaken turn can
# roll a slot the other one has already published. 10m is a period a cron can
# name, so this fails on the overlap guard alone rather than on the cron one.
run "rejects_a_period_short_enough_for_turns_to_overlap" {
  command = plan

  variables {
    token_rotation = {
      every                = "10m"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# Refused by default, not forbidden: a short `max_ttl` makes a sub-15m period
# a real setting rather than a pointless one, so the guard asks for the risk
# to be stated instead of ruling it out.
run "allows_a_short_period_when_the_overlap_is_accepted" {
  command = plan

  variables {
    token_rotation = {
      every                    = "10m"
      lifetime                 = "7d"
      accept_overlapping_turns = true
      slots                    = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret     = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = cloudflare_workers_cron_trigger.rotator[0].schedules[0].cron == "0,10,20,30,40,50 * * * *"
    error_message = "the acknowledged short period should plan, and still generate its own cron"
  }

  # And none of its minutes may be the broker's. Under the old :37 anchor this
  # period generated `7,17,...`, putting a rotator turn in the same minute as
  # the broker's cleanup — and, worse, in the same minute as the `upkeep`
  # writes the turn's own ledger reads have to be paired against.
  assert {
    condition = !contains(
      split(",", split(" ", cloudflare_workers_cron_trigger.rotator[0].schedules[0].cron)[0]),
      split(" ", local.broker_cron)[0],
    )
    error_message = "the rotator must not share a minute with the broker's cron"
  }
}

# Rotation has to be additive on the broker too, not just on the rotator.
#
# The broker keeps a mint ledger only because rotation needs it, and keeping
# one is not free: it is a Workers KV write before every R2 mint, on the
# request's own path, that fails the request when it fails. A deployment that
# never asked for rotation must not pay that — no writes, no new failure, and
# nothing taken out of the Workers Free plan's daily write allowance.
#
# The binding is the whole of the opt-in. Without it `Config::load` leaves the
# broker's ledger `None` and every call site is skipped, so this assertion is
# what stands between an unrotated deployment and the behaviour it never asked
# for.
run "doesnt_give_the_broker_a_ledger_when_rotation_is_off" {
  command = plan

  assert {
    condition = length([
      for binding in cloudflare_worker_version.this.bindings :
      binding if binding.name == "CLOUDFLARE_STS_API_LEDGER_KV"
    ]) == 0
    error_message = "the broker must not be bound to a mint ledger unless token_rotation is set"
  }

  # Nor the heartbeat. A rotationless broker writes no key every hour, which
  # is the whole of the promise that opting out leaves its behaviour alone.
  assert {
    condition = length([
      for binding in cloudflare_worker_version.this.bindings :
      binding if binding.name == "CLOUDFLARE_STS_API_LEDGER_HEARTBEAT"
    ]) == 0
    error_message = "the broker must not be given a heartbeat unless token_rotation is set"
  }

  # And the policy binding is still there, because that is not optional.
  assert {
    condition = length([
      for binding in cloudflare_worker_version.this.bindings :
      binding if binding.name == "CLOUDFLARE_STS_API_POLICY_KV"
    ]) == 1
    error_message = "the broker still reads its policy from KV"
  }
}

# And the other half: opting in binds it, in the same apply that creates the
# rotator, so the two never disagree about whether a ledger is being kept.
run "gives_the_broker_a_ledger_when_rotation_is_on" {
  command = plan

  variables {
    token_rotation = {
      every                = "24h"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition = length([
      for binding in cloudflare_worker_version.this.bindings :
      binding if binding.name == "CLOUDFLARE_STS_API_LEDGER_KV"
    ]) == 1
    error_message = "a rotating deployment's broker must keep the mint ledger"
  }

  # The heartbeat's lifetime rides with the ledger binding, and the broker
  # refuses to start without it. Bound apart, the broker would keep a ledger
  # nothing confirmed was still being kept, and the rotator would decline every
  # roll until the slots ran out.
  assert {
    condition = length([
      for binding in cloudflare_worker_version.this.bindings :
      binding if binding.name == "CLOUDFLARE_STS_API_LEDGER_HEARTBEAT"
    ]) == 1
    error_message = "the ledger binding must come with the heartbeat's lifetime"
  }

  # Derived from the broker's cron, not written beside it: three hourly
  # periods, so two runs can be missed before the key lapses.
  assert {
    condition = one([
      for binding in cloudflare_worker_version.this.bindings :
      binding.text if binding.name == "CLOUDFLARE_STS_API_LEDGER_HEARTBEAT"
    ]) == "10800"
    error_message = "the heartbeat should outlast the broker's cron by the configured tolerance"
  }

  # It has to lapse well inside the broker's own 24h ceiling on max_ttl. A
  # heartbeat that outlived an unrecorded credential would announce the broker
  # was gone only after the thing it was protecting had already expired.
  assert {
    condition     = local.broker_beat_seconds > local.broker_period_seconds && local.broker_beat_seconds < 24 * 3600
    error_message = "the heartbeat must outlast one cron period and lapse inside the broker's max_ttl ceiling"
  }

  # The rotator reads the ledger the broker writes, so they have to name the
  # same namespace. Different namespaces would leave the rotator listing an
  # empty ledger and concluding every slot had drained.
  assert {
    condition = one([
      for binding in cloudflare_worker_version.this.bindings :
      binding.namespace_id if binding.name == "CLOUDFLARE_STS_API_LEDGER_KV"
      ]) == one([
      for binding in cloudflare_worker_version.rotator[0].bindings :
      binding.namespace_id if binding.name == "CLOUDFLARE_STS_CRON_LEDGER_KV"
    ])
    error_message = "the broker and the rotator must use the same ledger namespace"
  }
}

# The epoch key's lifetime has to match the opt-in's.
#
# "Records have been complete since this time" stops being true the moment the
# broker stops recording, and turning rotation off does exactly that while
# leaving Workers KV untouched. An epoch that survived a disabled interval
# would tell a re-enabled rotator its records were complete across a stretch
# where nothing was written, and it would roll a slot whose credentials from
# that stretch are still live.
#
# Terraform owning the key is what makes that impossible rather than merely
# unlikely: no gap threshold to tune, no false alarm from a broker that was
# only down, and nothing for an operator to remember to delete.
run "destroys_the_ledger_epoch_when_rotation_is_off" {
  command = plan

  assert {
    condition     = length(cloudflare_workers_kv.ledger_epoch) == 0
    error_message = "an epoch that outlives the opt-in lets a re-enabled rotator trust records that were never kept"
  }
}

run "plants_an_unmarked_ledger_epoch_when_rotation_is_on" {
  command = plan

  variables {
    token_rotation = {
      every                = "24h"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = one(cloudflare_workers_kv.ledger_epoch[*].key_name) == "ledger:epoch"
    error_message = "the module has to own the key the broker and rotator agree on"
  }

  # Not a time. The broker turns this into one; until it does, the rotator
  # reads a value it can't parse as "no moment to measure from" and refuses to
  # roll — the same answer it gives for the key being absent, which is what
  # makes the window between this create and the broker's next cron safe.
  assert {
    condition     = can(tonumber(one(cloudflare_workers_kv.ledger_epoch[*].value))) == false
    error_message = "a numeric placeholder would read as a real epoch and skip the warm-up"
  }
}

# A Worker is addressed by its script name, so naming both the same makes the
# broker and the rotator two descriptions of one Worker: both versions upload
# to it, both deployments promote to 100%, and which build serves is whichever
# applied last. The broker losing that race answers no requests at all — a
# release rotator has no `fetch` handler — while the rotator's cron fires on
# the broker.
#
# The module already refuses two slots that are the same token, and a rotator
# token secret that is the broker's. This is the third thing that has to be two
# things, and it was the one without a guard.
run "rejects_a_rotator_that_would_overwrite_the_broker" {
  command = plan

  variables {
    worker_name         = "cloudflare-sts-api"
    rotator_worker_name = "cloudflare-sts-api"
    token_rotation = {
      every                = "24h"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  expect_failures = [cloudflare_worker_version.rotator]
}

# And the default pair is accepted, or the guard would refuse every deployment.
run "accepts_the_default_broker_and_rotator_names" {
  command = plan

  variables {
    token_rotation = {
      every                = "24h"
      lifetime             = "7d"
      slots                = { a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
      rotator_token_secret = { secret_store_id = "00000000000000000000000000000000", secret_name = "cloudflare-sts-rotator-token" }
    }
  }

  assert {
    condition     = var.rotator_worker_name != var.worker_name
    error_message = "the defaults must not collide"
  }
}
