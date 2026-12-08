# The release is only downloaded when no local worker_dir is given.
data "github_release" "this" {
  count = var.worker_dir == null ? 1 : 0

  owner       = "cf-contrib"
  repository  = "cloudflare-sts"
  retrieve_by = var.release_tag == "latest" ? "latest" : "tag"
  release_tag = var.release_tag == "latest" ? null : var.release_tag
}

locals {
  release_assets = var.worker_dir != null ? {} : {
    for asset in data.github_release.this[0].assets : asset.name => asset.browser_download_url
  }

  # Whether this release carries a rotator at all — and so, whether its broker
  # keeps a mint ledger.
  #
  # The two ship from one tag, which makes "old enough to have no rotator" and
  # "old enough to keep no ledger" the same set of releases. That is what lets
  # this be decided here rather than left to an operator: rotation pointed at a
  # release from before the ledger is refused at plan time, so the module can
  # never stand up a rotator over a broker that records nothing.
  #
  # Checked by name rather than by downloading, because the point is to say so
  # before the download is attempted. Without it the failure is a bare "Invalid
  # index" on a URL lookup, which says nothing about what is actually wrong.
  rotator_in_release = alltrue([
    for name in ["cron-index.js", "cron-index_bg.wasm.base64"] :
    contains(keys(local.release_assets), name)
  ])

  # The message both rotator downloads give, so the two can't drift.
  rotator_missing = format(
    "This release carries no rotator: %s has no %s. The rotator and the broker's mint ledger ship from one tag, so a release without the rotator is also a broker that records none of the R2 credentials it mints — and rotation reads those records to decide when a slot is safe to roll. Set release_tag to a release that has it, or leave token_rotation unset.",
    var.release_tag,
    join(" or ", [
      for name in ["cron-index.js", "cron-index_bg.wasm.base64"] :
      name if !contains(keys(local.release_assets), name)
    ])
  )
}

# The Worker's modules: index.js, worker-build's output, which imports the wasm.
# The release has the wasm as base64 text, so its checksum can be checked here:
# Terraform only hashes strings.
data "http" "index_js" {
  count = var.worker_dir == null ? 1 : 0
  url   = local.release_assets["index.js"]

  lifecycle {
    # The authoritative place for this check, because what the hazard turns on
    # is where the *broker* came from, not where the rotator did.
    #
    # The rotator's own downloads carry it too, but they cannot stand in for
    # this one: they are skipped whenever `rotator_worker_dir` is set, and that
    # combination — a locally built rotator over a downloaded broker — is
    # exactly the one that would otherwise accept a pre-ledger release and
    # leave a stale `ledger:epoch` for a rotator that believes records were
    # being kept.
    precondition {
      condition     = !local.rotation || local.rotator_in_release
      error_message = local.rotator_missing
    }
  }
}

data "http" "index_bg_wasm" {
  count = var.worker_dir == null ? 1 : 0
  url   = local.release_assets["index_bg.wasm.base64"]
}

data "http" "sha256sums" {
  count = var.worker_dir == null ? 1 : 0
  url   = local.release_assets["SHA256SUMS"]
}

# The rotator's modules, from the same release and the same SHA256SUMS, under
# names of their own. Only fetched when token_rotation is set and no local
# build is given.
data "http" "rotator_index_js" {
  count = local.rotation && local.rotator_dir == null ? 1 : 0
  url   = lookup(local.release_assets, "cron-index.js", "")

  lifecycle {
    precondition {
      condition     = local.rotator_in_release
      error_message = local.rotator_missing
    }
  }
}

data "http" "rotator_index_bg_wasm" {
  count = local.rotation && local.rotator_dir == null ? 1 : 0
  url   = lookup(local.release_assets, "cron-index_bg.wasm.base64", "")

  lifecycle {
    precondition {
      condition     = local.rotator_in_release
      error_message = local.rotator_missing
    }
  }
}

locals {
  index_js      = var.worker_dir != null ? file("${var.worker_dir}/index.js") : data.http.index_js[0].response_body
  wasm_download = var.worker_dir != null ? "" : data.http.index_bg_wasm[0].response_body
  wasm_base64   = var.worker_dir != null ? filebase64("${var.worker_dir}/index_bg.wasm") : trimspace(local.wasm_download)

  # SHA256SUMS, as sha256sum writes it: "<hash>  <name>" on each line.
  sha256sums = var.worker_dir != null ? "" : data.http.sha256sums[0].response_body
  checksums = {
    for line in split("\n", trimspace(local.sha256sums)) :
    trimprefix(regex("  .*$", line), "  ") => regex("^[0-9a-f]{64}", line)
    if length(regexall("^[0-9a-f]{64}  ", line)) > 0
  }

  # Every downloaded file must match SHA256SUMS, and SHA256SUMS must match checksums_sha256 if it's set.
  release_ok = var.worker_dir != null || (
    lookup(local.checksums, "index.js", "") == sha256(local.index_js) &&
    lookup(local.checksums, "index_bg.wasm.base64", "") == sha256(local.wasm_download) &&
    (var.checksums_sha256 == null || sha256(local.sha256sums) == var.checksums_sha256)
  )

  rotator_name = var.rotator_worker_name

  # A local build of the broker implies a local build of the rotator beside it,
  # unless one is named: the two ship from one release, so a local broker with
  # a downloaded rotator is almost always a mistake.
  #
  # `worker_dir` is a crate's build directory — `<repo>/crates/cloudflare-sts-api/build`
  # is what the README builds — so the rotator's is the same leaf under the
  # sibling crate. Taking the leaf from `worker_dir` rather than hard-coding
  # `build` keeps the two in step for anyone who copies the artifacts elsewhere.
  rotator_dir = (
    var.rotator_worker_dir != null ? var.rotator_worker_dir :
    var.worker_dir != null ? "${dirname(dirname(var.worker_dir))}/cloudflare-sts-cron/${basename(var.worker_dir)}" :
    null
  )

  rotator_index_js = !local.rotation ? "" : (
    local.rotator_dir != null
    ? file("${local.rotator_dir}/index.js")
    : data.http.rotator_index_js[0].response_body
  )
  rotator_wasm_download = local.rotation && local.rotator_dir == null ? data.http.rotator_index_bg_wasm[0].response_body : ""
  rotator_wasm_base64 = !local.rotation ? "" : (
    local.rotator_dir != null
    ? filebase64("${local.rotator_dir}/index_bg.wasm")
    : trimspace(local.rotator_wasm_download)
  )

  # The rotator ships in the broker's release, so checksums_sha256 covers it
  # too: it pins SHA256SUMS, and these names are lines in that file.
  #
  # The manifest pin is repeated here rather than left to the broker's guard,
  # and that is the point of it. Both sides read their expected hashes *from*
  # SHA256SUMS, so a replaced manifest with artifacts to match satisfies the
  # per-file comparisons on its own terms — only `checksums_sha256` catches
  # that, by pinning the manifest itself. Relying on the broker's copy of the
  # check would mean a plan narrowed to the rotator, with `-target`, never
  # evaluates it: the broker's version resource isn't in that graph. That is
  # the one Worker where it matters most, since it is the one holding
  # "Secrets Store Write".
  rotator_release_ok = !local.rotation || local.rotator_dir != null || (
    lookup(local.checksums, "cron-index.js", "") == sha256(local.rotator_index_js) &&
    lookup(local.checksums, "cron-index_bg.wasm.base64", "") == sha256(local.rotator_wasm_download) &&
    (var.checksums_sha256 == null || sha256(local.sha256sums) == var.checksums_sha256)
  )
}
