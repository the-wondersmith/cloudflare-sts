//! End-to-end tests of the Worker under `wrangler dev`, with the OIDC issuers
//! and Cloudflare replaced by the stand-ins in `helper`, and the policy in
//! `tests/config.toml` and `tests/policy.cedar`. Run with `tests/run.sh`.

#![cfg(feature = "integration")]

mod helper;

use axum::http::Method;
use helper::*;
use serde_json::{Value, json};

fn token_id(reply: &Reply) -> String {
    reply.json()["token_id"]
        .as_str()
        .expect("a token_id")
        .to_string()
}

fn minted_policies(id: &str) -> Value {
    world().cloudflare.tokens[id].policies.clone()
}

fn r2_bodies() -> Vec<Value> {
    world()
        .cloudflare
        .requests
        .iter()
        .filter(|r| r.path.ends_with("/r2/temp-access-credentials"))
        .map(|r| r.body.clone().unwrap())
        .collect()
}

fn token_count() -> usize {
    world().cloudflare.tokens.len()
}

/// The mint ledger's keys, read out of the same local namespace the Worker
/// writes them to.
///
/// Read with `wrangler` rather than through the Worker, deliberately: the
/// broker has no read path for these and should not grow one — it writes
/// them and never looks at them again. The persist directory is the one
/// `tests/run.sh` gives `wrangler dev`.
fn ledger_keys() -> Vec<String> {
    let out = std::process::Command::new("wrangler")
        .args([
            "kv",
            "key",
            "list",
            "--binding",
            "CLOUDFLARE_STS_API_POLICY_KV",
            "--local",
            "--persist-to",
            ".wrangler/integration",
            "--prefix",
            "child:",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("wrangler should be on PATH: tests/run.sh uses it too");
    assert!(
        out.status.success(),
        "wrangler kv key list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Wrangler prints a banner before the JSON.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = &stdout[stdout.find('[').expect("a JSON array of keys")..];
    serde_json::from_str::<Vec<Value>>(json)
        .expect("a JSON array of keys")
        .into_iter()
        .filter_map(|k| k["name"].as_str().map(str::to_string))
        .collect()
}

/// Removes a key, so a test can start from its genuine absence.
///
/// `start()` resets the stand-in's world but not the KV namespace, which every
/// test in the run shares. Without this, a test asserting that something
/// *writes* a key can pass on a key an earlier test left behind — which is
/// exactly how a regression in who writes the epoch would go unnoticed.
fn kv_put(key: &str, value: &str) {
    let out = std::process::Command::new("wrangler")
        .args([
            "kv",
            "key",
            "put",
            key,
            value,
            "--binding",
            "CLOUDFLARE_STS_API_POLICY_KV",
            "--local",
            "--persist-to",
            ".wrangler/integration",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("wrangler should be on PATH: tests/run.sh uses it too");
    assert!(
        out.status.success(),
        "wrangler kv key put failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn kv_delete(key: &str) {
    let out = std::process::Command::new("wrangler")
        .args([
            "kv",
            "key",
            "delete",
            key,
            "--binding",
            "CLOUDFLARE_STS_API_POLICY_KV",
            "--local",
            "--persist-to",
            ".wrangler/integration",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("wrangler should be on PATH: tests/run.sh uses it too");
    assert!(
        out.status.success(),
        "wrangler kv key delete failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// One key's value, or `None` if it isn't there.
fn kv_text(key: &str) -> Option<String> {
    let out = std::process::Command::new("wrangler")
        .args([
            "kv",
            "key",
            "get",
            key,
            "--binding",
            "CLOUDFLARE_STS_API_POLICY_KV",
            "--local",
            "--persist-to",
            ".wrangler/integration",
            "--text",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("wrangler should be on PATH: tests/run.sh uses it too");
    // Wrangler prints a banner first; the value is the last non-empty line.
    // And a key that isn't there is *not* an error to it: it prints "Value not
    // found" and exits 0, so without this check an absent key reads back as
    // the string "Value not found" and every assertion on it passes vacuously.
    let value = String::from_utf8_lossy(&out.stdout)
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or_default()
        .trim()
        .to_string();
    (out.status.success() && value != "Value not found").then_some(value)
}

mod token_exchange_for_jobs {
    use super::*;

    /// Terraform owns the epoch key so that disabling rotation destroys it,
    /// which means it creates the key holding a placeholder rather than a
    /// time. The broker is what turns that into a real epoch; if it read "the
    /// key exists" as "the epoch is set", the placeholder would sit there
    /// forever and the rotator — which refuses to measure from a value it
    /// can't parse — would never roll anything again.
    #[tokio::test]
    async fn turns_the_placeholder_terraform_plants_into_a_real_epoch() {
        let _t = start().await;
        kv_put("ledger:epoch", "unmarked");
        assert_eq!(kv_text("ledger:epoch").as_deref(), Some("unmarked"));

        let before = now();
        let res = job_token(
            &sign(github_claims(json!({}))),
            &[("scope", "workers-deploy")],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);

        let epoch = kv_text("ledger:epoch").expect("an epoch");
        let seconds: u64 = epoch
            .parse()
            .unwrap_or_else(|_| panic!("the placeholder should have been replaced, got {epoch:?}"));
        assert!(
            seconds >= before && seconds <= now() + 5,
            "{seconds} should be about now ({before})"
        );

        // And having marked it, it is write-once again: a second exchange
        // leaves it exactly where it is, or the warm-up would never end.
        let res = job_token(
            &sign(github_claims(json!({}))),
            &[("scope", "workers-deploy")],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(
            kv_text("ledger:epoch").as_deref(),
            Some(epoch.as_str()),
            "the epoch must not move once it is a real one"
        );
    }

    /// The rotator will not roll a slot until this marker exists, so a
    /// deployment whose profiles mint no R2 credentials still has to write it
    /// or nothing there ever rotates.
    ///
    /// This request issues a Cloudflare token and touches no bucket, which is
    /// exactly the path that used to leave the marker unwritten.
    #[tokio::test]
    async fn marks_the_epoch_without_ever_minting_an_r2_credential() {
        let _t = start().await;
        // Tests share one KV namespace and `start()` doesn't touch it, so an
        // R2 test earlier in the run may already have written the epoch. That
        // would let this pass against a broker that only marks it on the
        // bucket path — the precise regression it exists to catch.
        kv_delete("ledger:epoch");
        assert!(
            kv_text("ledger:epoch").is_none(),
            "this test has to start from a genuinely absent epoch"
        );

        let res = job_token(
            &sign(github_claims(json!({}))),
            &[("scope", "workers-deploy")],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert!(
            r2_bodies().is_empty(),
            "this scope should mint no R2 credentials: {:?}",
            r2_bodies()
        );
        assert!(
            kv_text("ledger:epoch").is_some(),
            "a token-only deployment must still say when its ledger starts, or \
             rotation stalls there for good"
        );
    }

    #[tokio::test]
    async fn mints_a_scoped_expiring_token() {
        let _t = start().await;
        let before = now();
        let res = job_token(
            &sign(github_claims(json!({}))),
            &[("scope", "workers-deploy")],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(res.cache_control.as_deref(), Some("no-store"));

        let body = res.json();
        assert_eq!(body["scope"], "workers-deploy");
        assert_eq!(body["account_id"], ACCOUNT_ID);
        assert!(body["access_token"].as_str().unwrap().starts_with("value-"));
        assert_matches(
            &body,
            json!({ "issued_token_type": ACCESS_TOKEN, "token_type": "Bearer" }),
        );

        let created = world().cloudflare.tokens[&token_id(&res)].clone();
        assert_eq!(
            created.name,
            "cloudflare-sts:github:repo:example-org/api:environment:prod"
        );
        assert_eq!(
            created.policies,
            json!([{
                "effect": "allow",
                "permission_groups": [{ "id": "pg-workers-scripts-write" }],
                "resources": { (format!("com.cloudflare.api.account.{ACCOUNT_ID}")): "*" },
            }])
        );
        // The default ttl is 15m, sent to Cloudflare without fractional seconds.
        let expires_on = created.expires_on.unwrap();
        assert_eq!(expires_on.len(), 20, "{expires_on}");
        assert!(expires_on.ends_with('Z'));
        let expires_at = body["expires_at"].as_u64().unwrap();
        assert!(expires_at - before > 14 * 60 && expires_at - before <= 15 * 60 + 1);
    }

    #[tokio::test]
    async fn uses_the_single_matching_profile_when_none_is_named() {
        let _t = start().await;
        let res = job_token(&sign(github_claims(json!({}))), &[]).await;
        assert_eq!(res.status, 200);
        assert_eq!(res.json()["scope"], "workers-deploy");
    }

    #[tokio::test]
    async fn resolves_permission_names_to_ids_and_passes_resources_through() {
        let _t = start().await;
        let claims = github_claims(
            json!({ "repository": "example-org/infra", "repository_id": "200000002" }),
        );
        let res = job_token(&sign(claims), &[("scope", "example-org/infra:ci.apply")]).await;
        assert_eq!(res.status, 200);
        // The form body percent-encodes `/` and `:`; the name arrives intact.
        assert_eq!(res.json()["scope"], "example-org/infra:ci.apply");
        assert_eq!(
            minted_policies(&token_id(&res)),
            json!([{
                "effect": "allow",
                "permission_groups": [{ "id": "pg-zone-write" }, { "id": "pg-dns-write" }],
                "resources": { (format!("com.cloudflare.api.account.zone.{ZONE_ID}")): "*" },
            }])
        );
    }

    #[tokio::test]
    async fn clamps_the_requested_ttl_to_max_ttl() {
        let _t = start().await;
        let res = job_token(&sign(github_claims(json!({}))), &[("ttl", "12h")]).await;
        let body = res.json();
        assert!(body["expires_at"].as_u64().unwrap() - now() <= 60 * 60 + 1);
        assert!(body["expires_in"].as_u64().unwrap() <= 60 * 60);
    }

    #[tokio::test]
    async fn writes_an_audit_line_without_secrets() {
        let t = start().await;
        let res = job_token(&sign(github_claims(json!({}))), &[]).await;
        let body = res.json();
        let mint = t.audit("token.mint").await.expect("a token.mint line");
        assert_matches(
            &mint,
            json!({
                "profile": "workers-deploy",
                "sub": "repo:example-org/api:environment:prod",
                // Only the claims the profile forwards.
                "claims": {
                    "repository": "example-org/api",
                    "repository_owner_id": OWNER_ID,
                    "ref": "refs/heads/main",
                    "environment": "prod",
                },
                "token_id": body["token_id"],
            }),
        );
        assert!(!t.log().contains(body["access_token"].as_str().unwrap()));
    }

    #[tokio::test]
    async fn rejects_a_request_without_a_subject_token() {
        let t = start().await;
        let res = post_form(
            "/oauth/token",
            &[("grant_type", GRANT), ("subject_token_type", ID_TOKEN)],
        )
        .await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_request");
        assert_refused(&t.deny().await, "invalid_request", "");
    }

    #[tokio::test]
    async fn refuses_a_jwt_for_another_audience() {
        let _t = start().await;
        let jwt = sign_with(
            &issuer("actions"),
            github_claims(json!({})),
            "sts.amazonaws.com",
            300,
        );
        assert_eq!(job_token(&jwt, &[]).await.status, 400);
    }

    #[tokio::test]
    async fn refuses_a_repo_outside_the_pinned_owner_with_a_generic_body() {
        let t = start().await;
        let claims = github_claims(json!({ "repository_owner_id": "999999" }));
        let res = job_token(&sign(claims), &[]).await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_request");
        assert_refused(
            &t.deny().await,
            "invalid_request",
            "the policy doesn't admit the token to provider github",
        );
        assert_eq!(token_count(), 1); // only the Cloudflare token
    }

    #[tokio::test]
    async fn refuses_when_several_profiles_match_and_none_is_named() {
        let t = start().await;
        let claims = github_claims(
            json!({ "repository": "example-org/infra", "repository_id": "200000002" }),
        );
        assert_eq!(job_token(&sign(claims), &[]).await.status, 400);
        assert_refused(&t.deny().await, "invalid_request", "all match the token");
    }

    #[tokio::test]
    async fn refuses_a_named_profile_that_doesnt_match() {
        let t = start().await;
        let res = job_token(
            &sign(github_claims(json!({}))),
            &[("scope", "example-org/infra:ci.apply")],
        )
        .await;
        assert_eq!(res.status, 400);
        let deny = t.deny().await;
        assert_matches(&deny, json!({ "profile": "example-org/infra:ci.apply" }));
        assert_refused(&deny, "invalid_scope", "scope ");
    }

    #[tokio::test]
    async fn rejects_bad_fields() {
        let _t = start().await;
        let long = "x".repeat(1025);
        let jwt = sign(github_claims(json!({})));
        let cases: [&[(&str, &str)]; 4] = [
            &[("ttl", "forever")],
            &[("ttl", "600")],
            &[("scope", "a"), ("scope", "b")],
            &[("scope", &long)],
        ];
        for fields in cases {
            assert_eq!(job_token(&jwt, fields).await.status, 400, "{fields:?}");
        }
    }

    #[tokio::test]
    async fn fails_when_a_permission_name_is_unknown() {
        let t = start().await;
        let claims = github_claims(json!({ "environment": "misspelled" }));
        let res = job_token(&sign(claims), &[]).await;
        assert_eq!(res.status, 500);
        assert_refused(
            &t.deny().await,
            "server_error",
            "no permission group is named Workers Scrpts Write",
        );
    }

    #[tokio::test]
    async fn picks_the_right_scope_for_a_permission_name_shared_by_two_groups() {
        let _t = start().await;
        let claims = github_claims(json!({ "environment": "lb-account" }));
        let res = job_token(&sign(claims), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(
            minted_policies(&token_id(&res))[0]["permission_groups"],
            json!([{ "id": "pg-lb-write-account" }])
        );
    }

    #[tokio::test]
    async fn picks_the_zone_scoped_group_for_zone_resources() {
        let _t = start().await;
        let claims = github_claims(json!({ "environment": "lb-zone" }));
        let res = job_token(&sign(claims), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(
            minted_policies(&token_id(&res))[0]["permission_groups"],
            json!([{ "id": "pg-lb-write-zone" }])
        );
    }

    #[tokio::test]
    async fn fails_when_the_cloudflare_api_does_without_retrying_the_create() {
        let t = start().await;
        world().cloudflare.fail_create = true;
        let res = job_token(&sign(github_claims(json!({}))), &[]).await;
        assert_eq!(res.status, 503);
        // The caller is told it's upstream, not what failed; the audit log says.
        assert_error(&res, "temporarily_unavailable");
        assert!(
            !res.json()["error_description"]
                .as_str()
                .unwrap()
                .contains("tokens.create"),
            "{}",
            res.text
        );
        assert_refused(
            &t.deny().await,
            "temporarily_unavailable",
            "Cloudflare: tokens.create: returned 500",
        );
        let creates = world()
            .cloudflare
            .requests
            .iter()
            .filter(|r| r.method == "POST")
            .count();
        assert_eq!(creates, 1);
    }
}

mod token_exchange_for_jobs_with_a_bucket {
    use super::*;

    /// A token from a state repo's job in `environment`, which picks the
    /// test policy's profile of that name.
    fn state_repo(environment: &str, overrides: Value) -> String {
        let mut claims = github_claims(
            json!({ "repository": "example-org/state-app", "environment": environment }),
        );
        merge(&mut claims, overrides);
        sign(claims)
    }

    #[tokio::test]
    async fn issues_prefix_limited_credentials_for_a_profile_with_only_a_bucket() {
        let _t = start().await;
        let before = now();
        let res = job_token(
            &state_repo("state", json!({})),
            &[("scope", "terraform-state")],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);
        let body = res.json();
        let expires_on = body["bucket"]["expires_on"].as_str().unwrap().to_string();
        assert_eq!(
            body,
            json!({
                "issued_token_type": R2_CREDENTIALS,
                "token_type": "N_A",
                "expires_in": body["expires_in"],
                "expires_at": body["expires_at"],
                "account_id": ACCOUNT_ID,
                "scope": "terraform-state",
                "bucket": {
                    "name": "org-terraform-state",
                    "access_key_id": CLOUDFLARE_TOKEN_ID,
                    "secret_access_key": "r2-secret-value",
                    "session_token": "r2-session-token-value",
                    "prefixes": ["github.com/example-org/state-app/"],
                    "endpoint": format!("https://{ACCOUNT_ID}.r2.cloudflarestorage.com"),
                    "expires_on": expires_on,
                },
            })
        );
        assert_eq!(expires_on.len(), 20, "{expires_on}");
        let expires_at = body["expires_at"].as_u64().unwrap();
        assert!(expires_at - before > 14 * 60 && expires_at - before <= 15 * 60 + 1);
        assert_eq!(
            r2_bodies(),
            [json!({
                "bucket": "org-terraform-state",
                "parentAccessKeyId": CLOUDFLARE_TOKEN_ID,
                "permission": "object-read-write",
                "ttlSeconds": 900.0,
                "prefixes": ["github.com/example-org/state-app/"],
            })]
        );
        assert_eq!(token_count(), 1); // no API token minted
    }

    #[tokio::test]
    async fn covers_the_whole_bucket_without_prefixes_and_honours_the_requested_ttl() {
        let _t = start().await;
        let res = job_token(&state_repo("whole-bucket", json!({})), &[("ttl", "2h")]).await;
        assert_eq!(res.json()["bucket"]["prefixes"], json!([]));
        assert_eq!(
            r2_bodies()[0],
            json!({ "bucket": "org-terraform-state", "parentAccessKeyId": CLOUDFLARE_TOKEN_ID, "permission": "object-read-only", "ttlSeconds": 1800.0 })
        );
    }

    #[tokio::test]
    async fn mints_a_token_and_credentials_that_expire_together_for_a_profile_with_both() {
        let _t = start().await;
        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        let body = res.json();
        assert!(
            world()
                .cloudflare
                .tokens
                .contains_key(body["token_id"].as_str().unwrap())
        );
        assert_eq!(body["bucket"]["prefixes"], json!(["200000003/"]));
        assert_eq!(r2_bodies()[0]["ttlSeconds"], json!(600.0));
        let bucket_expiry = chrono_secs(body["bucket"]["expires_on"].as_str().unwrap());
        assert!((bucket_expiry - body["expires_at"].as_i64().unwrap()).abs() <= 1);
    }

    #[tokio::test]
    async fn deletes_the_token_when_the_credentials_cant_be_created() {
        let t = start().await;
        world().cloudflare.fail_r2 = true;
        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 503);
        assert_error(&res, "temporarily_unavailable");
        assert_eq!(token_count(), 1); // the minted token was deleted
        assert_matches(
            &t.audit("token.revoke").await.unwrap(),
            json!({ "reason": "discarded" }),
        );
        assert!(t.audits("r2.issued").await.is_empty());
    }

    /// The ledger write is fail-closed, and this is that contract rather than
    /// its arithmetic.
    ///
    /// A credential the rotator can't see is one it is free to roll away at
    /// any moment, hours later, with nothing tying the outage back to the
    /// request that caused it. So a ledger write that fails has to stop the
    /// mint — and the API token already created for this request has to be
    /// discarded with it, or the broker leaks a token nobody asked for.
    ///
    /// The failure is provoked by making `tokens/verify` answer with an
    /// enormous ID: the key is built from it, so the key goes past Workers
    /// KV's limit and the write is refused. Contrived as a cause, but it is
    /// the same path a Free-plan write limit takes, and the namespace here is
    /// a real local one with no knob to fail on demand.
    #[tokio::test]
    async fn refuses_to_mint_a_credential_it_couldnt_record() {
        let t = start().await;
        world().cloudflare.verifies_as = Some("p".repeat(600));

        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 500, "{}", res.text);
        assert_error(&res, "server_error");

        assert!(
            r2_bodies().is_empty(),
            "no credential may be minted once the record of it has failed"
        );
        assert!(
            t.audits("r2.issued").await.is_empty(),
            "and none may be reported as issued"
        );
        assert_eq!(
            token_count(),
            1,
            "the API token created for this request has to be discarded too"
        );
        assert_matches(
            &t.audit("token.revoke").await.unwrap(),
            json!({ "reason": "discarded" }),
        );
    }

    /// And the other half: a mint that succeeds leaves a key the rotator can
    /// find, naming the parent it actually used and a deadline the credential
    /// cannot outlive.
    ///
    /// The key's shape is pinned by unit tests on both sides. What this adds
    /// is that the *handler* passes the right parent and the right TTL —
    /// nothing else proves the ID in the key is the one R2 was given.
    /// The rotator will not roll anything until the ledger says how far back
    /// its records go, because an empty listing from a broker that never kept
    /// one looks exactly like a drained slot. So the broker has to write that
    /// marker, and a mint is where it does it.
    ///
    /// The marker must also never move. It is written once and left alone: a
    /// later write would push the moment the ledger can be believed further
    /// out every time, and rotation would never start. Two mints here, and the
    /// value is the same after both.
    #[tokio::test]
    async fn says_from_when_its_records_are_complete_and_never_moves_it() {
        let _t = start().await;

        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);

        // A timestamp the rotator can measure a day from, not an opaque flag:
        // a marker it can't parse is one it treats as absent.
        let first = kv_text("ledger:epoch").expect("a mint should leave the epoch marker behind");
        let parsed: u64 = first.trim().parse().expect("the epoch is a unix second");
        assert!(
            parsed <= now() + 1,
            "the epoch {parsed} should not be in the future"
        );

        // Every test in the run shares one namespace, so this may well have
        // been written by an earlier one. That is the point: it stays put.
        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(
            kv_text("ledger:epoch").as_deref(),
            Some(first.as_str()),
            "a second mint must not move the epoch"
        );
    }

    /// A fresh opt-in whose first request beats the first cron must not look like
    /// a recovery.
    ///
    /// `resume` reads a missing heartbeat over a real epoch as "a broker that kept
    /// records has stopped". The request path establishes the epoch, so without
    /// care it would leave exactly that shape without it being that thing — and
    /// the next cron would move the epoch again and log `ledger.recording_resumed`,
    /// which the README tells operators to read as a rollback having happened.
    ///
    /// So whoever establishes the epoch certifies it in the same breath.
    #[tokio::test]
    async fn a_first_request_leaves_no_trace_of_a_gap_for_the_cron_to_find() {
        let _t = start().await;

        // The state the Terraform module creates: the key exists, naming no
        // moment, and no heartbeat has ever been written.
        kv_put("ledger:epoch", "unmarked");
        kv_delete("ledger:alive");

        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);

        let established: u64 = kv_text("ledger:epoch")
            .expect("the request should establish the epoch")
            .trim()
            .parse()
            .expect("a unix second");
        assert_eq!(
            kv_text("ledger:alive")
                .expect("and certify it, or the next cron reads a gap that never happened")
                .trim()
                .parse::<u64>()
                .expect("a unix second"),
            established,
            "the heartbeat must name the epoch the request just established"
        );

        // The cron that follows has nothing to recover from, so the epoch stays
        // where the request put it.
        let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(
            kv_text("ledger:epoch")
                .expect("an epoch")
                .trim()
                .parse::<u64>()
                .expect("a unix second"),
            established,
            "a first cron after a first request is not a recovery and must not restart the warm-up"
        );
    }

    #[tokio::test]
    async fn records_the_mint_under_the_parent_it_used() {
        let _t = start().await;
        // Every test in the run shares one local namespace, so the key this
        // request writes is the one that wasn't there a moment ago.
        let before_keys: std::collections::BTreeSet<String> = ledger_keys().into_iter().collect();
        let before = now();

        let res = job_token(&state_repo("state-and-deploy", json!({})), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);

        let parent = r2_bodies()[0]["parentAccessKeyId"]
            .as_str()
            .expect("the R2 call names its parent")
            .to_string();
        let ttl = r2_bodies()[0]["ttlSeconds"].as_f64().expect("a ttl") as u64;

        let written: Vec<String> = ledger_keys()
            .into_iter()
            .filter(|k| !before_keys.contains(k))
            .collect();
        assert_eq!(written.len(), 1, "one mint, one key: {written:?}");
        let key = &written[0];

        // child:<parent>:<10 digits>:<mint id>
        let rest = key
            .strip_prefix(&format!("child:{parent}:"))
            .unwrap_or_else(|| panic!("{key} should be recorded under the parent R2 was given"));
        let (digits, mint) = rest.split_at(10);
        let expires: u64 = digits.parse().expect("ten digits of expiry");
        assert!(
            mint.starts_with(':') && mint.len() > 1,
            "a mint id should follow: {key}"
        );

        // It must outlast the credential, which R2 stamps when it handles the
        // request — after this key was written.
        assert!(
            expires >= before + ttl,
            "{expires} should cover a credential minted at or after {before} living {ttl}s"
        );
        // And not by so much that it holds a rotation up for no reason.
        assert!(expires <= now() + ttl + 120, "{expires} is too far out");
    }

    /// Rotation has to be additive on the broker's side too.
    ///
    /// A deployment that never opted in doesn't get the ledger binding, and
    /// without it the broker must behave exactly as one from before the ledger
    /// existed: mint the R2 credential, write nothing to Workers KV, and take
    /// nothing out of the Free plan's thousand writes a day. Keeping a ledger
    /// is not free — it is a write on the request's own path that fails the
    /// request when it fails — and nobody who declined rotation should pay it.
    ///
    /// `BROKER_UNROTATED` is the same build under
    /// `wrangler.unrotated.toml`, sharing this one's KV namespace so the keys
    /// it must not have written are the keys this test can look for.
    #[tokio::test]
    async fn keeps_no_ledger_at_all_without_the_binding_that_opts_in() {
        let _t = start().await;
        kv_delete("ledger:epoch");
        assert_eq!(
            kv_text("ledger:epoch"),
            None,
            "the epoch has to be gone before this proves anything"
        );
        let before: std::collections::BTreeSet<String> = ledger_keys().into_iter().collect();

        // The same exchange that writes a ledger key on a rotating deployment.
        let res = job_token_at(
            BROKER_UNROTATED,
            &state_repo("state-and-deploy", json!({})),
            &[],
        )
        .await;
        assert_eq!(
            res.status, 200,
            "the credential is still minted, and nothing about the request changes: {}",
            res.text
        );
        assert_eq!(
            r2_bodies().len(),
            1,
            "it really did mint an R2 credential, so the write it skipped was the ledger's"
        );

        assert_eq!(
            ledger_keys()
                .into_iter()
                .filter(|key| !before.contains(key))
                .collect::<Vec<_>>(),
            Vec::<String>::new(),
            "a broker with no ledger binding must not record mints"
        );
        assert_eq!(
            kv_text("ledger:epoch"),
            None,
            "nor claim the ledger reaches back to now, which would tell a \
             rotator its records were complete when it keeps none"
        );
    }

    #[tokio::test]
    async fn refuses_without_calling_cloudflare_when_a_claim_cant_be_used_in_the_prefix() {
        let t = start().await;
        let res = job_token(
            &state_repo(
                "owner-state",
                json!({ "repository_owner": "../example-org" }),
            ),
            &[],
        )
        .await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_request");
        let deny = t.deny().await;
        assert_matches(&deny, json!({ "profile": "owner-state" }));
        assert_refused(&deny, "invalid_request", "bucket org-terraform-state: ");
        assert!(world().cloudflare.calls().is_empty());
    }

    #[tokio::test]
    async fn writes_an_r2_issued_audit_line_without_secrets() {
        let t = start().await;
        let res = job_token(&state_repo("state", json!({})), &[]).await;
        let expires_at = res.json()["expires_at"].clone();

        // The mint ID ties this line to the ledger key written just before the
        // credential was minted, so an operator can tell which request is
        // holding up a rotation. It is different every time, so it is checked
        // for shape and then set aside — the rest of the line still has to
        // match exactly, which is what stops a credential quietly appearing
        // in it.
        let mut line = t.audit("r2.issued").await.unwrap();
        let mint = line
            .as_object_mut()
            .expect("the audit line is an object")
            .remove("mint")
            .expect("the line should carry a mint id");
        let mint = mint.as_str().expect("the mint id is a string");
        assert!(
            mint.len() == 36 && mint.chars().all(|c| c.is_ascii_hexdigit() || c == '-'),
            "the mint id should be opaque, and no part of any credential: {mint}"
        );

        assert_eq!(
            line,
            json!({
                "level": "INFO",
                "event": "r2.issued",
                "provider": "github",
                "profile": "terraform-state",
                "sub": "repo:example-org/api:environment:prod",
                "claims": {
                    "environment": "state",
                    "repository": "example-org/state-app",
                    "repository_owner_id": OWNER_ID,
                },
                "bucket": "org-terraform-state",
                "prefixes": ["github.com/example-org/state-app/"],
                "permission": "object-read-write",
                "expires_at": expires_at,
            })
        );
        assert!(!t.log().contains("r2-secret-value"));
        assert!(!t.log().contains("r2-session-token-value"));
    }
}

/// Seconds since the epoch of an RFC 3339 timestamp.
fn chrono_secs(rfc3339: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .timestamp()
}

mod revocation {
    use super::*;

    async fn minted() -> Value {
        job_token(&sign(github_claims(json!({}))), &[]).await.json()
    }

    #[tokio::test]
    async fn deletes_a_token_the_broker_minted() {
        let t = start().await;
        let token = minted().await;
        let res = revoke(token["access_token"].as_str()).await;
        assert_eq!(res.status, 200);
        assert_eq!(res.text, "");
        assert!(
            !world()
                .cloudflare
                .tokens
                .contains_key(token["token_id"].as_str().unwrap())
        );
        assert_matches(
            &t.audit("token.revoke").await.unwrap(),
            json!({ "token_id": token["token_id"] }),
        );
    }

    #[tokio::test]
    async fn succeeds_when_the_token_is_already_gone_or_never_existed() {
        let _t = start().await;
        let token = minted().await;
        revoke(token["access_token"].as_str()).await;
        assert_eq!(revoke(token["access_token"].as_str()).await.status, 200);
        assert_eq!(revoke(Some("never-existed")).await.status, 200);
    }

    #[tokio::test]
    async fn refuses_to_delete_tokens_the_broker_didnt_mint() {
        let _t = start().await;
        let foreign = world()
            .cloudflare
            .add(None, "ci deploy (manual)", None, None, "active");
        // Not the broker's, so an invalid token to it: 200, as RFC 7009 has it.
        assert_eq!(revoke(Some(&foreign.value)).await.status, 200);
        assert!(world().cloudflare.tokens.contains_key(&foreign.id));
    }

    #[tokio::test]
    async fn refuses_to_delete_the_cloudflare_token() {
        let _t = start().await;
        assert_eq!(revoke(Some(CLOUDFLARE_TOKEN)).await.status, 200);
        assert!(
            world()
                .cloudflare
                .calls()
                .iter()
                .all(|call| call.method != "DELETE")
        );
    }

    #[tokio::test]
    async fn rejects_a_request_without_a_token() {
        let _t = start().await;
        assert_eq!(revoke(None).await.status, 400);
    }

    #[tokio::test]
    async fn rejects_json() {
        let _t = start().await;
        let res = post_raw(
            "/oauth/revoke",
            "application/json",
            json!({ "token": "x" }).to_string(),
        )
        .await;
        assert_eq!(res.status, 400);
    }
}

mod health {
    use cloudflare_sts_sdk::v1::HealthClient;

    use super::*;

    #[tokio::test]
    async fn is_live_and_ready() {
        let _t = start().await;
        let health = HealthClient::new(BROKER);
        assert!(health.is_live().await.expect("the request failed"));
        assert!(health.is_ready().await.expect("the request failed"));
        assert_eq!(
            call(Method::GET, "/health/ready")
                .await
                .cache_control
                .as_deref(),
            Some("no-store")
        );
    }
}

mod exchange_requests {
    use super::*;

    #[tokio::test]
    async fn exchanges_a_jobs_oidc_token_for_a_cloudflare_api_token() {
        let t = start().await;
        let before = now();
        let res = job_token(
            &sign(github_claims(json!({}))),
            &[("scope", "workers-deploy")],
        )
        .await;
        assert_eq!(res.status, 200);
        let body = res.json();
        assert_eq!(
            body,
            json!({
                "access_token": body["access_token"],
                "issued_token_type": ACCESS_TOKEN,
                "token_type": "Bearer",
                "expires_in": body["expires_in"],
                "expires_at": body["expires_at"],
                "token_id": body["token_id"],
                "account_id": ACCOUNT_ID,
                "scope": "workers-deploy",
            })
        );
        let expires_in = body["expires_in"].as_u64().unwrap();
        assert!(expires_in > 14 * 60 && expires_in <= 15 * 60);
        assert!(body["expires_at"].as_u64().unwrap() - before <= 15 * 60 + 1);
        assert_matches(
            &t.audit("token.mint").await.unwrap(),
            json!({ "provider": "github", "profile": "workers-deploy", "token_id": body["token_id"] }),
        );
    }

    #[tokio::test]
    async fn accepts_the_jwt_subject_token_type() {
        let _t = start().await;
        let jwt = sign(github_claims(json!({})));
        let res = post_form(
            "/oauth/token",
            &[
                ("grant_type", GRANT),
                ("subject_token", &jwt),
                ("subject_token_type", JWT_TYPE),
            ],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(res.json()["scope"], "workers-deploy");
    }

    #[tokio::test]
    async fn rejects_what_it_doesnt_support_without_calling_anyone() {
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str, &'a str);
        let cases: [Case; 8] = [
            (
                "another grant type",
                &[("grant_type", "client_credentials")],
                "unsupported_grant_type",
                "",
            ),
            (
                "no subject token",
                &[("subject_token", "")],
                "invalid_request",
                "",
            ),
            (
                "an unsupported subject token type",
                &[(
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:saml2",
                )],
                "invalid_request",
                "",
            ),
            // Only OIDC tokens: a GitHub user token isn't one.
            (
                "an access token",
                &[(
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                )],
                "invalid_request",
                "",
            ),
            // The broker issues Cloudflare's credentials only: no audience to ask for.
            (
                "an audience",
                &[("audience", "https://cache.example.com")],
                "invalid_request",
                "",
            ),
            (
                "an actor token",
                &[("actor_token", "x"), ("actor_token_type", ID_TOKEN)],
                "invalid_request",
                "",
            ),
            (
                "a JWT as the requested token type",
                &[("requested_token_type", JWT_TYPE)],
                "invalid_request",
                "",
            ),
            (
                "an unsupported requested token type",
                &[(
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:refresh_token",
                )],
                "invalid_request",
                "",
            ),
        ];
        // A valid token: the layer verifies it before anything else is looked at.
        let jwt = sign(github_claims(json!({})));
        for (case, overrides, code, says) in cases {
            let t = start().await;
            let mut form: Vec<(&str, &str)> = vec![
                ("grant_type", GRANT),
                ("subject_token", &jwt),
                ("subject_token_type", ID_TOKEN),
            ];
            for (key, value) in overrides {
                form.retain(|(k, _)| k != key);
                form.push((key, value));
            }
            let res = post_form("/oauth/token", &form).await;
            assert_eq!(res.status, 400, "{case}");
            assert_error(&res, code);
            let deny = t.deny().await;
            assert_eq!(deny["error"], code, "{case}: {deny}");
            assert!(
                deny["message"].as_str().unwrap_or_default().contains(says),
                "{case}: {deny}"
            );
            assert!(world().cloudflare.calls().is_empty(), "{case}");
            drop(t);
        }
    }

    #[tokio::test]
    async fn rejects_a_body_thats_not_form_encoded() {
        for content_type in ["application/json", "text/plain"] {
            let t = start().await;
            let res = post_raw(
                "/oauth/token",
                content_type,
                json!({ "grant_type": GRANT }).to_string(),
            )
            .await;
            assert_eq!(res.status, 400, "{content_type}");
            assert_refused(
                &t.deny().await,
                "invalid_request",
                "the body must be form-encoded",
            );
            drop(t);
        }
    }

    #[tokio::test]
    async fn refuses_a_token_that_isnt_a_valid_oidc_token() {
        let t = start().await;
        let res = job_token("not-a-jwt", &[]).await;
        assert_eq!(res.status, 400);
        assert_refused(
            &t.deny().await,
            "invalid_request",
            "invalid token: not a JWT",
        );
        assert!(world().cloudflare.calls().is_empty());
    }
}

mod people {
    use super::*;

    /// The client ID of the `access` stand-in, an Access for SaaS OIDC app:
    /// its ID tokens' audience.
    const CLIENT_ID: &str = "test-access-client-id";

    /// An ID token from the `access` stand-in for `email`, as cf-vault's login
    /// gets one.
    fn id_token(email: &str) -> String {
        let claims = json!({ "sub": "user-0001", "email": email, "name": "Alice" });
        sign_with(&issuer("access"), claims, CLIENT_ID, 300)
    }

    #[tokio::test]
    async fn the_metadata_names_no_identity_providers() {
        let _t = start().await;
        let res = call(Method::GET, "/.well-known/oauth-authorization-server").await;
        assert_eq!(res.status, 200);
        // Sign-in is the client's: cf-vault is told the provider and client
        // in its own profile, so the broker has none to list.
        assert!(res.json().get("identity_providers").is_none());
    }

    #[tokio::test]
    async fn exchanges_a_persons_id_token_for_their_profile() {
        let t = start().await;
        let res = job_token(
            &id_token("alice@example.com"),
            &[("scope", "example-org/app:tofu-plan")],
        )
        .await;
        assert_eq!(res.status, 200, "{}", res.text);
        let body = res.json();
        assert_eq!(body["issued_token_type"], R2_CREDENTIALS);
        // An Access token carries no repository: the prefix is the profile's own.
        assert_eq!(
            body["bucket"]["prefixes"],
            json!(["github.com/example-org/app/"])
        );
        assert_eq!(token_count(), 1); // no API token minted
        assert_matches(
            &t.audit("r2.issued").await.unwrap(),
            json!({ "provider": "access", "profile": "example-org/app:tofu-plan", "sub": "user-0001" }),
        );
    }

    #[tokio::test]
    async fn refuses_a_person_a_profile_for_ci() {
        let t = start().await;
        let res = job_token(
            &id_token("alice@example.com"),
            &[("scope", "example-org/infra:ci.apply")],
        )
        .await;
        assert_eq!(res.status, 400);
        assert_refused(
            &t.deny().await,
            "invalid_scope",
            "scope example-org/infra:ci.apply isn't for provider access",
        );
    }

    #[tokio::test]
    async fn refuses_someone_the_profile_doesnt_name() {
        let t = start().await;
        let res = job_token(&id_token("mallory@example.com"), &[]).await;
        assert_eq!(res.status, 400);
        assert_refused(
            &t.deny().await,
            "invalid_request",
            "no profile matches the token",
        );
    }
}

mod providers {
    use super::*;

    /// A GitLab CI job's claims, in GitLab's names.
    fn gitlab_claims(overrides: Value) -> Value {
        let mut claims = json!({
            "sub": "project_path:group/app:ref_type:branch:ref:main",
            "namespace_id": "4000001",
            "project_id": "500000001",
            "project_path": "group/app",
            "ref": "main",
            "ref_protected": "true",
        });
        merge(&mut claims, overrides);
        claims
    }

    /// A test with the GitLab stand-in, whose profiles are `gitlab-deploy`
    /// and `gitlab-state`.
    async fn setup() -> (Test, String) {
        (start().await, issuer("gitlab"))
    }

    fn gitlab_token(gitlab: &str, claims: Value) -> String {
        sign_with(gitlab, claims, AUDIENCE, 300)
    }

    #[tokio::test]
    async fn exchanges_another_issuers_token_found_by_its_iss_and_checked_with_its_keys() {
        let (t, gitlab) = setup().await;
        let res = job_token(&gitlab_token(&gitlab, gitlab_claims(json!({}))), &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(res.json()["scope"], "gitlab-deploy");
        // Named after the provider and the token's subject: GitLab's has no repo or run.
        assert_eq!(
            world().cloudflare.tokens[&token_id(&res)].name,
            "cloudflare-sts:gitlab:project_path:group/app:ref_type:branch:ref:main"
        );
        assert_matches(
            &t.audit("token.mint").await.unwrap(),
            json!({ "provider": "gitlab", "profile": "gitlab-deploy", "sub": "project_path:group/app:ref_type:branch:ref:main" }),
        );
    }

    #[tokio::test]
    async fn holds_every_token_to_its_providers_admit_policy() {
        let (t, gitlab) = setup().await;
        let res = job_token(
            &gitlab_token(&gitlab, gitlab_claims(json!({ "namespace_id": "4000002" }))),
            &[],
        )
        .await;
        assert_eq!(res.status, 400);
        let deny = t.deny().await;
        assert_matches(&deny, json!({ "provider": "gitlab" }));
        assert_refused(
            &deny,
            "invalid_request",
            "the policy doesn't admit the token to provider gitlab",
        );
    }

    #[tokio::test]
    async fn never_gives_a_token_from_one_provider_anothers_profile() {
        let (t, gitlab) = setup().await;
        let res = job_token(
            &gitlab_token(&gitlab, gitlab_claims(json!({}))),
            &[("scope", "workers-deploy")],
        )
        .await;
        assert_eq!(res.status, 400);
        assert_refused(
            &t.deny().await,
            "invalid_scope",
            "scope workers-deploy isn't for provider gitlab",
        );
    }

    #[tokio::test]
    async fn refuses_a_token_from_an_issuer_no_provider_is_for() {
        let (t, _) = setup().await;
        let jwt = sign_with(
            "https://other.example.com",
            github_claims(json!({})),
            AUDIENCE,
            300,
        );
        assert_eq!(job_token(&jwt, &[]).await.status, 400);
        assert_refused(
            &t.deny().await,
            "invalid_request",
            "no provider is for issuer https://other.example.com",
        );
    }

    #[tokio::test]
    async fn fails_when_the_discovery_document_names_another_issuer() {
        let t = start().await;
        let mismatched = issuer("mismatched");
        assert_eq!(
            job_token(&gitlab_token(&mismatched, gitlab_claims(json!({}))), &[])
                .await
                .status,
            503
        );
        let deny = t.deny().await;
        assert_refused(
            &deny,
            "temporarily_unavailable",
            "is for issuer https://evil.example.com",
        );
    }

    #[tokio::test]
    async fn takes_the_keys_from_jwks_uri_when_its_set_not_from_discovery() {
        let _t = start().await;
        // Its discovery document names another issuer; jwks_uri never reads it.
        let pinned = gitlab_token(&issuer("pinned"), gitlab_claims(json!({})));
        let res = job_token(&pinned, &[]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(res.json()["scope"], "pinned-state");
    }

    #[tokio::test]
    async fn refuses_a_token_without_the_typ_its_provider_names() {
        let t = start().await;
        let typed = gitlab_token(&issuer("typed"), gitlab_claims(json!({})));
        let res = job_token(&typed, &[]).await;
        assert_eq!(res.status, 400, "{}", res.text);
        assert_refused(
            &t.deny().await,
            "invalid_request",
            "invalid token: typ must be at+jwt",
        );
    }

    /// Any claim can fill a bucket prefix, not only GitHub's: GitLab's
    /// `project_path` spans segments, as the template's one placeholder.
    #[tokio::test]
    async fn fills_bucket_prefixes_from_another_issuers_claims() {
        let (_t, gitlab) = setup().await;
        let claims = gitlab_claims(json!({ "project_path": "group/sub/app" }));
        let res = job_token(&gitlab_token(&gitlab, claims), &[("scope", "gitlab-state")]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(
            res.json()["bucket"]["prefixes"],
            json!(["gitlab.com/group/sub/app/", "4000001/500000001/"])
        );
    }
}

#[tokio::test]
async fn serves_only_the_apis_routes() {
    let _t = start().await;
    for path in ["/v1/token", "/v1/revoke", "/"] {
        assert_eq!(post_form(path, &[]).await.status, 404, "{path}");
    }
    assert_eq!(call(Method::GET, "/oauth/token").await.status, 405);
}

#[tokio::test]
async fn the_scheduled_cleanup_deletes_only_expired_broker_tokens() {
    let _t = start().await;
    let at = |offset: i64| {
        chrono::DateTime::from_timestamp(now() as i64 + offset, 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    let (expired, live, foreign) = {
        let mut world = world();
        let cf = &mut world.cloudflare;
        (
            cf.add(
                None,
                "cloudflare-sts:example-org/api:1:1",
                None,
                Some(at(-60)),
                "expired",
            ),
            cf.add(
                None,
                "cloudflare-sts:example-org/api:2:1",
                None,
                Some(at(60)),
                "active",
            ),
            cf.add(None, "someone else's", None, Some(at(-60)), "expired"),
        )
    };
    let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
    assert_eq!(res.status, 200, "{}", res.text);
    let world = world();
    assert!(!world.cloudflare.tokens.contains_key(&expired.id));
    assert!(world.cloudflare.tokens.contains_key(&live.id));
    assert!(world.cloudflare.tokens.contains_key(&foreign.id));
    assert!(
        world
            .cloudflare
            .requests
            .iter()
            .any(|r| r.method == "GET" && r.path.ends_with("/tokens"))
    );
}

/// The cron is what makes the heartbeat mean anything. It fires whether or not
/// the broker is serving requests, so an idle-but-current deployment keeps
/// saying it is still recording — which is exactly the case a `child:` listing
/// cannot tell apart from a broker that records nothing.
///
/// Written before the token cleanup, deliberately: the cleanup talks to
/// Cloudflare and can fail on its own, and a heartbeat behind it would lapse
/// every time it did, stopping rotation for a reason that has nothing to do
/// with the ledger.
#[tokio::test]
async fn refreshes_the_heartbeat_on_every_cron_run() {
    let _t = start().await;

    let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
    assert_eq!(res.status, 200, "{}", res.text);
    let first = kv_text("ledger:alive").expect("the cron should say the ledger is still kept");
    let first: u64 = first.trim().parse().expect("a unix second");
    assert!(first <= now() + 1, "the heartbeat {first} is in the future");

    // The value is the epoch this run confirmed, not a timestamp of its own.
    // That is what lets the rotator read "how far back do the records reach"
    // and "are they still being kept" as one fact rather than two it has to
    // pair up across separate reads.
    assert_eq!(
        kv_text("ledger:epoch").as_deref().map(str::trim),
        Some(first.to_string().as_str()),
        "the heartbeat should name the epoch it certifies"
    );

    // Unlike the epoch, this one is rewritten every time. A key that is only
    // ever created says nothing about whether the broker that created it is
    // still the one running. Compared rather than required to differ, since
    // two runs this close together can share a second.
    let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
    assert_eq!(res.status, 200, "{}", res.text);
    let second: u64 = kv_text("ledger:alive")
        .expect("the heartbeat should still be there after a second run")
        .trim()
        .parse()
        .expect("a unix second");
    assert!(
        second >= first,
        "the heartbeat went backwards: {second} < {first}"
    );
}

/// Detecting that recording stopped is only half of it. Coming back is the
/// half that can revoke live credentials: the epoch still names a moment long
/// past, so the first turn after a current broker returns would read the
/// records as complete — while credentials minted during the gap, by a broker
/// that recorded none of them, can still be live for up to a day.
///
/// So a cron run that finds no heartbeat over a real epoch moves the epoch to
/// now, and the warm-up starts again from the moment recording demonstrably
/// resumed.
#[tokio::test]
async fn restarts_the_warm_up_when_recording_resumes_after_a_gap() {
    let _t = start().await;

    // A broker that has been recording since well before the warm-up would
    // have cleared: left alone, the next turn rolls against these records.
    let settled = now() - 3 * 24 * 60 * 60;
    kv_put("ledger:epoch", &settled.to_string());

    // The gap: a broker that keeps no ledger ran for long enough that the
    // heartbeat lapsed. Deleted rather than waited out — a KV TTL is minutes
    // at the shortest.
    kv_delete("ledger:alive");

    let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
    assert_eq!(res.status, 200, "{}", res.text);

    let after: u64 = kv_text("ledger:epoch")
        .expect("an epoch")
        .trim()
        .parse()
        .expect("a unix second");
    assert!(
        after > settled as u64,
        "the epoch should have been moved to the moment recording resumed, not left at {settled}"
    );
    assert!(
        after.abs_diff(now() as u64) < 300,
        "the new epoch {after} should be about now, so the warm-up starts over"
    );
    assert_eq!(
        kv_text("ledger:alive")
            .expect("the heartbeat should be writing again")
            .trim()
            .parse::<u64>()
            .expect("a unix second"),
        after,
        "the heartbeat must certify the epoch the recovery just established, or a turn reading \
         the two could pair this with the epoch from before it"
    );

    // And the run after that leaves it alone: the heartbeat is there, so there
    // is no gap to recover from, and an epoch that kept moving would hold the
    // rotation in a warm-up it never leaves.
    let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
    assert_eq!(res.status, 200, "{}", res.text);
    assert_eq!(
        kv_text("ledger:epoch")
            .expect("an epoch")
            .trim()
            .parse::<u64>()
            .expect("a unix second"),
        after,
        "an uninterrupted run must not move the epoch"
    );
}

mod several_scopes {
    use super::*;

    /// A job in the environment the `combo-*` profiles are for.
    fn combo() -> String {
        sign(github_claims(json!({ "environment": "combo" })))
    }

    #[tokio::test]
    async fn combines_tokens_and_a_bucket_into_one_grant() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-deploy combo-lb combo-state")]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        let body = res.json();
        assert_eq!(body["scope"], "combo-deploy combo-lb combo-state");
        assert!(body["access_token"].as_str().unwrap().starts_with("value-"));
        assert_eq!(body["bucket"]["name"], "org-terraform-state");
        // One token with both profiles' policies, and one set of bucket credentials
        assert_eq!(
            minted_policies(&token_id(&res)).as_array().unwrap().len(),
            2
        );
        assert_eq!(token_count(), 2); // the Cloudflare token, and the one minted
        assert_eq!(r2_bodies().len(), 1);
    }

    #[tokio::test]
    async fn takes_each_scope_once_in_the_order_given() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-lb  combo-deploy combo-lb")]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(res.json()["scope"], "combo-lb combo-deploy");
    }

    #[tokio::test]
    async fn refuses_two_buckets_without_calling_cloudflare() {
        let t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-state combo-state-two")]).await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_scope");
        assert_refused(
            &t.deny().await,
            "invalid_scope",
            "each have a bucket, and R2 credentials are for one",
        );
        assert!(world().cloudflare.calls().is_empty());
        assert_eq!(token_count(), 1); // only the Cloudflare token
    }

    #[tokio::test]
    async fn refuses_them_all_when_one_isnt_allowed() {
        let t = start().await;
        // `workers-deploy` is for the prod environment, not this one
        let res = job_token(&combo(), &[("scope", "combo-deploy workers-deploy")]).await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_scope");
        assert_refused(
            &t.deny().await,
            "invalid_scope",
            "scope workers-deploy doesn't match the token",
        );
        assert!(world().cloudflare.calls().is_empty());
        assert_eq!(token_count(), 1);
    }

    #[tokio::test]
    async fn refuses_an_unknown_scope_as_invalid_scope() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-deploy nope")]).await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_scope");
        assert!(world().cloudflare.calls().is_empty());
    }
}

mod access_service_tokens {
    use super::*;

    const HOST: &str = "cloudflare-nix-api.example.com";

    /// A job in the environment the `combo-*` profiles are for.
    fn combo() -> String {
        sign(github_claims(json!({ "environment": "combo" })))
    }

    fn service_tokens() -> usize {
        world().cloudflare.service_tokens.len()
    }

    #[tokio::test]
    async fn issues_a_service_token_tagged_with_the_applications_host() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-access")]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        let body = res.json();

        // Only a service token: no API token, no bucket
        assert_eq!(
            body["issued_token_type"],
            "urn:cloudflare-sts:params:oauth:token-type:access_service_token"
        );
        assert!(body.get("access_token").is_none() && body.get("bucket").is_none());
        assert_eq!(token_count(), 1);

        let access = &body["access"];
        assert_eq!(access["audience"], format!("https://{HOST}"));
        let world = world();
        let stored = world
            .cloudflare
            .service_tokens
            .get(access["token_id"].as_str().unwrap())
            .expect("the service token exists");
        assert_eq!(access["client_id"], stored.client_id.as_str());
        assert_eq!(access["client_secret"], stored.client_secret.as_str());
        assert!(
            stored.name.starts_with("cloudflare-sts:github:"),
            "{}",
            stored.name
        );
        // What an Access `service_token_tag` rule matches
        assert_eq!(stored.tags, json!({ "cloudflare-sts-audience": HOST }));
        // The profile's 15 minutes
        assert_eq!(stored.duration, "900s");
    }

    #[tokio::test]
    async fn gives_a_service_token_at_least_the_ten_minutes_cloudflare_does() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-access"), ("ttl", "1m")]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        let world = world();
        let stored = world.cloudflare.service_tokens.values().next().unwrap();
        assert_eq!(stored.duration, "600s");
    }

    #[tokio::test]
    async fn combines_with_a_token_in_one_grant() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-deploy combo-access")]).await;
        assert_eq!(res.status, 200, "{}", res.text);
        let body = res.json();
        assert_eq!(body["scope"], "combo-deploy combo-access");
        assert!(body["access_token"].is_string() && body["access"]["client_id"].is_string());
        assert_eq!(
            body["issued_token_type"],
            "urn:ietf:params:oauth:token-type:access_token"
        );
        assert_eq!((token_count(), service_tokens()), (2, 1));
    }

    #[tokio::test]
    async fn refuses_two_applications_without_calling_cloudflare() {
        let _t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-access combo-access-two")]).await;
        assert_eq!(res.status, 400);
        assert_error(&res, "invalid_scope");
        assert!(world().cloudflare.calls().is_empty());
    }

    #[tokio::test]
    async fn deletes_the_token_when_the_service_token_cant_be_created() {
        let t = start().await;
        world().cloudflare.fail_access = true;
        let res = job_token(&combo(), &[("scope", "combo-deploy combo-access")]).await;
        assert_eq!(res.status, 503);
        assert_error(&res, "temporarily_unavailable");
        // Half a grant isn't handed out: the API token was deleted
        assert_eq!((token_count(), service_tokens()), (1, 0));
        assert_matches(
            &t.audit("token.revoke").await.unwrap(),
            json!({ "reason": "discarded" }),
        );
        assert!(t.audits("access.issued").await.is_empty());
    }

    #[tokio::test]
    async fn writes_an_audit_line_without_the_secret() {
        let t = start().await;
        let res = job_token(&combo(), &[("scope", "combo-access")]).await;
        let body = res.json();
        let line = t
            .audit("access.issued")
            .await
            .expect("an access.issued line");
        assert_matches(
            &line,
            json!({
                "profile": "combo-access",
                "audience": format!("https://{HOST}"),
                "token_id": body["access"]["token_id"],
            }),
        );
        let text = line.to_string();
        let secret = body["access"]["client_secret"].as_str().unwrap();
        assert!(!text.contains(secret), "the secret is in the log: {text}");
    }

    #[tokio::test]
    async fn revokes_a_service_token_by_its_id() {
        let _t = start().await;
        let issued = job_token(&combo(), &[("scope", "combo-access")])
            .await
            .json();
        let id = issued["access"]["token_id"].as_str().unwrap();
        let res = revoke_access(id).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert_eq!(service_tokens(), 0);
        // Again, or one that never was: still 200, RFC 7009's
        assert_eq!(revoke_access(id).await.status, 200);
        assert_eq!(revoke_access("nope").await.status, 200);
        // An ID that isn't one is never put in a path
        assert_eq!(revoke_access("../tokens").await.status, 200);
    }

    #[tokio::test]
    async fn doesnt_revoke_a_service_token_the_broker_didnt_mint() {
        let _t = start().await;
        let foreign = world()
            .cloudflare
            .add_service_token("someone else's", "2099-01-01T00:00:00Z".into());
        let res = revoke_access(&foreign.id).await;
        assert_eq!(res.status, 200, "{}", res.text);
        assert!(world().cloudflare.service_tokens.contains_key(&foreign.id));
    }

    #[tokio::test]
    async fn the_scheduled_cleanup_deletes_only_expired_broker_service_tokens() {
        let _t = start().await;
        let at = |offset: i64| {
            chrono::DateTime::from_timestamp(now() as i64 + offset, 0)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        };
        let (expired, live, foreign) = {
            let mut world = world();
            let cf = &mut world.cloudflare;
            (
                cf.add_service_token("cloudflare-sts:github:1", at(-60)),
                cf.add_service_token("cloudflare-sts:github:2", at(300)),
                cf.add_service_token("someone else's", at(-60)),
            )
        };
        let res = call(Method::GET, "/__scheduled?cron=17+*+*+*+*").await;
        assert_eq!(res.status, 200, "{}", res.text);
        let world = world();
        assert!(!world.cloudflare.service_tokens.contains_key(&expired.id));
        assert!(world.cloudflare.service_tokens.contains_key(&live.id));
        assert!(world.cloudflare.service_tokens.contains_key(&foreign.id));
    }
}
