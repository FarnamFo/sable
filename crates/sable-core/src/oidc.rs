use crate::{
    audit::now,
    policy::{digits, valid_principal, Issuer, Principal},
};
use anyhow::{ensure, Context, Result};
use jsonwebtoken::{
    decode, decode_header,
    jwk::{JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
    Algorithm, DecodingKey, Validation,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
#[derive(Default)]
pub struct Cache(Option<(String, Instant, JwkSet)>);
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    exp: u64,
    iat: u64,
    nbf: u64,
    jti: String,
    sub: String,
    environment: String,
    #[serde(rename = "ref")]
    branch: String,
    repository: Option<String>,
    run_id: Option<String>,
    run_attempt: Option<String>,
    check_run_id: Option<String>,
    project_path: Option<String>,
    pipeline_id: Option<String>,
    job_id: Option<String>,
    ref_path: Option<String>,
}
#[derive(Serialize, Deserialize)]
pub struct Replay {
    pub id: String,
    pub exp: u64,
}
impl Cache {
    async fn keys(&mut self, uri: &str) -> Result<&JwkSet> {
        if self
            .0
            .as_ref()
            .is_none_or(|(u, expires, _)| u != uri || *expires <= Instant::now())
        {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(3))
                .build()?;
            let mut res = client.get(uri).send().await?;
            ensure!(res.status() == 200, "JWKS unavailable");
            let mut ttl = 60u64;
            if let Some(h) = res.headers().get("cache-control") {
                ttl = 0;
                for field in h
                    .to_str()?
                    .split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                {
                    if matches!(field.as_str(), "no-cache" | "no-store") {
                        ttl = 0;
                        break;
                    }
                    if let Some(age) = field.strip_prefix("max-age=") {
                        ttl = age.parse::<u64>()?.min(600)
                    }
                }
            }
            ttl = ttl.saturating_sub(
                res.headers()
                    .get("age")
                    .and_then(|a| a.to_str().ok()?.parse().ok())
                    .unwrap_or(0),
            );
            let mut body = vec![];
            while let Some(c) = res.chunk().await? {
                ensure!(body.len() + c.len() <= 262144, "oversized JWKS");
                body.extend(c);
            }
            let set: JwkSet = serde_json::from_slice(&body)?;
            self.0 = Some((uri.into(), Instant::now() + Duration::from_secs(ttl), set));
        }
        Ok(&self.0.as_ref().unwrap().2)
    }
    pub async fn verify(&mut self, i: &Issuer, jwt: &str) -> Result<(Principal, Replay)> {
        ensure!(jwt.len() <= 16384, "oversized JWT");
        let h = decode_header(jwt)?;
        let kid = h.kid.context("missing kid")?;
        ensure!(
            !kid.is_empty()
                && kid.len() < 256
                && matches!(h.alg, Algorithm::RS256 | Algorithm::ES256),
            "unsupported JWT"
        );
        let keys = self.keys(&i.jwks_uri).await?;
        let mut candidates = keys
            .keys
            .iter()
            .filter(|j| j.common.key_id.as_ref() == Some(&kid));
        let key = candidates.next().context("unknown key")?;
        ensure!(
            candidates.next().is_none()
                && matches!(
                    key.common.public_key_use,
                    None | Some(PublicKeyUse::Signature)
                )
                && key
                    .common
                    .key_operations
                    .as_ref()
                    .is_none_or(|ops| ops.contains(&KeyOperations::Verify)),
            "bad JWK"
        );
        ensure!(
            matches!(
                (h.alg, key.common.key_algorithm),
                (Algorithm::RS256, Some(KeyAlgorithm::RS256) | None)
                    | (Algorithm::ES256, Some(KeyAlgorithm::ES256) | None)
            ),
            "key mismatch"
        );
        let mut v = Validation::new(h.alg);
        v.leeway = 0;
        v.validate_nbf = true;
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub", "nbf"]);
        v.set_issuer(&[&i.issuer]);
        v.set_audience(&[&i.audience]);
        let c = decode::<Claims>(jwt, &DecodingKey::from_jwk(key)?, &v)?.claims;
        let t = now();
        ensure!(
            c.iss == i.issuer
                && c.aud == i.audience
                && !c.jti.is_empty()
                && !c.sub.is_empty()
                && c.iat <= t
                && c.nbf <= t
                && c.exp > t
                && c.exp - c.iat <= 3600,
            "invalid claims"
        );
        let (repo, branch, run_id, run_attempt, check_run_id) = if i.provider == "github" {
            (
                c.repository.context("repository")?,
                c.branch,
                c.run_id.context("run")?,
                c.run_attempt.context("attempt")?,
                c.check_run_id.context("check")?,
            )
        } else {
            let job = c.job_id.context("job")?;
            (
                c.project_path.context("project")?,
                c.ref_path.context("ref_path")?,
                c.pipeline_id.context("pipeline")?,
                job.clone(),
                job,
            )
        };
        let subject = format!(
            "oidc:{}:repo={repo}:env={}:ref={branch}",
            i.provider, c.environment
        );
        ensure!(
            valid_principal(&subject)
                && [&run_id, &run_attempt, &check_run_id]
                    .iter()
                    .all(|s| digits(s)),
            "invalid job"
        );
        let id = blake3::hash(&serde_json::to_vec(&(&c.iss, c.jti))?)
            .to_hex()
            .to_string();
        Ok((
            Principal::OidcClaims {
                subject,
                run_id,
                run_attempt,
                check_run_id,
            },
            Replay { id, exp: c.exp },
        ))
    }
}
