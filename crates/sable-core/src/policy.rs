//! The evaluator operates on validated types, without an external policy runtime.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
#[derive(Clone, Serialize, Deserialize, Debug)]
pub enum Principal {
    LocalUid(u32),
    SpiffeId(String),
    OidcClaims {
        subject: String,
        run_id: String,
        run_attempt: String,
        check_run_id: String,
    },
}
impl Principal {
    pub fn local() -> Self {
        Self::LocalUid(unsafe { libc::geteuid() })
    }
    pub fn name(&self) -> String {
        match self {
            Self::LocalUid(u) => format!("uid:{u}"),
            Self::SpiffeId(id) => id.clone(),
            Self::OidcClaims { subject, .. } => subject.clone(),
        }
    }
    pub fn audit(&self) -> String {
        match self {
            Self::OidcClaims {
                subject,
                run_id,
                run_attempt,
                check_run_id,
            } => format!("{subject}:run={run_id}:attempt={run_attempt}:check={check_run_id}"),
            _ => self.name(),
        }
    }
}
pub fn domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
pub fn path(p: &str) -> bool {
    p.len() <= 512
        && p.split('/').all(|s| {
            !matches!(s, "" | "." | "..")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
pub fn spiffe(id: &str) -> Result<&str> {
    let (d, p) = id
        .strip_prefix("spiffe://")
        .and_then(|s| s.split_once('/'))
        .context("invalid SPIFFE ID")?;
    ensure!(domain(d) && path(p), "invalid SPIFFE ID");
    Ok(d)
}
pub fn duration(s: &str) -> Result<u64> {
    let n = match s.as_bytes().last() {
        Some(b's') => 1,
        Some(b'm') => 60,
        Some(b'h') => 3600,
        _ => anyhow::bail!("invalid duration"),
    };
    let count = &s[..s.len() - 1];
    ensure!(
        count.bytes().all(|b| b.is_ascii_digit()),
        "invalid duration"
    );
    let seconds = count
        .parse::<u64>()?
        .checked_mul(n)
        .context("ttl overflow")?;
    ensure!((1..=86400).contains(&seconds), "invalid duration");
    Ok(seconds)
}
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct Action(pub String);
pub fn login(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}
impl Action {
    pub fn valid(s: &str) -> bool {
        if let Some(id) = s.strip_prefix("sign:x509:") {
            return spiffe(id).is_ok_and(|d| id != format!("spiffe://{d}/sabled"));
        }
        if let Some(p) = s.strip_prefix("read:secrets/") {
            return path(p);
        }
        ["lease:postgres:", "lease:redis:", "sign:ssh:"]
            .iter()
            .any(|k| s.strip_prefix(k).is_some_and(login))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub id: String,
    effect: String,
    principal: String,
    actions: Vec<Action>,
    max_ttl: String,
    #[serde(default)]
    pub force_command: Option<String>,
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    run_attempt: Option<String>,
    #[serde(default)]
    check_run_id: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub provider: String,
    pub issuer: String,
    pub audience: String,
    pub jwks_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_sha256: Option<String>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub rule: Vec<PolicyRule>,
    #[serde(default)]
    pub oidc: Option<Issuer>,
}
fn matches(pattern: &str, s: &str) -> bool {
    pattern.strip_suffix("/*").map_or(pattern == s, |prefix| {
        s.strip_prefix(prefix)
            .is_some_and(|v| v.starts_with('/') && v.len() > 1)
    })
}
fn sample(pattern: &str) -> String {
    pattern
        .strip_suffix("/*")
        .map_or_else(|| pattern.into(), |p| format!("{p}/x"))
}
pub fn digits(s: &str) -> bool {
    !s.is_empty() && s.len() <= 24 && s.bytes().all(|b| b.is_ascii_digit())
}
pub fn valid_principal(p: &str) -> bool {
    if let Some(u) = p.strip_prefix("uid:") {
        return u.parse::<u32>().is_ok_and(|v| v.to_string() == u);
    }
    if spiffe(p).is_ok() {
        return true;
    }
    let mut it = p.split(':');
    it.next() == Some("oidc")
        && matches!(it.next(), Some("github" | "gitlab"))
        && ["repo=", "env=", "ref="].iter().all(|key| {
            it.next()
                .and_then(|s| s.strip_prefix(key))
                .is_some_and(path)
        })
        && it.next().is_none()
        && p.len() <= 512
}
impl PolicyRule {
    fn applies(&self, p: &Principal) -> bool {
        let valid = match p {
            Principal::LocalUid(_) => true,
            Principal::SpiffeId(id) => spiffe(id).is_ok(),
            Principal::OidcClaims {
                subject,
                run_id,
                run_attempt,
                check_run_id,
            } => {
                subject.starts_with("oidc:")
                    && valid_principal(subject)
                    && [run_id, run_attempt, check_run_id]
                        .iter()
                        .all(|s| digits(s))
            }
        };
        if !valid || !matches(&self.principal, &p.name()) {
            return false;
        }
        match p {
            Principal::OidcClaims {
                run_id,
                run_attempt,
                check_run_id,
                ..
            } => [
                (&self.run_id, run_id),
                (&self.run_attempt, run_attempt),
                (&self.check_run_id, check_run_id),
            ]
            .iter()
            .all(|(expected, v)| expected.as_ref().is_none_or(|s| s == *v)),
            _ => true,
        }
    }
}
pub struct Decision<'a> {
    pub rule: Option<&'a PolicyRule>,
    pub ttl: u64,
}
impl Policy {
    pub fn parse(raw: &str) -> Result<Self> {
        let p: Self = toml::from_str(raw)?;
        ensure!(p.rule.len() <= 128, "too many rules");
        let mut ids = BTreeSet::new();
        if let Some(i) = &p.oidc {
            ensure!(
                matches!(i.provider.as_str(), "github" | "gitlab") && !i.audience.is_empty(),
                "issuer configuration"
            );
            if let Some(pin) = &i.jwks_sha256 {
                ensure!(
                    pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid JWKS pin"
                );
            }
            for (issuer, s) in [(true, &i.issuer), (false, &i.jwks_uri)] {
                let u = url::Url::parse(s)?;
                ensure!(
                    u.host().is_some()
                        && u.username().is_empty()
                        && u.password().is_none()
                        && u.fragment().is_none()
                        && (!issuer || u.query().is_none())
                        && (u.scheme() == "https"
                            || (!issuer
                                && i.jwks_sha256.is_some()
                                && u.scheme() == "http"
                                && u.host_str() == Some("127.0.0.1"))),
                    "HTTPS required"
                );
            }
        }
        for r in &p.rule {
            ensure!(
                r.id.len() <= 80
                    && path(&r.id)
                    && ids.insert(&r.id)
                    && matches!(r.effect.as_str(), "allow" | "deny"),
                "invalid rule"
            );
            ensure!(
                valid_principal(&sample(&r.principal))
                    && (!r.principal.contains('*') || r.principal.starts_with("spiffe://")),
                "invalid principal"
            );
            ensure!(
                !r.actions.is_empty() && r.actions.iter().all(|a| Action::valid(&sample(&a.0))),
                "invalid action"
            );
            duration(&r.max_ttl)?;
            for n in [&r.run_id, &r.run_attempt, &r.check_run_id]
                .into_iter()
                .flatten()
            {
                ensure!(
                    digits(n) && r.principal.starts_with("oidc:"),
                    "invalid claim constraint"
                )
            }
            if let Some(c) = &r.force_command {
                ensure!(
                    !c.is_empty()
                        && c.len() <= 512
                        && !c.chars().any(char::is_control)
                        && r.actions.iter().all(|a| a.0.starts_with("sign:ssh:")),
                    "invalid forced command"
                )
            }
        }
        Ok(p)
    }
    pub fn exchange_rule(&self, p: &Principal) -> Option<String> {
        let applicable: Vec<_> = self.rule.iter().filter(|r| r.applies(p)).collect();
        for r in applicable.iter().filter(|r| r.effect == "allow") {
            for action in &r.actions {
                // A deny on one child leaves other descendants available.
                // An equal or broader deny covers the entire subtree.
                if action.0.ends_with("/*") {
                    if !applicable.iter().any(|d| {
                        d.effect == "deny" && d.actions.iter().any(|a| matches(&a.0, &action.0))
                    }) {
                        return Some(r.id.clone());
                    }
                } else {
                    let decision = self.decide(p, &action.0, 1);
                    if decision.ttl > 0 {
                        return decision.rule.map(|rule| rule.id.clone());
                    }
                }
            }
        }
        None
    }
    pub fn decide<'a>(&'a self, p: &Principal, a: &str, ttl: u64) -> Decision<'a> {
        let mut result = Decision { rule: None, ttl: 0 };
        if !Action::valid(a) || ttl == 0 {
            return result;
        }
        for r in self
            .rule
            .iter()
            .filter(|r| r.applies(p) && r.actions.iter().any(|v| matches(&v.0, a)))
        {
            if r.effect == "deny" {
                return Decision {
                    rule: Some(r),
                    ttl: 0,
                };
            }
            if let Some(first) = result.rule {
                if first.force_command != r.force_command {
                    return Decision {
                        rule: Some(r),
                        ttl: 0,
                    };
                }
            }
            let limit = duration(&r.max_ttl).unwrap_or(0);
            if result.rule.is_none() || limit < result.ttl {
                result = Decision {
                    rule: Some(r),
                    ttl: limit,
                }
            }
        }
        result.ttl = result.ttl.min(ttl);
        result
    }
}
pub fn load(dir: &Path, root: &[u8], expected: Option<&str>) -> Result<(Policy, String, String)> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("sable-policy.toml"))?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o022 == 0
            && m.nlink() == 1,
        "unsafe policy"
    );
    let mut raw = String::new();
    f.take(65537).read_to_string(&mut raw)?;
    ensure!(raw.len() <= 65536, "oversized policy");
    let policy = Policy::parse(&raw)?;
    let key = crate::pki::derive(root, b"sable-policy-v4")?;
    let canonical = serde_json::to_vec(&policy)?;
    let mut mac = blake3::Hasher::new_keyed((&key[..]).try_into()?);
    let tag = mac
        .update(blake3::hash(raw.as_bytes()).as_bytes())
        .update(&canonical)
        .finalize();
    if let Some(expected) = expected {
        ensure!(
            tag == blake3::Hash::from_hex(expected)?,
            "policy integrity failure"
        )
    }
    use crate::storage::Stamp;
    ensure!(
        Stamp::read(&dir.join("sable-policy.toml"))? == Some(Stamp::new(&m)),
        "policy changed while reading"
    );
    Ok((
        policy,
        tag.to_hex().to_string(),
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(raw.as_bytes())),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
    #[test]
    fn reject_ambiguous_segments(prefix in "[a-z]{1,30}",suffix in "[a-z]{1,30}",bad in prop::sample::select(vec![".","..","","%2f","%2E","?","a#b","a\\b"])){
    let id=format!("spiffe://test.internal/{prefix}/{bad}/{suffix}");
    prop_assert!(spiffe(&id).is_err());
    }
    }
    #[test]
    fn rejects_malformed_policy() {
        for raw in [
            "[[rule]]\nid='x'",
            "rule=[]\nextra=1",
            "[[rule]]\nid='x'\nprincipal='*'\neffect='allow'\nactions=['*']\nmax_ttl='1h'",
        ] {
            assert!(Policy::parse(raw).is_err());
        }
        for s in ["0s", "99h", "-1s", "99999999999999999999h"] {
            assert!(duration(s).is_err());
        }
    }
}

#[test]
fn issuer_and_key_source_require_authentication() {
    let raw="rule=[]\n[oidc]\nprovider='github'\nissuer='https://test.invalid'\naudience='sable'\njwks_uri='http://127.0.0.1/keys'";
    assert!(Policy::parse(raw).is_err());
    let pinned = format!("{raw}\njwks_sha256='{}'", "ab".repeat(32));
    assert!(Policy::parse(&pinned).is_ok());
    assert!(Policy::parse(&pinned.replace("https://test.invalid", "http://127.0.0.1")).is_err());
    assert!(Policy::parse(&pinned.replace("ababa", "g1234")).is_err());
    assert!(Policy::parse(&pinned.replace("127.0.0.1", "test.invalid")).is_err());
}

#[test]
fn typed_subjects_and_tightest_rule() -> Result<()> {
    let raw="[[rule]]\nid='wide'\nprincipal='uid:7'\neffect='allow'\nactions=['read:secrets/key']\nmax_ttl='60s'";
    let p = Policy::parse(&format!(
        "{raw}\n{}",
        raw.replace("wide", "tight").replace("60s", "10s")
    ))?;
    let action = "read:secrets/key";
    assert_eq!(
        p.decide(&Principal::SpiffeId("uid:7".into()), action, 5)
            .ttl,
        0
    );
    let d = p.decide(&Principal::LocalUid(7), action, 5);
    assert_eq!(d.ttl, 5);
    assert_eq!(d.rule.unwrap().id, "tight");
    assert!(!Action::valid("sign:x509:spiffe://test.internal/sabled"));
    Ok(())
}

#[test]
fn exchange_requires_an_effective_grant() -> Result<()> {
    let subject = "oidc:github:repo=org/project:env=prod:ref=refs/heads/main";
    let who = Principal::OidcClaims {
        subject: subject.into(),
        run_id: "1".into(),
        run_attempt: "1".into(),
        check_run_id: "1".into(),
    };
    let rule = |effect: &str, resource: &str| {
        format!("[[rule]]\nid='{effect}'\neffect='{effect}'\nprincipal='{subject}'\nactions=['read:secrets/{resource}']\nmax_ttl='1m'\n")
    };
    for resource in ["app/key", "app/*"] {
        let allow = rule("allow", resource);
        assert!(Policy::parse(&(allow.clone() + &rule("deny", "app/*")))?
            .exchange_rule(&who)
            .is_none());
        assert!(Policy::parse(&(allow + &rule("deny", "app/private")))?
            .exchange_rule(&who)
            .is_some());
    }
    Ok(())
}
