use super::*;
use crate::{
    audit::now as seconds,
    network::{Remote, Work},
    pki::Pki,
    policy::{self, Policy, Principal},
};
use serde_json::json;

#[derive(Serialize, Deserialize)]
pub(super) struct DecisionLog {
    principal: String,
    action: String,
    rule: Option<String>,
    ttl: u64,
    serial: Option<u64>,
}
fn message(data: serde_json::Value) -> Result<Frame> {
    Frame::reply(Reply {
        status: serde_json::to_string(&data)?,
        ..Default::default()
    })
}
fn resource(key: &str) -> String {
    // Each key has exactly one policy spelling, including namespace separators.
    format!("read:secrets/{}", key.replace("__", "/"))
}
fn action_for(role: &str) -> String {
    format!(
        "lease:{}",
        role.strip_prefix("pg:")
            .map_or_else(|| role.to_owned(), |name| format!("postgres:{name}"))
    )
}
impl Broker {
    pub(super) fn policy(&mut self, v: &Vault) -> Result<Option<Policy>> {
        let state = State::decode(&v.plain, false)?;
        let Some(tag) = &state.policy_mac else {
            return Ok(state.pki.is_some().then(Policy::default));
        };
        match policy::load(&self.dir, &self.root, Some(tag)) {
            Ok((p, _, _)) => Ok(Some(p)),
            Err(e) => {
                self.sessions.clear();
                self.cache = Default::default();
                self.epoch = rand::random();
                self.log(v, "POLICY_INTEGRITY_FAILURE", 0, None, "")?;
                Err(e)
            }
        }
    }
    pub(super) async fn local(&mut self, r: &Request<'_>, peer: &Peer) -> Result<Frame> {
        let v = self.vault()?;
        let mut state = State::decode(&v.plain, false)?;
        let pid = peer.pid;
        if matches!(r.op, "apply" | "initialize" | "rotate") {
            // Reauthenticate management operations even inside an active session.
            ensure!(!r.credentials.is_empty(), "admin proof required");
            let proof = Vault::open(&self.dir.join(".sable.vault"), Some(r.credentials), false)?;
            ensure!(proof.slot() == self.slot, "profile changed");
            drop(proof);
            if r.op == "apply" {
                let (_, mac, digest) = policy::load(&self.dir, &self.root, None)?;
                ensure!(digest == r.arg, "policy changed during authentication");

                state.policy_mac = Some(mac);
                self.commit(&v, state, "POLICY_APPLY", pid, None, "", None)?;
                self.sessions.clear();
                self.cache = Default::default();
                self.epoch = rand::random();
                return Frame::status("applied");
            }
            if r.op == "initialize" {
                ensure!(state.pki.is_none() && r.ttl <= 1, "already initialized");
                state.pki = Some(Pki::init(&self.root, r.arg, r.ttl == 1)?);
            } else {
                state
                    .pki
                    .as_mut()
                    .context("init first")?
                    .rotate(&self.root, r.arg)?;
            }
            self.commit(
                &v,
                state,
                if r.op == "initialize" {
                    "PKI_INIT"
                } else {
                    "PKI_ROTATE"
                },
                pid,
                None,
                "",
                None,
            )?;
            self.epoch = rand::random();
            let latest = self.vault()?;
            State::decode(&latest.plain, false)?
                .pki
                .context("missing CA")?
                .publish(&self.dir)?;
            return Frame::status("published");
        }
        if r.op == "bundle" {
            let ca = state.pki.context("init first")?;
            ca.publish(&self.dir)?;
            return message(json!({"bundle":ca.bundle()}));
        }
        let policy = self.policy(&v)?.unwrap_or_default();
        let work: Work = serde_json::from_str(r.arg)?;
        if r.op == "eval" {
            let principal = work.simulate.context("principal required")?;
            let d = policy.decide(&principal, &work.action, work.ttl);
            let rule = d.rule.map(|r| r.id.clone());
            self.commit(
                &v,
                state,
                "POLICY_EVAL",
                pid,
                None,
                "",
                Some(DecisionLog {
                    principal: principal.audit(),
                    action: work.action,
                    rule: rule.clone(),
                    ttl: d.ttl,
                    serial: None,
                }),
            )?;
            return message(json!({"allow":d.ttl>0,"ttl":d.ttl,"rule":rule}));
        }
        self.work(&policy, Principal::local(), Some(peer), work)
            .await
    }
    pub(super) async fn local_legacy(&mut self, r: &Request<'_>, peer: &Peer) -> Result<Frame> {
        let v = self.vault()?;
        let policy = self.policy(&v)?.context("missing policy")?;
        if r.op == "run" {
            let mut s = State::decode(&v.plain, false)?;
            let mut allowed = std::collections::BTreeSet::new();
            for k in s.secrets.keys().filter(|k| !reserved(k)) {
                let a = resource(k);
                if self
                    .evaluate(&policy, &Principal::local(), peer.pid, &a, 1)?
                    .0
                    > 0
                {
                    allowed.insert(k.clone());
                }
            }
            ensure!(!allowed.is_empty(), "no authorized secrets");
            s.secrets.retain(|k, _| allowed.contains(k));
            self.log(&self.vault()?, "RUN", peer.pid, None, "")?;
            return Frame::reply(Reply {
                status: "ok".into(),
                env: s.secrets,
                ..Default::default()
            });
        }

        let a = action_for(r.arg);
        let (ttl, _) = self.authorize(&policy, &Principal::local(), peer.pid, &a, r.ttl)?;
        self.issue(
            &Request {
                ttl,
                op: "scoped",
                ..*r
            },
            Some(peer),
        )
        .await
    }
    fn authorize(
        &mut self,
        p: &Policy,
        subject: &Principal,
        pid: i32,
        a: &str,
        requested: u64,
    ) -> Result<(u64, Option<String>)> {
        let d = self.evaluate(p, subject, pid, a, requested)?;
        ensure!(d.0 > 0, "access denied");
        Ok(d)
    }
    fn evaluate(
        &mut self,
        p: &Policy,
        subject: &Principal,
        pid: i32,
        a: &str,
        requested: u64,
    ) -> Result<(u64, Option<String>)> {
        let d = p.decide(subject, a, requested);
        let event = if d.ttl == 0 {
            "POLICY_DENY"
        } else {
            "POLICY_ALLOW"
        };
        let v = self.vault()?;
        self.commit(
            &v,
            State::decode(&v.plain, false)?,
            event,
            pid,
            None,
            "",
            Some(DecisionLog {
                principal: subject.audit(),
                action: if policy::Action::valid(a) {
                    a.to_string()
                } else {
                    "invalid".into()
                },
                rule: d.rule.map(|r| r.id.clone()),
                ttl: d.ttl,
                serial: None,
            }),
        )?;

        Ok((d.ttl, d.rule.and_then(|r| r.force_command.clone())))
    }
    async fn work(
        &mut self,
        p: &Policy,
        subject: Principal,
        peer: Option<&Peer>,
        w: Work,
    ) -> Result<Frame> {
        let pid = peer.map_or(0, |x| x.pid);
        let a = &w.action;
        let requested = if a.starts_with("sign:ssh:") {
            w.ttl.min(900)
        } else if a.starts_with("sign:x509:") {
            w.ttl.min(3600)
        } else {
            w.ttl
        };
        let (ttl, forced) = self.authorize(p, &subject, pid, a, requested)?;
        if let Some(role) = a.strip_prefix("lease:") {
            let role = role.replacen("postgres:", "pg:", 1);
            return self
                .issue(
                    &Request {
                        op: "scoped",
                        root: "",
                        arg: &role,
                        ttl,
                        command: "",
                        credentials: &[],
                    },
                    peer,
                )
                .await;
        }
        let v = self.vault()?;
        let s = State::decode(&v.plain, false)?;
        if a.starts_with("read:secrets/") {
            let (_, secret) = s
                .secrets
                .iter()
                .find(|(k, _)| !reserved(k) && resource(k) == *a)
                .context("unknown secret")?;
            return Frame::reply(Reply {
                status: "ok".into(),
                password: secret.value,
                ..Default::default()
            });
        }
        let ca = s.pki.as_ref().context("init first")?;
        let (event, serial, reply) = if let Some(id) = a.strip_prefix("sign:x509:") {
            let leaf = ca.issue(&self.root, id, ttl, false)?;
            let key = zeroize::Zeroizing::new(leaf.key.serialize_pem());
            let reply = Frame::reply(Reply {
                status: json!({"cert":leaf.cert.pem(),"bundle":ca.bundle(),"ttl":ttl}).to_string(),
                password: key.as_bytes(),
                ..Default::default()
            })?;
            ("PKI_SIGN_X509", leaf.serial, reply)
        } else {
            let user = a.strip_prefix("sign:ssh:").context("invalid request")?;
            let (cert, serial) = ca.sign(
                &self.root,
                user,
                &w.public,
                w.composite,
                ttl,
                forced.as_deref(),
            )?;
            (
                "PKI_SIGN_SSH",
                serial,
                message(json!({"cert":cert,"ttl":ttl}))?,
            )
        };
        self.commit(
            &v,
            s,
            event,
            pid,
            None,
            "",
            Some(DecisionLog {
                principal: subject.audit(),
                action: a.clone(),
                rule: p.decide(&subject, a, ttl).rule.map(|r| r.id.clone()),
                ttl,
                serial: Some(serial),
            }),
        )?;
        Ok(reply)
    }
    fn deny(&mut self, who: &str, a: &str) -> Result<Frame> {
        let v = self.vault()?;
        self.commit(
            &v,
            State::decode(&v.plain, false)?,
            "POLICY_DENY",
            0,
            None,
            "",
            Some(DecisionLog {
                principal: who.into(),
                action: if a == "exchange" || policy::Action::valid(a) {
                    a.into()
                } else {
                    "invalid".into()
                },
                rule: None,
                ttl: 0,
                serial: None,
            }),
        )?;
        anyhow::bail!("denied")
    }
    pub async fn remote(&mut self, mut r: Remote) -> Result<Frame> {
        ensure!(
            self.epoch == r.epoch && storage::Stamp::read(&self.journal())? == self.journal_stamp,
            "session changed"
        );
        let v = self.vault()?;
        let p = self.policy(&v)?.context("no policy")?;
        let mut s = State::decode(&v.plain, false)?;
        let now = seconds();
        self.sessions.retain(|_, (_, exp)| *exp > now);
        if r.work.action == "exchange" {
            ensure!(r.identity.is_none(), "multiple identities");
            let Some(issuer) = &p.oidc else {
                return self.deny("anonymous", "exchange");
            };
            let Ok((principal, record)) = self.cache.verify(issuer, &r.token).await else {
                return self.deny("anonymous", "exchange");
            };
            self.policy(&v)?;
            let now = seconds();
            if record.exp <= now || r.work.ttl == 0 {
                return self.deny(&principal.audit(), "exchange");
            }
            s.replay.retain(|r| r.exp > now);
            let rule = p.exchange_rule(&principal);
            if rule.is_none()
                || s.replay.iter().any(|old| old.id == record.id)
                || s.replay.len() >= 256
            {
                return self.deny(&principal.audit(), "exchange");
            }
            let exp = record.exp.min(now + r.work.ttl.min(300));
            s.replay.push(record);
            let mut bytes = zeroize::Zeroizing::new([0; 32]);
            OsRng.try_fill_bytes(&mut *bytes)?;
            let token = zeroize::Zeroizing::new(hex::encode(&*bytes));
            self.commit(
                &v,
                s,
                "OIDC_EXCHANGE",
                0,
                None,
                "",
                Some(DecisionLog {
                    principal: principal.audit(),
                    action: "exchange".into(),
                    rule,
                    ttl: exp - now,
                    serial: None,
                }),
            )?;
            self.sessions.insert(
                blake3::hash(token.as_bytes()).to_hex().to_string(),
                (principal, exp),
            );
            return Frame::reply(Reply {
                status: json!({"expires_at":exp}).to_string(),
                password: token.as_bytes(),
                ..Default::default()
            });
        }
        let (who, exp) = if let Some((id, expiry)) = r.identity {
            ensure!(
                r.token.is_empty()
                    && id != format!("spiffe://{}/sabled", policy::spiffe(&id)?)
                    && policy::spiffe(&id)? == s.pki.context("no CA")?.domain,
                "domain mismatch"
            );
            (Principal::SpiffeId(id), expiry)
        } else if let Some(session) = self
            .sessions
            .get(blake3::hash(r.token.as_bytes()).to_hex().as_str())
        {
            session.clone()
        } else {
            return self.deny("anonymous", &r.work.action);
        };
        r.work.ttl = r.work.ttl.min(exp.saturating_sub(seconds()));
        self.work(&p, who, None, r.work).await
    }
    pub fn tls(&mut self) -> Result<crate::network::Endpoint> {
        let v = self.vault()?;
        let s = State::decode(&v.plain, false)?;
        ensure!(s.policy_mac.is_some(), "policy required");
        let policy = self.policy(&v)?.context("no policy")?;
        let ca = s.pki.as_ref().context("no PKI")?;
        let (tls, serial) =
            crate::network::Endpoint::new(&self.root, ca, self.epoch, policy.oidc.is_some())?;
        let action = format!("sign:x509:spiffe://{}/sabled", ca.domain);
        self.commit(
            &v,
            s,
            "PKI_SIGN_X509",
            0,
            None,
            "",
            Some(DecisionLog {
                principal: "sabled".into(),
                action,
                rule: None,
                serial: Some(serial),
                ttl: 1800,
            }),
        )?;
        Ok(tls)
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}
impl Broker {
    pub(super) fn authorize_renew(
        &mut self,
        v: &Vault,
        pid: i32,
        role: &str,
        ttl: u64,
    ) -> Result<u64> {
        let p = self.policy(v)?.context("policy")?;
        Ok(self
            .authorize(&p, &Principal::local(), pid, &action_for(role), ttl)?
            .0)
    }
}
