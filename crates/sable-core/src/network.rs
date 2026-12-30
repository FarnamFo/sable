//! Separate remote data-plane protocol. No admin operations or local PID input.
use crate::{pki::Pki, policy::Principal, rpc::Frame};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use serde::Deserialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::*;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Work {
    pub action: String,
    pub ttl: u64,
    #[serde(default)]
    pub public: String,
    #[serde(default)]
    pub composite: bool,
    #[serde(default)]
    pub simulate: Option<Principal>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    work: Work,
    #[serde(default)]
    token: String,
}
pub struct Remote {
    pub(crate) work: Work,
    pub(crate) token: zeroize::Zeroizing<String>,
    pub(crate) identity: Option<(String, u64)>,
    pub(crate) epoch: u64,
}
pub type Channel = mpsc::Sender<(Remote, oneshot::Sender<Frame>)>;
#[derive(Clone)]
pub struct Endpoint {
    pub epoch: u64,
    created: Instant,
    acceptor: TlsAcceptor,
}
impl Endpoint {
    pub fn valid(&self, epoch: u64) -> bool {
        self.epoch == epoch && self.created.elapsed() < Duration::from_secs(1200)
    }
    pub(crate) fn new(root: &[u8], pki: &Pki, epoch: u64, oidc: bool) -> Result<(Self, u64)> {
        let mut store = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pki.bundle().as_bytes()) {
            store.add(cert?)?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(store),
            rustls::crypto::CryptoProvider::get_default()
                .context("TLS provider")?
                .clone(),
        );
        let verifier = if oidc {
            verifier.allow_unauthenticated()
        } else {
            verifier
        }
        .build()?;
        let leaf = pki.issue(root, &format!("spiffe://{}/sabled", pki.domain), 1800, true)?;
        let mut cfg = ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .context("TLS provider")?
                .clone(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![leaf.cert.der().clone()],
            PrivatePkcs8KeyDer::from(leaf.key.serialize_der()).into(),
        )?;
        cfg.send_tls13_tickets = 0;
        Ok((
            Self {
                epoch,
                created: Instant::now(),
                acceptor: TlsAcceptor::from(Arc::new(cfg)),
            },
            leaf.serial,
        ))
    }
    pub async fn handle(&self, s: TcpStream, tx: Channel) -> Result<()> {
        let mut io = timeout(Duration::from_secs(4), self.acceptor.accept(s)).await??;
        let identity = if let Some(certs) = io.get_ref().1.peer_certificates() {
            let (_, cert) = parse_x509_certificate(certs.first().context("certificate")?.as_ref())
                .map_err(|_| anyhow::anyhow!("certificate"))?;
            ensure!(
                !cert.is_ca()
                    && cert
                        .extended_key_usage()?
                        .is_some_and(|e| e.value.client_auth)
                    && cert
                        .key_usage()?
                        .is_some_and(|k| k.value.digital_signature()),
                "invalid client certificate"
            );
            let san = cert.subject_alternative_name()?.context("missing SAN")?;
            let [GeneralName::URI(id)] = san.value.general_names.as_slice() else {
                anyhow::bail!("invalid SVID")
            };
            Some((
                id.to_string(),
                u64::try_from(cert.validity().not_after.timestamp())?,
            ))
        } else {
            None
        };
        let msg = timeout(Duration::from_secs(3), async {
            let size = io.read_u32().await? as usize;
            ensure!((1..=24576).contains(&size), "bad size");
            let mut buf = crate::Locked::new(size)?;
            io.read_exact(&mut buf).await?;
            cbor4ii::serde::from_slice::<Wire>(&buf).map_err(|_| anyhow::anyhow!("invalid request"))
        })
        .await??;
        ensure!(
            msg.work.action.len() <= 1024
                && msg.work.public.len() <= 512
                && msg.work.simulate.is_none(),
            "invalid operation"
        );
        let (send, recv) = oneshot::channel();
        tx.try_send((
            Remote {
                work: msg.work,
                token: zeroize::Zeroizing::new(msg.token),
                identity,
                epoch: self.epoch,
            },
            send,
        ))
        .map_err(|_| anyhow::anyhow!("busy"))?;
        let response = recv.await?;
        timeout(Duration::from_secs(3), response.send(&mut io)).await??;
        io.shutdown().await?;
        Ok(())
    }
}
pub fn provider() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    Ok(())
}
