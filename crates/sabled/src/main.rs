use anyhow::{ensure, Context, Result};
use sable_core::{
    broker::Broker,
    rpc::{self, Frame},
};
use std::{
    env,
    fs::{self, OpenOptions},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UnixListener,
    signal::unix::{signal, SignalKind},
    sync::{mpsc, oneshot, Semaphore},
    time::{timeout, Instant},
};

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    ensure!(
        args.next().as_deref() == Some("start"),
        "usage: sabled start [--listen IP:PORT] [--seal-after 15m] [--foreground]"
    );
    let mut listen: Option<std::net::SocketAddr> = None;
    let mut foreground = false;
    let mut seconds = 900;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => listen = Some(args.next().context("missing listen address")?.parse()?),
            "--foreground" => foreground = true,
            "--seal-after" => {
                let v = args.next().context("missing duration")?;
                let (num, factor) = match v.as_bytes().last() {
                    Some(b's') => (&v[..v.len() - 1], 1),
                    Some(b'm') => (&v[..v.len() - 1], 60),
                    Some(b'h') => (&v[..v.len() - 1], 3600),
                    _ => (&v[..], 1),
                };
                seconds = num
                    .parse::<u64>()?
                    .checked_mul(factor)
                    .context("invalid duration")?;
                ensure!((1..=86400).contains(&seconds), "invalid seal timeout");
            }
            _ => anyhow::bail!("unknown option"),
        }
    }
    if !foreground {
        let mut cmd = Command::new(env::current_exe()?);
        cmd.args(env::args().skip(1))
            .arg("--foreground")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let mut child = cmd.spawn()?;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(30));
            ensure!(
                child.try_wait()?.is_none(),
                "sabled startup failed, check --foreground"
            );
            if rpc::exists(&rpc::socket(false)?)?
                && rpc::call(&env::current_dir()?, "status", "", 0).is_ok()
            {
                println!("sabled started (pid {})", child.id());
                return Ok(());
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("daemon startup timeout")
    }
    sable_core::no_core()?;
    unsafe {
        libc::umask(0o077);
        #[cfg(target_os = "linux")]
        ensure!(
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0,
            "cannot disable dumps"
        );
        #[cfg(target_os = "macos")]
        ensure!(
            libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) == 0,
            "cannot deny debugger attachment"
        );
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(serve(Duration::from_secs(seconds), listen))
}
async fn serve(idle: Duration, listen: Option<std::net::SocketAddr>) -> Result<()> {
    sable_core::network::provider()?;
    let tcp = match listen {
        Some(addr) => Some(tokio::net::TcpListener::bind(addr).await?),
        None => None,
    };
    let mut endpoint: Option<sable_core::network::Endpoint> = None;
    let network_limit = Arc::new(Semaphore::new(16));
    let (remote_tx, mut remote_rx) =
        mpsc::channel::<(sable_core::network::Remote, oneshot::Sender<Frame>)>(16);
    let path = rpc::socket(true)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.with_extension("lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock)?;
    if rpc::exists(&path)? {
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let socket_id = fs::symlink_metadata(&path)?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut session: Option<Broker> = None;
    let mut deadline = Instant::now() + idle;
    let mut poll = Instant::now();
    let limit = Arc::new(Semaphore::new(16));
    let (tx, mut rx) = mpsc::channel::<(sable_core::peer::Peer, Frame, oneshot::Sender<Frame>)>(16);
    let mut fatal = None;
    loop {
        if !matches!((&session,&endpoint),(Some(b),Some(tls)) if tls.valid(b.epoch())) {
            endpoint = None;
        }
        tokio::select! {
            biased;
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            _ = tokio::time::sleep_until(deadline), if session.is_some() => {
                if let Some(old)=session.take(){let _=old.seal().await;}
            }
            _ = tokio::time::sleep_until(poll), if session.is_some() => {
                if let Some(b)=session.as_mut(){
                    let _=tokio::time::timeout_at(deadline.min(Instant::now()+Duration::from_secs(5)),b.reap(false)).await;
                    poll=b.next_poll();
                }
            }
            Some((peer,f,reply)) = rx.recv() => {
                if reply.is_closed(){continue}
                let result=Broker::dispatch(&mut session,&peer,&f).await;
                match result{
                    Ok(response)=>{
                        if f.activity(){deadline=Instant::now()+idle;}
                        let _=reply.send(response);
                    }
                    Err(_)=>{if let Ok(denied)=Frame::status("denied"){let _=reply.send(denied);}}
                }
            }
            event = listener.accept() => {
                let (mut stream,_)=match event {
                    Ok(socket)=>socket,
                    Err(e) if matches!(e.kind(),std::io::ErrorKind::Interrupted|std::io::ErrorKind::ConnectionAborted)=>continue,
                    Err(e)=>{fatal=Some(e);break}
                };
                let Ok(peer)=rpc::peer(&stream) else{continue};
                let Ok(permit)=limit.clone().try_acquire_owned() else{continue};
                let tx=tx.clone();
                tokio::spawn(async move{
                    let _guard=permit;
                    let Ok(Ok(frame))=timeout(Duration::from_secs(120),Frame::read(&mut stream,32768)).await else{return};
                    let (send,recv)=oneshot::channel();
                    if tx.try_send((peer,frame,send)).is_ok(){
                        if let Ok(reply)=recv.await{let _=timeout(Duration::from_secs(2),reply.send(&mut stream)).await;}
                    }
                });
            }
            Some((remote,reply))=remote_rx.recv()=>{
                if reply.is_closed(){continue}
                if let Some(b)=session.as_mut(){
                    match b.remote(remote).await{
                        Ok(f)=>{deadline=Instant::now()+idle;let _=reply.send(f);}
                        Err(_)=>{if let Ok(f)=Frame::status("denied"){let _=reply.send(f);}}
                    }
                }
            }
            event=async{tcp.as_ref().unwrap().accept().await},if tcp.is_some()=>{
                let Ok((socket,_))=event else{continue};
                let Ok(permit)=network_limit.clone().try_acquire_owned() else{continue};
                if endpoint.is_none(){endpoint=session.as_mut().and_then(|b|b.tls().ok());}
                if let Some(tls)=endpoint.clone(){
                    let channel=remote_tx.clone();
                    tokio::spawn(async move{let _permit=permit;let _=tls.handle(socket,channel).await;});
                }
            }
        }
    }
    if let Some(b) = session {
        let _ = b.seal().await;
    }
    use std::os::unix::fs::MetadataExt;
    if fs::symlink_metadata(&path)
        .is_ok_and(|m| m.dev() == socket_id.dev() && m.ino() == socket_id.ino())
    {
        fs::remove_file(path)?;
    }
    if let Some(e) = fatal {
        return Err(e.into());
    }
    Ok(())
}
