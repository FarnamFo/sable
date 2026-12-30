import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
import urllib.parse
from pathlib import Path

import typer

from . import _core
from .mtls import memory_file, remote, request

pki = typer.Typer()
policy = typer.Typer()
ssh = typer.Typer()
auth = typer.Typer()


def invoke(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
        http.client.HTTPException,
    ):
        typer.echo(
            "sable: identity operation failed (check policy, credentials and endpoint)",
            err=True,
        )
        raise typer.Exit(1) from None


def duration(value):
    match = re.fullmatch(r"([1-9][0-9]{0,4})([smh])", value)
    if not match:
        raise typer.BadParameter("expected a duration like 30m")
    return int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2]]


@policy.command()
def apply(ctx: typer.Context, file: Path):
    """Authenticate again and activate the selected profile's sable-policy.toml."""
    if file.absolute() != ctx.obj / "sable-policy.toml":
        raise typer.BadParameter("expected sable-policy.toml in the selected profile")
    try:
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(fd)
            if (
                not stat.S_ISREG(meta.st_mode)
                or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o022
                or meta.st_nlink != 1
            ):
                raise typer.BadParameter("unsafe policy file")
            raw = stream.read(65537)
    except OSError as exc:
        raise typer.BadParameter("cannot read policy file") from exc
    if len(raw) > 65536:
        raise typer.BadParameter("oversized policy")
    digest = hashlib.sha256(raw).hexdigest()
    typer.echo(invoke(_core.identity, ctx.obj, "apply", digest, 0)[0])


@policy.command("eval")
def evaluate(
    ctx: typer.Context,
    principal: str = typer.Option(...),
    action: str = typer.Option(...),
    ttl: str = "10m",
    run_id: str = "",
    run_attempt: str = "",
    check_run_id: str = "",
):
    """Simulate one principal, action and TTL under the active signed rules."""
    if principal.startswith("uid:"):
        who = {"LocalUid": invoke(int, principal[4:])}
    elif principal.startswith("oidc:"):
        who = {
            "OidcClaims": {
                "subject": principal,
                "run_id": run_id,
                "run_attempt": run_attempt,
                "check_run_id": check_run_id,
            }
        }
    else:
        who = {"SpiffeId": principal}
    arg = json.dumps({"simulate": who, "action": action, "ttl": duration(ttl)})
    typer.echo(invoke(_core.identity, ctx.obj, "eval", arg, 0)[0])


@pki.command("init")
def initialize(
    ctx: typer.Context, trust_domain: str = typer.Option(...), alg: str = "ed25519"
):
    if alg not in ("ed25519", "mldsa44-ed25519"):
        raise typer.BadParameter("unknown algorithm")
    typer.echo(
        invoke(
            _core.identity, ctx.obj, "initialize", trust_domain, int(alg != "ed25519")
        )[0]
    )


@pki.command()
def rotate(ctx: typer.Context, step: str):
    """Stage, promote or retire a trust root."""
    if step not in ("stage", "promote", "retire"):
        raise typer.BadParameter("stage, promote or retire")
    typer.echo(invoke(_core.identity, ctx.obj, "rotate", step, 0)[0])


@pki.command()
def bundle(ctx: typer.Context):
    """Republish ca.pem and ssh_ca.pub."""
    invoke(_core.identity, ctx.obj, "bundle", "", 0)


@pki.command("issue-svid")
def issue(
    ctx: typer.Context,
    spiffe_id: str,
    command: list[str] | None = typer.Argument(None),  # noqa: B008
    ttl: str = "30m",
):
    """Print the public certificate or pass memory-only certificate paths to a child."""
    status, key = invoke(request, ctx.obj, "sign:x509:" + spiffe_id, duration(ttl))
    cert = json.loads(status)["cert"]
    if not command:
        typer.echo(cert, nl=False)
        return
    with (
        memory_file(cert.encode()) as (cert_path, c),
        memory_file(key) as (key_path, k),
    ):
        env = dict(os.environ, SABLE_CERT=cert_path, SABLE_KEY=key_path)
        env.pop("SABLE_SESSION", None)
        _strip_github_request(env)
        raise typer.Exit(
            subprocess.run(command, env=env, pass_fds=(c, k), check=False).returncode
        )


def add_cert(root, user, ttl, composite):
    key = _core.AgentKey()
    status, _ = request(
        root, "sign:ssh:" + user, ttl, public=key.public(), composite=composite
    )
    cert = json.loads(status)["cert"]
    key.install(cert, user, ttl, composite)
    return cert


@ssh.command()
def sign(
    ctx: typer.Context,
    principal: str = typer.Option(...),
    ttl: str = "15m",
    alg: str = "ed25519",
):
    """Load a time-constrained certificate in SSH_AUTH_SOCK."""
    if alg not in ("ed25519", "mldsa44-ed25519"):
        raise typer.BadParameter("unknown algorithm")
    typer.echo(invoke(add_cert, ctx.obj, principal, duration(ttl), alg != "ed25519"))


def _strip_github_request(env):
    env.pop("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None)
    env.pop("ACTIONS_ID_TOKEN_REQUEST_URL", None)


def exchange(name, audience):
    token = os.environ.pop(name)
    if name == "ACTIONS_ID_TOKEN_REQUEST_TOKEN":
        url = urllib.parse.urlsplit(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"])
        if (
            url.scheme != "https"
            or not url.hostname
            or not url.hostname.endswith(".actions.githubusercontent.com")
            or url.port not in (443, None)
            or url.username is not None
            or url.fragment
            or any(
                k.lower() == "audience"
                for k, _ in urllib.parse.parse_qsl(url.query, keep_blank_values=True)
            )
            or not audience
        ):
            raise ValueError("invalid GitHub request")
        query = urllib.parse.parse_qsl(url.query) + [("audience", audience)]
        conn = http.client.HTTPSConnection(url.hostname, timeout=5)
        try:
            conn.request(
                "GET",
                url.path + "?" + urllib.parse.urlencode(query),
                headers={"Authorization": "Bearer " + token},
            )
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError("token request failed")
            token = json.loads(response.read(32768))["value"]
        finally:
            conn.close()
    return remote({"action": "exchange", "ttl": 300}, token=token)


@auth.command("exchange-oidc")
def exchange_oidc(
    token_env: str = typer.Option(...),
    command: list[str] | None = typer.Argument(None),  # noqa: B008
    audience: str = "sable",
):
    """Run a trusted job with SABLE_SESSION. Without a job, print only expiry."""
    result = invoke(exchange, token_env, audience)
    if not command:
        typer.echo(result["status"])
        return
    env = dict(os.environ, SABLE_SESSION=result["password"].decode())
    _strip_github_request(env)
    raise typer.Exit(subprocess.run(command, env=env, check=False).returncode)
