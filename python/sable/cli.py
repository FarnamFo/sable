import json
import re
import time
from pathlib import Path

import typer
from rich.console import Console

from . import _core, identity
from .config import policy_for, policy_stamp, resolve

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)
audit = typer.Typer()
app.add_typer(audit, name="audit")
console = Console()


def call(fn, *args):
    try:
        return fn(*args)
    except (RuntimeError, OSError, ValueError, TypeError) as exc:
        Console(stderr=True).print(f"sable: {exc}", style="red", markup=False)
        raise typer.Exit(1) from None


@app.callback()
def main(
    ctx: typer.Context, profile: str | None = typer.Option(None, "--profile", "-p")
):
    """Run commands with secrets from a local encrypted vault."""
    # The check command reads profile and policy together and reports
    # configuration errors through its own machine-readable output.
    ctx.obj = profile if ctx.invoked_subcommand == "check" else call(resolve, profile)


@app.command()
def init(
    ctx: typer.Context,
    threshold: int | None = typer.Option(None, min=2, max=255),
    shares: int | None = typer.Option(None, min=2, max=255),
):
    """Create a vault in the selected profile."""
    root: Path = ctx.obj
    if root != Path.cwd():
        call(lambda: root.parent.mkdir(mode=0o700, exist_ok=True))
        call(lambda: root.mkdir(mode=0o700, exist_ok=True))
    if threshold is not None:
        share_warning()
    call(_core.init_vault, root, threshold, shares)
    if threshold is None:
        console.print("[green]Vault initialized[/]")
    else:
        typer.echo("Vault initialized", err=True)


def share_warning():
    typer.echo(
        "Sensitive shares will appear once on stdout. Keep them out of logs and distribute separately.",
        err=True,
    )


@app.command()
def rekey(
    ctx: typer.Context,
    threshold: int = typer.Option(..., min=2, max=255),
    shares: int = typer.Option(..., min=2, max=255),
    rotate_root: bool = typer.Option(
        False,
        "--rotate-root",
        help="Replace the root and audit key when revoking old access.",
    ),
):
    """Unlock the current vault and issue a new threshold set."""
    share_warning()
    if not rotate_root:
        typer.echo(
            "Rewrapping preserves the root. Use --rotate-root to revoke access via old headers.",
            err=True,
        )
    call(_core.rekey, ctx.obj, threshold, shares, rotate_root)
    typer.echo("Vault rekeyed", err=True)


@app.command()
def migrate(ctx: typer.Context):
    """Upgrade SBL1 using the existing passphrase and preserve its audit history."""
    call(_core.migrate, ctx.obj)
    console.print("Vault migrated to SBL2")


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True}
)
def set(ctx: typer.Context, key: str):
    """Read a new value from a hidden prompt or stdin."""
    if ctx.args:
        raise typer.BadParameter(
            "Provide only the key name. Read the value from stdin."
        )
    call(_core.set_secret, ctx.obj, key)
    console.print("Stored", key)


@app.command()
def delete(ctx: typer.Context, key: str):
    """Remove a key."""
    call(_core.delete_secret, ctx.obj, key)
    console.print("Deleted", key)


@app.command("list")
def list_keys(ctx: typer.Context):
    """Show key names only."""
    for key in call(_core.list_keys, ctx.obj):
        console.print(key)


@app.command(context_settings={"ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    command: list[str],
    lease: str | None = typer.Option(None, "--lease"),
    ttl: str | None = typer.Option(None, "--ttl"),
):
    """Run a child with all keys. Put -- before the executable."""
    if lease is not None:
        match = re.fullmatch(
            r"([1-9][0-9]{0,4})([smh]?)", ttl if ttl is not None else "10m"
        )
        if not match:
            raise typer.BadParameter("use a duration such as 30s or 10m")
        seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]
        if seconds > 86400:
            raise typer.BadParameter("maximum TTL is 24h")
        raise typer.Exit(call(_core.leased_run, ctx.obj, command, lease, seconds))
    if ttl is not None:
        raise typer.BadParameter("--ttl requires --lease")
    raise typer.Exit(call(_core.run_command, ctx.obj, command))


@audit.command()
def verify(ctx: typer.Context):
    """Check every audit entry against the vault."""
    call(_core.verify_audit, ctx.obj)
    console.print("[green]Audit chain verified[/]")


@app.command()
def inventory(ctx: typer.Context):
    """Unlock once to refresh the signed inventory and print its public key."""
    typer.echo(call(_core.refresh_inventory, ctx.obj))


@app.command()
def check(
    ctx: typer.Context,
    require_pin: bool = typer.Option(
        False, "--require-pin", help="Require a pinned signing key (default)."
    ),
    allow_unpinned: bool = typer.Option(
        False,
        "--allow-unpinned",
        help="Local drift check without a trust anchor. Never use in CI.",
    ),
    policy_sha256: str | None = typer.Option(
        None,
        "--policy-sha256",
        help="Expected SHA-256 of the trusted sable.toml bytes.",
    ),
    inventory_sha256: str | None = typer.Option(
        None,
        "--inventory-sha256",
        help="Expected SHA-256 of the release inventory bytes.",
    ),
    inventory_only: bool = typer.Option(
        False,
        "--inventory-only",
        help="Verify a pinned snapshot without the vault file.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print one JSON result for CI."),
):
    """Verify required key names without unlocking the vault."""
    try:
        if allow_unpinned and (
            require_pin
            or inventory_only
            or as_json
            or policy_sha256 is not None
            or inventory_sha256 is not None
        ):
            raise ValueError("--allow-unpinned is only for standalone local checks")
        before = policy_stamp()
        root, profile, required, pin = policy_for(ctx.obj, policy_sha256)
        if not allow_unpinned and pin is None:
            raise ValueError(
                "Pin public_key in sable.toml using sable inventory on a trusted machine"
            )
        missing = _core.check_policy(
            root,
            required,
            pin,
            inventory_only,
            allow_unpinned=allow_unpinned,
            expected_sha256=inventory_sha256,
        )
        if policy_stamp() != before:
            raise ValueError("Policy changed during check")
    except (RuntimeError, OSError, ValueError, TypeError) as exc:
        if as_json:
            typer.echo(json.dumps({"status": "error", "error": str(exc)}))
        else:
            typer.echo(f"sable: {exc}", err=True)
        raise typer.Exit(2) from None
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "status": "missing" if missing else "ok",
                    "profile": profile,
                    "required": len(required),
                    "missing": missing,
                    "pinned": pin is not None,
                    "vault_checked": not inventory_only,
                }
            )
        )
    else:
        if pin is None:
            typer.echo(
                "Warning: unpinned inventory. Pin public_key in sable.toml for CI.",
                err=True,
            )
        label = profile if profile is not None else "(root)"
        if missing:
            typer.echo(
                f"{label}: missing required keys: {', '.join(missing)}", err=True
            )
        else:
            typer.echo(f"{label}: all {len(required)} required keys present")
    if missing:
        raise typer.Exit(1)


leases = typer.Typer(no_args_is_help=True)
app.add_typer(leases, name="leases")


@app.command()
def unseal(ctx: typer.Context):
    """Unlock this profile in sabled."""
    typer.echo(call(_core.daemon, ctx.obj, "unseal", "", 0)[0])


@app.command()
def seal(ctx: typer.Context):
    """Seal the local daemon."""
    typer.echo(call(_core.daemon, ctx.obj, "seal", "", 0)[0])


@app.command()
def status(ctx: typer.Context):
    """Report daemon seal state."""
    typer.echo(call(_core.daemon, ctx.obj, "status", "", 0)[0])


@leases.command("ls")
def list_leases(ctx: typer.Context):
    """Show lease IDs, templates, holder PIDs and remaining lifetimes."""
    rows = json.loads(call(_core.daemon, ctx.obj, "list", "", 0)[0])
    typer.echo("ID                                ROLE  PID  TTL")
    for row in rows:
        typer.echo(
            f"{row['id']}  {row['role']}  {row['holder_pid']}  {max(0, row['expires_at'] // 1000 - int(time.time()))}s"
        )


@leases.command()
def revoke(ctx: typer.Context, lease_id: str):
    """Revoke a lease and disconnect its sessions."""
    if not re.fullmatch("[0-9a-f]{32}", lease_id):
        raise typer.BadParameter("invalid lease ID")
    typer.echo(call(_core.daemon, ctx.obj, "revoke", lease_id, 0)[0])


for group, name in (
    (identity.pki, "pki"),
    (identity.policy, "policy"),
    (identity.ssh, "ssh"),
    (identity.auth, "auth"),
):
    app.add_typer(group, name=name)
