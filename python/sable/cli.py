from pathlib import Path

import typer
from rich.console import Console

from . import _core
from .config import resolve

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)
audit = typer.Typer()
app.add_typer(audit, name="audit")
console = Console()


def call(fn, *args):
    try:
        return fn(*args)
    except (RuntimeError, OSError, ValueError) as exc:
        Console(stderr=True).print(f"sable: {exc}", style="red", markup=False)
        raise typer.Exit(1) from None


@app.callback()
def main(
    ctx: typer.Context, profile: str | None = typer.Option(None, "--profile", "-p")
):
    """Run commands with secrets from a local encrypted vault."""
    ctx.obj = call(resolve, profile)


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
def run(ctx: typer.Context, command: list[str]):
    """Run a child with all keys. Put -- before the executable."""
    raise typer.Exit(call(_core.run_command, ctx.obj, command))


@audit.command()
def verify(ctx: typer.Context):
    """Check every audit entry against the vault."""
    call(_core.verify_audit, ctx.obj)
    console.print("[green]Audit chain verified[/]")
