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
def init(ctx: typer.Context):
    """Create a vault in the selected profile."""
    root: Path = ctx.obj
    if root != Path.cwd():
        call(lambda: root.parent.mkdir(mode=0o700, exist_ok=True))
        call(lambda: root.mkdir(mode=0o700, exist_ok=True))
    call(_core.init_vault, root)
    console.print("[green]Vault initialized[/]")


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
