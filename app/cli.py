"""Administration CLI: users and API keys.

    python -m app.cli users add alice --role approver          # prompts for the password
    python -m app.cli users list
    python -m app.cli users set-roles bob --role responder
    python -m app.cli users deactivate bob                     # also revokes bob's tokens
    python -m app.cli apikeys create alertmanager --role ingest
    python -m app.cli apikeys revoke alertmanager
    python -m app.cli apikeys ensure-file alertmanager --role ingest --path /secrets/am.key
    python -m app.cli seed-dev-users                           # development only

Passwords are read from a prompt, or from stdin with ``--password-stdin``; never from arguments,
which would land in shell history and process listings.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from pathlib import Path

from app.config import get_settings
from app.db import create_engine, create_session_factory
from app.repositories.identity import ApiKeyRepository, UserRepository
from app.schemas.base import utcnow
from app.services.identity import IdentityError, IdentityService

CLI_ACTOR = "system:cli"
#: Demo users for local development (password: SENTINEL_DEV_SEED_PASSWORD).
DEV_USERS = {
    "admin": ["admin"],
    "alice": ["approver"],
    "bob": ["responder"],
    "victor": ["viewer"],
}


def _read_password(args: argparse.Namespace) -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise IdentityError("passwords do not match")
    return first


async def _run(args: argparse.Namespace) -> int:
    settings = get_settings()
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    identity = IdentityService(sessions, settings, utcnow)
    try:
        match (args.group, getattr(args, "action", None)):
            case ("users", "add"):
                p = await identity.create_user(
                    args.name,
                    _read_password(args),
                    args.role,
                    actor=CLI_ACTOR,
                    display_name=args.display_name,
                )
                print(f"created user {p.subject} with roles {sorted(r.value for r in p.roles)}")
            case ("users", "list"):
                async with sessions() as s:
                    for u in await UserRepository(s).all():
                        state = "active" if u.is_active else "inactive"
                        print(f"{u.username:<20} {','.join(u.roles):<28} {state}")
            case ("users", "set-roles"):
                await identity.update_user(args.name, actor=CLI_ACTOR, roles=args.role)
                print(f"updated roles of {args.name}")
            case ("users", "passwd"):
                await identity.update_user(
                    args.name, actor=CLI_ACTOR, password=_read_password(args)
                )
                print(f"password changed for {args.name}; existing tokens revoked")
            case ("users", "deactivate" | "activate"):
                active = args.action == "activate"
                await identity.update_user(args.name, actor=CLI_ACTOR, active=active)
                print(f"{args.name} {'activated' if active else 'deactivated'}")
            case ("apikeys", "create"):
                key, p = await identity.create_api_key(
                    args.name, args.role, actor=CLI_ACTOR, ttl_days=args.ttl_days
                )
                print(f"API key for {p.subject} (shown once, store it securely):\n{key}")
            case ("apikeys", "list"):
                async with sessions() as s:
                    for k in await ApiKeyRepository(s).all():
                        state = "revoked" if k.revoked_at else "active"
                        print(f"{k.name:<20} {k.prefix}...  {','.join(k.roles):<20} {state}")
            case ("apikeys", "ensure-file"):
                return await _ensure_key_file(identity, args)
            case ("apikeys", "revoke"):
                await identity.revoke_api_key(args.name, actor=CLI_ACTOR)
                print(f"revoked {args.name}")
            case ("seed-dev-users", _):
                return await _seed_dev_users(identity, sessions)
            case _:
                raise SystemExit("unknown command; see --help")
    except IdentityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        await engine.dispose()
    return 0


def _read_key(path: Path) -> str | None:
    return path.read_text(encoding="utf-8").strip() if path.exists() else None


def _write_key(path: Path, key: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    # Readable by the consuming container's user; the volume is mounted only where it is used.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(key)
    os.replace(tmp, path)


async def _ensure_key_file(identity: IdentityService, args: argparse.Namespace) -> int:
    """Provision a machine credential (e.g. Alertmanager's ingest key) into a file.

    Idempotent: a valid key already in the file is kept; otherwise the key family is rotated and
    the new key is written atomically. The key itself is never printed.
    """
    path = Path(args.path)
    current = await asyncio.to_thread(_read_key, path)
    key = await identity.ensure_api_key(args.name, args.role, current, actor=CLI_ACTOR)
    if key is None:
        print(f"{path}: existing {args.name} key is valid")
        return 0
    await asyncio.to_thread(_write_key, path, key)
    print(f"{path}: wrote a new {args.name} key (previous keys of this family revoked)")
    return 0


async def _seed_dev_users(identity: IdentityService, sessions: object) -> int:
    settings = get_settings()
    if settings.env != "development":
        print("seed-dev-users only runs with SENTINEL_ENV=development", file=sys.stderr)
        return 2
    if settings.dev_seed_password is None:
        print("SENTINEL_DEV_SEED_PASSWORD is not set; no demo users created")
        return 0
    password = settings.dev_seed_password.get_secret_value()
    for name, roles in DEV_USERS.items():
        try:
            await identity.create_user(name, password, roles, actor=CLI_ACTOR)
            print(f"seeded dev user {name} ({', '.join(roles)})")
        except IdentityError:
            pass  # already exists: leave it as the operator configured it
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    groups = parser.add_subparsers(dest="group", required=True)

    users = groups.add_parser("users").add_subparsers(dest="action", required=True)
    add = users.add_parser("add")
    add.add_argument("name")
    add.add_argument(
        "--role",
        action="append",
        required=True,
        choices=["viewer", "responder", "approver", "admin"],
    )
    add.add_argument("--display-name", default="")
    add.add_argument("--password-stdin", action="store_true")
    users.add_parser("list")
    roles = users.add_parser("set-roles")
    roles.add_argument("name")
    roles.add_argument(
        "--role",
        action="append",
        required=True,
        choices=["viewer", "responder", "approver", "admin"],
    )
    passwd = users.add_parser("passwd")
    passwd.add_argument("name")
    passwd.add_argument("--password-stdin", action="store_true")
    for action in ("deactivate", "activate"):
        users.add_parser(action).add_argument("name")

    keys = groups.add_parser("apikeys").add_subparsers(dest="action", required=True)
    create = keys.add_parser("create")
    create.add_argument("name")
    create.add_argument(
        "--role", action="append", required=True, choices=["viewer", "responder", "ingest"]
    )
    create.add_argument("--ttl-days", type=int, default=None)
    keys.add_parser("list")
    keys.add_parser("revoke").add_argument("name")
    ensure = keys.add_parser("ensure-file")
    ensure.add_argument("name")
    ensure.add_argument(
        "--role", action="append", required=True, choices=["viewer", "responder", "ingest"]
    )
    ensure.add_argument("--path", required=True)

    groups.add_parser("seed-dev-users")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # psycopg async
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
