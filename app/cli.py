import argparse
import getpass
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from app import auth, db
from app.errors import AppError

DEFAULT_BACKUP_DIR = "/data/backups"
BACKUP_RETENTION_SECONDS = 7 * 86400


def _backup(db_path: str, backup_dir: str) -> Path:
    if not Path(db_path).exists():
        raise ValueError(f"database not found: {db_path}")
    out_dir = Path(backup_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = out_dir / f"memory-{stamp}.db"
    src = sqlite3.connect(db_path)
    try:
        dst = sqlite3.connect(target)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    cutoff = time.time() - BACKUP_RETENTION_SECONDS
    for old in out_dir.glob("memory-*.db"):
        if old != target and old.stat().st_mtime < cutoff:
            old.unlink()
    return target


def _cmd_create_key(conn, args) -> None:
    scopes = json.loads(args.scopes)
    print(auth.create_client(conn, args.name, scopes))


def _cmd_create_oauth_client(conn, args) -> None:
    scopes = json.loads(args.scopes)
    auth.create_oauth_client(conn, args.name, scopes)
    print(f"created oauth client {args.name}")


def _cmd_hash_password() -> None:
    if sys.stdin.isatty():
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            raise ValueError("passwords do not match")
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise ValueError("password must not be empty")
    print(auth.hash_password(password))


def _cmd_list_keys(conn) -> None:
    for client in auth.list_clients(conn):
        scopes = json.dumps(client["scopes"], ensure_ascii=False)
        print(f"{client['name']}\t{client['created_at']}\t{scopes}")


def _cmd_revoke_key(conn, args) -> None:
    if not auth.revoke_client(conn, args.name):
        raise AppError(404, "not_found", f"client {args.name!r} not found")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-key")
    create.add_argument("--name", required=True)
    create.add_argument("--scopes", required=True)
    create_oauth = sub.add_parser("create-oauth-client")
    create_oauth.add_argument("--name", required=True)
    create_oauth.add_argument("--scopes", required=True)
    sub.add_parser("hash-password")
    sub.add_parser("list-keys")
    revoke = sub.add_parser("revoke-key")
    revoke.add_argument("--name", required=True)
    sub.add_parser("backup")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    db_path = os.environ.get("MEMORY_DB") or db.DEFAULT_DB_PATH
    try:
        if args.command == "hash-password":
            _cmd_hash_password()
            return 0
        if args.command == "backup":
            backup_dir = os.environ.get("MEMORY_BACKUP_DIR") or DEFAULT_BACKUP_DIR
            print(_backup(db_path, backup_dir))
            return 0
        db.init_db(db_path)
        with db.open_db(db_path) as conn:
            if args.command == "create-key":
                _cmd_create_key(conn, args)
            elif args.command == "create-oauth-client":
                _cmd_create_oauth_client(conn, args)
            elif args.command == "list-keys":
                _cmd_list_keys(conn)
            else:
                _cmd_revoke_key(conn, args)
        return 0
    except (AppError, ValueError, sqlite3.Error, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
