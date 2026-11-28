"""Small operational CLI (run inside the app container).

Examples:
    docker compose exec -e NEW_PASSWORD='NewPassw0rd' app python -m proxyapp.cli reset-admin
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from . import db, security


def reset_admin(username: str | None) -> int:
    db.init_db()
    user = None
    if username:
        user = db.query_one("SELECT * FROM users WHERE username = ?", (username,))
    if not user:
        user = db.query_one("SELECT * FROM users WHERE role = 'admin' ORDER BY id LIMIT 1")
    if not user:
        print("没有找到管理员账号", file=sys.stderr)
        return 1
    password = os.getenv("NEW_PASSWORD") or getpass.getpass("新的管理员密码: ")
    problem = security.password_problem(password)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    db.execute(
        """UPDATE users SET password_hash=?, must_change_password=0, key_public_pem=NULL,
               force_key_reenroll=1, credential_epoch=credential_epoch+1, updated_at=? WHERE id=?""",
        (security.hash_password(password), db.now_iso(), user["id"]),
    )
    security.revoke_user_sessions(int(user["id"]))
    db.audit(int(user["id"]), "admin.reset_cli", "password reset; key must be re-enrolled")
    print(f"已重置 {user['username']}。下次登录只用密码，登录后必须重新生成 login-proxy.key。")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proxyapp.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    reset = sub.add_parser("reset-admin", help="重置管理员密码并强制重新绑定 login-proxy.key")
    reset.add_argument("--username", default=None, help="管理员用户名；省略则选第一个管理员")
    args = parser.parse_args(argv)
    if args.command == "reset-admin":
        return reset_admin(args.username)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
