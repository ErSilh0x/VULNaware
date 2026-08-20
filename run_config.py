#!/usr/bin/env python3
"""Vulnaware configuration console.

An interactive cmd.Cmd REPL for inspecting and updating Vulnaware settings,
and for managing the database (run migrations, check connectivity, reset).

Usage::

    python run_config.py          # start interactive console
    python run_config.py --help   # show help

Commands (type 'help' at the prompt for details):
    settings [section]      — list ALL configurable settings with descriptions
    show [section]          — display current config (secrets masked)
    set <key> <value>       — update a non-secret setting
    set_secret [<key>]      — prompt for a secret value, write to .env
                              (passwords hidden + confirmed; other secrets,
                              incl. tokens, echo in a single prompt.
                              No argument: list every registered secret key)
    save                    — write staged changes to config.yaml / .env
    db init                 — run Alembic migrations to the latest revision
    db check                — show DB connectivity and current migration state
    db reset                — drop and recreate the schema (DESTRUCTIVE — confirms)
    add_user <name> [role]  — create a dashboard user (prompts for password)
    quit / exit / Ctrl-D    — exit the console

Where to run which command (Docker deployments):
  - ``set`` / ``set_secret`` / ``save``  → on the HOST. config.yaml and .env
    live on the host (the container mounts config.yaml read-only and never
    sees the host .env file — an in-container 'save' either fails or writes
    into a throwaway container layer).
  - ``db init`` / ``db check`` / ``add_user`` → INSIDE the app container.
    postgres sits on an internal Docker network with no published port, so
    only a container can reach it:
        docker compose run --rm app python run_config.py
"""
from __future__ import annotations

import cmd
import getpass
import pprint
import subprocess
import sys
from pathlib import Path

# Ensure the project root is on sys.path when run directly.
_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from vulnaware.config import load_settings, setting_registry
from vulnaware.logging_setup import configure as configure_logging

_BANNER = """
                                               
       :+=.          ====          .=+:
        :+=.         ====         .=+:
         :+=.        ====        .=+:
          :+=.       ====       .=+:
           :+=.      ====      .=+:
            :+=.     ====     .=+:
             :+-.    ====    .-+:
              -+-.   ====   .-+-
               -+-.        .-+-
                -+-.  ==  .-+-
                 -+-..==..-+-
                  -+-.  .-+-
                   -+-  -+-
                    -+--+-

  VULNAWARE  --  Vulnerability Prioritisation & Awareness Engine
  Configuration Console  --  type 'help' for commands
"""

_PROMPT = "vulnaware> "

# Secrets entered blind (no echo) and confirmed twice. Everything else in
# config._SECRET_KEYS is an identifier or token: echoed once so a long opaque
# value can be eyeballed before it is staged.
_PASSWORD_KEYS = frozenset({
    "database.password",
    "scanner.maxpatrol.api.password",
    "scanner.nessus.api.secret_key",
    "scanner.greenbone.api.ssh_password",
    "scanner.greenbone.api.password",
    "proxy.password",
    "notifications.email.smtp_password",
})


class VulnawareConsole(cmd.Cmd):
    """Interactive configuration and DB management console."""

    intro = _BANNER
    prompt = _PROMPT

    def __init__(self, settings, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.settings = settings
        self._staged = False   # True when unsaved changes exist

    # ------------------------------------------------------------------ #
    # settings                                                             #
    # ------------------------------------------------------------------ #

    def do_settings(self, arg: str) -> None:
        """settings [section]

        List every configurable setting: current value, where it lives
        (config.yaml or .env) and a one-line description.  This is the
        complete catalogue — anything shown here can be changed with
        'set' (non-secrets) or 'set_secret' (secrets).

        Examples:
            settings              — all settings, grouped by section
            settings itsm         — only the ITSM settings (all platforms)
            settings feeds        — only the feed settings
        """
        section = arg.strip().rstrip(".")
        entries = setting_registry()
        if section:
            entries = [
                e for e in entries
                if e["key"] == section or e["key"].startswith(section + ".")
            ]
            if not entries:
                tops = sorted({e["key"].split(".")[0] for e in setting_registry()})
                print(f"[error] no settings match '{section}'. "
                      f"Sections: {', '.join(tops)}")
                return

        width = max(len(e["key"]) for e in entries)
        last_top = None
        for e in entries:
            top = e["key"].split(".")[0]
            if top != last_top:
                print(f"\n  [{top}]")
                last_top = top
            if e["secret"]:
                configured = bool(self.settings.get_secret(e["key"]))
                value = "***" if configured else "(unset)"
                where = f"set_secret → .env {e['env_name']}"
            else:
                value = self.settings.get(e["key"])
                value = "(unset)" if value in (None, "") else repr(value)
                where = "set"
            print(f"    {e['key']:<{width}}  = {value}")
            print(f"    {'':<{width}}    {e['help']}  [{where}]")
        print()

    # ------------------------------------------------------------------ #
    # show                                                                 #
    # ------------------------------------------------------------------ #

    def do_show(self, arg: str) -> None:
        """show [section]

        Display the current configuration.  Secrets are masked.

        Examples:
            show              — show entire config
            show database     — show the database section
            show notifications.telegram
        """
        section = arg.strip() or None
        data = self.settings.show(section)
        if not data and section:
            print(f"[error] section '{section}' not found")
            return
        pprint.pprint(data, width=80, sort_dicts=False)

    # ------------------------------------------------------------------ #
    # set                                                                  #
    # ------------------------------------------------------------------ #

    def do_set(self, arg: str) -> None:
        """set <key> <value>

        Update a non-secret setting and stage it for saving.
        Run 'settings' to see every available key with its description;
        'settings <section>' narrows the list (e.g. 'settings itsm').

        Examples:
            set database.host       127.0.0.1
            set logging.level       DEBUG
            set itsm.jira.base_url  https://myorg.atlassian.net
            set notifications.email.to_addresses  soc@corp.io,cert@corp.io

        For secret values (usernames, passwords, tokens) use 'set_secret'.
        """
        parts = arg.strip().split(None, 1)
        if len(parts) < 2:
            print("[error] usage: set <key> <value>")
            return
        key, value = parts
        coerced, err = self.settings.set(key, value)
        if err:
            print(f"[error] {err}")
            return
        print(f"  {key} = {coerced!r}  (staged — run 'save' to persist)")
        self._staged = True

    # ------------------------------------------------------------------ #
    # set_secret                                                           #
    # ------------------------------------------------------------------ #

    def do_set_secret(self, arg: str) -> None:
        """set_secret [<key>]

        Prompt for a secret value and stage it for writing to .env.
        Secrets include usernames — auth information never goes to config.yaml.

        Password keys are prompted hidden (no echo) and must be typed twice:
            database.password              proxy.password
            scanner.maxpatrol.api.password notifications.email.smtp_password

        Every other secret — usernames, logins, chat IDs and API tokens — is
        entered visibly in a single prompt, so a long opaque token can be
        checked before staging.

        With no argument, lists every registered secret key and its .env
        variable name ('settings' shows them too, inline with the rest).

        Example:
            set_secret database.password
        """
        key = arg.strip()
        if not key:
            print("  Registered secret keys (usage: set_secret <key>):")
            secret_entries = [e for e in setting_registry() if e["secret"]]
            width = max(len(e["key"]) for e in secret_entries)
            for e in secret_entries:
                configured = "***" if self.settings.get_secret(e["key"]) else "(unset)"
                print(f"    {e['key']:<{width}}  → .env {e['env_name']:<20} {configured}")
            return
        try:
            if key in _PASSWORD_KEYS:
                value = getpass.getpass(f"  Enter value for {key}: ")
                confirm = getpass.getpass(f"  Confirm value for {key}: ")
                if value != confirm:
                    print("[error] values do not match — not staged")
                    return
            else:
                # Not a password: echo it so a long token can be verified.
                value = input(f"  Enter value for {key}: ")
        except (KeyboardInterrupt, EOFError):
            print("\n[cancelled]")
            return
        _, err = self.settings.set_secret(key, value)
        if err:
            print(f"[error] {err}")
            return
        print(f"  {key} staged for .env (chmod 600) — run 'save' to persist")
        self._staged = True

    # ------------------------------------------------------------------ #
    # save                                                                 #
    # ------------------------------------------------------------------ #

    def do_save(self, _arg: str) -> None:
        """save

        Write all staged changes:
          • non-secret settings → config.yaml
          • secrets             → .env (chmod 600)
          • TZ                  → .env, so docker-compose gives every
                                  container the configured timezone

        In Docker deployments run this on the HOST — the app container
        mounts config.yaml read-only and has no host .env.
        """
        try:
            self.settings.save()
            self.settings.save_secrets()
            self.settings.save_env_exports()
            print("  Saved.")
            self._staged = False
        except OSError as exc:
            import errno
            print(f"[error] save failed: {exc}")
            if exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
                print(
                    "        config.yaml/.env live on the HOST — inside the app\n"
                    "        container config.yaml is mounted read-only and the\n"
                    "        host .env is not mounted at all. Run set/set_secret/\n"
                    "        save on the host; use the container only for\n"
                    "        'db init', 'db check' and 'add_user'."
                )
        except Exception as exc:
            print(f"[error] save failed: {exc}")

    # ------------------------------------------------------------------ #
    # db                                                                   #
    # ------------------------------------------------------------------ #

    def do_db(self, arg: str) -> None:
        """db <subcommand>

        Subcommands:
            db init    — apply all pending Alembic migrations (idempotent)
            db check   — test DB connectivity and show current migration revision
            db reset   — DESTRUCTIVE: downgrade to base then upgrade to head
        """
        sub = arg.strip().lower()
        if sub == "init":
            self._db_init()
        elif sub == "check":
            self._db_check()
        elif sub == "reset":
            self._db_reset()
        else:
            print("[error] usage: db <init|check|reset>")

    def _db_init(self) -> None:
        """Run Alembic upgrade to head (idempotent)."""
        print("  Running: alembic upgrade head …")
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=str(_ROOT),
            capture_output=False,
        )
        if result.returncode == 0:
            print("  Migrations applied successfully.")
        else:
            print(f"  [error] alembic exited with code {result.returncode}")

    def _db_check(self) -> None:
        """Test DB connectivity and print current Alembic revision."""
        # 1. Check connectivity via SQLAlchemy.
        try:
            from vulnaware.db.session import get_engine
            engine = get_engine(self.settings)
            with engine.connect() as conn:
                from sqlalchemy import text
                version = conn.execute(text("SELECT version()")).scalar()
            print(f"  DB connected: {version}")
        except Exception as exc:
            print(f"  [error] DB connection failed: {exc}")
            return

        # 2. Check Alembic revision.
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "current"],
            cwd=str(_ROOT),
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            rev = result.stdout.strip() or "(no migrations applied)"
            print(f"  Alembic: {rev}")
        else:
            print(f"  [warning] alembic current failed: {result.stderr.strip()}")

    def _db_reset(self) -> None:
        """Downgrade to base then upgrade to head (destructive)."""
        print(
            "\n  WARNING: This will drop all Vulnaware tables and recreate them."
        )
        try:
            answer = input("  Type 'yes' to confirm, anything else to cancel: ").strip()
        except EOFError:
            print("\n  Cancelled.")
            return
        if answer.lower() != "yes":
            print("  Cancelled.")
            return
        print("  Running: alembic downgrade base …")
        r1 = subprocess.run(
            [sys.executable, "-m", "alembic", "downgrade", "base"],
            cwd=str(_ROOT),
        )
        if r1.returncode != 0:
            print(f"  [error] downgrade failed (exit {r1.returncode})")
            return
        print("  Running: alembic upgrade head …")
        r2 = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=str(_ROOT),
        )
        if r2.returncode == 0:
            print("  Schema reset complete.")
        else:
            print(f"  [error] upgrade failed (exit {r2.returncode})")

    # ------------------------------------------------------------------ #
    # add_user                                                             #
    # ------------------------------------------------------------------ #

    def do_add_user(self, arg: str) -> None:
        """add_user <username> [role]

        Create a dashboard login (password, prompted twice).
        Role defaults to 'analyst'.  Requires a reachable, migrated database
        — the dashboard has no self-registration, so the first user must be
        created here.

        Examples:
            add_user admin
            add_user auditor analyst
        """
        parts = arg.strip().split()
        if not parts or len(parts) > 2:
            print("[error] usage: add_user <username> [role]")
            return
        username = parts[0]
        role = parts[1] if len(parts) == 2 else "analyst"

        try:
            password = getpass.getpass(f"  Password for {username}: ")
            confirm = getpass.getpass(f"  Confirm password for {username}: ")
        except (KeyboardInterrupt, EOFError):
            print("\n[cancelled]")
            return
        if not password:
            print("[error] empty password — not created")
            return
        if password != confirm:
            print("[error] passwords do not match — not created")
            return

        try:
            from vulnaware.db.session import get_session
            from vulnaware.dashboard.auth import create_user
            session = get_session(self.settings)
            try:
                create_user(session, username, password, role=role)
            finally:
                session.close()
        except Exception as exc:
            print(f"[error] could not create user: {exc}")
            print("        (is the database up and migrated? try 'db check')")
            return
        print(f"  User '{username}' created with role '{role}'.")

    # ------------------------------------------------------------------ #
    # quit / exit / EOF                                                    #
    # ------------------------------------------------------------------ #

    def do_quit(self, _arg: str) -> bool:
        """quit — exit the console."""
        return self._exit()

    def do_exit(self, _arg: str) -> bool:
        """exit — exit the console."""
        return self._exit()

    def do_EOF(self, _arg: str) -> bool:
        # No docstring on purpose and hidden from get_names(): Ctrl-D exits
        # like 'exit', but 'EOF' should not show up as a command in help.
        print()
        return self._exit()

    def get_names(self):
        # cmd builds its help listing from get_names(); command dispatch uses
        # getattr directly, so hiding do_EOF here removes it from 'help'
        # without breaking Ctrl-D.
        return [n for n in super().get_names() if n != "do_EOF"]

    def _exit(self) -> bool:
        if self._staged:
            print("  [warning] You have unsaved changes. Run 'save' first, or exit anyway.")
            try:
                confirm = input("  Exit without saving? [y/N] ").strip().lower()
            except EOFError:
                # stdin exhausted (piped input) — there is nothing left to
                # read, so exit instead of crashing out of cmdloop.
                print()
                return True
            if confirm not in ("y", "yes"):
                return False
        print("  Goodbye.")
        return True

    # ------------------------------------------------------------------ #
    # Error handling                                                       #
    # ------------------------------------------------------------------ #

    def default(self, line: str) -> None:
        print(f"  Unknown command: '{line}'.  Type 'help' for a list of commands.")

    def emptyline(self) -> None:
        pass  # suppress repeat-last-command behaviour


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        prog="run_config.py",
        description="Vulnaware configuration console.",
    )
    parser.add_argument(
        "--config", metavar="PATH",
        help="Path to config.yaml (default: vulnaware/config.yaml).",
    )
    parser.add_argument(
        "--env-file", metavar="PATH",
        help="Path to .env file (default: .env).",
    )
    args = parser.parse_args()

    settings = load_settings(
        yaml_path=args.config,
        env_file=args.env_file,
    )
    configure_logging(settings, fmt="human")

    console = VulnawareConsole(settings)
    try:
        console.cmdloop()
    except KeyboardInterrupt:
        print("\n  Interrupted. Goodbye.")


if __name__ == "__main__":
    main()
