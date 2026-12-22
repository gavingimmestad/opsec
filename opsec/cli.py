"""The ``opsec`` command."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
from pathlib import Path

from . import (access, domain, download, extensions, hijack, links, mail, pc, seal, startup,
               wifi)
from .base import Check, on_windows, powershell
from .leaks import check
from .metadata import CannotClean, cleaned, inspect
from .password import times_leaked

WORDS = Path.home() / ".opsec-words"
_COLOURS = {"red": 31, "green": 32, "yellow": 33, "bold": 1, "dim": 2}


def say(text: str = "", colour: str = "") -> None:
    # File names and commit authors are other people's text: they get no control characters,
    # so none can move the cursor, recolour the terminal or add a line of its own.
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]", "?", text)
    if colour and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        text = f"\x1b[{_COLOURS[colour]}m{text}\x1b[0m"
    print(text)


def read_words(path: Path) -> list[str]:
    """One private word or phrase a line; # starts a comment."""
    data = path.read_bytes()            # PowerShell still writes UTF-16
    utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    lines = data.decode("utf-16" if utf16 else "utf-8-sig").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


_HEADINGS = (("secret", "Secrets: replace these, then remove them", "red"),
             ("hidden", "Hidden in files: opsec clean makes a copy without it", "yellow"),
             ("personal", "Personal: fine if you mean to share it", "yellow"))


def do_check(path: Path, words_file: Path | None) -> int:
    if not path.exists():
        say(f"opsec: no such file or folder: {path}", "red")
        return 2
    try:
        words = read_words(words_file or WORDS) if words_file or WORDS.exists() else []
    except (OSError, UnicodeDecodeError) as error:
        say(f"opsec: can't read the word list: {error}", "red")
        return 2
    leaks, looked = check(path.resolve(), words)
    for kind, heading, colour in _HEADINGS:
        rows = [(leak, count) for leak, count in leaks if leak.kind == kind]
        if rows:
            say(heading, colour)
            for leak, count in rows:
                more = f" and {count - 1} more" if count > 1 else ""
                say(f"  {leak.what}  ({leak.where}{more})")
            say()
    for where, why in looked["unread"]:
        say(f"Not fully read: {where}: {why}", "yellow")
    files = f"{looked['files']:,} file{'s' if looked['files'] != 1 else ''}"
    say(f"Looked at {files}{' and every commit' if looked['history'] else ''}: "
        f"{len(leaks) or 'nothing'} found.", "bold")
    if not words:
        say(f"To look for your name, school or street too, list them in {WORDS}, one a line.",
            "dim")
    # 0 is for a full look that found none, never for one that couldn't be had.
    return 1 if any(leak.kind == "secret" for leak, _ in leaks) else 2 if looked["unread"] else 0


def do_clean(paths: list[Path]) -> int:
    failed = 0
    for path in paths:
        out = path.with_name(f"{path.stem}.clean{path.suffix}")
        try:
            had = inspect(path)
            data = cleaned(path)
            try:
                with out.open("xb") as file:                # never over a file that is there
                    file.write(data)
            except FileExistsError:
                raise
            except OSError:
                out.unlink(missing_ok=True)                 # half a copy, on a full disk
                raise
            say(f"{out}  (removed {', '.join(had) if had else 'nothing telling'})", "green")
        except FileExistsError:
            say(f"{path}: {out.name} is already there", "red")
            failed = 1
        except CannotClean as why:
            say(f"{path}: not cleaned: {why}", "red")
            failed = 1
        except OSError as error:
            say(f"{path}: {error.strerror or error}", "red")
            failed = 1
        except Exception as error:                          # a damaged file costs only itself
            say(f"{path}: not cleaned: damaged ({type(error).__name__})", "red")
            failed = 1
    return failed


_MARKS = {"ok": ("ok ", "green"), "look": (" ? ", "yellow"), "unknown": (" ? ", "yellow"),
          "fix": ("FIX", "red"), "bad": ("BAD", "red"), "info": ("   ", "")}


def show(checks: list[Check]) -> int:
    """Print the findings; 1 when something is wrong, 0 when nothing is."""
    for item in checks:
        mark, colour = _MARKS[item.state]
        say(f"{mark}  {item.name}: {item.said}", colour)
        if item.fix:
            say(f"       {item.fix}")
    return 1 if any(item.state in ("fix", "bad") for item in checks) else 0


def do_link(url: str | None) -> int:
    # Asking for it saves quoting: an & in a link means something to every shell.
    url = url or input("Paste the link: ")
    return show(links.look(url)) if url.strip() else 2


def do_startup() -> int:
    checks, off = startup.look()
    result = show([check for check in checks if check.state != "ok"])
    makers: dict[str, list[str]] = {}
    for check in checks:
        if check.state == "ok":
            makers.setdefault(check.said, []).append(check.name)
    for maker, names in sorted(makers.items()):
        say(f"ok   Signed by {maker}: {', '.join(names)}", "green")
    say(f"{len(checks)} things start by themselves, and {off} more are turned off. Windows' own "
        "tasks and shared services are left out.", "bold")
    return result


def do_extensions() -> int:
    checks, off = extensions.look()
    result = show(checks)
    say(f"{len(checks)} extensions are on, and {off} more are off. One that reads every site can "
        "see what you type there, so keep only those you use.", "bold")
    return result


def do_wifi() -> int:
    checks = wifi.look()
    result = show(checks)
    say(f"{len(checks)} saved networks.", "bold")
    return result


def do_access(days: int) -> int:
    checks, older = access.look(days)
    result = show(checks)
    say(f"{len(checks)} programs used your camera, microphone or location in the last {days} days, "
        f"and {older} more before that. Turn them off in Settings > Privacy & security.", "bold")
    return result


def do_seal(folder: Path, renew: bool) -> int:
    folder = folder.resolve()
    if not folder.is_dir() or not folder.name:
        say(f"opsec: not a folder that can be sealed: {folder}", "red")
        return 2
    saved = None if renew or not seal.place(folder).exists() else seal.load(folder)
    prints, unread = seal.read(folder)
    for where, why in unread:
        say(f"Not read: {where}: {why}", "yellow")
    if not saved:
        if unread:
            say("Not sealed, since the seal would leave those out.", "red")
            return 2
        say(f"Sealed {len(prints):,} files in {seal.place(folder)}", "green")
        say(f"Seal code: {seal.write(folder, prints)}", "bold")
        say("Note the code somewhere else: if it is ever different, the seal itself was changed.")
        return 0
    before, code = saved
    missed = tuple(f"{where}/" for where, _ in unread)       # a folder hides all that is in it
    found = seal.compare({name: value for name, value in before.items()
                          if not f"{name}/".startswith(missed)}, prints)
    for word, names in (("Changed", found.changed),
                        ("Moved", [f"{old} is now {new}" for old, new in found.moved]),
                        ("New", found.new), ("Gone", found.gone)):
        for name in names:
            say(f"{word}: {name}", "yellow")
    if not any(found) and not unread:
        say(f"Nothing has changed in {len(prints):,} files.", "green")
    elif any(found):
        say(f"{len(found.changed)} changed, {len(found.moved)} moved, {len(found.new)} new and "
            f"{len(found.gone)} gone. If you meant all that, seal it again with --renew.", "bold")
    say(f"Seal code: {code}  (as when you sealed it?)")
    return 1 if any(found) else 2 if unread else 0


def do_pc() -> int:
    checks, said, unread = [], {}, False
    if on_windows():
        try:
            said = powershell(pc.ASK)
            checks = pc.windows_checks(said)
        except (OSError, ValueError):
            say("Windows' settings could not be read.", "red")
            unread = True
    else:
        say("Only keys and saved logins are checked here; the rest is for Windows.", "yellow")
    result = show(checks + pc.file_checks(Path.home()))
    programs = pc.listening(said)
    if programs:
        say()
        say("Listening beyond this PC, as far as the firewall lets them:", "bold")
        for name, ports in programs:
            say(f"  {name}: {', '.join(map(str, ports))}")
    return result or (2 if unread else 0)


def do_password() -> int:
    password = getpass.getpass("Password (not shown, not sent): ")
    if not password:
        return 2
    try:
        count = times_leaked(password)
    except (OSError, ValueError) as error:
        say(f"Couldn't ask Have I Been Pwned: {error}", "red")
        return 2
    if count:
        say(f"Leaked: seen {count:,} times in breaches. Change it everywhere you use it.", "red")
        return 1
    say("Not in any breach Have I Been Pwned knows of. That doesn't make it a strong one.", "green")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="opsec", description="Find what your files, repos and PC give away.")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("check", help="what publishing a file, folder or git repo gives away")
    one.add_argument("path", nargs="?", type=Path, default=Path("."))
    one.add_argument("--words", type=Path, metavar="FILE",
                     help=f"your private words, one a line (default {WORDS})")
    one = commands.add_parser("clean", help="copy photos and Office files without hidden data")
    one.add_argument("files", nargs="+", type=Path, metavar="FILE")
    one = commands.add_parser("file", help="whether a download is what it claims to be")
    one.add_argument("path", type=Path, metavar="FILE")
    one.add_argument("--sha256", metavar="SUM", help="the checksum its site gives, to compare")
    one = commands.add_parser("link", help="where a link really goes, without opening it")
    one.add_argument("url", nargs="?", help="leave it out to paste it when asked")
    one = commands.add_parser("mail", help="whether a saved email (.eml) is a trap")
    one.add_argument("path", type=Path, metavar="FILE")
    one = commands.add_parser("domain", help="whether anyone can fake email from a domain")
    one.add_argument("name", metavar="DOMAIN", help="a domain or an email address")
    one = commands.add_parser("seal", help="fingerprint a folder, and later see what changed")
    one.add_argument("path", type=Path, metavar="FOLDER")
    one.add_argument("--renew", action="store_true", help="seal it again as it is now")
    one = commands.add_parser("access", help="what used your camera, microphone or location")
    one.add_argument("--days", type=int, default=90, help="how far back to list (default 90)")
    commands.add_parser("hijack", help="whether your traffic has been redirected")
    commands.add_parser("startup", help="what starts with Windows, and who made it")
    commands.add_parser("extensions", help="what your browser extensions can see")
    commands.add_parser("wifi", help="which saved Wi-Fi networks are a risk")
    commands.add_parser("pc", help="how this computer is set up; changes nothing")
    commands.add_parser("password", help="whether a password is in a known breach")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    if args.command in ("startup", "wifi", "access", "hijack") and not on_windows():
        say(f"opsec: {args.command} only works on Windows", "red")
        return 2
    run = {"check": lambda: do_check(args.path, args.words), "clean": lambda: do_clean(args.files),
           "file": lambda: show(download.inspect_file(args.path, args.sha256)),
           "link": lambda: do_link(args.url),
           "mail": lambda: show(mail.look(args.path.read_bytes())),
           "domain": lambda: show(domain.look(args.name)),
           "seal": lambda: do_seal(args.path, args.renew),
           "access": lambda: do_access(args.days), "hijack": lambda: show(hijack.look()),
           "startup": do_startup, "extensions": do_extensions, "wifi": do_wifi, "pc": do_pc,
           "password": do_password}[args.command]
    try:
        return run()
    except EOFError:                                          # asked, and got no answer
        return 2
    except (OSError, ValueError, SyntaxError, RecursionError) as error:    # Syntax: broken XML
        say(f"opsec: {error}", "red")
        return 2
