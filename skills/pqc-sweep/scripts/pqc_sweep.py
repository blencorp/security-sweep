#!/usr/bin/env python3
"""pqc-sweep: inventory the cryptography a project uses, then migrate it
one approved change at a time.

  scan   --repo DIR          inventory: findings that need attention, approved uses, libraries, runtimes
  plan   --repo DIR          what migrating each finding would take
  plan   --repo DIR --fix ID [--approve migration]   prepare one migration and print its prompt
  check  ID --repo DIR       confirm only the planned files changed and the finding is gone
  revert ID --repo DIR       restore the planned files
  report --repo DIR          per-finding outcome

  scan   --repo DIR --base REF   PR check: what this change adds compared with REF

Exit codes: 0 done, 1 check failed (or, with scan --base, a regression),
2 INCOMPLETE (something was not scanned or could not be classified), 3 usage
error.
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from pqcsweep import __version__  # noqa: E402
from pqcsweep import cli  # noqa: E402


def main(argv=None):
    p = argparse.ArgumentParser(prog="pqc-sweep", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="pqc-sweep %s" % __version__)
    sub = p.add_subparsers(dest="command")

    def common(sp):
        sp.add_argument("--repo", default=".", help="project directory (default: .)")
        sp.add_argument("--out", help="run directory (default: ~/.pqc-sweep/<project>-<hash>)")
        sp.add_argument("--json", action="store_true")

    s = sub.add_parser("scan", help="inventory the project's cryptography")
    common(s)
    s.add_argument("--algorithm", action="append", default=[], metavar="NAME",
                   help="show only this algorithm or class, e.g. RSA, ECDSA, SHA-1, quantum-vulnerable (repeatable); "
                        "the full inventory is still saved")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip paths matching this glob, e.g. 'tests/fixtures/*' (repeatable); listed under Not covered")
    s.add_argument("--node-cmd", metavar="CMD", help="command that runs the production Node.js, e.g. "
                   "\"docker run --rm node:22.11.0 node\" (default: node on PATH)")
    s.add_argument("--php-cmd", metavar="CMD", help="command that runs the production PHP (default: php on PATH)")
    s.add_argument("--openssl-cmd", metavar="CMD", help="command that runs the TLS server's openssl (default: openssl on PATH)")
    s.add_argument("--python-cmd", metavar="CMD", help="command that runs production's python (default: python3 on PATH)")
    s.add_argument("--ssh-cmd", metavar="CMD", help="command that runs ssh from the SSH server's OpenSSH (default: ssh on PATH)")
    s.add_argument("--base", metavar="REF", help="compare with this git revision (a PR check): exit 1 on a regression")
    s.add_argument("--strict-incomplete", action="store_true",
                   help="with --base, also fail when files in an unsupported language are added")

    pl = sub.add_parser("plan", help="what migrating each finding would take")
    common(pl)
    pl.add_argument("--fix", metavar="ID", help="prepare one finding's migration (re-checks it against the project)")
    pl.add_argument("--usage", choices=["signature", "key-establishment"],
                    help="for RSA or EC keys whose use the code does not show: what the user says the key is for")
    pl.add_argument("--approve", choices=["migration"],
                    help="the user explicitly approved this migration and its compatibility impact")
    pl.add_argument("--allow-file", action="append", default=[], metavar="PATH",
                    help="another file the user approved changing for this migration, e.g. a test that asserts the "
                         "old output (repeatable)")
    pl.add_argument("--algorithm", action="append", default=[], metavar="NAME", help="plan only these algorithms or classes")

    c = sub.add_parser("check", help="verify an applied migration")
    c.add_argument("fix")
    common(c)
    c.add_argument("--tests", choices=["pass", "fail", "none"],
                   help="test result compared with the baseline: pass = no new failures")

    r = sub.add_parser("revert", help="restore the files a migration changed")
    r.add_argument("fix")
    common(r)
    r.add_argument("--reason", default="", help="why (goes in the report)")

    rp = sub.add_parser("report", help="per-finding outcome")
    common(rp)

    args = p.parse_args(argv)
    if not args.command:
        p.print_help()
        return 3
    return cli.dispatch(args)


if __name__ == "__main__":
    sys.exit(main())
