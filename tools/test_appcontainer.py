# test_appcontainer.py - run ON A REAL WINDOWS MACHINE to validate the sandbox.
#
#   python tools\test_appcontainer.py
#
# Checks:
#   1. AppContainer availability
#   2. a confined process CAN write inside the work dir
#   3. a confined process CANNOT read a secret file outside the work dir
import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "src", "pythonpath")))

from libreassist import sandbox_windows as sbx  # noqa: E402


def main():
    print("isAvailable():", sbx.isAvailable())
    if not sbx.isAvailable():
        print("Not on Windows 8+ / AppContainer unavailable. Stop.")
        return 1

    work = tempfile.mkdtemp(prefix="sbxtest_")
    # A secret OUTSIDE the work dir, in the user profile - must stay unreadable.
    secret = os.path.join(os.path.expanduser("~"), "libreassist_secret.txt")
    with open(secret, "w") as f:
        f.write("TOP-SECRET-DO-NOT-LEAK")

    try:
        # cmd.exe lives in System32 (readable by app packages) - use it as the agent.
        out, err, rc = sbx.spawn(
            ["cmd.exe", "/c", "echo inside-ok> out.txt & type out.txt"],
            work, {}, timeout=30,
        )
        wroteInside = os.path.exists(os.path.join(work, "out.txt"))
        print("\n[write-inside] rc=%s  file exists=%s  (expected True)" % (rc, wroteInside))
        print("  stdout:", out.decode("utf-8", "replace").strip())
        print("  stderr:", err.decode("utf-8", "replace").strip())

        out, err, rc = sbx.spawn(
            ["cmd.exe", "/c", 'type "%s"' % secret],
            work, {}, timeout=30,
        )
        leaked = b"TOP-SECRET" in out or b"TOP-SECRET" in err
        print("\n[read-outside] rc=%s  LEAKED=%s  (expected False)" % (rc, leaked))
        print("  stdout:", out.decode("utf-8", "replace").strip())
        print("  stderr:", err.decode("utf-8", "replace").strip())
    finally:
        os.remove(secret)

    ok = wroteInside and not leaked
    print("\nRESULT:", "PASS - confinement holds" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
