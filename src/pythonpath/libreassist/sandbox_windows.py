# -*- coding: utf-8 -*-
# libreassist/sandbox_windows.py - Windows AppContainer backend for the sandbox feature.
#
# This is the Windows counterpart to the Linux bubblewrap backend (see PR #7).
# It confines a CLI agent to a single work directory using a Windows AppContainer
# - the same OS-built-in isolation technology browsers use for renderer processes.
# Nothing needs to be installed: everything here is ctypes against Win32 APIs that
# ship with Windows 8+.
#
# Isolation model:
#   * The agent runs under a distinct low-privilege AppContainer token.
#   * By default an AppContainer is denied the filesystem; we grant access to ONLY
#     the staged work directory (read/write) and the toolchain dir (read/execute)
#     via an explicit ACE for the container's package SID.
#   * Network is granted via the well-known "internetClient" capability SID
#     (S-1-15-3-1) so the CLI can still reach the provider API.
#
# STATUS: PROTOTYPE. The ctypes bindings are written to be correct on 64-bit
# Windows, but this has NOT been run end-to-end on a Windows host from this
# environment. Fragile spots are flagged with "# FRAGILE:". Validate with
# scratchpad/test_appcontainer.py on a real Windows machine before trusting it.

import os
import sys
import shutil
import threading

# ---------------------------------------------------------------------------
# Availability
# ---------------------------------------------------------------------------

def isAvailable():
    """True only on Windows 8+ where the AppContainer APIs exist."""
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes
        ctypes.WinDLL("userenv")
        # CreateAppContainerProfile appeared in Windows 8 / Server 2012.
        return hasattr(ctypes.WinDLL("userenv"), "CreateAppContainerProfile")
    except Exception:
        return False


# Everything below only imports cleanly on Windows; guard so the module can be
# imported (and isAvailable() called) on Linux/macOS without blowing up.
if sys.platform.startswith("win"):
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv  = ctypes.WinDLL("userenv",  use_last_error=True)

    # ----- constants -------------------------------------------------------
    EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    CREATE_NO_WINDOW             = 0x08000000
    CREATE_UNICODE_ENVIRONMENT   = 0x00000400
    STARTF_USESTDHANDLES         = 0x00000100
    HANDLE_FLAG_INHERIT          = 0x00000001
    SE_GROUP_ENABLED             = 0x00000004
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
    WAIT_TIMEOUT                 = 0x00000102
    INFINITE                     = 0xFFFFFFFF
    INVALID_HANDLE_VALUE         = ctypes.c_void_p(-1).value
    ERROR_ALREADY_EXISTS_HRESULT = 0x800700B7  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
    ERROR_BROKEN_PIPE            = 109

    # internetClient capability - well-known SID, avoids DeriveCapabilitySidsFromName.
    CAP_INTERNET_CLIENT_SID = "S-1-15-3-1"

    # ----- structures ------------------------------------------------------
    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", STARTUPINFOW),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
        ]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class SECURITY_CAPABILITIES(ctypes.Structure):
        _fields_ = [
            ("AppContainerSid", ctypes.c_void_p),
            ("Capabilities", ctypes.POINTER(SID_AND_ATTRIBUTES)),
            ("CapabilityCount", wintypes.DWORD),
            ("Reserved", wintypes.DWORD),
        ]

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    # ----- prototypes (explicit argtypes/restypes - critical on 64-bit) ----
    userenv.CreateAppContainerProfile.restype = ctypes.c_long  # HRESULT
    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
        ctypes.POINTER(SID_AND_ATTRIBUTES), wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]

    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.ConvertStringSidToSidW.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.FreeSid.restype = ctypes.c_void_p
    advapi32.FreeSid.argtypes = [ctypes.c_void_p]

    kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.DeleteProcThreadAttributeList.restype = None
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]

    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR,
        ctypes.POINTER(SECURITY_ATTRIBUTES), ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION),
    ]
    kernel32.CreatePipe.restype = wintypes.BOOL
    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.DWORD,
    ]
    kernel32.SetHandleInformation.restype = wintypes.BOOL
    kernel32.SetHandleInformation.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    CONTAINER_NAME = "org.libreoffice.libreassist.sandbox"

    # ----- helpers ---------------------------------------------------------
    def _sidFromString(sidStr):
        psid = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(sidStr, ctypes.byref(psid)):
            raise ctypes.WinError(ctypes.get_last_error())
        return psid  # free with LocalFree

    def _sidToString(psid):
        out = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(out)):
            raise ctypes.WinError(ctypes.get_last_error())
        s = out.value
        kernel32.LocalFree(out)
        return s

    def _ensureContainer():
        """Create (or reuse) the AppContainer profile. Returns its PSID.

        The returned SID must be released with advapi32.FreeSid().
        """
        sid = ctypes.c_void_p()
        hr = userenv.CreateAppContainerProfile(
            CONTAINER_NAME, "LibreAssist Sandbox",
            "Confines LibreAssist CLI agents to the active document folder.",
            None, 0, ctypes.byref(sid),
        )
        if hr == 0:
            return sid
        if (hr & 0xFFFFFFFF) == ERROR_ALREADY_EXISTS_HRESULT:
            hr2 = userenv.DeriveAppContainerSidFromAppContainerName(
                CONTAINER_NAME, ctypes.byref(sid))
            if hr2 != 0:
                raise OSError(f"DeriveAppContainerSid failed: 0x{hr2 & 0xFFFFFFFF:08X}")
            return sid
        raise OSError(f"CreateAppContainerProfile failed: 0x{hr & 0xFFFFFFFF:08X}")

    def _grantContainer(path, containerSidStr, perm):
        """Grant the container's package SID access to a path (recursively).

        FRAGILE: uses icacls (a built-in Windows tool) rather than raw
        SetEntriesInAcl/SetNamedSecurityInfo ctypes - far less error-prone and
        still "no third-party install". perm is e.g. "(OI)(CI)F" or "(OI)(CI)RX".
        """
        import subprocess
        subprocess.run(
            ["icacls", path, "/grant", f"*{containerSidStr}:{perm}", "/T", "/C", "/Q"],
            check=False, capture_output=True,
        )

    def _quoteArg(arg):
        """Quote a single argv element per CommandLineToArgvW rules."""
        if arg and not any(c in arg for c in ' \t\n\v"'):
            return arg
        out = ['"']
        backslashes = 0
        for c in arg:
            if c == '\\':
                backslashes += 1
            elif c == '"':
                out.append('\\' * (backslashes * 2 + 1)); out.append('"')
                backslashes = 0
            else:
                out.append('\\' * backslashes); out.append(c)
                backslashes = 0
        out.append('\\' * (backslashes * 2)); out.append('"')
        return "".join(out)

    def _prepareArgv(argv):
        """.cmd/.bat shims can't be run by CreateProcessW directly - wrap in ComSpec."""
        exe = argv[0]
        if exe.lower().endswith((".cmd", ".bat")):
            comspec = os.environ.get("ComSpec", r"C:\Windows\System32\cmd.exe")
            return [comspec, "/c"] + argv
        return argv

    def _makeEnvBlock(overrides):
        env = dict(os.environ)
        env.update(overrides)
        # Windows wants a sorted, case-insensitive block; simple join is accepted
        # in practice. Each entry NUL-terminated, whole block double-NUL terminated.
        s = "".join(f"{k}={v}\0" for k, v in env.items()) + "\0"
        return ctypes.create_unicode_buffer(s)

    def _drain(handle, sink):
        buf = ctypes.create_string_buffer(65536)
        nread = wintypes.DWORD(0)
        while True:
            ok = kernel32.ReadFile(handle, buf, 65536, ctypes.byref(nread), None)
            if not ok:
                if ctypes.get_last_error() == ERROR_BROKEN_PIPE:
                    break
                break
            if nread.value == 0:
                break
            sink.append(buf.raw[:nread.value])

    def spawn(argv, cwd, envOverrides, timeout, toolchainDirs=()):
        """Run argv inside the AppContainer, confined to cwd (+ toolchainDirs RX).

        Returns (stdout_bytes, stderr_bytes, returncode).
        Raises TimeoutError if the process exceeds `timeout` seconds.
        """
        containerSid = _ensureContainer()
        try:
            containerSidStr = _sidToString(containerSid)

            # Grant filesystem access: work dir read/write, toolchain read/execute.
            _grantContainer(cwd, containerSidStr, "(OI)(CI)F")
            for d in toolchainDirs:
                if d and os.path.isdir(d):
                    _grantContainer(d, containerSidStr, "(OI)(CI)RX")

            # Capability: internetClient so the CLI can reach the provider API.
            capSid = _sidFromString(CAP_INTERNET_CLIENT_SID)
            try:
                caps = (SID_AND_ATTRIBUTES * 1)()
                caps[0].Sid = capSid
                caps[0].Attributes = SE_GROUP_ENABLED

                secCaps = SECURITY_CAPABILITIES()
                secCaps.AppContainerSid = containerSid
                secCaps.Capabilities = caps
                secCaps.CapabilityCount = 1
                secCaps.Reserved = 0

                # --- attribute list carrying the security capabilities ---
                size = ctypes.c_size_t(0)
                kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
                attrList = ctypes.create_string_buffer(size.value)
                if not kernel32.InitializeProcThreadAttributeList(
                        attrList, 1, 0, ctypes.byref(size)):
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    if not kernel32.UpdateProcThreadAttribute(
                            attrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                            ctypes.byref(secCaps), ctypes.sizeof(secCaps), None, None):
                        raise ctypes.WinError(ctypes.get_last_error())

                    # --- inheritable stdout/stderr pipes ---
                    sa = SECURITY_ATTRIBUTES()
                    sa.nLength = ctypes.sizeof(sa)
                    sa.bInheritHandle = True
                    sa.lpSecurityDescriptor = None

                    outR, outW = wintypes.HANDLE(), wintypes.HANDLE()
                    errR, errW = wintypes.HANDLE(), wintypes.HANDLE()
                    kernel32.CreatePipe(ctypes.byref(outR), ctypes.byref(outW), ctypes.byref(sa), 0)
                    kernel32.CreatePipe(ctypes.byref(errR), ctypes.byref(errW), ctypes.byref(sa), 0)
                    # Parent read-ends must NOT be inherited by the child.
                    kernel32.SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0)
                    kernel32.SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0)

                    si = STARTUPINFOEXW()
                    si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
                    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
                    si.StartupInfo.hStdInput = None
                    si.StartupInfo.hStdOutput = outW
                    si.StartupInfo.hStdError = errW
                    si.lpAttributeList = ctypes.cast(attrList, ctypes.c_void_p)

                    realArgv = _prepareArgv(argv)
                    cmdline = " ".join(_quoteArg(a) for a in realArgv)
                    cmdBuf = ctypes.create_unicode_buffer(cmdline)

                    # TEMP/TMP point into the work dir - the user's %TEMP% is not
                    # accessible to the container and some tools need a temp dir.
                    envBlock = _makeEnvBlock({"TEMP": cwd, "TMP": cwd})

                    pi = PROCESS_INFORMATION()
                    ok = kernel32.CreateProcessW(
                        None, cmdBuf, None, None, True,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                        ctypes.cast(envBlock, ctypes.c_void_p), cwd,
                        ctypes.byref(si), ctypes.byref(pi),
                    )
                    err = ctypes.get_last_error()
                    # Close the child's handle ends in the parent regardless.
                    kernel32.CloseHandle(outW); kernel32.CloseHandle(errW)
                    if not ok:
                        kernel32.CloseHandle(outR); kernel32.CloseHandle(errR)
                        raise ctypes.WinError(err)

                    outChunks, errChunks = [], []
                    tOut = threading.Thread(target=_drain, args=(outR, outChunks), daemon=True)
                    tErr = threading.Thread(target=_drain, args=(errR, errChunks), daemon=True)
                    tOut.start(); tErr.start()

                    waited = kernel32.WaitForSingleObject(
                        pi.hProcess, int(timeout * 1000) if timeout else INFINITE)
                    if waited == WAIT_TIMEOUT:
                        kernel32.TerminateProcess(pi.hProcess, 1)
                        kernel32.WaitForSingleObject(pi.hProcess, INFINITE)
                        tOut.join(5); tErr.join(5)
                        _closeAll(pi, outR, errR)
                        raise TimeoutError(f"Sandboxed provider timed out after {timeout}s")

                    tOut.join(); tErr.join()
                    code = wintypes.DWORD(0)
                    kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
                    _closeAll(pi, outR, errR)
                    return b"".join(outChunks), b"".join(errChunks), code.value
                finally:
                    kernel32.DeleteProcThreadAttributeList(attrList)
            finally:
                kernel32.LocalFree(capSid)
        finally:
            advapi32.FreeSid(containerSid)

    def _closeAll(pi, outR, errR):
        for h in (pi.hProcess, pi.hThread, outR, errR):
            if h:
                kernel32.CloseHandle(h)


# ---------------------------------------------------------------------------
# High-level: stage document, run confined, copy results back.
# This mirrors what the Linux bwrap backend does in core.py (PR #7), so the two
# can live behind the same "Sandbox" toggle.
# ---------------------------------------------------------------------------

_ODF_EXTS = (".odt", ".ods", ".odp", ".odg")


def runProviderSandboxed(argv, fullPath, timeout, toolchainDirs=()):
    """Stage `fullPath` into a private work dir, run `argv` confined to it,
    copy the (possibly modified) file back, and collect any new ODF files.

    `argv` is the full command as built by the provider module, with cwd-relative
    expectations: its working directory becomes the work dir and the document keeps
    its original basename there, so prompts that say "<filename> in the current
    directory" stay valid.

    Returns dict: {stdout, stderr, returncode, fileModified, newFiles}.
    """
    import tempfile

    directory = os.path.dirname(fullPath)
    filename  = os.path.basename(fullPath)

    workDir = tempfile.mkdtemp(prefix="libreassist_sbx_")
    stagedPath = os.path.join(workDir, filename)
    shutil.copy2(fullPath, stagedPath)
    mtimeBefore = os.stat(stagedPath).st_mtime
    before = set(os.listdir(workDir))

    try:
        stdout, stderr, code = spawn(argv, workDir, {}, timeout, toolchainDirs)

        fileModified = os.stat(stagedPath).st_mtime != mtimeBefore
        if fileModified:
            shutil.copy2(stagedPath, fullPath)

        newFiles = []
        for name in set(os.listdir(workDir)) - before:
            if os.path.splitext(name)[1].lower() in _ODF_EXTS:
                dest = _freeName(os.path.join(directory, name))
                shutil.copy2(os.path.join(workDir, name), dest)
                newFiles.append(dest)

        return {
            "stdout": stdout, "stderr": stderr, "returncode": code,
            "fileModified": fileModified, "newFiles": newFiles,
        }
    finally:
        shutil.rmtree(workDir, ignore_errors=True)


def _freeName(path):
    """Avoid clobbering an existing file in the real document directory."""
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{base}_{i}{ext}"):
        i += 1
    return f"{base}_{i}{ext}"
