"""Win32 file locking and private directory creation for the offline helper."""
import ctypes as C
from ctypes import wintypes as W
import msvcrt


kernel = C.WinDLL("kernel32", use_last_error=True)
advapi = C.WinDLL("advapi32", use_last_error=True)
PTR = C.c_void_p


def api(dll, name, result, *arguments):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = arguments
    return fn


def checked(result):
    if not result:
        raise C.WinError(C.get_last_error())
    return result


class Overlapped(C.Structure):
    _fields_ = [("Internal", C.c_size_t), ("InternalHigh", C.c_size_t), ("Offset", W.DWORD),
                ("OffsetHigh", W.DWORD), ("hEvent", W.HANDLE)]


def lock_legacy(file):
    # The pinned fork of bbolt locks [-1, 0), not the start of the file.
    # A synchronous LockFileEx result holds the shared range until CloseHandle.
    where = Overlapped(Offset=0xFFFFFFFF, OffsetHigh=0xFFFFFFFF)
    lock = api(kernel, "LockFileEx", W.BOOL, W.HANDLE, W.DWORD, W.DWORD, W.DWORD, W.DWORD,
               C.POINTER(Overlapped))
    checked(lock(msvcrt.get_osfhandle(file.fileno()), 1, 0, 1, 0, C.byref(where)))


def private_directory(path):
    # Security attributes are applied by the filesystem during creation. Never
    # create a directory with inherited broad permissions and tighten it later.
    volume = C.create_unicode_buffer(32768)
    checked(api(kernel, "GetVolumePathNameW", W.BOOL, W.LPCWSTR, W.LPWSTR, W.DWORD)(str(path.parent), volume, len(volume)))
    flags = W.DWORD()
    checked(api(kernel, "GetVolumeInformationW", W.BOOL, W.LPCWSTR, W.LPWSTR, W.DWORD, PTR, PTR,
                C.POINTER(W.DWORD), W.LPWSTR, W.DWORD)(volume.value, None, 0, None, None, C.byref(flags), None, 0))
    if api(kernel, "GetDriveTypeW", W.UINT, W.LPCWSTR)(volume.value) != 3 or not (flags.value & 8):
        raise PermissionError("private profiles require a local fixed volume with persistent ACLs")

    close = api(kernel, "CloseHandle", W.BOOL, W.HANDLE)
    free = api(kernel, "LocalFree", PTR, PTR)
    token = W.HANDLE()
    process = api(kernel, "GetCurrentProcess", W.HANDLE)()
    checked(api(advapi, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))(
        process, 0x0008, C.byref(token)))  # TOKEN_QUERY
    try:
        info = api(advapi, "GetTokenInformation", W.BOOL, W.HANDLE, W.DWORD, PTR, W.DWORD, C.POINTER(W.DWORD))
        needed = W.DWORD()
        info(token, 1, None, 0, C.byref(needed))  # TokenUser
        if not 0 < needed.value <= 65536:
            raise PermissionError("cannot determine profile owner SID")
        data = C.create_string_buffer(needed.value)
        checked(info(token, 1, data, len(data), C.byref(needed)))
        # TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid, a pointer into data.
        sid = C.cast(data, C.POINTER(PTR))[0]
        text = W.LPWSTR()
        checked(api(advapi, "ConvertSidToStringSidW", W.BOOL, PTR, C.POINTER(W.LPWSTR))(sid, C.byref(text)))
        try:
            owner = text.value
        finally:
            free(C.cast(text, PTR))
    finally:
        close(token)

    class SecurityAttributes(C.Structure):
        _fields_ = [("nLength", W.DWORD), ("lpSecurityDescriptor", PTR), ("bInheritHandle", W.BOOL)]

    descriptor = PTR()
    sddl = f"O:{owner}D:P(A;OICI;FA;;;{owner})(A;OICI;FA;;;SY)"
    checked(api(advapi, "ConvertStringSecurityDescriptorToSecurityDescriptorW", W.BOOL, W.LPCWSTR,
                W.DWORD, C.POINTER(PTR), PTR)(sddl, 1, C.byref(descriptor), None))
    try:
        attributes = SecurityAttributes(C.sizeof(SecurityAttributes), descriptor, False)
        checked(api(kernel, "CreateDirectoryW", W.BOOL, W.LPCWSTR, C.POINTER(SecurityAttributes))(
            str(path), C.byref(attributes)))
    finally:
        free(descriptor)
