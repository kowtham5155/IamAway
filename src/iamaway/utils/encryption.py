"""Windows DPAPI encryption for local application data."""

import ctypes
import os
from ctypes import wintypes


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _blob(data: bytes):
    buffer = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(
        len(data),
        ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)),
    )
    return blob, buffer


def _get_windows_apis():
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is required.")

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    blob_pointer = ctypes.POINTER(DATA_BLOB)

    crypt32.CryptProtectData.argtypes = [
        blob_pointer,
        wintypes.LPCWSTR,
        blob_pointer,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        blob_pointer,
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL

    crypt32.CryptUnprotectData.argtypes = [
        blob_pointer,
        ctypes.POINTER(wintypes.LPWSTR),
        blob_pointer,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        blob_pointer,
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    return crypt32, kernel32


def _crypt(data: bytes, protect: bool) -> bytes:
    crypt32, kernel32 = _get_windows_apis()

    source, source_buffer = _blob(data)
    output = DATA_BLOB()

    if protect:
        success = crypt32.CryptProtectData(
            ctypes.byref(source),
            "IamAway",
            None,
            None,
            None,
            0,
            ctypes.byref(output),
        )
    else:
        success = crypt32.CryptUnprotectData(
            ctypes.byref(source),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(output),
        )

    if not success:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))


def encrypt(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes.")
    return _crypt(data, True)


def decrypt(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes.")
    return _crypt(data, False)
