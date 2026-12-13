"""Synchronous Python 3 bindings for Shield ABI 1, using only ctypes.

Keep this module beside a trusted shield_sdk.dll or libshield_sdk.so, or pass
the library path explicitly. Prefer UTF-8 bytearray passwords and overwrite
your own buffer in a finally block. Each call wipes its private working copy.
Python cannot guarantee erasure of strings, bytes, interpreter temporaries,
or copies made by the OS. Do not log credentials or exception locals.
"""

import ctypes as C
import os
from pathlib import Path
import sys
import threading


class ShieldError(Exception):
    """A Shield status code and a human-readable diagnostic."""

    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


class _Credentials(C.Structure):
    _fields_ = [
        ("password", C.POINTER(C.c_uint8)),
        ("password_len", C.c_size_t),
        ("pim", C.c_uint32),
        ("key_file", C.c_char_p),
    ]


def _path(value):
    raw = os.fspath(value)
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    else:
        raw.decode("utf-8")
    if not raw or b"\0" in raw or len(raw) > 131072:
        raise ShieldError(1, "Provide a nonempty UTF-8 path without NUL, up to 131072 bytes.")
    return raw


def _bind(lib, name, result, *arguments):
    func = getattr(lib, name)
    func.argtypes = list(arguments)
    func.restype = result
    return func


class Shield:
    """One operation at a time per loaded library. Concurrent jobs can raise code 3."""

    def __init__(self, library_path=None):
        if library_path is None:
            name = "shield_sdk.dll" if os.name == "nt" else "libshield_sdk.so"
            library_path = Path(__file__).resolve().with_name(name)
        lib = C.CDLL(str(Path(library_path).resolve(strict=True)))
        try:
            abi = _bind(lib, "shield_abi_version", C.c_uint32)()
        except AttributeError as exc:
            raise ShieldError(6, "Missing Shield ABI identifier.") from exc
        if abi != 1:
            raise ShieldError(6, "Unsupported Shield ABI {}. Expected 1.".format(abi))
        self._lib = lib
        self._state = threading.local()
        self.version = _bind(lib, "shield_version", C.c_char_p)().decode("utf-8")
        self._message = _bind(lib, "shield_last_message", C.c_char_p)
        self._output = _bind(lib, "shield_last_output", C.c_char_p)
        cred = C.POINTER(_Credentials)
        self._encrypt = _bind(lib, "shield_encrypt_utf8", C.c_int32, C.c_char_p, C.c_char_p, cred)
        try:
            self._serpent = _bind(lib, "shield_encrypt_serpent_utf8", C.c_int32, C.c_char_p, C.c_char_p, cred)
        except AttributeError:
            self._serpent = None  # ABI 1 on Shield 3.2.0
        try:
            self._parts = _bind(lib, "shield_encrypt_parts_utf8", C.c_int32, C.c_char_p, C.c_char_p,
                                cred, C.c_uint64, C.c_uint32)
        except AttributeError:
            self._parts = None
        self._decrypt = _bind(lib, "shield_decrypt_utf8", C.c_int32, C.c_char_p, C.c_char_p, cred)
        self._verify = _bind(lib, "shield_verify_utf8", C.c_int32, C.c_char_p, cred)

    @property
    def last_message(self) -> str:
        """Diagnostic from the latest operation on this instance and thread."""
        return getattr(self._state, "message", "")

    def _call(self, func, paths, password, pim, key_file, extra=()):
        self._state.message = ""
        try:
            if isinstance(pim, bool) or not isinstance(pim, int) or not 0 <= pim <= 64:
                raise ShieldError(1, "PIM must be an integer from 0 to 64.")
            inputs = [_path(p) for p in paths]
            key = None if key_file is None else _path(key_file)
            if not isinstance(password, (bytearray, bytes, str)) or len(password) > 256:
                raise ShieldError(1, "Use a UTF-8 password up to 256 bytes.")
            # CDLL releases the GIL. Own a stable snapshot while Rust borrows
            # it and let Rust check UTF-8 without decoding into a Python str.
            data = bytearray(password, "utf-8") if isinstance(password, str) else bytearray(password)
            try:
                if len(data) > 256 or any(c in data for c in (0, 10, 13)):
                    raise ShieldError(1, "Use up to 256 UTF-8 bytes without NUL or line breaks.")
                buf = (C.c_uint8 * len(data)).from_buffer(data) if data else None
                credentials = _Credentials(buf, len(data), pim, key)
                code = func(*inputs, C.byref(credentials), *extra)
            finally:
                data[:] = b"\0" * len(data)
            self._state.message = self._message().decode("utf-8")
            if code:
                raise ShieldError(code, self.last_message)
            if func is self._verify:
                return None
            output = self._output()
            if not output:
                raise ShieldError(6, "Shield did not return an output path.")
            return Path(output.decode("utf-8"))
        except ShieldError as exc:
            self._state.message = str(exc)
            raise
        except (UnicodeError, TypeError):
            self._state.message = "Paths and password must be valid UTF-8."
            raise ShieldError(1, self.last_message) from None

    def encrypt(self, source, new_file, password, *, pim=12, key_file=None, serpent=False, split_bytes=None) -> Path:
        """Create v2 by default or v3 with serpent=True (3.3+).

        With split_bytes (3.4+), use a new .shd base name and a positive
        multiple of 1024. The returned path then points to the first part.
        """
        if not isinstance(serpent, bool):
            self._state.message = "serpent must be a boolean."
            raise ShieldError(1, self.last_message)
        if serpent and self._serpent is None:
            self._state.message = "Serpent requires Shield 3.3.0 or later."
            raise ShieldError(6, self.last_message)
        if split_bytes is not None:
            if self._parts is None:
                self._state.message = "Split files require Shield 3.4.0 or later."
                raise ShieldError(6, self.last_message)
            if type(split_bytes) is not int or not 1024 <= split_bytes < 2**64 or split_bytes % 1024:
                self._state.message = "split_bytes must be a positive multiple of 1024 within uint64."
                raise ShieldError(1, self.last_message)
            return self._call(self._parts, (source, new_file), password, pim, key_file, (split_bytes, int(serpent)))
        return self._call(self._serpent if serpent else self._encrypt, (source, new_file), password, pim, key_file)

    def decrypt(self, container, directory, password, *, pim=12, key_file=None) -> Path:
        """Extract to an existing directory and return the actual file or folder."""
        return self._call(self._decrypt, (container, directory), password, pim, key_file)

    def verify(self, container, password, *, pim=12, key_file=None) -> None:
        """Authenticate the container without extracting it. Raise ShieldError on failure."""
        self._call(self._verify, (container,), password, pim, key_file)


if __name__ == "__main__":
    import secrets
    import tempfile

    if len(sys.argv) > 2:
        raise SystemExit("Usage: python shield.py [library_path]")
    sdk = Shield(sys.argv[1] if len(sys.argv) == 2 else None)
    password = bytearray(secrets.token_urlsafe(32), "ascii")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "예시 sample.txt"
            payload = b"Shield SDK round trip\n"
            source.write_bytes(payload)
            destination = root / "restored"
            destination.mkdir()
            for use_serpent in (False, True):
                name = "serpent.shd" if use_serpent else "sample.shd"
                archive = sdk.encrypt(source, root / name, password, serpent=use_serpent)
                sdk.verify(archive, password)
                result = sdk.decrypt(archive, destination, password)
                if source.read_bytes() != payload or result.read_bytes() != payload or result.parent != destination:
                    raise RuntimeError("Shield round trip failed.")
                print("Shield {} v{} round trip OK".format(sdk.version, 3 if use_serpent else 2))
            sample = root / "split.zip"
            sample.write_bytes(secrets.token_bytes(32 * 1024))
            first = sdk.encrypt(sample, root / "parts.shd", password, split_bytes=4096)
            middle = root / "parts.shd.000003"
            if first != root / "parts.shd.000001" or not middle.is_file():
                raise RuntimeError("Missing Shield parts.")
            sdk.verify(middle, password)
            result = sdk.decrypt(middle, destination, password)
            if result.read_bytes() != sample.read_bytes() or result.parent != destination:
                raise RuntimeError("Split round trip failed.")
            print("Shield {} split round trip OK".format(sdk.version))
    finally:
        password[:] = b"\0" * len(password)
