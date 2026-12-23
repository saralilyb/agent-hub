"""Yuu's paired credentials stay in its login Keychain.

Use the system interpreter for enrollment and service startup. There is
no overwrite, export command, plaintext fallback or custom Keychain ACL.
"""

import ctypes as c
from contextlib import ExitStack

from memory_proxy.guards import TOKEN, checked, digest, require, sha

SERVICE = "sh.slb.agent-memory.yuu.v1"


def account(host, grant):
    """A changed destination, project or permission cannot reuse an item."""
    return grant["engine"] + "." + grant["bank"] + "." + digest([host, grant])


class Keychain:
    def __init__(self):
        root = "/System/Library/Frameworks/"
        self.cf = c.CDLL(root + "CoreFoundation.framework/CoreFoundation")
        self.sec = c.CDLL(root + "Security.framework/Security")
        p, i, n = c.c_void_p, c.c_int32, c.c_long

        def bind(lib, name, result, *args):
            f = getattr(lib, name)
            f.restype, f.argtypes = result, args
            return f

        cf = self.cf
        self.release = bind(cf, "CFRelease", None, p)
        self.string = bind(
            cf, "CFStringCreateWithCString", p, p, c.c_char_p, c.c_uint32
        )
        self.data = bind(cf, "CFDataCreate", p, p, p, n)
        self.length = bind(cf, "CFDataGetLength", n, p)
        self.pointer = bind(cf, "CFDataGetBytePtr", p, p)
        self.dictionary = bind(cf, "CFDictionaryCreate", p, p, p, p, n, p, p)
        self.add = bind(self.sec, "SecItemAdd", i, p, p)
        self.find = bind(self.sec, "SecItemCopyMatching", i, p, p)

    def _item(self, name, secret=None):
        p = c.c_void_p

        def apple(key):
            return p.in_dll(self.sec, "kSec" + key).value

        with ExitStack() as stack:

            def owned(pointer):
                require(pointer)
                stack.callback(self.release, pointer)
                return pointer

            def text(value):
                return owned(
                    self.string(None, value.encode("ascii"), 0x08000100)
                )

            props = {
                apple("Class"): apple("ClassGenericPassword"),
                apple("AttrService"): text(SERVICE),
                apple("AttrAccount"): text(name),
            }
            if secret is not None:
                raw = checked(secret, TOKEN).encode("ascii")
                props[apple("ValueData")] = owned(
                    self.data(None, raw, len(raw))
                )
            else:
                props[apple("ReturnData")] = p.in_dll(
                    self.cf, "kCFBooleanTrue"
                ).value
            array = p * len(props)
            keys, values = array(*props), array(*props.values())
            query = owned(
                self.dictionary(
                    None,
                    keys,
                    values,
                    len(props),
                    c.byref(
                        c.c_byte.in_dll(
                            self.cf, "kCFTypeDictionaryKeyCallBacks"
                        )
                    ),
                    c.byref(
                        c.c_byte.in_dll(
                            self.cf, "kCFTypeDictionaryValueCallBacks"
                        )
                    ),
                )
            )
            if secret is not None:
                # SecItemAdd returns an error on duplicate. Never replace.
                require(self.add(query, None) == 0)
                return
            result = p()
            require(self.find(query, c.byref(result)) == 0)
            value = owned(result.value)
            require(self.length(value) == 64)
            return checked(
                c.string_at(self.pointer(value), 64).decode("ascii"), TOKEN
            )

    def create(self, host, grant, secret):
        require(sha(checked(secret, TOKEN)) == grant["key_sha256"])
        self._item(account(host, grant), secret)
        require(self.get(host, grant) == secret)

    def get(self, host, grant):
        key = self._item(account(host, grant))
        require(sha(key) == grant["key_sha256"])
        return key
