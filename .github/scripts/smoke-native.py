#!/usr/bin/env python3
"""Check QwenWork's native ABI without OAuth, inference or host HTTP."""
import base64
import ctypes
import json
from argparse import ArgumentParser
from pathlib import Path

from release_metadata import read_metadata


class Buffer(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t)]


class HostAPI(ctypes.Structure):
    _fields_ = [("abi_version", ctypes.c_uint32), ("host_ctx", ctypes.c_void_p), ("call", ctypes.c_void_p), ("free_buffer", ctypes.c_void_p)]


class PluginAPI(ctypes.Structure):
    _fields_ = [("abi_version", ctypes.c_uint32), ("call", ctypes.c_void_p), ("free_buffer", ctypes.c_void_p), ("shutdown", ctypes.c_void_p)]


def smoke(library, version, descriptor):
    declaration = json.loads(descriptor)
    native = ctypes.CDLL(str(library.resolve()))
    native.cliproxy_plugin_init.argtypes = [ctypes.POINTER(HostAPI), ctypes.POINTER(PluginAPI)]
    native.cliproxy_plugin_init.restype = ctypes.c_int
    callbacks = []
    host_call = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(Buffer))
    host_free = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)

    @host_call
    def trap(_context, method, _request, _length, _response):
        callbacks.append(method.decode("ascii"))
        return 1

    @host_free
    def free_host(_pointer, _length):
        pass

    host = HostAPI(abi_version=1, call=ctypes.cast(trap, ctypes.c_void_p), free_buffer=ctypes.cast(free_host, ctypes.c_void_p))
    plugin = PluginAPI()
    if native.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(plugin)) != 0 or plugin.abi_version != 1:
        raise ValueError("native plugin initialization failed")
    call = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(Buffer))(plugin.call)
    free = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)(plugin.free_buffer)
    shutdown = ctypes.CFUNCTYPE(None)(plugin.shutdown)

    def rpc(method, request):
        raw = json.dumps(request).encode("utf-8")
        source = ctypes.create_string_buffer(raw)
        response = Buffer()
        rc = call(method.encode("ascii"), source, len(raw), ctypes.byref(response))
        try:
            envelope = json.loads(ctypes.string_at(response.ptr, response.len))
        finally:
            free(response.ptr, response.len)
        if rc != 0 or envelope.get("ok") is not True:
            raise ValueError(f"native {method} failed")
        return envelope["result"]

    try:
        registration = rpc("plugin.register", {})
        metadata = registration["metadata"]
        if metadata["Version"] != version or metadata["Name"] != "OMC QwenWork OAuth":
            raise ValueError("native registration differs from release identity")
        if not metadata.get("Logo", "").startswith("data:image/png;base64,"):
            raise ValueError("native registration has no self-contained logo")
        prefix = "/v0/resource/plugins/" + declaration["plugin_id"]
        for path in ("/logo.png", "/qwenwork.svg", "/omc.json"):
            response = rpc("management.handle", {"Method": "GET", "Path": prefix + path})
            if response.get("StatusCode", 0) not in (0, 200):
                raise ValueError(f"native resource {path} failed")
            body = base64.b64decode(response["Body"])
            if not body:
                raise ValueError(f"native resource {path} is empty")
            if path == "/omc.json" and body != descriptor:
                raise ValueError("runtime declaration differs from release descriptor")
        if callbacks:
            raise ValueError("static metadata/resources called the host")
        print(f"native ABI verified: {library.name}, version={version}, resources=3")
    finally:
        shutdown()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--library", required=True, type=Path)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    version, descriptor = read_metadata(version=args.version)
    smoke(args.library, version, descriptor)


if __name__ == "__main__":
    main()
