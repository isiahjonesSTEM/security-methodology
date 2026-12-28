#!/usr/bin/env python3
"""Find the third-party C and C++ code in a project, in old and new versions, and look up what is known about it.

  python3 deps.py PROJECT [--osv] [--dates] [--out facts.json]

C++ has no single package index, so libraries are recognized by the version they state about themselves:
in copied-in headers, in submodules, in package and build files, and as text inside compiled files and firmware.

--osv   sends library repository names, versions and submodule commits, nothing else, to https://api.osv.dev
--dates asks https://endoflife.date for current support dates (product names only)
Pass the result to scan.py with --facts. Nothing is built or run.
Exit codes: 0 = done, 1 = something needs attention, 2 = error.
"""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DATES = os.path.join(HERE, "..", "references", "support-dates.json")
SKIP = {".git", ".hg", ".svn", "node_modules", ".venv", "__pycache__"}
COMPILED = (".so", ".a", ".o", ".elf", ".axf", ".out", ".bin", ".img", ".fw", ".ko", ".dll", ".exe", ".lib", ".obj", ".dylib", ".rom", ".uf2")
G = "https://github.com/"
# name: (repositories, tag for a version, how the source states its version, how compiled files state it, support date product)
LIBS = {
    "openssl": ([G + "openssl/openssl.git"], lambda v: "OpenSSL_" + v.replace(".", "_") if v < "3" and not v.startswith(("10.", "11.")) else "openssl-" + v, r'OPENSSL_VERSION_(?:TEXT|STR|FULL_STR)\s+"(?:OpenSSL )?(\d+\.\d+\.\d+[a-z]?)', rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})[ -]", "openssl"),
    "zlib": ([G + "madler/zlib.git"], lambda v: "v" + v, r'ZLIB_VERSION\s+"(\d[\d.]*)"', rb"(?:deflate|inflate) (\d+\.\d+(?:\.\d+)*) Copyright", None),
    "curl": ([G + "curl/curl.git"], lambda v: "curl-" + v.replace(".", "_"), r'LIBCURL_VERSION\s+"(\d+\.\d+\.\d+)', rb"libcurl/(\d+\.\d+\.\d+)", None),
    "sqlite": ([G + "sqlite/sqlite.git"], lambda v: "version-" + v, r'SQLITE_VERSION\s+"(\d+\.\d+(?:\.\d+)*)"', None, "sqlite"),
    "mbedtls": ([G + "Mbed-TLS/mbedtls.git", G + "ARMmbed/mbedtls.git"], lambda v: ("v" if v > "2.16.1" or v.startswith(("2.2", "2.3", "3", "4")) else "mbedtls-") + v, r'MBEDTLS_VERSION_STRING\s+"(\d+\.\d+\.\d+)"', rb"[mM]bed TLS (\d+\.\d+\.\d+)", "mbedtls"),
    "polarssl": ([G + "Mbed-TLS/mbedtls.git"], lambda v: "polarssl-" + v, r'POLARSSL_VERSION_STRING\s+"(\d+\.\d+(?:\.\d+)?)"', rb"PolarSSL (\d+\.\d+\.\d+)", "polarssl"),
    "wolfssl": ([G + "wolfSSL/wolfssl.git"], lambda v: f"v{v}-stable", r'LIBWOLFSSL_VERSION_STRING\s+"(\d+\.\d+\.\d+)"', None, None),
    "lwip": ([G + "lwip-tcpip/lwip.git"], lambda v: "STABLE-" + v.replace(".", "_") + "_RELEASE", r"LWIP_VERSION_MAJOR\s+(\d+)U?[\s\S]{0,300}?LWIP_VERSION_MINOR\s+(\d+)U?[\s\S]{0,300}?LWIP_VERSION_REVISION\s+(\d+)", rb"lwIP/(\d+\.\d+\.\d+)", None),
    "freertos-kernel": ([G + "FreeRTOS/FreeRTOS-Kernel.git"], lambda v: "V" + v, r'tskKERNEL_VERSION_NUMBER\s+"V(\d+\.\d+\.\d+)', None, "freertos-kernel"),
    "expat": ([G + "libexpat/libexpat.git"], lambda v: "R_" + v.replace(".", "_"), r"XML_MAJOR_VERSION\s+(\d+)[\s\S]{0,80}?XML_MINOR_VERSION\s+(\d+)[\s\S]{0,80}?XML_MICRO_VERSION\s+(\d+)", rb"expat_(\d+\.\d+\.\d+)", None),
    "libxml2": (["https://gitlab.gnome.org/GNOME/libxml2.git", G + "GNOME/libxml2.git"], lambda v: "v" + v, r'LIBXML_DOTTED_VERSION\s+"(\d+\.\d+\.\d+)"', None, None),
    "libpng": ([G + "pnggroup/libpng.git", G + "glennrp/libpng.git"], lambda v: "v" + v, r'PNG_LIBPNG_VER_STRING\s+"(\d+\.\d+\.\d+)"', rb"libpng version (\d+\.\d+\.\d+)", None),
    "cjson": ([G + "DaveGamble/cJSON.git"], lambda v: "v" + v, r"CJSON_VERSION_MAJOR\s+(\d+)\s+#define\s+CJSON_VERSION_MINOR\s+(\d+)\s+#define\s+CJSON_VERSION_PATCH\s+(\d+)", None, None),
    "mongoose": ([G + "cesanta/mongoose.git"], lambda v: v, r'(?:MG_VERSION|MONGOOSE_VERSION)\s+"(\d+\.\d+)', None, None),
    "libmodbus": ([G + "stephane/libmodbus.git"], lambda v: "v" + v, r'LIBMODBUS_VERSION_STRING\s+"(\d+\.\d+\.\d+)"', None, None),
    "mosquitto": ([G + "eclipse-mosquitto/mosquitto.git", G + "eclipse/mosquitto.git"], lambda v: "v" + v, r"LIBMOSQUITTO_MAJOR\s+(\d+)[\s\S]{0,80}?LIBMOSQUITTO_MINOR\s+(\d+)[\s\S]{0,200}?LIBMOSQUITTO_REVISION\s+(\d+)", rb"mosquitto version (\d+\.\d+\.\d+)", None),
    "libssh2": ([G + "libssh2/libssh2.git"], lambda v: "libssh2-" + v, r'LIBSSH2_VERSION\s+"(\d+\.\d+\.\d+)', rb"libssh2_(\d+\.\d+\.\d+)", None),
    "dropbear": ([G + "mkj/dropbear.git"], lambda v: "DROPBEAR_" + v, r'DROPBEAR_VERSION\s+"(20\d\d\.\d+|0\.\d+)"', rb"dropbear_(20\d\d\.\d+|0\.\d+)", None),
    "busybox": ([G + "mirror/busybox.git"], lambda v: v.replace(".", "_"), None, rb"BusyBox v(\d+\.\d+\.\d+)", None),
    "lua": ([G + "lua/lua.git"], lambda v: "v" + v, r'LUA_VERSION_MAJOR\s+"(\d+)"\s+#define\s+LUA_VERSION_MINOR\s+"(\d+)"[\s\S]{0,120}?LUA_VERSION_RELEASE\s+"(\d+)"', rb"Lua (\d+\.\d+\.\d+)  Copyright", None),
    "open62541": ([G + "open62541/open62541.git"], lambda v: "v" + v, r"UA_OPEN62541_VER_MAJOR\s+(\d+)\s+#define\s+UA_OPEN62541_VER_MINOR\s+(\d+)\s+#define\s+UA_OPEN62541_VER_PATCH\s+(\d+)", None, None),
    "libiec61850": ([G + "mz-automation/libiec61850.git"], lambda v: "v" + v, r"LIBIEC61850_VERSION_MAJOR\s+(\d+)[\s\S]{0,120}?VERSION_MINOR\s+(\d+)[\s\S]{0,120}?VERSION_PATCH\s+(\d+)", rb"libiec61850 ?v?(\d+\.\d+\.\d+)", None),
    "net-snmp": ([G + "net-snmp/net-snmp.git"], lambda v: "v" + v, r'NETSNMP_VERSION\s+"(\d+\.\d+(?:\.\d+)*)"', rb"NET-SNMP version:? *(\d+\.\d+(?:\.\d+)*)", None),
    "libpcap": ([G + "the-tcpdump-group/libpcap.git"], lambda v: "libpcap-" + v, None, rb"libpcap version (\d+\.\d+\.\d+)", None),
    "jansson": ([G + "akheron/jansson.git"], lambda v: "v" + v, r'JANSSON_VERSION\s+"(\d+\.\d+(?:\.\d+)?)"', None, None),
    "lz4": ([G + "lz4/lz4.git"], lambda v: "v" + v, r"LZ4_VERSION_MAJOR\s+(\d+)[\s\S]{0,80}?LZ4_VERSION_MINOR\s+(\d+)[\s\S]{0,80}?LZ4_VERSION_RELEASE\s+(\d+)", None, None),
    "libyaml": ([G + "yaml/libyaml.git"], lambda v: v, r'YAML_VERSION_STRING\s+"(\d+\.\d+\.\d+)"', None, None),
    "libcoap": ([G + "obgm/libcoap.git"], lambda v: "v" + v, r'LIBCOAP_PACKAGE_VERSION\s+"(\d+\.\d+\.\d+)', None, None),
    "bacnet-stack": ([G + "bacnet-stack/bacnet-stack.git"], lambda v: "bacnet-stack-" + v, r"BACNET_VERSION_TEXT\s+\"(\d+\.\d+\.\d+)\"", None, None),
    "boost": ([G + "boostorg/boost.git"], lambda v: "boost-" + (v if v.count(".") > 1 else v + ".0"), r'BOOST_LIB_VERSION\s+"(\d+_\d+(?:_\d+)?)"', rb"boost_\w+-\w*-?mt[\w-]*-(\d_\d+)\b", None),
    "qt": ([G + "qt/qtbase.git"], lambda v: "v" + v, r'QT_VERSION_STR\s+"(\d+\.\d+\.\d+)"', rb"Qt (\d+\.\d+\.\d+) \(", "qt"),
    "poco": ([G + "pocoproject/poco.git"], lambda v: f"poco-{v}-release", r"POCO_VERSION\s+0x([0-9A-F]{2})([0-9A-F]{2})([0-9A-F]{2})[0-9A-F]{2}", None, None),
    "asio": ([G + "chriskohlhoff/asio.git"], lambda v: "asio-" + v.replace(".", "-"), r"ASIO_VERSION\s+(\d)(\d{3})(\d\d)\b", None, None),
    "fmt": ([G + "fmtlib/fmt.git"], lambda v: v, r"FMT_VERSION\s+(\d+)(\d\d)(\d\d)\b", None, None),
    "spdlog": ([G + "gabime/spdlog.git"], lambda v: "v" + v, r"SPDLOG_VER_MAJOR\s+(\d+)[\s\S]{0,40}?SPDLOG_VER_MINOR\s+(\d+)[\s\S]{0,40}?SPDLOG_VER_PATCH\s+(\d+)", None, None),
    "nlohmann-json": ([G + "nlohmann/json.git"], lambda v: "v" + v, r"NLOHMANN_JSON_VERSION_MAJOR\s+(\d+)[^\n]*\s+#define\s+NLOHMANN_JSON_VERSION_MINOR\s+(\d+)[^\n]*\s+#define\s+NLOHMANN_JSON_VERSION_PATCH\s+(\d+)", None, None),
    "rapidjson": ([G + "Tencent/rapidjson.git"], lambda v: "v" + v, r"RAPIDJSON_MAJOR_VERSION\s+(\d+)\s+#define\s+RAPIDJSON_MINOR_VERSION\s+(\d+)\s+#define\s+RAPIDJSON_PATCH_VERSION\s+(\d+)", None, None),
    "opencv": ([G + "opencv/opencv.git"], lambda v: v, r"CV_VERSION_MAJOR\s+(\d+)\s+#define\s+CV_VERSION_MINOR\s+(\d+)\s+#define\s+CV_VERSION_REVISION\s+(\d+)", rb"General configuration for OpenCV (\d+\.\d+\.\d+)", None),
    "tinyxml2": ([G + "leethomason/tinyxml2.git"], lambda v: v, r"TINYXML2_MAJOR_VERSION(?:\s*=)?\s+(\d+);?[\s\S]{0,60}?TINYXML2_MINOR_VERSION(?:\s*=)?\s+(\d+);?[\s\S]{0,60}?TINYXML2_PATCH_VERSION(?:\s*=)?\s+(\d+)", None, None),
    "cryptopp": ([G + "weidai11/cryptopp.git"], lambda v: "CRYPTOPP_" + v.replace(".", "_"), r"CRYPTOPP_VERSION\s+(\d)(\d)(\d)\b", None, None),
    "botan": ([G + "randombit/botan.git"], lambda v: v, r"BOTAN_VERSION_MAJOR\s+(\d+)\s+#define\s+BOTAN_VERSION_MINOR\s+(\d+)\s+#define\s+BOTAN_VERSION_PATCH\s+(\d+)", rb"Botan (\d+\.\d+\.\d+) \(", None),
    "xerces-c": ([G + "apache/xerces-c.git"], lambda v: "v" + v, r"XERCES_VERSION_MAJOR\s+(\d+)\s+#define\s+XERCES_VERSION_MINOR\s+(\d+)\s+#define\s+XERCES_VERSION_REVISION\s+(\d+)", None, None),
    "ace": ([G + "DOCGroup/ACE_TAO.git"], lambda v: "ACE+TAO-" + v.replace(".", "_"), r"ACE_MAJOR_VERSION\s+(\d+)[\s\S]{0,60}?ACE_MINOR_VERSION\s+(\d+)[\s\S]{0,60}?ACE_(?:MICRO|BETA)_VERSION\s+(\d+)", None, None),
    "abseil": ([G + "abseil/abseil-cpp.git"], lambda v: v, r"ABSL_LTS_RELEASE_VERSION\s+(\d{8})\s+#define\s+ABSL_LTS_RELEASE_PATCH_LEVEL\s+(\d+)", None, None),
    "zeromq": ([G + "zeromq/libzmq.git"], lambda v: "v" + v, r"ZMQ_VERSION_MAJOR\s+(\d+)\s+#define\s+ZMQ_VERSION_MINOR\s+(\d+)\s+#define\s+ZMQ_VERSION_PATCH\s+(\d+)", None, None),
    "grpc": ([G + "grpc/grpc.git"], lambda v: "v" + v, r"GRPC_CPP_VERSION_MAJOR\s+(\d+)\s+#define\s+GRPC_CPP_VERSION_MINOR\s+(\d+)\s+#define\s+GRPC_CPP_VERSION_PATCH\s+(\d+)", rb"grpc-c\+\+/(\d+\.\d+\.\d+)", None),
    "protobuf": ([G + "protocolbuffers/protobuf.git"], lambda v: "v" + v, r"(?:GOOGLE_PROTOBUF_VERSION|PROTOBUF_VERSION)\s+(\d)(\d{3})(\d{3})\b", None, None),
    "cpp-httplib": ([G + "yhirose/cpp-httplib.git"], lambda v: "v" + v, r'CPPHTTPLIB_VERSION\s+"(\d+\.\d+\.\d+)"', rb"cpp-httplib/(\d+\.\d+(?:\.\d+)?)", None),
    "cereal": ([G + "USCiLab/cereal.git"], lambda v: "v" + v, r"CEREAL_VERSION_MAJOR\s+(\d+)[\s\S]{0,40}?CEREAL_VERSION_MINOR\s+(\d+)[\s\S]{0,40}?CEREAL_VERSION_PATCH\s+(\d+)", None, None),
    "log4cplus": ([G + "log4cplus/log4cplus.git"], lambda v: "REL_" + v.replace(".", "_"), r"LOG4CPLUS_VERSION\s+LOG4CPLUS_MAKE_VERSION\s*\((\d+),\s*(\d+),\s*(\d+)\)", None, None),
    "wxwidgets": ([G + "wxWidgets/wxWidgets.git"], lambda v: "v" + v, r"wxMAJOR_VERSION\s+(\d+)\s+#define\s+wxMINOR_VERSION\s+(\d+)\s+#define\s+wxRELEASE_NUMBER\s+(\d+)", None, None),
    "onnxruntime": ([G + "microsoft/onnxruntime.git"], lambda v: f"v{v}.0", r"ORT_API_VERSION\s+(\d+)\b", None, None),
    "tensorflow": ([G + "tensorflow/tensorflow.git"], lambda v: "v" + v, r"TF_MAJOR_VERSION\s+(\d+)\s+#define\s+TF_MINOR_VERSION\s+(\d+)\s+#define\s+TF_PATCH_VERSION\s+(\d+)", None, None),
    "fast-dds": ([G + "eProsima/Fast-DDS.git"], lambda v: "v" + v, r"FAST(?:DDS|RTPS)_VERSION_MAJOR\s+(\d+)\s+#define\s+FAST(?:DDS|RTPS)_VERSION_MINOR\s+(\d+)\s+#define\s+FAST(?:DDS|RTPS)_VERSION_MICRO\s+(\d+)", None, None),
    "yaml-cpp": ([G + "jbeder/yaml-cpp.git"], lambda v: "yaml-cpp-" + v, None, None, None),
    "linux": ([G + "torvalds/linux.git", "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"], lambda v: "v" + re.sub(r"\.0$", "", v), None, rb"Linux version (\d+\.\d+\.\d+)", "linux"),
    "zephyr": ([G + "zephyrproject-rtos/zephyr.git"], lambda v: "v" + v, r"VERSION_MAJOR = (\d+)\s+VERSION_MINOR = (\d+)\s+PATCHLEVEL = (\d+)", rb"Booting Zephyr OS (?:build )?(?:zephyr-)?v?(\d+\.\d+\.\d+)", "zephyr"),
    "u-boot": ([G + "u-boot/u-boot.git"], lambda v: "v" + v, None, rb"U-Boot (20\d\d\.\d\d|1\.\d\.\d)", None),
    "threadx": ([G + "eclipse-threadx/threadx.git"], lambda v: f"v{v}_rel", r"THREADX_MAJOR_VERSION\s+(\d+)\s+#define\s+THREADX_MINOR_VERSION\s+(\d+)\s+#define\s+THREADX_PATCH_VERSION\s+(\d+)", None, None),
}
SPLIT = {"asio", "fmt", "protobuf"}
PRODUCTS = {"openssl": "openssl", "sqlite": "sqlite", "linux": "linux", "ubuntu": "ubuntu", "debian": "debian", "centos": "centos", "rhel": "rhel", "alpine": "alpine-linux", "rocky": "rocky-linux", "almalinux": "almalinux", "amazonlinux": "amazon-linux",
            "freebsd": "freebsd", "yocto": "yocto", "android": "android", "windows-embedded": "windows-embedded", "visual-studio": "visual-studio", "qt": "qt"}


def cycle(product, version, dates):
    """The longest release line in the date table that matches this version, and its last day."""
    table = dates.get(product, {})
    best = max((c for c in table if version == c or version.startswith(c + ".") or product == "openssl" and re.match(re.escape(c) + r"[a-z]*$", version)), key=len, default=None)
    if best:
        return best, table[best]
    if table and re.match(r"\d", version):          # older than everything listed
        num = lambda x: [int(n) for n in re.findall(r"\d+", x)[:3]]
        if num(version) < min(num(c) for c in table):
            return min(table, key=num), "before the listed versions"
    return None, None


def walk(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for n in sorted(files):
            yield os.path.join(base, n)


def find(root):
    """[{name, version, file, line, how, commit}]"""
    out, root = [], os.path.abspath(root)

    def add(name, version, path, line, how, **more):
        if how == "stated in its header":
            parts = re.split(r"[._]", version)
            if name == "poco":
                parts = [str(int(x, 16)) for x in parts]
            if name in SPLIT:                   # 1.018.00 -> 1.18.0
                parts = [str(int(x)) for x in parts]
            version = ".".join(["1", *parts] if name == "onnxruntime" else parts)
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if not any(x["name"] == name and x["version"] == version and x["file"].rsplit("/", 1)[0] == rel.rsplit("/", 1)[0] for x in out):
            out.append(dict({"name": name, "version": version, "file": rel, "line": line, "how": how}, **more))
    for path in walk(root):
        name = os.path.basename(path)
        low = name.lower()
        try:
            size = os.path.getsize(path)
            if low.endswith((".h", ".hpp", ".hh", ".hxx", ".in")) or low in ("version", "makefile"):
                if size > 20_000_000:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                for lib, (_, _, pattern, _, _) in LIBS.items():
                    m = re.search(pattern, text) if pattern else None
                    if m and "@" not in m[0]:
                        add(lib, ".".join(m.groups()), path, text.count("\n", 0, m.start()) + 1, "stated in its header")
                if low == "makefile":
                    m = re.match(r"(?:#[^\n]*\n)*VERSION = (\d+)\nPATCHLEVEL = (\d+)\nSUBLEVEL = (\d+)", text)
                    if m and "KERNELVERSION" in text:
                        add("linux", ".".join(m.groups()), path, 1, "kernel Makefile")
            elif low.endswith(COMPILED) or re.search(r"\.so(\.\d+)+$", low) or "." not in name and size > 4096 and head(path) in (b"\x7fELF", b"MZ\x90\0"):
                if size > 200_000_000:
                    continue
                with open(path, "rb") as fh:
                    data = fh.read()
                for lib, (_, _, _, mark, _) in LIBS.items():
                    m = re.search(mark, data) if mark else None
                    if m:
                        add(lib, m[1].decode(), path, 0, "stated inside the compiled file")
            elif low in ("configure.ac", "configure.in"):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                m = re.search(r"AC_INIT\(\[?([\w.+-]+)\]?\s*,\s*\[?v?(\d+(?:\.\d+)+)", text)
                n = [re.search(rf"m4_define\(\[\w*version_{k}\],\s*\[(\d+)\]", text) for k in ("major", "minor", "micro")]
                who = re.search(r"AC_INIT\(\[?([\w.+-]+)", text)
                if m and m[1].lower() in LIBS:
                    add(m[1].lower(), m[2], path, text.count("\n", 0, m.start()) + 1, "stated in its build script")
                elif all(n) and who and who[1].lower() in LIBS:
                    add(who[1].lower(), ".".join(x[1] for x in n), path, text.count("\n", 0, n[0].start()) + 1, "stated in its build script")
            elif low in ("conanfile.txt", "conanfile.py", "vcpkg.json", "cmakelists.txt", "platformio.ini", "library.json", "idf_component.yml", "west.yml", "meson.build") or low.endswith((".cmake", ".wrap", ".bb")):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    manifest(fh.read(), low, path, add)
            elif low == ".gitmodules":
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                for m in re.finditer(r'\[submodule "[^"]*"\]([^\[]*)', text):
                    where = re.search(r"path\s*=\s*(\S+)", m[1])
                    url = re.search(r"url\s*=\s*(\S+)", m[1])
                    if where and url:
                        p = subprocess.run(["git", "-C", root, "ls-files", "-s", "--", where[1]], capture_output=True, text=True)
                        commit = re.match(r"160000 ([0-9a-f]{40})", p.stdout)
                        add(known(url[1]) or url[1].rstrip("/").split("/")[-1].removesuffix(".git").lower(), commit[1][:12] if commit else "not recorded", path, text.count("\n", 0, m.start()) + 1, "git submodule",
                            **({"commit": commit[1]} if commit else {}))
        except OSError:
            continue
    return out


def head(path):
    with open(path, "rb") as fh:
        return fh.read(4)


def known(url):
    url = url.rstrip("/").removesuffix(".git").lower()
    return next((k for k, v in LIBS.items() if any(url.endswith(r.removesuffix(".git").lower().split("//")[1].split("/", 1)[1]) for r in v[0])), None)


def manifest(text, low, path, add):
    at = lambda m: text.count("\n", 0, m.start()) + 1
    if low.startswith("conanfile"):
        for m in re.finditer(r"""(?:^|["'\s(])([a-z0-9][a-z0-9_.+-]+)/(\[?[~^<>=\d][\w.\-, <>=~^]*\]?)(?:@|["'\s)#]|$)""", text, re.M):
            add({"sqlite3": "sqlite", "libcurl": "curl"}.get(m[1], m[1]), m[2].strip(), path, at(m), "Conan package")
    if low == "vcpkg.json":
        for m in re.finditer(r'"name"\s*:\s*"([\w-]+)"\s*,\s*"version[^"]*"\s*:\s*"([^"]+)"', text):
            add({"sqlite3": "sqlite"}.get(m[1], m[1]), m[2].split("#")[0], path, at(m), "vcpkg package")
    if low == "cmakelists.txt" or low.endswith(".cmake"):
        for m in re.finditer(r"(?:FetchContent_Declare|ExternalProject_Add|CPMAddPackage)\s*\(\s*([\w.-]+)([^)]*)\)", text, re.S | re.I):
            url, tag = re.search(r"(?:GIT_REPOSITORY|URL)\s+\"?(\S+?)\"?\s", m[2] + " "), re.search(r"GIT_TAG\s+\"?([^\s\")]+)", m[2])
            name = known(url[1]) if url else None
            v = tag[1] if tag else "none"
            n = re.search(r"\d+(?:[._]\d+)+[a-z]?", v)
            add(name or m[1].lower(), n[0].replace("_", ".") if n else v, path, at(m), "downloaded by CMake", **({"commit": v} if re.fullmatch(r"[0-9a-f]{40}", v) else {}))
    if low == "platformio.ini":
        for m in re.finditer(r"^\s*(?:lib_deps\s*=\s*)?([\w-]+/[\w .-]+)@\s*([~^]?[\d.]+)", text, re.M):
            add(m[1].split("/")[1].strip().lower(), m[2], path, at(m), "PlatformIO library")
    if low in ("idf_component.yml", "west.yml"):
        for m in re.finditer(r"^\s*-?\s*(?:name:\s*)?([\w/-]+):?\s*\n?\s*(?:version|revision):\s*[\"']?([\w.~^*<>=-]+)", text, re.M):
            add(m[1].split("/")[-1].lower(), m[2], path, at(m), "component manifest")


def ask(url, data=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None, headers={"Content-Type": "application/json", "User-Agent": "cpp-security-defect-testing"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def osv(items):
    """Known vulnerabilities by tag or commit. A library without records is marked as such, never as safe."""
    for x in items:
        lib, ids = LIBS.get(x["name"]), set()
        queries = [{"commit": x["commit"]}] if x.get("commit") else [{"package": {"name": r, "ecosystem": "GIT"}, "version": lib[1](x["version"])} for r in lib[0]] if lib and re.match(r"\d", x["version"]) else []
        if not queries:
            x["lookup"] = "not possible: no exact version or unknown library"
            continue
        try:
            for q in queries:
                token = None
                for _ in range(10):
                    r = ask("https://api.osv.dev/v1/query", dict(q, **({"page_token": token} if token else {})))
                    ids |= {next((a for a in [v["id"], *v.get("aliases", [])] if a.startswith("CVE-")), v["id"]) for v in r.get("vulns", [])}
                    token = r.get("next_page_token")
                    if not token:
                        break
            x["vulnerabilities"] = sorted(ids)
            x["lookup"] = f"{len(ids)} found" if ids else "no records found; that is not proof that there are none"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            x["lookup"] = f"failed: {exc}"


def refresh(dates):
    for key, product in PRODUCTS.items():
        try:
            rows = ask(f"https://endoflife.date/api/{product}.json")
            table = {str(r["cycle"]): r["eol"] if isinstance(r["eol"], str) else "" if r["eol"] is False else "ended, date not given" for r in rows}
            dates[key] = dict(dates.get(key, {}), **table)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            print(f"  dates for {product} not updated: {exc}", file=sys.stderr)
    dates["as_of"] = dt.date.today().isoformat()
    return dates


def load_dates():
    with open(DATES, encoding="utf-8") as fh:
        return json.load(fh)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", nargs="?")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--dates", action="store_true")
    ap.add_argument("--refresh-dates", action="store_true", help="save current support dates into references/support-dates.json")
    ap.add_argument("--out")
    a = ap.parse_args()
    dates = load_dates()
    if a.refresh_dates:
        with open(DATES, "w", encoding="utf-8") as fh:
            json.dump(refresh(dates), fh, indent=1)
        print(f"support dates updated: {dates['as_of']}")
        return 0
    if not a.project or not os.path.isdir(a.project):
        ap.error("give a project folder")
    if a.dates:
        refresh(dates)
    items = find(a.project)
    if a.osv:
        osv(items)
    today, alert = dt.date.today().isoformat(), False
    for x in items:
        product = LIBS[x["name"]][4] if x["name"] in LIBS else None
        line_, end = cycle(product, x["version"], dates) if product else (None, None)
        x["support_ended"] = end if end and (end < today or not end[:1].isdigit()) else None
        x["support_ends"] = end if end and not x["support_ended"] else None
        x["support_checked"] = end is not None
        bad = x.get("vulnerabilities")
        alert = alert or bool(bad or x["support_ended"])
        print(f"  {x['name']} {x['version']}  {x['file']}{':' + str(x['line']) if x['line'] else ''}  ({x['how']})" + (f"  SUPPORT ENDED {x['support_ended']}" if x["support_ended"] else "") +
              (f"  {len(bad)} KNOWN VULNERABILITIES: {', '.join(bad[:6])}{' ...' if len(bad) > 6 else ''}" if bad else f"  [{x['lookup']}]" if a.osv else ""))
    r = {"libraries": items, "vulnerabilities_checked": a.osv, "dates_as_of": dates["as_of"], "dates": {k: v for k, v in dates.items() if isinstance(v, dict)}}
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
    print(f"{len(items)} third-party components found" + ("" if a.osv else ". Known vulnerabilities NOT checked. Add --osv to check."))
    return 1 if alert else 0


if __name__ == "__main__":
    sys.exit(main())
