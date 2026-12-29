"""Finds the .NET versions of this computer: SDKs, reference packs, runtimes, and Mono. Nothing is installed or changed."""
import glob
import os
import re
import shutil


def number(v):
    return tuple(int(n) for n in re.findall(r"\d+", v)[:3])


def roots():
    """Folders of .NET installations. DOTNET_ROOTS can name more of them."""
    out = []
    here = shutil.which("dotnet")
    names = [p for p in os.environ.get("DOTNET_ROOTS", "").split(os.pathsep) + [os.environ.get("DOTNET_ROOT", "")] if p]
    names += [os.path.dirname(os.path.realpath(here))] if here else []
    names += ["/usr/lib/dotnet", "/usr/share/dotnet", "/usr/local/share/dotnet", os.path.expanduser("~/.dotnet"), os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "dotnet")]
    for p in names:
        if os.path.isdir(p) and os.path.realpath(p) not in out and os.path.exists(host(p)):
            out.append(os.path.realpath(p))
    return out


def host(root):
    return next((p for p in (os.path.join(root, "dotnet"), os.path.join(root, "dotnet.exe")) if os.path.exists(p)), os.path.join(root, "dotnet"))


def compilers():
    """[(version, folder of the installation, folder with vbc.dll and csc.dll)] with the newest first."""
    out = []
    for r in roots():
        base = os.path.join(r, "sdk")
        for v in os.listdir(base) if os.path.isdir(base) else ():
            folder = os.path.join(base, v, "Roslyn", "bincore")
            if all(os.path.exists(os.path.join(folder, n)) for n in ("csc.dll", "vbc.dll")):
                out.append((v, r, folder))
    return sorted(out, key=lambda x: number(x[0]), reverse=True)


def runtimes():
    """[(version, folder of the installation, folder of the runtime)] with the newest first, one for each release line and place."""
    out = {}
    for r in roots():
        base = os.path.join(r, "shared", "Microsoft.NETCore.App")
        for v in os.listdir(base) if os.path.isdir(base) else ():
            line = ".".join(v.split(".")[:2])
            if line not in out or number(v) > number(out[line][0]):
                out[line] = (v, r, os.path.join(base, v))
    return sorted(out.values(), key=lambda x: number(x[0]), reverse=True)


def references(line, web=False):
    """Files to compile against for a release line such as 8.0: the reference pack, or the runtime itself."""
    for r in roots():
        got = []
        for pack in ["Microsoft.NETCore.App.Ref"] + (["Microsoft.AspNetCore.App.Ref"] if web else []):
            base = os.path.join(r, "packs", pack)
            for v in sorted(os.listdir(base) if os.path.isdir(base) else (), key=number, reverse=True):
                if v.startswith(line + ".") and os.path.isdir(os.path.join(base, v, "ref")):
                    folder = os.path.join(base, v, "ref")
                    folder = os.path.join(folder, sorted(os.listdir(folder))[0])
                    got += [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.endswith(".dll")]
                    break
        if got:
            return got
    for v, r, folder in runtimes():
        if v.startswith(line + "."):
            got = [folder] + ([os.path.join(r, "shared", "Microsoft.AspNetCore.App", v)] if web else [])
            return [os.path.join(f, n) for f in got if os.path.isdir(f) for n in sorted(os.listdir(f)) if n.endswith(".dll") and managed(os.path.join(f, n))]
    return []


def managed(path):
    import binaries
    try:
        with open(path, "rb") as fh:
            return binaries.Pe(fh.read()).net
    except (ValueError, IndexError, OSError, binaries.struct.error):
        return False


def mono():
    """The program that runs Mono, or None. Without the runtime library of Visual Basic, which many packages of Mono leave out, it is of no use here."""
    p = shutil.which("mono")
    base = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(p))), "lib", "mono") if p else ""
    return p if p and (glob.glob(os.path.join(base, "gac", "Microsoft.VisualBasic", "10*", "*.dll")) or os.path.exists(os.path.join(base, "4.5", "Microsoft.VisualBasic.dll"))) else None


def framework():
    """The folder of .NET Framework 4 on Windows, or None."""
    p = os.path.join(os.environ.get("windir", r"C:\Windows"), "Microsoft.NET", "Framework64", "v4.0.30319")
    return p if os.name == "nt" and os.path.exists(os.path.join(p, "mscorlib.dll")) else None


def old_references(folder=None):
    """Files to compile against for .NET Framework 4: from Windows, or from Mono."""
    if folder:
        got = [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.lower().endswith(".dll") and n.lower().startswith(("mscorlib", "system.", "microsoft.csharp", "microsoft.visualbasic.dll"))]
        return [p for p in got if managed(p)]
    base = "/usr/lib/mono" if os.path.isdir("/usr/lib/mono") else os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("mono") or "/"))), "lib", "mono")
    for v in ("4.8-api", "4.7.2-api", "4.7.1-api", "4.7-api", "4.6.2-api", "4.6-api", "4.5"):
        p = os.path.join(base, v)
        if os.path.exists(os.path.join(p, "mscorlib.dll")):
            return [os.path.join(f, n) for f in (p, os.path.join(p, "Facades")) if os.path.isdir(f) for n in sorted(os.listdir(f)) if n.endswith(".dll")]
    return []

