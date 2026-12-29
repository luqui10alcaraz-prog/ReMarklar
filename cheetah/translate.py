#!/usr/bin/env python3
"""Every program and library of Mac OS X 10.0.3 for Intel processors, in seconds: lists the programs of the disc and gives them to TenLives' own
translator (tools/recomp/native, made with build.sh), which writes Intel code directly, without a compiler or a linker (Dec 25: before, half an hour).

  libraries    cheetah/shared-libraries.txt -> build/cheetah/shared/libs.img, once for all programs
  installer    cheetah/recomp.list -> build/cheetah/recomp/i386/          (from the disc's own files, with the installer's changes)
  system       cheetah/hd-relink/relink_map.json -> build/cheetah/{recomp,recomp-hd,recomp-plugins}/i386/, every other one -> recomp-rc/progs/
  old apps     cheetah/cfm/containers.txt (Internet Explorer, StuffIt, ...) -> build/cheetah/cfm/i386/LaunchCFMApp
  cheetah/hints/   entry points (.roots) and more libraries (.libs) of single programs, and our changes to them (.cpatch, compiled: .patch.o)
Also writes build/install.pairs: finished program <tab> where it goes on the new system.   usage: translate.py [--list]"""
import json, os, struct, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); os.chdir(ROOT)
B = "build/cheetah"; CD = "sysroot/cheetah-10.0.3"; FULL = CD + "-full"; N = "tools/recomp/native"; HINTS = "cheetah/hints/"
PIII = "--pentium3" in sys.argv
OUTPUT = "build/c600" if PIII else "build"
if PIII:
    B = OUTPUT + "/cheetah"
    HINTS = OUTPUT + "/hints/"
CFM = "/System/Library/Frameworks/Carbon.framework/Versions/A/Support/LaunchCFMApp"
NOTPUT = ("/Support/ATSServer", "/Support/LaunchCFMApp", "/usr/libexec/ppcx-launch")		# these have their own line in stage_system.py
LAUNCH = FULL + "/usr/libexec/ppcx-launch"


def programs():
    """every PowerPC program of the installed system: {path: [other names of the same file]}"""
    out = {}; seen = {}
    def walk(d):
        for e in sorted(os.scandir(d), key=lambda e: e.name):
            if e.is_dir(follow_symlinks=False): walk(e.path); continue
            if not e.is_file(follow_symlinks=False): continue
            s = e.stat(follow_symlinks=False)
            if s.st_size < 4096: continue
            f = os.open(e.path, os.O_RDONLY); h = os.read(f, 16); os.close(f)
            if h[:4] != b"\xfe\xed\xfa\xce" or h[12:16] != b"\0\0\0\2": continue
            p = e.path[len(FULL):]
            if s.st_ino in seen: out[seen[s.st_ino]].append(p)
            else: seen[s.st_ino] = p; out[p] = []
    walk(FULL); out.pop("/mach_kernel", None); out.pop(CFM, None); return out


def jobs():
    """[(sysroot, program, where its hints are, finished file)], {path on the new system: finished file}"""
    J = {}; pairs = {}; own = set()
    def add(sysroot, path, group, base, out): J.setdefault(out, (sysroot, path, f"{HINTS}{group}/{base}", out))
    for l in open("cheetah/recomp.list"):
        p = l.split("|")[0].strip()
        if p and p[0] != "#": n = os.path.basename(p); add(CD, p, "recomp", n, f"{B}/recomp/i386/{n}")
    for e in json.load(open("cheetah/hd-relink/relink_map.json")):
        g = e["dir"][len("build/cheetah/"):]
        if g.startswith("recomp-all"): continue
        out = f"{B}/{g}/i386/{e['name']}"; add(CD if g == "recomp" else FULL, e["hd"], g, e["name"], out); own.add(e["hd"]); pairs[e["hd"]] = out
    for p, more in programs().items():
        if own.issuperset([p] + more): continue
        k = p.strip("/").replace("/", "__"); n = os.path.basename(p); out = f"{B}/recomp-rc/progs/{k}/i386/{n}"; add(FULL, p, f"recomp-rc/progs/{k}", n, out)
        for x in [p] + more:
            if x not in own: pairs[x] = out
    add(FULL, CFM, "cfm", "LaunchCFMApp", B + "/cfm/i386/LaunchCFMApp")
    return list(J.values()), {d: s for d, s in pairs.items() if not d.endswith(NOTPUT)}


def added_apps():
    """The apps the user added that are made like Internet Explorer (Code Fragment Manager): [(folder or file, where it is, its place on the new system)].
    They are translated together with it. In the way for all other apps (translate-app) every calculation with fractions and the beginning of most
    functions goes through the interpreter: iTunes and iMovie were too slow to use (Dec 27). build_release.py writes the list; 24 MB at most,
    because there is room for 128 MB of such programs and their data."""
    out = []; size = 0; p = B + "/translate-work/added"
    for l in open(p, encoding="utf8", errors="surrogateescape").read().split("\0") if os.path.isfile(p) else []:
        if not l: continue
        at, to = l.split("\n"); n = os.path.getsize(at) if os.path.isfile(at) else sum(os.path.getsize(os.path.join(d, x)) for d, _, fs in os.walk(at) for x in fs if old_style(os.path.join(d, x)))
        if size + n > 24 << 20: continue
        size += n; out.append(("file" if os.path.isfile(at) else "folder", at, to))
    return out
def old_style(p):
    try:
        with open(p, "rb") as f: return f.read(12) == b"Joy!peffpwpc"
    except OSError: return False


def main():
    t = time.time()
    if PIII and not os.path.isfile(OUTPUT + "/tx"):
        sys.exit("Build the Pentium III translator with bash cheetah/bios/build.sh first")
    if not os.path.isfile(LAUNCH): subprocess.run([sys.executable, "-I", "tools/ppcx/make_launcher.py", FULL, LAUNCH], check=True)
    J, pairs = jobs(); missing = [f"{s}{p}" for s, p, _, _ in J if not os.path.isfile(s + p)]
    if missing: sys.exit(f"not on the disc: {missing[:5]}")
    if "--list" in sys.argv: print("\n".join("\t".join(j) for j in J)); return
    if not PIII and os.path.isfile(N + "/build.sh") and os.path.isfile(N + "/tx.c"): subprocess.run(["zsh", N + "/build.sh"], check=True)
    W = B + "/translate-work"; os.makedirs(W, exist_ok=True); os.makedirs(B + "/shared", exist_ok=True)
    for *_, o in J: os.makedirs(os.path.dirname(o), exist_ok=True)
    with open(W + "/jobs", "w", encoding="utf8", errors="surrogateescape") as f: f.write("".join(f"{i}\t" + "\t".join(j) + "\n" for i, j in enumerate(J)))
    with open(W + "/roots", "w") as o:
        for d, _, fs in os.walk(HINTS):
            for f in sorted(fs):
                if f.endswith(".roots"): o.write(open(d + "/" + f).read() + "\n")
    print(f"{len(J)} programs listed ({time.time() - t:.1f} s)", flush=True)
    kit = os.path.isfile("prebuilt/host/tx") and not os.path.isfile(N + "/tx.c"); tx, rt = ("prebuilt/host/tx", "prebuilt/rt") if kit else (N + "/bin/tx", N + "/bin/rt")
    if PIII:
        tx, rt = OUTPUT + "/tx", OUTPUT + "/rt"
    def translate(cfm):
        return subprocess.run([tx, "--roots", W + "/roots", "--rt", rt, "--libs", B + "/shared/libs.img", "--cfm", cfm, FULL, "cheetah/shared-libraries.txt", "--batch", W + "/jobs", "-"],
                              env=dict({k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "TX_JOBS")})).returncode
    done = 1; A = added_apps(); CF = "cheetah/cfm/containers.txt"
    if A:
        with open(CF) as f, open(W + "/containers.txt", "w", encoding="utf8", errors="surrogateescape") as o: f = f.read(); o.write(f + ("" if f.endswith("\n") else "\n") + "".join(f"{kind} {to}\n" for kind, _, to in A))
        links = []
        try:
            for _, at, to in A:
                if not os.path.lexists(FULL + to): os.makedirs(os.path.dirname(FULL + to), exist_ok=True); os.symlink(os.path.abspath(at), FULL + to); links.append(FULL + to)
            done = translate(W + "/containers.txt")
        finally:
            for l in links: os.unlink(l)
        print(f"{len(A)} added apps translated with the system" if not done else "the added apps could not be translated with the system: they keep the slower way", flush=True)
    if done: done = translate(CF)
    if done: sys.exit(f"the translator stopped ({done})")
    bad = [o for *_, o in J if not os.path.isfile(o) or os.path.getmtime(o) < t - 2]
    if bad: sys.exit(f"{len(bad)} programs were not translated: {bad[:4]}")
    with open(OUTPUT + "/install.pairs", "w", encoding="utf8", errors="surrogateescape") as f: f.write("".join(f"{s}\t{d}\n" for d, s in sorted(pairs.items())))
    with open(OUTPUT + "/install.paths", "w", encoding="utf8", errors="surrogateescape") as f: f.write("".join(d + "\n" for d in sorted(pairs)))
    print(f"124 libraries and {len(J)} programs translated, {sum(os.path.getsize(o) for *_, o in J) / 1e6:.0f} MB, {len(pairs)} places to put them ({time.time() - t:.1f} s)")


if __name__ == "__main__": main()
