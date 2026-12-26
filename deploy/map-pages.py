#!/usr/bin/python3 -I
"""Digests of the pages, scripts and styles that BlueMap and Dynmap publish.
map-pages.py <file>: adds the new ones. Those already there stay: people take
their time to update."""
import hashlib, io, json, os, re, sys, urllib.request, zipfile

HAS = (".html", ".js", ".css")
MOST = 40 * 1024 * 1024

def get(url):
    assert url.startswith(("https://api.modrinth.com/", "https://cdn.modrinth.com/")), url
    ask = urllib.request.Request(url, headers={"User-Agent": "map-pages/1.0"})
    with urllib.request.urlopen(ask, timeout=60) as r:
        b = r.read(MOST + 1)
    assert len(b) <= MOST, "too big"
    return b

def digests(jar, project):
    with zipfile.ZipFile(io.BytesIO(jar)) as z:
        if project == "bluemap":
            inner = next(n for n in z.namelist() if n.endswith("bluemap/webapp.zip"))
            with zipfile.ZipFile(io.BytesIO(z.read(inner))) as w:
                return {hashlib.sha256(w.read(n)).hexdigest() for n in w.namelist() if n.endswith(HAS)}
        names = [n for n in z.namelist() if n.startswith("extracted/web/") and n.endswith(HAS)]
        return {hashlib.sha256(z.read(n)).hexdigest() for n in names}

def main(path):
    seen_at = path + ".seen"
    known = set(open(path).read().split()) if os.path.exists(path) else set()
    seen = set(open(seen_at).read().split()) if os.path.exists(seen_at) else set()
    failed = False
    for project, versions in (("bluemap", 12), ("dynmap", 6)):
        picked = {}
        for v in json.loads(get(f"https://api.modrinth.com/v2/project/{project}/version")):
            # The pages of BlueMap are the same for every loader; Dynmap writes
            # its build in them
            base = re.sub(r"-[a-z]+$", "", v["version_number"])
            if base in picked or len(picked) < versions:
                files = picked.setdefault(base, [])
                if project == "dynmap" or not files:
                    files.append(v["files"][0])
        for f in (f for files in picked.values() for f in files):
            sha = f["hashes"]["sha512"]
            if sha in seen:
                continue
            try:
                jar = get(f["url"])
                assert hashlib.sha512(jar).hexdigest() == sha, "damaged"
                known |= digests(jar, project)
                seen.add(sha)
            except Exception as e:
                failed = True
                print(f"{f['filename']}: {e}", file=sys.stderr)
    for name, all_ in ((path, known), (seen_at, seen)):
        with open(name + ".new", "w") as out:
            out.write("\n".join(sorted(all_)) + "\n")
        os.chmod(name + ".new", 0o644)
        os.replace(name + ".new", name)
    print(len(known), "pages from", len(seen), "files")
    sys.exit(failed)

main(sys.argv[1])
