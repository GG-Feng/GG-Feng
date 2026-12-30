"""Refresh public reporter credits. No private advisory data or personal token required."""
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
USER = "GG-Feng"
ACCOUNT = 232615219
PROJECT = r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+"
GHSA = r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
CVE = r"CVE-\d{4}-\d{4,}"
LINK = re.compile(rf"https://github\.com/({PROJECT})/security/advisories/({GHSA})", re.I)
CREDIT = re.compile(r"(?<![\w./-])(?:https?://(?:www\.)?github\.com/|@)GG-Feng(?![\w/-])", re.I)
NAMES = {"nezhahq/nezha": "Nezha", "filebrowser/filebrowser": "File Browser",
         "goharbor/harbor": "Harbor"}
TITLES = {"GHSA-wjpm-hv5w-gxr6": "Registry uploads", "GHSA-3x7c-wf86-mjx6": "Authentication",
          "GHSA-884q-mjcg-86x4": "Scanner"}


@dataclass(frozen=True)
class Advisory:
    repo: str
    code: str
    cve: str
    date: str


def api(endpoint, optional=False, paginate=False):
    flags = ["--paginate", "--slurp"] if paginate else []
    for delay in (0, 2, 6):
        time.sleep(delay)
        result = subprocess.run(["gh", "api", endpoint, *flags], capture_output=True, text=True, timeout=100)
        if not result.returncode:
            return json.loads(result.stdout)
        if optional and any(f"HTTP {s}" in result.stderr for s in (404, 410, 451)):
            return []
    raise RuntimeError("Public GitHub metadata unavailable: " + result.stderr[:180])


def public_projects():
    # Discover new public projects without listing private submissions or monitoring drafts.
    repos = set()
    query = quote(f"involves:{USER} is:public")
    for page in range(1, 11):
        data = api(f"search/issues?q={query}&sort=updated&per_page=100&page={page}")
        for item in data["items"]:
            repo = item["repository_url"].split("/repos/")[-1].lower()
            if re.fullmatch(PROJECT, repo):
                repos.add(repo)
        if len(data["items"]) < 100 or page * 100 >= data["total_count"]:
            break
    return repos


def reporter(advisory):
    if (advisory.get("state") != "published" or not advisory.get("published_at")
            or advisory.get("withdrawn_at")):
        return False
    for credit in advisory.get("credits_detailed") or []:
        user = credit.get("user") or {}
        if (user.get("id") == ACCOUNT and credit.get("type") == "reporter"
                and credit.get("state") == "accepted"):
            return True
    # Some public API responses only expose the public, accepted credits.
    return not advisory.get("credits_detailed") and any(
        c.get("type") == "reporter" and (c.get("login") or "").lower() == USER.lower()
        for c in advisory.get("credits") or [])


def advisories(repos, required):
    found = {}
    for repo in sorted(repos):
        if not re.fullmatch(PROJECT, repo) or repo.split("/")[-1] in (".", ".."):
            raise ValueError("Invalid project identifier")
        # This endpoint uses cursor pagination, not numbered pages.
        endpoint = f"repos/{repo}/security-advisories?state=published&per_page=100"
        for items in api(endpoint, optional=repo not in required, paginate=True):
            for item in items:
                if not reporter(item):
                    continue
                match = LINK.fullmatch(item["html_url"])
                if not match or match[2] != item["ghsa_id"]:
                    raise ValueError("Unexpected advisory URL")
                found[match[2]] = Advisory(match[1].lower(), match[2], item.get("cve_id") or "",
                                           item["published_at"])
    return found


def official_reporter(record):
    for c in record.get("credits") or []:
        value = c.get("value", "").strip()
        if c.get("type") == "reporter" and (value.lower() == USER.lower() or CREDIT.search(value)):
            return True
    return False


def download(asset, folder):
    url = asset["browser_download_url"]
    if not url.lower().startswith("https://github.com/cveproject/cvelistv5/releases/download/"):
        raise ValueError("Unexpected CVE release URL")
    file = folder / Path(asset["name"]).name
    subprocess.run(["curl", "-fsSL", "--retry", "3", "--max-time", "420", "--output",
                    str(file), url], check=True)
    return file


def verified(asset, file):
    h = hashlib.sha256()
    with file.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    if file.stat().st_size != asset["size"] or "sha256:" + h.hexdigest() != asset["digest"]:
        raise ValueError("CVE release verification failed")


def release_files(release, folder, fetch=download):
    assets = [a for a in release["assets"] if a["name"].endswith(".zip")]
    baseline, = [a for a in assets if "_all_CVEs_at_midnight" in a["name"]]
    deltas = [a for a in assets if "_delta_CVEs_at_" in a["name"]]
    if not deltas and not release["tag_name"].endswith("_0000Z"):
        raise ValueError("CVE delta missing")
    for asset in [baseline] + deltas:
        file = fetch(asset, folder)
        verified(asset, file)
        # Some baseline releases wrap cves.zip in a second ZIP.
        with zipfile.ZipFile(file) as z:
            if "cves.zip" in z.namelist():
                file = folder / "unwrapped.zip"
                with z.open("cves.zip") as src, file.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
        yield file


def read_records(files):
    published, named = set(), {}
    for file in files:
        with zipfile.ZipFile(file) as z:
            for entry in z.infolist():
                filename = entry.filename.rsplit("/", 1)[-1]
                if not re.fullmatch(CVE + r"\.json", filename):
                    continue
                record = json.loads(z.read(entry))
                meta = record["cveMetadata"]
                code = meta["cveId"]
                if code + ".json" != filename:
                    raise ValueError("Mismatched CVE ID")
                # A later delta can change a credit or reject an earlier CVE.
                named.pop(code, None)
                if meta["state"] != "PUBLISHED":
                    published.discard(code)
                    continue
                published.add(code)
                cna = record["containers"]["cna"]
                if official_reporter(cna):
                    refs = set()
                    for ref in cna.get("references") or []:
                        link = LINK.fullmatch(ref["url"].split("#")[0].rstrip("/"))
                        if link:
                            refs.add((link[1].lower(), link[2]))
                    named[code] = refs
    return published, named


def collect(published, named, entries):
    """Count each published ID once, with either CNA or linked project reporter credit."""
    groups = {}
    for item in sorted(entries.values(), key=lambda v: v.date, reverse=True):
        ids, links = groups.setdefault(item.repo, (set(), []))
        links.append(item.code)
        if item.cve in published:
            ids.add(item.cve)
    for code, refs in named.items():
        for repo, ghsa in refs:
            if ghsa in entries and entries[ghsa].repo == repo:
                groups[repo][0].add(code)
    assigned = {code for codes, _ in groups.values() for code in codes}
    extra = set(named) - assigned
    counts = (len(assigned | extra), len(entries), len(groups))
    return counts, groups, extra


def cve_link(code):
    return f"[{code}](https://cveawg.mitre.org/api/cve/{code})"


def listing(groups, extra, month):
    names, rows = [], []
    for repo, (ids, ghsas) in groups.items():
        name = NAMES.get(repo, repo.replace("_", r"\_"))
        names.append(name)
        links = [cve_link(code) for code in sorted(ids)]
        for code in ghsas:
            text = TITLES.get(code, "Project advisory" if len(ghsas) == 1 else code)
            links.append(f"[{text}](https://github.com/{repo}/security/advisories/{code})")
        rows.append(f"| **{name}** | {' · '.join(links)} |")
    if extra:
        rows.append("| **Other CVE records** | " + " · ".join(map(cve_link, sorted(extra))) + " |")
    suffix = " · " + ", ".join(names) if len(", ".join(names)) <= 35 else ""
    return "\n".join([f"<summary><b>Reporter credits</b>{suffix}</summary>", "",
                      "| Project | Public records |", "| :--- | :--- |", *rows, "",
                      f"<sub>Public records checked in {month}. Project count covers repositories with published reporter credits.</sub>"])


def replace_one(pattern, value, text):
    result, count = re.subn(pattern, lambda m: value, text)
    if count != 1:
        raise ValueError("Unexpected profile template: " + pattern)
    return result


def render(root, counts, groups, extra, month):
    from xml.etree import ElementTree
    cves, total, projects = counts
    readme = root / "README.md"
    content = readme.read_text()
    start = "<!-- credits:begin -->"
    end = "<!-- credits:end -->"
    if content.count(start) != 1 or content.count(end) != 1:
        raise ValueError("Cannot find credits section")
    before, tail = content.split(start)
    _, after = tail.split(end)
    content = before + start + "\n" + listing(groups, extra, month) + "\n" + end + after
    label = f"{cves} published CVE credits, {total} public advisories, {projects} projects"
    content = replace_one(r"\d+ published CVE credits, \d+ public advisories, \d+ projects", label, content)
    files = {readme: content}
    for asset in ("summit.svg", "summit-mobile.svg"):
        file = root / "assets" / asset
        svg = file.read_text()
        svg = replace_one(r'(?<=<!-- stats-text -->)[^<]+(?=</desc>)', label + ".", svg)
        for metric, value in zip(("cves", "advisories", "projects"), counts):
            # Preserve the original two-digit layout and fit larger future counts.
            width = ' textLength="55" lengthAdjust="spacingAndGlyphs"' if value >= 100 else ''
            svg = replace_one(rf'id="stat-{metric}"[^>]*>\d+</text>',
                              f'id="stat-{metric}"{width}>{value:02}</text>', svg)
        ElementTree.fromstring(svg)
        files[file] = svg
    for file, updated in files.items():
        if updated != file.read_text():
            file.write_text(updated)


def main():
    release = api("repos/CVEProject/cvelistV5/releases/latest")
    snapshot = datetime.strptime(release["tag_name"], "cve_%Y-%m-%d_%H00Z").replace(tzinfo=timezone.utc)
    if (datetime.now(timezone.utc) - snapshot).total_seconds() > 3 * 86400:
        raise RuntimeError("Official CVE snapshot is stale")
    print("Checking", release["tag_name"], flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        published, named = read_records(release_files(release, Path(tmp)))
    if len(published) < 400_000:
        raise RuntimeError("Incomplete CVE baseline")
    previous = {m[1].lower() for m in LINK.finditer((ROOT / "README.md").read_text())}
    referenced = {repo for refs in named.values() for repo, _ in refs}
    repos = public_projects() | previous | referenced
    print(f"Checking {len(repos)} public repositories", flush=True)
    entries = advisories(repos, previous)
    if not entries:
        raise RuntimeError("Empty advisory result, keeping the current profile")
    counts, groups, extra = collect(published, named, entries)
    print("Published CVE credits: %d | Public advisories: %d | Projects: %d" % counts)
    render(ROOT, counts, groups, extra, snapshot.strftime("%B %Y"))


if __name__ == "__main__":
    main()
