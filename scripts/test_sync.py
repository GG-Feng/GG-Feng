import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import sync

CODE = "CVE-2099-12345"
ID = "GHSA-2222-3333-4444"
REPO = "example/project"
URL = f"https://github.com/{REPO}/security/advisories/{ID}"


def fixture(state="PUBLISHED", name="GG-Feng"):
    return {"cveMetadata": {"cveId": CODE, "state": state}, "containers": {"cna": {
        "credits": [{"type": "reporter", "value": name}], "references": [{"url": URL}]}}}


class Tests(unittest.TestCase):
    def test_credits(self):
        for name in ["GG-Feng", "@gg-feng", "Oliver (https://github.com/GG-Feng)"]:
            self.assertTrue(sync.official_reporter(fixture(name=name)["containers"]["cna"]))
        for name in ["GG-Feng2", "Somebody @GG-Feng-XYZ", "Oliver Wu", "Other"]:
            self.assertFalse(sync.official_reporter(fixture(name=name)["containers"]["cna"]))
        self.assertFalse(sync.official_reporter({"credits": [{"type": "finder", "value": "GG-Feng"}]}))

    def test_public_only_and_pagination(self):
        credit = {"user": {"id": sync.ACCOUNT}, "type": "reporter", "state": "accepted"}
        item = dict(ghsa_id=ID, html_url=URL, state="published", published_at="2099-05-01",
                    credits_detailed=[credit])
        for change in [dict(state="draft"), dict(withdrawn_at="2099-06-01"),
                       dict(credits_detailed=[dict(credit, state="pending")]),
                       dict(credits_detailed=[dict(credit, type="finder")])]:
            self.assertFalse(sync.reporter({**item, **change}))
        self.assertTrue(sync.reporter(dict(item, credits_detailed=None,
                                            credits=[{"login": "GG-Feng", "type": "reporter"}])))
        with patch.object(sync, "api", return_value=[[dict(item, state="draft")], [item, item]]) as api:
            self.assertEqual(list(sync.advisories({REPO}, set())), [ID])
            self.assertTrue(api.call_args.kwargs["paginate"])

    def test_delta_supersedes_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            def archive(filename, record):
                path = Path(tmp) / filename
                with zipfile.ZipFile(path, "w") as z:
                    z.writestr("cves/" + CODE + ".json", json.dumps(record))
                return path
            base = archive("base.zip", fixture())
            self.assertEqual(sync.read_records([base]), ({CODE}, {CODE: {(REPO, ID)}}))
            for state in ("REJECTED", "RESERVED"):
                update = archive("update.zip", fixture(state))
                self.assertEqual(sync.read_records([base, update]), (set(), {}))
            update = archive("update.zip", fixture(name="Other"))
            self.assertEqual(sync.read_records([base, update]), ({CODE}, {}))

    def test_join_and_dedupe(self):
        record = sync.Advisory(REPO, ID, CODE, "2099-01-01")
        named = {CODE: {(REPO, ID)}}
        self.assertEqual(sync.collect({CODE}, named, {ID: record})[0], (1, 1, 1))
        self.assertEqual(sync.collect({CODE}, {}, {ID: record})[0], (1, 1, 1))
        self.assertEqual(sync.collect(set(), {}, {ID: record})[0], (0, 1, 1))
        self.assertEqual(sync.collect({CODE}, named, {})[0], (1, 0, 0))
        unsynced = sync.Advisory(REPO, ID, "", record.date)
        counts, grouped, extra = sync.collect({CODE}, named, {ID: unsynced})
        self.assertEqual((counts, grouped[REPO][0], extra), ((1, 1, 1), {CODE}, set()))

    def test_new_credit_and_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copy(sync.ROOT / "README.md", root)
            shutil.copytree(sync.ROOT / "assets", root / "assets")
            records = {ID: sync.Advisory(REPO, ID, CODE, "2099-01-01")}
            for codes in [{CODE}, {CODE, "CVE-2099-11111"}, {CODE}]:
                results = sync.collect(codes, {v: {(REPO, ID)} for v in codes}, records)
                sync.render(root, *results, "June 2099")
                readme = (root / "README.md").read_text()
                self.assertIn(f"{len(codes)} published CVE credits", readme)
                self.assertEqual("CVE-2099-11111" in readme, len(codes) > 1)
                self.assertIn(URL, readme)
                for svg in (root / "assets").glob("*.svg"):
                    self.assertIn(f'id="stat-cves">{len(codes):02}</text>', svg.read_text())
                sync.render(root, *results, "June 2099")
                self.assertEqual(readme, (root / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
