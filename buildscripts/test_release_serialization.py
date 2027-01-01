"""Pin publication/promotion lock scopes in server-only release workflows, offline."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
GROUP = "openstor-stable-promotion"


def job_block(text, name):
    pattern = rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)"
    matches = re.findall(pattern, text)
    if len(matches) != 1:
        raise AssertionError(f"expected exactly one {name} job")
    return matches[0]


def literal_concurrency(text, indent):
    prefix = " " * indent
    pattern = rf"(?m)^{prefix}concurrency:\n((?:^{prefix}  [^\n]+\n?)+)"
    matches = re.findall(pattern, text)
    if len(matches) != 1:
        raise AssertionError("expected exactly one literal concurrency mapping at this scope")
    result = {}
    for line in matches[0].splitlines():
        key, value = line.strip().split(":", 1)
        if key in result:
            raise AssertionError("duplicate concurrency key")
        result[key] = value.strip()
    return result


class ReleaseSerializationTests(unittest.TestCase):
    def setUp(self):
        self.release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.promotion = (WORKFLOWS / "promote-release.yml").read_text(encoding="utf-8")
        self.publication = (WORKFLOWS / "publish-release.yml").read_text(encoding="utf-8")
        self.stage = job_block(self.release, "release")

    def test_publication_promotion_and_draft_staging_share_one_global_lock(self):
        publication = literal_concurrency(self.publication.split("\njobs:\n")[0], 0)
        promotion = literal_concurrency(self.promotion.split("\njobs:\n")[0], 0)
        self.assertEqual(publication["group"], GROUP)
        self.assertEqual(publication, promotion)
        self.assertEqual(literal_concurrency(self.stage, 4), publication)
        self.assertNotIn("${{", publication["group"])

    def test_global_lock_does_not_cancel_running_or_replace_pending_work(self):
        for text, indent in ((self.stage, 4),
                             (self.publication.split("\njobs:\n")[0], 0),
                             (self.promotion.split("\njobs:\n")[0], 0)):
            with self.subTest(indent=indent):
                concurrency = literal_concurrency(text, indent)
                self.assertEqual(concurrency["cancel-in-progress"], "false")
                self.assertEqual(concurrency["queue"], "max")

    def test_build_workflow_never_publishes_latest_or_promotes(self):
        self.assertIsNone(re.search(r"(?m)^    if:", self.stage))
        self.assertNotIn("--draft=false", self.release)
        self.assertNotIn("--latest ", self.release)
        self.assertIn("--latest=false", self.release)
        self.assertNotIn("promote_latest", self.release)
        self.assertNotIn("promote-release.yml", self.release)
        self.assertNotIn("publish-release.yml", self.release)
        self.assertNotRegex(self.release, r"(?m)^  promote:")

    def test_outer_build_lock_is_distinct_and_build_jobs_stay_outside_global_lock(self):
        outer = literal_concurrency(self.release.split("\njobs:\n")[0], 0)
        self.assertNotEqual(outer["group"], GROUP)
        self.assertIn("release-", outer["group"])
        self.assertNotIn("workflow_call:", self.promotion)
        self.assertNotIn("workflow_call:", self.publication)
        self.assertNotIn("concurrency:", job_block(self.promotion, "promote"))
        self.assertNotIn("concurrency:", job_block(self.publication, "publish"))
        for name in ("prepare", "binaries", "docker"):
            with self.subTest(job=name):
                self.assertNotIn(GROUP, job_block(self.release, name))
        self.assertIn("needs: [prepare, binaries, docker]", self.stage)

    def test_draft_mutations_are_inside_the_locked_staging_job(self):
        pattern = r"gh release (?:create|upload|edit)\b"
        self.assertEqual(len(re.findall(pattern, self.release)), 3)
        self.assertEqual(len(re.findall(pattern, self.stage)), 3)
        self.assertRegex(self.stage, r"gh release create[\s\S]*--draft")
        self.assertNotIn("--draft=false", self.stage)
        # Staging must verify the uploaded draft before exiting its lock.
        verify_download = self.stage.index('gh release download "$RELEASE_TAG"')
        upload = self.stage.index("gh release upload")
        self.assertLess(upload, verify_download)

    def test_promotion_requires_published_release_and_monotonic_ordering(self):
        steps = job_block(self.promotion, "promote")
        self.assertIn('if: github.ref == \'refs/heads/main\'', steps)
        self.assertIn('python3 buildscripts/release-promotion.py "$RELEASE_TAG" --validate-tag', steps)
        self.assertIn('python3 buildscripts/release-promotion.py "$RELEASE_TAG" \\', steps)
        self.assertNotIn("publish-release.yml", self.promotion)
        self.assertNotIn("--draft=false", self.promotion)
        self.assertNotIn("gh release upload", self.promotion)
        self.assertNotIn("gh release create", self.promotion)
        # Monotonic plan check precedes all latest alias writes.
        plan_idx = steps.index("promotion-plan.json")
        verify_idx = steps.index("Verify all immutable version tags before changing any aliases")
        alias_idx = steps.index('imagetools create --tag "$repository:latest"')
        github_latest_idx = steps.index('gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --latest')
        self.assertLess(plan_idx, verify_idx)
        self.assertLess(verify_idx, alias_idx)
        self.assertLess(alias_idx, github_latest_idx)

    def test_release_checks_discover_this_regression(self):
        checks = (WORKFLOWS / "release-checks.yml").read_text(encoding="utf-8")
        self.assertIn("-p 'test_release_*.py'", checks)


if __name__ == "__main__":
    unittest.main()
