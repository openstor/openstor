"""Exercise the three-repository publication order without network access."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('triple_stage', ROOT / 'buildscripts/release-stage.py')
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)

TAG = 'RELEASE.2026-12-28T08-34-26Z'
TARGET = 'openstor/openstor-cli'
EXPECTED_ORDER = ('openstor/dashboard', 'openstor/openstor-cli', 'openstor/openstor')


def snapshots():
    return {
        repository: {
            'repository': repository,
            'tag': TAG,
            'sourceSHA': str(index + 1) * 40,
            'assets': {'asset': 'a' * 64},
            'images': [{'repository': 'ghcr.io/' + repository, 'digest': 'sha256:' + 'b' * 64}],
            'releaseID': index + 1,
            'releaseNotesSHA256': 'c' * 64,
        }
        for index, repository in enumerate(EXPECTED_ORDER)
    }


class TriplePublicationTests(unittest.TestCase):
    def invoke(self, repository, actual_state, evidence=None):
        snap = snapshots()
        evidence = evidence or {
            'tag': TAG,
            'releases': snap,
            'packagedPrograms': {'dashboard': 'd' * 64, 'cli': 'e' * 64, 'server': 'f' * 64},
        }
        calls = []
        writes = []

        def snapshot(name, tag, destination, draft=True):
            calls.append((name, draft))
            if actual_state[name] != draft:
                raise ValueError('unexpected release publication state')
            return snap[name]

        def verify_images(release):
            self.assertEqual(release['tag'], TAG)

        def packaged_hashes(directory, name, tag):
            key = {'openstor/dashboard': 'dashboard', 'openstor/openstor-cli': 'cli',
                   'openstor/openstor': 'server'}[name]
            return {key: {'dashboard': 'd' * 64, 'cli': 'e' * 64, 'server': 'f' * 64}[key]}

        def command(args, binary=False, write=False):
            writes.append((args, write))
            return ''

        env = {'GITHUB_REF': 'refs/heads/main', 'GITHUB_REPOSITORY': repository}
        with tempfile.TemporaryDirectory(), patch.dict(os.environ, env, clear=False), \
                patch.object(stage, 'verified_attestation', return_value=evidence), \
                patch.object(stage, 'snapshot', side_effect=snapshot), \
                patch.object(stage, 'verify_images', side_effect=verify_images), \
                patch.object(stage, 'packaged_hashes', side_effect=packaged_hashes), \
                patch.object(stage, 'command', side_effect=command):
            stage.publish(repository, TAG, '12345', 'a' * 64)
        return calls, writes

    def test_fixed_order_has_no_deadlock_when_all_drafts_exist_first(self):
        for repository, state in (
            ('openstor/dashboard', {'openstor/dashboard': True, 'openstor/openstor-cli': True,
                                    'openstor/openstor': True}),
            (TARGET, {'openstor/dashboard': False, 'openstor/openstor-cli': True,
                      'openstor/openstor': True}),
            ('openstor/openstor', {'openstor/dashboard': False, 'openstor/openstor-cli': False,
                                   'openstor/openstor': True}),
        ):
            with self.subTest(repository=repository):
                calls, writes = self.invoke(repository, state)
                first_pass = calls[:3]
                self.assertEqual(tuple(name for name, _ in first_pass), EXPECTED_ORDER)
                self.assertEqual(tuple(draft for _, draft in first_pass),
                                 tuple(state[name] for name in EXPECTED_ORDER))
                self.assertEqual(len(calls), 6)
                self.assertEqual(writes, [(['gh', 'release', 'edit', TAG, '--repo', repository,
                                            '--draft=false', '--latest=false'], True)])

    def test_out_of_order_publication_is_refused_without_mutation(self):
        for repository, state in (
            (TARGET, {'openstor/dashboard': True, 'openstor/openstor-cli': True,
                      'openstor/openstor': True}),
            ('openstor/openstor', {'openstor/dashboard': False, 'openstor/openstor-cli': True,
                                   'openstor/openstor': True}),
            ('openstor/dashboard', {'openstor/dashboard': False, 'openstor/openstor-cli': True,
                                    'openstor/openstor': True}),
        ):
            with self.subTest(repository=repository):
                with self.assertRaises(ValueError):
                    self.invoke(repository, state)

    def test_changed_accepted_bytes_or_programs_refuse_publication(self):
        state = {'openstor/dashboard': True, 'openstor/openstor-cli': True,
                 'openstor/openstor': True}
        evidence = {
            'tag': TAG,
            'releases': snapshots(),
            'packagedPrograms': {'dashboard': 'd' * 64, 'cli': '0' * 64, 'server': 'f' * 64},
        }
        with self.assertRaisesRegex(ValueError, 'program hashes'):
            self.invoke('openstor/dashboard', state, evidence)
        evidence = {
            'tag': TAG,
            'releases': snapshots(),
            'packagedPrograms': {'dashboard': 'd' * 64, 'cli': 'e' * 64, 'server': 'f' * 64},
        }
        evidence['releases']['openstor/openstor-cli'] = dict(
            evidence['releases']['openstor/openstor-cli'], releaseID=999)
        with self.assertRaisesRegex(ValueError, 'release changed after acceptance'):
            self.invoke('openstor/dashboard', state, evidence)


if __name__ == '__main__':
    unittest.main()
