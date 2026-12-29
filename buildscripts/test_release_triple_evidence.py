"""The reviewed local validator performs pure structural triple-gate checks."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest


SOURCE = Path(__file__).with_name('triple_release_evidence.py')
SPEC = importlib.util.spec_from_file_location('reviewed_triple_release_evidence', SOURCE)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)

TAG = 'RELEASE.2026-12-28T08-34-26Z'
SDK_PIN = 'v8.0.2-0.20261227005821-16355978ebdf'
SDK_COMMIT = '16355978ebdf6dc246b4b45ba6206b07b2634b2d'
KITS_PIN = 'v1.0.0'
KITS_COMMIT = '7ea2b7e3d320b0caaed9daa60c69ad4b38cf967f'
SOURCES = {
    'openstor/dashboard': 'a' * 40,
    'openstor/openstor-cli': 'b' * 40,
    'openstor/openstor': 'c' * 40,
}
DIGESTS = {
    'openstor/dashboard': 'sha256:' + '1' * 64,
    'openstor/openstor-cli': 'sha256:' + '2' * 64,
    'openstor/openstor': 'sha256:' + '3' * 64,
}
HASHES = {'dashboard': '4' * 64, 'cli': '5' * 64, 'server': '6' * 64}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def cleanup():
    return {'status': 'passed', 'errors': [], 'processes': [{'stopped': True}]}


def integration_report(profile):
    report = {
        'status': 'passed',
        'scope': evidence.SCOPES[profile],
        'serverSource': SOURCES['openstor/openstor'],
        'sdkPin': SDK_PIN,
        'binaries': {key: {'sha256': HASHES[key]} for key in evidence.PROGRAMS},
        'identityEvidence': {'sdkPin': 'verified-client-build-info',
                             'serverSource': 'verified-vcs-revision'},
        'storage': 'single-node-four-disk-erasure',
        'scenarios': [],
    }
    if profile == 'settings':
        report['settingsProfile'] = 'v1-protected-settings'
    for scenario in evidence.SCENARIOS:
        row = {
            'scenario': scenario,
            'status': 'passed',
            'processCleanup': cleanup(),
            'checks': ['checked-item-' + str(index) for index in range(10)],
        }
        if profile == 'storage':
            row['writeMetrics'] = {'objects': 1}
        elif profile == 'settings':
            row['settingsMetrics'] = {'profile': 'v1-protected-settings'}
        elif profile == 'features-version-copy':
            row['featureMetrics'] = {'features': 5}
            row['versionCopyMetrics'] = {
                'profile': 'copy-source-version-authorization',
                'confirmedCopies': 1,
                'accessDeniedWithoutDestination': 1,
            }
        elif profile == 'native':
            row['nativeMetrics'] = {
                'iamCreation': 'native user/group/service-account; permission and duplicate-target checks verified',
                'browserTLS': 'verified',
                'storageTLS': 'verified',
                'rootLogin': 'denied',
            }
        else:
            row['relationshipIAMMetrics'] = {
                'capabilityMode': 'required-supported',
                'positiveMutationCoverage': sorted(evidence.RELATIONSHIP_COVERAGE),
                'processCleanup': cleanup(),
            }
        report['scenarios'].append(row)
    return report


def protocol_report():
    return {
        'schemaVersion': 1,
        'passed': True,
        'server': {
            'source': SOURCES['openstor/openstor'],
            'kind': 'release-asset',
            'sourceState': 'clean',
            'binarySHA256': HASHES['server'],
        },
        'clientBinarySHA256': {'cli': HASHES['cli'], 'dashboard': HASHES['dashboard']},
        'checks': [
            {'name': 'range', 'status': 'passed', 'exitCode': 0, 'profiles': [
                {'profile': profile, 'historicalVersionStatus': 206,
                 'restrictedHistoricalStatus': 403}
                for profile in ('single-tls', 'dual-tls')
            ]},
            {'name': 'diagnostics', 'status': 'passed', 'exitCode': 0,
             'reason': 'named-test-ran-and-passed', 'test': 'TestDiagnosticsRealServer'},
            {'name': 'oidc-sts', 'status': 'passed', 'exitCode': 0,
             'reason': 'named-test-ran-and-passed', 'test': 'TestOpenStorSTSIntegration'},
        ],
    }


def oidc_report():
    ca = '7' * 64
    return {
        'status': 'passed',
        'cleanup': 'passed',
        'sdkPin': SDK_PIN,
        'programs': {
            key: {
                'declaredSource': SOURCES[repository],
                'binaryVCSRevision': SOURCES[repository],
                'binaryVCSModified': False,
                'sha256': HASHES[key],
            }
            for key, repository in evidence.PROGRAMS.items()
        },
        'storageTopology': 'single HTTPS S3/Admin listener',
        'browserSiteTopology': 'localhost IdP and 127.0.0.1 Dashboard (different sites)',
        'certificateIdentities': {'primaryCAsha256': ca, 'adminCAsha256': ca},
        'checks': ['check-' + str(index) for index in range(12)] + [
            'Bob saved pre-expiry cookie is rejected after fixed TTL despite successful refresh'],
        'dashboardRefreshEvidence': {
            'waitSeconds': 10, 'idTokenSeconds': 5,
            'keycloakEventsAfter': 2, 'keycloakEventsBefore': 1,
        },
        'browserAcceptance': {
            'status': 'passed',
            'persistentProfile': False,
            'successfulRefreshEventsDelta': 1,
            'browser': 'chromium',
            'checks': [{'name': name, 'status': 'passed'}
                       for name in sorted(evidence.BROWSER_CHECKS)],
        },
        'dashboardAcceptance': 'passed: native and oidc',
        'dashboardFixedExpiryReference': 'reference',
        'keycloak': {'image': 'keycloak:test'},
    }


def fixture():
    reports = {
        'images.json': {
            'passed': True,
            'mode': 'registry-digest',
            'checks': [
                {
                    'repository': repository,
                    'platform': platform,
                    'digest': DIGESTS[repository],
                    'platformDigest': 'sha256:' + '8' * 64,
                    'passed': True,
                }
                for repository in evidence.REPOSITORIES
                for platform in evidence.PLATFORMS
            ],
        },
        'oidc-browser.json': oidc_report(),
    }
    checks = []
    for profile in evidence.PROFILES:
        filename = profile + '.json'
        reports[filename] = protocol_report() if profile == 'real-protocol' else integration_report(profile)
        checks.append({
            'name': profile,
            'status': 'passed',
            'exitCode': 0,
            'report': filename,
            'reportSHA256': digest(repr(reports[filename]).encode()),
        })
    # Report hashes are over canonical JSON bytes in real evidence; tests only
    # compare references, so compute from the same serialized form.
    import json
    encoded = {name: json.dumps(report, sort_keys=True).encode() for name, report in reports.items()}
    report_files = {name: digest(data) for name, data in encoded.items()}
    for row in checks:
        row['reportSHA256'] = report_files[row['report']]
    dependencies = {
        'sdk': {'module': evidence.SDK_MODULE, 'version': SDK_PIN, 'commit': SDK_COMMIT},
        'kits': {'module': evidence.KITS_MODULE, 'version': KITS_PIN, 'commit': KITS_COMMIT},
    }
    releases = {
        repository: {
            'repository': repository,
            'tag': TAG,
            'sourceSHA': SOURCES[repository],
            'assets': {'candidate-asset': '9' * 64},
            'dependencies': copy.deepcopy(dependencies),
            'images': [{'repository': 'ghcr.io/' + repository, 'digest': DIGESTS[repository]}],
            'releaseID': index + 1,
            'releaseNotesSHA256': 'a' * 64,
        }
        for index, repository in enumerate(evidence.REPOSITORIES)
    }
    programs = {
        key: {
            'repository': repository,
            'source': SOURCES[repository],
            'binaryVCSRevision': SOURCES[repository],
            'binaryVCSModified': False,
            'platform': 'linux/amd64',
            'binarySHA256': HASHES[key],
            'sdkPin': SDK_PIN,
            'kitsPin': KITS_PIN,
        }
        for key, repository in evidence.PROGRAMS.items()
    }
    document = {
        'schemaVersion': 1,
        'evidenceKind': 'triple-draft-release',
        'passed': True,
        'publishable': True,
        'tag': TAG,
        'sdkPin': SDK_PIN,
        'kitsPin': KITS_PIN,
        'releases': releases,
        'programs': programs,
        'packagedPrograms': dict(HASHES),
        'reportFiles': report_files,
        'checks': checks,
        'oidcBrowser': {
            'decision': 'required',
            'status': 'passed',
            'exitCode': 0,
            'report': 'oidc-browser.json',
            'reportSHA256': report_files['oidc-browser.json'],
        },
    }
    return document, reports


class TripleEvidenceTests(unittest.TestCase):
    def test_valid_evidence_passes_and_is_not_mutated(self):
        document, reports = fixture()
        before_document, before_reports = copy.deepcopy(document), copy.deepcopy(reports)
        result = evidence.validate_evidence(document, reports)
        self.assertEqual(result['profiles'], evidence.PROFILES)
        self.assertEqual(result['releases'], list(evidence.REPOSITORIES))
        self.assertEqual(document, before_document)
        self.assertEqual(reports, before_reports)

    def test_publication_order_is_explicit_and_non_deadlocking(self):
        self.assertEqual(evidence.PUBLICATION_ORDER,
                         ('openstor/dashboard', 'openstor/openstor-cli', 'openstor/openstor'))
        self.assertEqual(evidence.publication_draft_states('openstor/dashboard'),
                         {'openstor/dashboard': True, 'openstor/openstor-cli': True,
                          'openstor/openstor': True})
        self.assertEqual(evidence.publication_draft_states('openstor/openstor-cli'),
                         {'openstor/dashboard': False, 'openstor/openstor-cli': True,
                          'openstor/openstor': True})
        self.assertEqual(evidence.publication_draft_states('openstor/openstor'),
                         {'openstor/dashboard': False, 'openstor/openstor-cli': False,
                          'openstor/openstor': True})
        with self.assertRaises(ValueError):
            evidence.publication_draft_states('openstor/unknown')

    def test_missing_release_program_or_image_fails_closed(self):
        for mutate in (
            lambda d, r: d['releases'].pop('openstor/dashboard'),
            lambda d, r: d['programs'].pop('cli'),
            lambda d, r: d['packagedPrograms'].update(cli='f' * 64),
            lambda d, r: r['images.json']['checks'].pop(),
            lambda d, r: r['images.json']['checks'][0].update(digest='sha256:' + '0' * 64),
            lambda d, r: d['programs']['cli'].update(sdkPin='v8.0.0'),
            lambda d, r: d['programs']['cli'].update(kitsPin='v1.0.1'),
            lambda d, r: d.update(sdkPin='v8.0.0'),
            lambda d, r: d.update(kitsPin='v1.0.1'),
            lambda d, r: d['releases']['openstor/openstor'].pop('dependencies'),
            lambda d, r: d['releases']['openstor/openstor']['dependencies']['sdk'].update(module='bad'),
            lambda d, r: d['releases']['openstor/openstor']['dependencies']['kits'].update(commit='short'),
            lambda d, r: d['releases']['openstor/openstor']['dependencies']['sdk'].update(commit='b' * 40),
            lambda d, r: d['releases']['openstor/openstor'].update(tag='RELEASE.2026-12-29T08-34-26Z'),
            lambda d, r: d['checks'][0].update(status='failed'),
            lambda d, r: d['checks'][0].update(reportSHA256='0' * 64),
            lambda d, r: d.pop('oidcBrowser'),
            lambda d, r: d['oidcBrowser'].update(decision='omitted'),
            lambda d, r: r['storage.json']['binaries']['server'].update(sha256='0' * 64),
            lambda d, r: r['native.json']['scenarios'][0]['nativeMetrics'].update(rootLogin='allowed'),
            lambda d, r: r['real-protocol.json']['server'].update(kind='module-build'),
            lambda d, r: r['real-protocol.json']['checks'][0].update(profiles=[
                {'profile': 'single-http', 'historicalVersionStatus': 206,
                 'restrictedHistoricalStatus': 403},
                {'profile': 'dual-http', 'historicalVersionStatus': 206,
                 'restrictedHistoricalStatus': 403}]),
            lambda d, r: r['oidc-browser.json']['browserAcceptance']['checks'].pop(),
            lambda d, r: d['checks'][0].update(name='settings'),
        ):
            with self.subTest(mutation=mutate):
                document, reports = fixture()
                mutate(document, reports)
                with self.assertRaises(ValueError):
                    evidence.validate_evidence(document, reports)

    def test_validator_has_no_deleted_console_or_pair_contract(self):
        text = SOURCE.read_text()
        for name in ('console_pair_evidence', 'packagedPrograms ==', 'openstor-console',
                     "('oc'", "'oc', 'console'"):
            self.assertNotIn(name, text)


if __name__ == '__main__':
    unittest.main()
