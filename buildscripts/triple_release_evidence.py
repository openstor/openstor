"""Pure validation of triple repository draft release evidence; no I/O or processes."""
import re


REPOSITORIES = (
    'openstor/dashboard',
    'openstor/openstor-cli',
    'openstor/openstor',
)
PUBLICATION_ORDER = REPOSITORIES
ACCEPTANCE_REPOSITORY = 'openstor/dashboard'
ACCEPTANCE_WORKFLOW = '.github/workflows/triple-release-acceptance.yml'
ACCEPTANCE_ARTIFACT = 'triple-release-acceptance'
HARNESS_PATH = 'buildscripts/triple_release_acceptance.py'
VALIDATOR_PATH = 'buildscripts/triple_release_evidence.py'
PROGRAMS = {
    'dashboard': 'openstor/dashboard',
    'cli': 'openstor/openstor-cli',
    'server': 'openstor/openstor',
}
SDK_MODULE = 'github.com/openstor/openstor-sdk/v8'
KITS_MODULE = 'github.com/openstor/openstor-kits'
PSEUDO_VERSION = re.compile(
    r'^v[0-9]+\.[0-9]+\.[0-9]+-(?:[0-9A-Za-z.-]+\.)?[0-9]{14}-[0-9a-f]{12}$')
PROFILES = ['storage', 'settings', 'features-version-copy', 'native', 'relationship-iam', 'real-protocol']
PLATFORMS = ('linux/amd64', 'linux/arm64')
SCENARIOS = ['single-tls', 'dual-tls']
SCOPES = {
    'storage': 'read-only-and-writes',
    'settings': 'read-only-and-protected-settings',
    'features-version-copy': 'dashboard-features-and-version-copy',
    'native': 'native-iam-https-read-only',
    'relationship-iam': 'relationship-iam-native',
}
BROWSER_CHECKS = {'different_sites', 'alice_binding_cookie_flags', 'bob_binding_cookie_flags',
                  'alice_cross_site_top_level_callback_binding', 'bob_cross_site_top_level_callback_binding',
                  'alice_ui_session', 'bob_ui_session', 'alice_ui_logout', 'bob_logout_isolation',
                  'bob_session_after_initial_token_expiry', 'fixed_deadline_401'}
RELATIONSHIP_COVERAGE = {'user.lifecycle-parent-service-sts-cascade', 'user.lifecycle-self',
                         'user.rotate-other', 'user.rotate-self', 'disabled-user.rotate',
                         'user.policies', 'group.policies', 'group.status-members-delete',
                         'service-account.status-secret-policy-delete'}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def hash_valid(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def tag_valid(tag):
    return isinstance(tag, str) and re.fullmatch(
        r'RELEASE\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z', tag) is not None


def validate_dependencies(dependencies):
    require(isinstance(dependencies, dict) and set(dependencies) == {'sdk', 'kits'},
            'release library dependencies missing')
    normalized = {}
    for name, module in (('sdk', SDK_MODULE), ('kits', KITS_MODULE)):
        row = dependencies.get(name)
        require(isinstance(row, dict) and row.get('module') == module,
                'invalid ' + name + ' dependency module')
        version, commit = row.get('version'), row.get('commit')
        require(isinstance(version, str) and bool(version.strip()),
                'missing ' + name + ' dependency version')
        require(isinstance(commit, str)
                and re.fullmatch(r'(?:[0-9a-f]{12}|[0-9a-f]{40})', commit) is not None,
                'invalid ' + name + ' dependency commit')
        if PSEUDO_VERSION.fullmatch(version):
            require(commit.startswith(version[-12:]),
                    name + ' dependency commit does not match pseudo-version')
        normalized[name] = {'module': module, 'version': version, 'commit': commit}
    return normalized


def publication_draft_states(repository):
    """Return expected draft states for the fixed dashboard -> CLI -> server order."""
    require(repository in PUBLICATION_ORDER, 'unsupported repository')
    current = PUBLICATION_ORDER.index(repository)
    return {name: index >= current for index, name in enumerate(PUBLICATION_ORDER)}


def check_hashes(report_hashes, programs):
    require(isinstance(report_hashes, dict) and set(report_hashes) == set(programs),
            'child-report-program-set-mismatch')
    require(all(report_hashes[key] == programs[key].get('binarySHA256') for key in programs),
            'child-report-binary-mismatch')


def cleanup_ok(value):
    return (isinstance(value, dict) and value.get('status') == 'passed'
            and value.get('errors') == [] and isinstance(value.get('processes'), list)
            and bool(value['processes']) and all(row.get('stopped') is True for row in value['processes']))


def validate_integration(report, profile, programs):
    require(isinstance(report, dict), 'invalid-integration-report')
    require(profile in SCOPES, 'unknown-profile')
    require(report.get('status') == 'passed', 'fixture-not-passed')
    require(report.get('scope') == SCOPES[profile], 'wrong-or-unsupported-profile')
    require(not report.get('serverPatches'), 'patched-fixture-not-allowed')
    require(report.get('serverSource') == programs['server']['source'], 'child-report-source-mismatch')
    sdk_pin = programs['cli']['sdkPin']
    require(all(programs[key].get('sdkPin') == sdk_pin for key in programs), 'program-sdk-pin-mismatch')
    require(report.get('sdkPin') == sdk_pin, 'child-report-sdk-mismatch')
    binaries = report.get('binaries')
    require(isinstance(binaries, dict), 'child-report-binaries-missing')
    check_hashes({key: row.get('sha256') if isinstance(row, dict) else None
                  for key, row in binaries.items()}, programs)
    require(report.get('identityEvidence') == {'sdkPin': 'verified-client-build-info',
                                               'serverSource': 'verified-vcs-revision'},
            'child-identity-not-clean')
    require(report.get('storage') == 'single-node-four-disk-erasure', 'wrong-storage-fixture')
    scenarios = report.get('scenarios', [])
    require(isinstance(scenarios, list) and len(scenarios) == len(SCENARIOS),
            'missing-or-duplicate-scenarios')
    names = [row.get('scenario') if isinstance(row, dict) else None for row in scenarios]
    require(len(names) == len(set(names)) and set(names) == set(SCENARIOS),
            'missing-or-duplicate-scenarios')
    for row in scenarios:
        require(row.get('status') == 'passed' and cleanup_ok(row.get('processCleanup')),
                'scenario-or-cleanup-failed')
        checks = row.get('checks', [])
        require(isinstance(checks, list) and len(checks) >= 10
                and all(isinstance(item, str) and item for item in checks), 'scenario-checks-missing')
        if profile == 'storage':
            require(isinstance(row.get('writeMetrics'), dict) and bool(row['writeMetrics']),
                    'write-evidence-missing')
        elif profile == 'settings':
            require(report.get('settingsProfile') == 'v1-protected-settings'
                    and row.get('settingsMetrics', {}).get('profile') == 'v1-protected-settings',
                    'settings-profile-unsupported')
        elif profile == 'features-version-copy':
            require(isinstance(row.get('featureMetrics'), dict) and bool(row['featureMetrics']),
                    'feature-evidence-missing')
            metric = row.get('versionCopyMetrics', {})
            require(metric.get('profile') == 'copy-source-version-authorization'
                    and metric.get('confirmedCopies', 0) > 0
                    and metric.get('accessDeniedWithoutDestination', 0) > 0,
                    'version-copy-evidence-missing')
        elif profile == 'native':
            metric = row.get('nativeMetrics', {})
            require(metric.get('iamCreation') ==
                    'native user/group/service-account; permission and duplicate-target checks verified'
                    and metric.get('browserTLS') == 'verified'
                    and metric.get('storageTLS') == 'verified'
                    and metric.get('rootLogin') == 'denied', 'native-profile-unsupported')
        else:
            metric = row.get('relationshipIAMMetrics', {})
            coverage = metric.get('positiveMutationCoverage', [])
            require(metric.get('capabilityMode') == 'required-supported'
                    and isinstance(coverage, list)
                    and set(coverage) == RELATIONSHIP_COVERAGE
                    and len(coverage) == len(RELATIONSHIP_COVERAGE)
                    and cleanup_ok(metric.get('processCleanup')),
                    'relationship-positive-evidence-missing')
    return {'scenarios': names, 'acceptanceGroups': sum(len(row['checks']) for row in scenarios)}


def validate_protocol(report, programs):
    require(isinstance(report, dict), 'invalid-protocol-report')
    require(report.get('schemaVersion') == 1 and report.get('passed') is True, 'protocol-not-passed')
    server = report.get('server')
    require(isinstance(server, dict), 'protocol-server-missing')
    require(server.get('source') == programs['server']['source']
            and server.get('kind') == 'release-asset'
            and server.get('sourceState') == 'clean', 'protocol-source-mismatch')
    clients = report.get('clientBinarySHA256')
    require(isinstance(clients, dict) and set(clients) == {'cli', 'dashboard'},
            'protocol-client-binaries-missing')
    check_hashes({'cli': clients['cli'], 'dashboard': clients['dashboard'],
                  'server': server.get('binarySHA256')}, programs)
    checks = report.get('checks', [])
    require(isinstance(checks, list) and len(checks) == 3
            and all(isinstance(row, dict) for row in checks)
            and {row.get('name') for row in checks} == {'range', 'diagnostics', 'oidc-sts'}
            and all(row.get('status') == 'passed' and row.get('exitCode') == 0 for row in checks),
            'protocol-skipped-or-failed')
    for row in checks:
        if row['name'] != 'range':
            expected = 'TestDiagnosticsRealServer' if row['name'] == 'diagnostics' else 'TestOpenStorSTSIntegration'
            require(row.get('reason') == 'named-test-ran-and-passed' and row.get('test') == expected,
                    'protocol-test-absent-or-skipped')
        else:
            profiles = row.get('profiles', [])
            require(isinstance(profiles, list) and len(profiles) == 2
                    and all(isinstance(p, dict) for p in profiles)
                    and {p.get('profile') for p in profiles} == {'single-tls', 'dual-tls'}
                    and all(p.get('historicalVersionStatus') == 206
                            and p.get('restrictedHistoricalStatus') == 403 for p in profiles),
                    'range-profile-missing')
    return {'protocolChecks': [row['name'] for row in checks]}


def validate_oidc_browser(report, programs):
    require(isinstance(report, dict), 'invalid-oidc-browser-report')
    require(report.get('status') == 'passed' and report.get('cleanup') == 'passed',
            'oidc-or-cleanup-failed')
    child_programs = report.get('programs')
    require(isinstance(child_programs, dict) and set(child_programs) == set(programs),
            'oidc-program-missing')
    sdk_pin = programs['cli']['sdkPin']
    require(all(programs[key].get('sdkPin') == sdk_pin for key in programs), 'program-sdk-pin-mismatch')
    require(report.get('sdkPin') == sdk_pin, 'oidc-sdk-mismatch')
    for name, identity in programs.items():
        child = child_programs[name]
        require(isinstance(child, dict)
                and child.get('declaredSource') == identity['source']
                and child.get('binaryVCSRevision') == identity['source']
                and child.get('binaryVCSModified') is False
                and child.get('sha256') == identity['binarySHA256'],
                'oidc-program-mismatch')
    topology = report.get('storageTopology')
    require(topology in ('single HTTPS S3/Admin listener', 'dual HTTPS S3/Admin listeners'),
            'oidc-topology-missing')
    dual = topology == 'dual HTTPS S3/Admin listeners'
    require(report.get('browserSiteTopology') ==
            'localhost IdP and 127.0.0.1 Dashboard (different sites)', 'oidc-cross-site-missing')
    ca = report.get('certificateIdentities')
    require(isinstance(ca, dict)
            and isinstance(ca.get('primaryCAsha256'), str)
            and isinstance(ca.get('adminCAsha256'), str)
            and bool(re.fullmatch(r'[0-9a-f]{64}', ca['primaryCAsha256']))
            and bool(re.fullmatch(r'[0-9a-f]{64}', ca['adminCAsha256']))
            and (ca['primaryCAsha256'] != ca['adminCAsha256']) == dual,
            'oidc-ca-topology-mismatch')
    checks = report.get('checks', [])
    require(isinstance(checks, list) and len(checks) >= (14 if dual else 13)
            and 'Bob saved pre-expiry cookie is rejected after fixed TTL despite successful refresh' in checks,
            'oidc-fixed-expiry-not-run')
    if dual:
        require('independent Admin HTTPS CA accepted; S3 primary CA is rejected for Admin listener' in checks,
                'oidc-wrong-ca-not-tested')
    refresh = report.get('dashboardRefreshEvidence')
    require(isinstance(refresh, dict)
            and refresh.get('waitSeconds', 0) > refresh.get('idTokenSeconds', 0)
            and refresh.get('keycloakEventsAfter', 0) > refresh.get('keycloakEventsBefore', 0),
            'oidc-provider-refresh-not-observed')
    browser = report.get('browserAcceptance', {})
    require(isinstance(browser, dict) and browser.get('status') == 'passed'
            and browser.get('persistentProfile') is False
            and browser.get('successfulRefreshEventsDelta', 0) > 0
            and bool(browser.get('browser')), 'real-browser-missing')
    rows = browser.get('checks', [])
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
            'browser-check-absent-or-skipped')
    names = [row.get('name') for row in rows]
    require(BROWSER_CHECKS.issubset(names) and len(names) == len(set(names))
            and all(row.get('status') == 'passed' for row in rows),
            'browser-check-absent-or-skipped')
    require(str(report.get('dashboardAcceptance', '')).startswith('passed:')
            and bool(report.get('dashboardFixedExpiryReference'))
            and 'dashboardFixedExpiry' not in report, 'dashboard-profile-not-run')
    return {'browserChecks': len(rows), 'protocolChecks': len(checks),
            'browserVersion': browser['browser'], 'keycloakImage': report['keycloak']['image']}


def validate_release(repository, release, tag):
    require(isinstance(release, dict), 'invalid release record')
    require(release.get('repository') == repository, 'release repository mismatch')
    require(release.get('tag') == tag, 'release tag mismatch')
    validate_dependencies(release.get('dependencies'))
    source = release.get('sourceSHA')
    require(isinstance(source, str) and re.fullmatch(r'[0-9a-f]{40}', source),
            'invalid release source SHA')
    require(type(release.get('releaseID')) is int and release['releaseID'] > 0,
            'invalid release identity')
    require(hash_valid(release.get('releaseNotesSHA256')), 'invalid release notes identity')
    assets = release.get('assets')
    require(isinstance(assets, dict) and bool(assets)
            and all(isinstance(name, str) and name and '/' not in name and '\\' not in name
                    and hash_valid(digest) for name, digest in assets.items()),
            'invalid release asset hashes')
    images = release.get('images')
    require(isinstance(images, list) and len(images) == 1,
            'release must contain exactly one GHCR image')
    row = images[0]
    require(isinstance(row, dict) and row.get('repository') == 'ghcr.io/' + repository
            and isinstance(row.get('digest'), str)
            and re.fullmatch(r'sha256:[0-9a-f]{64}', row['digest']),
            'invalid release image identity')


def validate_images(report, releases):
    require(isinstance(report, dict) and report.get('passed') is True
            and report.get('mode') == 'registry-digest', 'registry image acceptance missing')
    rows = report.get('checks', [])
    expected = {(repository, platform) for repository in REPOSITORIES for platform in PLATFORMS}
    require(isinstance(rows, list) and len(rows) == len(expected)
            and all(isinstance(row, dict) for row in rows)
            and {(row.get('repository'), row.get('platform')) for row in rows} == expected,
            'image architecture not accepted')
    for row in rows:
        require(row.get('passed') is True, 'image platform not accepted')
        expected_digest = releases[row['repository']]['images'][0]['digest']
        require(row.get('digest') == expected_digest, 'image digest differs from release manifest')
        platform_digest = row.get('platformDigest')
        require(isinstance(platform_digest, str)
                and re.fullmatch(r'sha256:[0-9a-f]{64}', platform_digest) is not None,
                'image platform manifest digest missing')


def validate_evidence(document, reports):
    require(isinstance(document, dict), 'invalid acceptance evidence')
    require(type(document.get('schemaVersion')) is int and document['schemaVersion'] == 1
            and document.get('evidenceKind') == 'triple-draft-release'
            and document.get('passed') is True and document.get('publishable') is True,
            'nonpublishable acceptance evidence')
    tag = document.get('tag')
    require(tag_valid(tag), 'invalid evidence tag')
    releases = document.get('releases')
    require(isinstance(releases, dict) and set(releases) == set(REPOSITORIES),
            'triple acceptance releases missing')
    for repository in REPOSITORIES:
        validate_release(repository, releases.get(repository), tag)
    dependencies = validate_dependencies(releases[REPOSITORIES[0]].get('dependencies'))
    for repository in REPOSITORIES[1:]:
        require(validate_dependencies(releases[repository].get('dependencies')) == dependencies,
                'release library pins differ across repositories')
    report_files = document.get('reportFiles')
    require(isinstance(report_files, dict) and 'images.json' in report_files,
            'acceptance raw reports missing')
    for name, digest in report_files.items():
        require(isinstance(name, str) and name.endswith('.json')
                and '/' not in name and '\\' not in name and hash_valid(digest),
                'invalid acceptance report reference')
    require(isinstance(reports, dict) and set(reports) == set(report_files),
            'acceptance report inventory mismatch')
    programs = document.get('programs')
    require(isinstance(programs, dict) and set(programs) == set(PROGRAMS),
            'triple program identities missing')
    sdk_pin = document.get('sdkPin')
    kits_pin = document.get('kitsPin')
    require(isinstance(sdk_pin, str) and bool(sdk_pin.strip()), 'sdk pin missing')
    require(isinstance(kits_pin, str) and bool(kits_pin.strip()), 'kits pin missing')
    require(sdk_pin == dependencies['sdk']['version'], 'sdk pin differs from release dependency')
    require(kits_pin == dependencies['kits']['version'], 'kits pin differs from release dependency')
    packaged = document.get('packagedPrograms')
    require(isinstance(packaged, dict) and set(packaged) == set(PROGRAMS)
            and all(hash_valid(value) for value in packaged.values()),
            'packaged program hashes missing')
    for key, repository in PROGRAMS.items():
        row = programs.get(key)
        require(isinstance(row, dict), 'invalid program identity')
        source = releases[repository]['sourceSHA']
        require(row.get('repository') == repository
                and row.get('source') == source
                and row.get('binaryVCSRevision') == source
                and row.get('binaryVCSModified') is False
                and row.get('platform') == 'linux/amd64'
                and row.get('binarySHA256') == packaged[key]
                and row.get('sdkPin') == sdk_pin
                and row.get('kitsPin') == kits_pin,
                'program evidence mismatch')
    checks = document.get('checks')
    require(isinstance(checks, list) and len(checks) == len(PROFILES)
            and all(isinstance(row, dict) for row in checks)
            and [row.get('name') for row in checks] == PROFILES,
            'required profile not recorded')
    for row in checks:
        require(row.get('status') == 'passed' and row.get('exitCode') == 0,
                'required profile not passed')
        report = row.get('report')
        require(report in report_files and row.get('reportSHA256') == report_files[report],
                'profile report mismatch')
        child = reports[report]
        if row['name'] == 'real-protocol':
            validate_protocol(child, programs)
        else:
            validate_integration(child, row['name'], programs)
    oidc = document.get('oidcBrowser')
    require(isinstance(oidc, dict) and oidc.get('decision') == 'required'
            and oidc.get('status') == 'passed' and oidc.get('exitCode') == 0,
            'OIDC/browser decision missing or not passed')
    report = oidc.get('report')
    require(report in report_files and oidc.get('reportSHA256') == report_files[report],
            'OIDC/browser report mismatch')
    validate_oidc_browser(reports[report], programs)
    validate_images(reports['images.json'], releases)
    return {'profiles': PROFILES[:], 'releases': list(REPOSITORIES)}
