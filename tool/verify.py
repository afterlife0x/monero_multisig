#!/usr/bin/env python3
"""Check this checkout, including the actual completion of asynchronous tests."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAME = 'monero_multisig'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', action='store_true', help='Require pre-populated caches')
    args = parser.parse_args()
    env = dict(os.environ, DART_SUPPRESS_ANALYTICS='true')
    env.pop('FLUTTER_ROOT', None)
    offline = ['--offline'] if args.offline else []

    def run(*cmd, cwd=ROOT, expect=None, timeout=600):
        print('+', *cmd, flush=True)
        result = subprocess.run(cmd, check=True, env=env, cwd=cwd,
                                stdout=subprocess.PIPE if expect else None,
                                timeout=timeout, text=True)
        if expect:
            print(result.stdout, end='', flush=True)
            if expect not in result.stdout.splitlines():
                raise SystemExit('Missing completion marker: ' + expect)

    run('dart', 'pub', 'get', '--enforce-lockfile', *offline)
    config = json.loads((ROOT / '.dart_tool/package_config.json').read_text())
    packages = {p['name'] for p in config['packages']}
    if NAME not in packages or 'flutter' in packages:
        raise SystemExit('Expected a standalone Dart SDK')
    run('dart', 'analyze', '--fatal-infos')
    source = ROOT / 'lib/src'
    paths = ['lib/monero_multisig.dart', 'lib/advanced.dart', 'example', 'test']
    paths.extend(str(p.relative_to(ROOT)) for p in sorted(source.glob('*.dart')))
    paths.append('lib/src/group')
    run('dart', 'format', '--output=none', '--set-exit-if-changed', *paths)
    rust = ROOT / 'rust'
    target = rust / 'target'
    env['CARGO_TARGET_DIR'] = str(target)
    run('cargo', 'fmt', '--all', '--', '--check', cwd=rust)
    locked = ['--locked', *offline, '--jobs', '2']
    run('cargo', 'clippy', '--workspace', '--all-targets', *locked,
        '--', '-D', 'warnings', cwd=rust, timeout=1200)
    run('cargo', 'test', '--workspace', *locked, cwd=rust, timeout=1200)
    run('cargo', 'build', '--release', *locked, '-p', 'monero_multisig_ffi',
        cwd=rust, timeout=1200)
    run('cargo', 'build', '--release', *locked, '-p', 'monero_multisig_core',
        '--example', 'synthetic_chain', cwd=rust, timeout=1200)
    library = {'darwin': 'libmonero_multisig_ffi.dylib', 'linux': 'libmonero_multisig_ffi.so',
               'win32': 'monero_multisig_ffi.dll'}[sys.platform]
    extension = '.exe' if os.name == 'nt' else ''
    env['MONERO_MULTISIG_DYLIB'] = str(target / 'release' / library)
    env['MULTISIG_TEST_CHAIN'] = str(target / 'release/examples' / ('synthetic_chain' + extension))
    run('dart', 'example/ceremony.dart')
    run('dart', 'example/wallet.dart')
    with tempfile.TemporaryDirectory(prefix=NAME + '-') as folder:
        work = Path(folder)
        for suite, marker in [
            ('sdk_test', 'PASS multisig SDK contracts'),
            ('offline_signing', 'PASS synthetic confirmation, locked change and one-block reorganization'),
            ('process_restart', 'PASS both sealed reservations after abrupt signing process exit'),
        ]:
            path = 'test/' + suite + '.dart'
            binary = work / (suite + extension)
            run('dart', path, expect=marker)
            run('dart', 'compile', 'exe', path, '-o', binary)
            run(binary, expect=marker)
        run('dart', 'compile', 'exe', 'test/regtest.dart', '-o', work / ('regtest' + extension))
    print('The two ignored Rust tests and Dart regtest require a disposable monerod.')
    print('PASS', NAME, 'standalone checks')


if __name__ == '__main__':
    main()
