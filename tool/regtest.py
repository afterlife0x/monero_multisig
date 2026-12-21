#!/usr/bin/env python3
"""Exercise both SDK bindings against a new, offline, disposable local chain."""
import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = '127.0.0.1'


def ephemeral_port():
    with socket.socket() as sock:
        try:
            sock.bind((LOOPBACK, 0))
        except OSError as error:
            raise SystemExit(f'Cannot bind a local test socket: {error}') from error
        return sock.getsockname()[1]


def wait_ready(process, port):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'monerod exited during startup ({process.returncode})')
        connection = http.client.HTTPConnection(LOOPBACK, port=port, timeout=2)
        try:
            body = json.dumps({'jsonrpc': '2.0', 'id': '0', 'method': 'get_block_count'})
            connection.request('POST', '/json_rpc', body, {'Content-Type': 'application/json'})
            response = connection.getresponse()
            result = json.loads(response.read(65536))
            if process.poll() is not None or response.status != 200:
                raise RuntimeError('Test daemon did not start')
            if result.get('result', {}).get('count') != 1:
                raise RuntimeError('Expected a new chain with only the genesis block')
            return
        except (ConnectionError, http.client.HTTPException, TimeoutError):
            time.sleep(0.25)
        finally:
            connection.close()
    raise TimeoutError('Timed out waiting for the local test chain')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--monerod', default='monerod', help='Path to an installed Monero daemon')
    args = parser.parse_args()
    binary = shutil.which(args.monerod)
    if not binary:
        raise SystemExit('Install monerod or supply --monerod PATH')
    subprocess.run([binary, '--version'], check=True, timeout=10)
    port = ephemeral_port()
    library = {'darwin': 'libmonero_multisig_ffi.dylib', 'linux': 'libmonero_multisig_ffi.so',
               'win32': 'monero_multisig_ffi.dll'}[sys.platform]
    rust = ROOT / 'rust'
    path = rust / 'target/release' / library
    if not path.is_file() or not (ROOT / '.dart_tool/package_config.json').is_file():
        raise SystemExit('Run python3 tool/verify.py first')
    env = dict(os.environ, MONEROD_REGTEST_PORT=str(port), MONERO_MULTISIG_DYLIB=str(path),
               CARGO_TARGET_DIR=str(rust / 'target'))
    with tempfile.TemporaryDirectory(prefix='multisig-regtest-') as name:
        work = Path(name)
        config = work / 'regtest.conf'
        config.touch()
        command = [
            binary, '--config-file', str(config), '--non-interactive',
            '--regtest', '--offline', '--fixed-difficulty=1', '--data-dir', name,
            '--rpc-bind-ip', LOOPBACK, '--rpc-bind-port', str(port),
            '--p2p-bind-ip', LOOPBACK, '--no-igd', '--hide-my-port', '--no-zmq',
            '--log-file', str(work / 'monerod.log'),
        ]
        with (work / 'console.log').open('w') as log:
            daemon = subprocess.Popen(command, cwd=work, stdout=log, stderr=subprocess.STDOUT)
            try:
                wait_ready(daemon, port)
                subprocess.run(['dart', 'test/regtest.dart'], cwd=ROOT, env=env,
                               check=True, timeout=1200)
                if daemon.poll() is not None:
                    raise RuntimeError('Local daemon stopped')
                subprocess.run(['cargo', 'test', '--locked', '--offline', '--test', 'regtest',
                                '--', '--ignored', '--test-threads=1'],
                               cwd=rust, env=env, check=True, timeout=1800)
            finally:
                if daemon.poll() is None:
                    daemon.terminate()
                    try:
                        daemon.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        daemon.kill()
                        daemon.wait()
    print('PASS disposable local chain checks')


if __name__ == '__main__':
    main()
