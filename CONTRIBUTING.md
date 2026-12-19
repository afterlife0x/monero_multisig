# Contributing

Start with the [examples](README.md) and open a small pull request. Explain the host behavior, compatibility impact and tests. Include a regression test for behavior changes. Use synthetic data with no personal information. Follow [the reporting guide](SECURITY.md) for private issues.

## Local checks

Run `python3 tool/verify.py` from the repository root. Add `--offline` for a populated cache. Use stable Dart and Python 3.10 or later. Install stable Rust with Cargo, rustfmt and Clippy. Run `python3 tool/regtest.py` with a locally installed Monero daemon after the offline checks. The disposable daemon uses only loopback.

## Review checklist

* Keep the public API independent of Cake Wallet and Cupcake.
* Document each change to stored data or protocol messages. Keep existing fixtures readable or include a versioned migration and rollback plan.
* Explain new dependencies and update lockfiles in the same patch. Check the licenses of redistributed code.
* Include platform and tool versions in your test report. Omit local paths, account identifiers and signing information.
* Regenerate the bridge from `flutter_rust_bridge.yaml` with the version in the lockfile when the native interface changes. Keep generated changes in a reviewable commit.
