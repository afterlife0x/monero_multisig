# Monero Multisig

Monero Multisig is a native Dart and Rust SDK for creating threshold groups, scanning a chain and coordinating payments. The host supplies authenticated links, protected storage, user approval and access to a Monero node. Use disposable groups with this development preview.

The [Cake Wallet walkthrough](docs/cake-wallet.md) shows group creation and payment approval in the integrated [afterlife0x fork](https://github.com/afterlife0x/cake_wallet/tree/main).

Start with the [local simulation](#run-a-local-simulation) to try the package. For review, use the [code map](CODE-MAP.md) and [audit guide](AUDIT.md).

## Run a local simulation

Use Dart and a Rust toolchain compatible with the manifests. The commands below target macOS and use the default Cargo target directory.

```sh
dart pub get
cargo build --manifest-path rust/Cargo.toml --release --locked -p monero_multisig_ffi
export MONERO_MULTISIG_DYLIB="$PWD/rust/target/release/libmonero_multisig_ffi.dylib"
dart example/ceremony.dart
dart example/wallet.dart
dart test/sdk_test.dart
cargo build --manifest-path rust/Cargo.toml --release --locked -p monero_multisig_core --example synthetic_chain
export MULTISIG_TEST_CHAIN="$PWD/rust/target/release/examples/synthetic_chain"
dart test/offline_signing.dart
dart test/process_restart.dart
cargo test --manifest-path rust/Cargo.toml --workspace --locked
```

[The example](example/ceremony.dart) creates two temporary devices and a 2-of-2 group. Its in-memory links, test keys, automatic approvals and transient records are for simulation only. The test restores one member under a new wrapping key, checks the stagenet address and completes an interrupted commitment exchange.

## Primary interface

Import `package:monero_multisig/monero_multisig.dart`.

1. Await `MoneroMultisig.initialize` once per isolate. Supply the trusted native library path for a standalone host. The mobile plugin uses its bundled loader. Keep generated bindings, native code and flutter_rust_bridge 2.11.1 together.
2. Authenticate the user before opening a vault. Prefer `MultisigVault.claim` with a one-use token deposited by a native provider. `fromKey` copies key material across managed and bridge memory. Wiping the input cannot erase those copies.
3. Create a group with one ordered, authenticated `GroupLink` per other device, or join and review the proposed threshold and size. Supported groups have 2 ≤ threshold ≤ members ≤ 16. Configure host deadlines and close links on failure.
4. The save callback must commit the entire `MemberRecord` atomically before returning. The first call saves encrypted device and group records before the local commitment leaves. Later calls update the signatures. Retain incomplete records after interruption. Use `complete` with another member to recover missing confirmations.
5. Use `inspect` and compare the entire fingerprint, threshold and membership with every participant. `address` requires all peer commitments and an explicit confirmation. Check the selected network independently. A completed exchange alone cannot authenticate a roster.
6. Call `backup` to encrypt one member's records with a strong independent passphrase. Version-one metadata includes network, restore height, name and commitments. SDK exports require renewed user verification. `restore` returns the new sealed record and metadata. Save these before closing. Rescan from the restore height and reconcile pending payments with other participants before signing.
7. Close the vault on lock. A vault permits one operation at a time. Closing refuses new work, and ongoing work may finish before the native key is released. The host must cancel transport waits. Prevent simultaneous writers across vaults, processes and devices.

## Wallet synchronization and payments

[The wallet example](example/wallet.dart) initializes a sealed wallet, uses an in-memory RPC fixture with no new blocks and reopens the saved state. [The payment test](test/regtest.dart) demonstrates two signers on a disposable local chain. Its automated approvals belong only in the test.

Create a `MultisigWallet` with the unlocked vault, a complete `MemberRecord`, a fixed network and a `WalletStorage` implementation. The SDK opens, verifies and releases native handles for each operation. The host must authenticate access and independently verify the group fingerprint before starting a payment.

| Method | Host contract |
|---|---|
| `initialize` | Use only for a new group or an explicit restore. Supply the original restore height or an earlier height. Existing records cause `WalletConflict`. |
| `read` | Returns the scanned height, balances in atomic units and pending reservations. Missing records are errors. |
| `synchronize` | Supply a `WalletNode` for the selected network. A successful scan persists before returning. A failed scan leaves the previous checkpoint in storage. |
| `exchangePayments` | Reconcile outgoing payments with a different member over a private authenticated link. Returns local counts and a wallet snapshot after verification and persistence. |
| `prepare` | Provide destinations, positive integer amounts in atomic units, a fee ceiling and exactly the threshold number of distinct signer indices including this member. Returns a draft for review. |
| `coordinate` | Use the draft and one authenticated ordered link per other signer. The SDK reconstructs the proposal and asks for explicit authorization before sending it. |
| `cosign` | Supply the authenticated link to the proposer and a local fee ceiling. The SDK validates the proposal and prompts the host with a locally reconstructed review. |

Both signing roles require a decision for this specific payment. Display all recipients and amounts, network, fee, change, group identity, proposer and signers. Return false on cancellation. `SignedPayment` contains the transaction bytes and hash. Signing never automatically broadcasts. The host controls broadcast and must reconcile uncertain results with other signers and the chain.

### Updating a member who did not sign

In a 2-of-3 group, the third member can still count a spent output until it learns about the payment. Bring both wallets up to date using `synchronize`. Confirm that both owners intend to share payment history and that the link is confidential, authenticated and bound to the same group, network and `spendsPurpose`. Payment records include private financial information. Use opposite values of `first` on the two devices.

```dart
final report = await wallet.exchangePayments(
  node: node,
  link: link,
  first: isInitiator,
);
```

`learned` counts newly confirmed spends, `watching` counts records awaiting a future scan, `known` counts duplicate records and `refused` counts rejected records. The returned `wallet` describes this device only. A peer can withhold payments. A successful exchange cannot prove a complete history. On interruption or storage conflict, close the links, reload and repeat with fresh links. Each side commits independently. If a previously confirmed payment loses its block, every member that recorded the confirmation reserves its inputs again.

The exchange transfers at most `maxSpendsPerExchange` (64) records in each direction. Repeat for longer histories. The optional `inventory` field in the v1 greeting lets two updated peers check older IDs in batches of 64 using `spends-check` and `spends-need`. A peer omitting the field receives only the original messages. Older implementations may exceed the transport frame limit or resend the same batch with long histories. The current native interface still materializes local spend records in memory. Apply transport deadlines and measure memory use with representative wallets.

### Storage and failure handling

- Store the encrypted wallet record intact under the supplied ID within a user-specific namespace. Treat metadata, including the ID, as private. Preserve the network and group association across restarts.
- Implement `compareAndSet` with a database transaction or equivalent. Require absence when the expected state is null. Otherwise compare every previous byte. Commit durably before returning true. Return false on conflict. A read followed by a separate unconditional write is insufficient.
- If a write fails or returns an uncertain result, reload the durable state and reconcile it before retrying. Never substitute a fresh record on an open error. The storage contract requires a trusted host and cannot prevent rollback of the entire storage medium.
- Both signers checkpoint reserved inputs before sending the first signing round. Cancellation before a share can leave releases only newly created reservations. Existing reservations survive retries. Once a share might have left, the reservation remains. A process crash can leave an extra reservation requiring reconciliation.
- Keep one active signing operation per member. Set host deadlines and close all links and node clients on cancellation. A timeout on a Dart future alone does not cancel native work. The node interface checks the declared network. The host is responsible for connecting to an appropriate node and enforcing the user's connection policy.
- Shut down command-line programs with `await MoneroMultisig.shutdown()` after closing every vault and waiting for ongoing work. This releases the Dart callback port. Shutdown is terminal in that isolate. Mobile applications should keep the runtime alive across wallet locks.

### Offline signing and recovery

[The offline test](test/offline_signing.dart) drives the public wallet API and native signing engine with a temporary 2-of-3 group. A [test generator](rust/examples/synthetic_chain.rs) creates unmined blocks for a fresh stagenet address. The in-memory transport implements just the RPC responses exercised by this test. No network connection or broadcast occurs.

The [shared payment contract](test/payment_contract.dart) checks fee refusal before prompting, owner rejection, a vault lock during review, a failed write and a disconnected transport during cancellation. After shares are exchanged it drops the final report, reopens both wallets from temporary sealed files and checks that another failed attempt preserves the exact reservation. A successful retry must give both signers identical transaction bytes and hash, even if sending the final acknowledgement reports a local error.

The offline test also scans a synthetic block containing the payment, checks a storage conflict and retry on the third member, verifies the locked change and replaces the block. The test checks that all three wallets reserve the inputs after rollback. A repeated sync must scan zero blocks. These checks cover wallet accounting. Consensus, daemon acceptance and network propagation remain untested here.

The single-writer fixture keeps wrapping keys, member records and the draft in memory while it closes and reopens the vaults. Do not copy its storage or approval callbacks into an application.

[The process restart test](test/process_restart.dart) runs a separate signing process. The parent provides fresh test keys through a pipe. The child exits before sending its final report, skipping Dart cleanup. The parent opens the encrypted member and wallet files and checks each reservation against the expected payment ID, amounts and fee. This verifies recovery of the reservation without the draft. It does not restore a lost draft, exercise an app database or simulate power loss.

### Optional local daemon test

After `python3 tool/verify.py` run `python3 tool/regtest.py` with an installed `monerod`. Use `--monerod PATH` to select the binary. The runner starts its own disposable chain, binds a temporary loopback RPC port, runs the Dart payment contract and the two ignored Rust integration tests, then removes the chain. It requires permission to create local sockets. It must never point to a personal node. Compiling these tests alone leaves daemon acceptance unverified.

## Apple hosts

From a macOS checkout with Xcode selected, install Rust for the targets you build. The helper uses this repository’s locked workspace, honors `CARGO_NET_OFFLINE=true` with a warm cache and never needs a Flutter project.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
PLATFORM_NAME=iphoneos ARCHS=arm64 bash tool/build-ios.sh
PLATFORM_NAME=iphonesimulator ARCHS="arm64 x86_64" bash tool/build-ios.sh
```

The archive is under `rust/target/ios/<platform>/Release` unless a destination is supplied as the first argument. Link the archive into the target that loads the Dart bindings. Keep the two device and simulator products separate.

## Advanced integration

`advanced.dart` exposes the lower-level signing, wallet synchronization, node transport, backup and group protocols. It includes version-specific bridge handles. It is intended for experienced integrators while the public payment API evolves. Dispose native handles when finished. Advanced signing callers must provide `SigningPersistence` to enable the same storage checkpoint and lock checks.

A host using `WalletHandle.sync_`, `propose`, `coordinateSigning` or `joinSigning` must select the network, enforce a fee ceiling, independently display the reconstructed payment summary, obtain explicit user authorization and durably preserve reservations. An interrupted signing round can still yield a publishable transaction. Reconcile before retrying. Backups exclude pending transactions. Node selection, authentication, proxy policy and broadcast are host decisions.

The native binary uses the `monero_multisig_ffi` stem. Regenerate bindings from this package using its bridge configuration. Rust-only consumers can start at [the core](rust/src/lib.rs). Run the ignored tests with the local regtest environment before considering release. This preview has no production approval, independent cryptographic sign-off or demonstrated interoperability with other multisig implementations.

## Verify a checkout

```sh
python3 tool/verify.py
```

The [verification script](tool/verify.py) resolves the lockfile and runs analysis, formatting, examples and contracts in the Dart VM and as compiled executables. The Rust workspace is checked with rustfmt, Clippy and Cargo tests. The standalone library and the synthetic chain fixture are built locally. See [contributing](CONTRIBUTING.md) for prerequisites. Use `--offline` with populated caches.

## Use in another project

For a local checkout next to your app, add this to its `pubspec.yaml`.

```yaml
dependencies:
  monero_multisig:
    path: ../monero_multisig
```

Run `dart pub get`. Build the native library from the same revision and follow [Primary interface](#primary-interface) to initialize it. The SDK runs without Flutter or Nearby.

For a shared checkout, use a Git dependency pinned to the reviewed commit. Publication to pub.dev is disabled.
