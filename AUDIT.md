# Audit guide

Start here to review group creation, signing, wallet state and recovery. The
[code map](CODE-MAP.md) describes the repository layout. The [Cake Wallet and
Cupcake walkthrough](docs/cake-wallet.md) shows where the host supplies links,
consent and storage. The checks below cover specific behaviours in the test
environment. They do not constitute an independent audit.

## Trust boundaries

The SDK owns the cryptography and the vault's single-writer model. The host
owns everything around it, and several guarantees hold only because the host
meets its side of the contract.

The host must supply:

- Authenticated, ordered, confidential links between devices (`GroupLink`,
  `lib/src/group/link.dart`). The SDK does not trust a link for envelope
  confidentiality or integrity — envelopes are end-to-end — but it does rely on
  the link to carry the unauthenticated setup messages, and it relies on the
  host to have authenticated the peer.
- Protected, durable storage with a real compare-and-set
  (`WalletStorage.compareAndSet`, `lib/src/payment_wallet.dart`).
- User authentication before a vault opens, and explicit per-payment consent
  (`AuthorizePayment`, the `confirm`/`accept` callbacks).
- Network/node selection and policy, including proxy/Tor and TLS
  (`WalletNode`, `NodeConnection`, `lib/src/node_connection.dart`).
- The UI that displays the reconstructed group identity and payment.

Review these host obligations alongside the [SDK contract](README.md#primary-interface):

- "A completed exchange alone cannot authenticate a roster." A finished DKG does
  not prove the right people are in the group; members must compare the
  fingerprint and account for every member in person.
- "Signing never automatically broadcasts." `coordinate`/`cosign` return signed
  bytes; the host decides whether and when to broadcast and must reconcile
  uncertain results.
- "Backups exclude pending transactions." A restored member must rescan and
  reconcile before signing.
- "The storage contract requires a trusted host and cannot prevent rollback of
  the entire storage medium." The compare-and-set defeats stale single-record
  writes, not a rollback of the whole medium.

The vault enforces one operation at a time within a process
(`MultisigVault._run` busy/closed flags, `lib/src/vault.dart`); preventing
simultaneous writers across processes and devices is the host's responsibility
(`README.md`, primary interface step 7).

## Commands

```sh
# Full verification: Dart analyze/format, examples, contracts compiled and run,
# plus cargo fmt --check, clippy and the whole Rust workspace test suite.
python3 tool/verify.py

# Rust core and bridge tests only (excludes the #[ignore] on-chain tests).
cargo test --manifest-path rust/Cargo.toml --workspace --locked

# Optional: the two #[ignore] Rust integration tests and the Dart regtest,
# against a disposable local monerod. Never point it at a personal node.
python3 tool/regtest.py            # use --monerod PATH to select the binary

# Build the native static archive for Apple targets.
bash tool/build-ios.sh             # produces libmonero_multisig_ffi.a
```

`tool/verify.py` runs the Dart suites `sdk_test`, `offline_signing` and
`process_restart` both in the VM and as compiled executables; `sdk_test` in turn
drives the node, spends and wallet contracts. It also runs `cargo clippy
--workspace --all-targets` and `cargo test --workspace`.

## Reading order

Review each surface in this order. The native crypto is in `monero_multisig_core`
(`rust/src/`); the Dart files orchestrate it over links and storage.

### 1. Group creation / DKG ceremony and the confirmation transcript

- Rust: `rust/src/ceremony.rs`. State machine `start` → `AwaitingCommitments`
  → `AwaitingShares` → `AwaitingConfirmations` → `GroupKeys`. Domain separation:
  `CONTEXT_TRANSCRIPT = b"Monero Multisig DKG context v1"`,
  `CONFIRMATION_TRANSCRIPT = b"Monero Multisig DKG confirmation v1"`,
  `CONFIRMATION_DOMAIN = b"monero-multisig/dkg-confirmation/v1"`,
  `COMMIT_DOMAIN = b"monero-multisig/dkg-commit/v1"`; see `derive_context` and
  `confirmation_hash`. Bridge: `DkgSession` in `rust/ffi/src/api/ceremony.rs`.
- Dart: `lib/src/group/ceremony.dart`. `CeremonyMember`, `coordinateCeremony`
  (coordinator) and `joinCeremony` (member); the session is derived in
  `ceremonySession` under label `monero-multisig/ceremony-run/v1` from a fresh
  nonce from every member; `groupFingerprint` (80-bit in-person check);
  `exchangeCommits`/`isGroupComplete` for the two-step completion. Vault entry:
  `MultisigVault.create`/`join`/`complete` in `lib/src/vault.dart`.

### 2. Proposal + signing, the proposal-id transcript and the two-role path

- Rust: `rust/src/signing.rs`. `Proposal` and its parsing, `summarize`,
  `approve`, and rounds `AwaitingPreprocesses` → `AwaitingSignatureShares`. The
  proposal id is a transcript over `PROPOSAL_ID_TRANSCRIPT =
  b"Monero Multisig proposal id v1"`; `MAX_PAYMENTS = 15`. Bridge: `propose` and
  `summarize` in `rust/ffi/src/api/signing.rs`, `SigningSession`
  (`approve`/`sign`/`complete`), `SignedTransaction`.
- Dart: `lib/src/group/signing.dart`. `coordinateSigning` (proposer) and
  `joinSigning` (cosigner); the attempt session is `signingRunSession` under
  label `monero-multisig/signing-run/v1`. The two-role review/approve path is in
  `lib/src/payment_wallet.dart`: `MultisigWallet.prepare` →
  `coordinate` (proposer authorizes via `AuthorizePayment`) and `cosign`
  (invited signer authorizes). Both roles reconstruct the payment locally
  (`PaymentReview`) and refuse over-ceiling fees and wrong-network proposals
  before the user is prompted (`joinSigning` checks `summary.fee > maxFee` and
  `summary.network != network`).

### 3. The vault / single-writer lock and key handling

- Dart: `lib/monero_multisig.dart` (`MoneroMultisig.initialize`/`shutdown`, the
  per-isolate runtime and vault counter) and `lib/src/vault.dart`
  (`MultisigVault`, `MemberRecord`, `SaveMember`; `_run` refuses overlapping or
  post-close work; `_open` re-verifies that the device and group records match).
  The wallet side serializes through the same lock: `MultisigWallet._run` in
  `lib/src/payment_wallet.dart` reads the latest record, enforces
  `WalletStorage.compareAndSet`, raises `WalletConflict` on a losing write, and
  exposes `SigningPersistence` (checkpoint/active checks).
- Rust: `rust/src/storage.rs` (`WrappingKey`, `seal`/`open`,
  `store_device_keys`/`load_device_keys`, `store_group_keys`/`load_group_keys`,
  `store_wallet`/`load_wallet`); `rust/src/keys.rs` (`DeviceKeys`). The one-use
  native key hand-off is in `rust/ffi/src/native.rs` (the hand-written C ABI
  entry points, which keep the host plugin's `cake_multisig` prefix) and
  `rust/ffi/src/api/storage.rs` (`WrappingKeyHandle::claim`/`new`), reached from
  Dart through `MultisigVault.claim`/`fromKey`.

### 4. Envelope / HPKE encryption between members

- Rust: `rust/src/envelope.rs`. `seal`/`seal_statement`, `open`, `route`,
  `Statement`, `Inbox`, and `EquivocationProof`. Suite
  `SUITE_XWING_SHA256_CHACHA20POLY1305`; `HPKE_INFO =
  b"monero-multisig/envelope/v1"`; `STATEMENT_DOMAIN =
  b"monero-multisig/statement/v1"`; `MAX_PAYLOAD = 256 KiB`; `SEQUENCE = 0`.
  Identity signatures: `rust/src/identity.rs` (`IdentitySigner`,
  `domain_separated`). Recipient keys: `EncryptionKey` (X-Wing) in
  `rust/src/keys.rs`. Bridge: `rust/ffi/src/api/envelope.rs` (`seal`, `route`,
  `InboxHandle`, `Kind`).
- Dart: envelopes are produced/consumed in `lib/src/group/ceremony.dart` and
  `signing.dart`; forwarding and result agreement are in
  `lib/src/group/relay.dart` (`coordinateRelay`/`followRelay`), which reads only
  the cleartext route and never opens an envelope.

### 5. Wallet sync, reservations and payment-exchange reconciliation

- Rust: `rust/src/wallet.rs`. `GroupWallet` (scan, `balance`, reservations via
  `track_proposal`/`forget_proposal`/`pending`), `SpendRecord`, `knows_spend`,
  `LearnReport`, `SyncReport`; `MAX_REORG_DEPTH = 100`, `MAX_SPEND_RECORDS = 256`.
  Bridge: `sync` and `learn_spends` in `rust/ffi/src/api/wallet.rs`.
- Dart: `lib/src/payment_wallet.dart` `synchronize` (persists a successful scan
  before returning) and `exchangePayments` (returns `PaymentExchange` counts
  learned/watching/known/refused). The exchange protocol is in
  `lib/src/group/spends.dart` (`exchangeSpends`, purpose
  `spendsPurpose = 'monero.multisig.spends/1'`) and
  `lib/src/group/spend_exchange.dart` (`exchangeSpendRecords`,
  `maxSpendsPerExchange = 64`, the `spends-check`/`spends-need` inventory
  queries). Reservations are checkpointed by `SigningReservation`
  (`lib/src/group/reservation.dart`): `checkpoint` before the first preprocess
  leaves, `retain` before the first share leaves, `rollback` only for a
  reservation this attempt created.

### 6. Backup export / restore

- Rust: `rust/src/backup.rs`. `export`/`import`, `is_backup`, `check_member`,
  and the PBKDF2 `derive`; `ITERATIONS = 120_000` (`MIN_ITERATIONS` 100_000,
  `MAX_ITERATIONS` 10_000_000), `MIN_PASSPHRASE_CHARS = 12`,
  `MAX_FILE_LEN`, `MAX_DETAILS_LEN`. Bridge: `rust/ffi/src/api/backup.rs`
  (`export_member_backup`, `import_member_backup`, `member_backup_min_passphrase`).
- Dart: `lib/src/member_backup.dart` (`encodeBackupDetails`/`decodeBackupDetails`,
  v1; restored peer commits are kept only if they re-verify via
  `keys.verifyCommit`) and `MultisigVault.backup`/`restore` in
  `lib/src/vault.dart`.

## What the tests cover

| Behaviour under test | Test (file :: function) |
|---|---|
| Honest DKG agrees and interpolates; largest group works | `rust/tests/ceremony.rs :: honest_ceremonies_agree_and_interpolate`, `:: largest_supported_groups_work` |
| Tampered round-1 yields no keys; a bad share names its sender | `rust/tests/ceremony.rs :: tampering_with_round1_never_yields_keys`, `:: tampering_with_a_share_names_its_sender` |
| DKG equivocation detected; confirmations bound to identities; wrong device cannot confirm | `rust/tests/ceremony.rs :: equivocation_is_detected`, `:: confirmations_are_bound_to_identities`, `:: the_wrong_device_cannot_confirm` |
| A session's messages cannot form another group; message sets must be exact; parameters/identities validated | `rust/tests/ceremony.rs :: different_sessions_cannot_form_a_group`, `:: message_sets_must_be_exact`, `:: parameters_and_identities_are_validated` |
| A full DKG carried only over sealed envelopes; an equivocator is identified | `rust/tests/ceremony_over_envelopes.rs :: honest_ceremony_over_envelopes`, `:: an_equivocator_is_identified` |
| Every threshold subset signs a valid CLSAG; sub-threshold cannot; a corrupt share is attributed; restored keys still sign | `rust/tests/clsag.rs :: every_threshold_subset_signs_a_valid_clsag`, `:: fewer_than_threshold_signers_cannot_sign`, `:: a_corrupt_share_is_attributed_to_its_signer`, `:: restored_keys_still_sign` |
| Forged envelope signature rejected, blamed on nobody | `rust/ffi/tests/forged_sender.rs :: a_forged_signature_names_nobody` |
| Standard HPKE suite; every kind round-trips; any modified byte rejected; only addressee opens; outsiders rejected | `rust/tests/envelope.rs :: the_suite_is_the_standard_one`, `:: every_kind_round_trips`, `:: any_modified_byte_is_rejected`, `:: only_the_addressed_member_can_open`, `:: statements_from_outside_the_roster_are_rejected` |
| Unicast cannot be forwarded; broadcast stays attributed; equivocation proven; strict encoding; readable route; sequence always zero | `rust/tests/envelope.rs :: unicast_statements_cannot_be_forwarded`, `:: broadcast_statements_can_be_forwarded_and_stay_attributed`, `:: equivocation_is_proven_and_attributed`, `:: statement_encoding_is_strict`, `:: routes_are_readable_without_opening`, `:: the_sequence_is_always_zero` |
| Malformed envelopes/proposals/records/member-keys/ceremony-messages rejected; proposals carry no hidden data; only current RingCT type; low-order X25519 halves refused | `rust/tests/hostile_input.rs :: envelopes_and_statements_survive_hostile_bytes`, `:: proposals_survive_hostile_bytes`, `:: stored_records_survive_hostile_plaintext`, `:: member_keys_survive_hostile_bytes`, `:: ceremony_messages_survive_hostile_bytes`, `:: proposals_carry_no_hidden_extra_data`, `:: only_the_current_ringct_type_is_accepted`, `:: low_order_x25519_halves_are_refused` |
| Sealed device/group records survive storage; need their key and kind; inconsistent keys refused | `rust/tests/storage.rs :: device_keys_survive_storage`, `:: group_keys_survive_storage`, `:: records_need_their_key_and_kind`, `:: inconsistent_keys_are_refused` |
| Backup restores same member; only the passphrase opens it; every byte protected; another member's device refused; short passphrase / wrong file refused | `rust/tests/backup.rs :: a_backup_restores_the_same_member`, `:: only_the_passphrase_opens_it`, `:: every_byte_is_protected`, `:: another_members_device_is_refused`, `:: short_passphrases_and_other_files_are_refused` |
| Wrapping-key deposit wipes the source buffer; token is one-use; claimed key is the deposited one | `rust/ffi/tests/native_deposit.rs :: deposit_and_claim` |
| Fee refusal before prompt, owner decline, vault lock during review, failed write rollback, interruption after shares, and a retry giving identical bytes/hash | `test/payment_contract.dart :: exercisePayment` (the `sign(...)` cases: over-limit fee, decline, `lockOnApproval`, `failAbort`+`refuseNext`, `interrupt`, failed retry, success) |
| Reservation preserved across reopen and across a failed retry (possibly-completed prior attempt not released) | `test/payment_contract.dart :: exercisePayment` (`reopen()` + `checkPending()` after interruption and failed retry) |
| Process-restart recovery: a child exits before reporting; the parent reads the sealed records and finds the reservation intact | `test/process_restart.dart` (`_sign` exits on the `done` message; `_recover` checks each pending reservation) |
| 2-of-3 payment exchange, duplicate suppression, observer storage conflict, one-block reorg, repeated sync scans zero | `test/offline_signing.dart` (its `checkChain` closure) |
| Large spend history (787 IDs), bounded frames, bidirectional convergence, legacy-greeting peer | `test/spends_contract.dart` |
| Wallet storage, synchronization, reservation and lifecycle contracts | `test/wallet_contract.dart` |
| NodeConnection client reuse/close and before-request policy | `test/node_contract.dart` |
| Vault busy/closed refusals, record-mismatch rejection, backup+restore and stagenet address | `test/sdk_test.dart` |

## Daemon-dependent tests

These require a local `monerod` and are excluded from the default runs:

- `rust/tests/regtest.rs :: a_group_spends_on_regtest` and
  `:: the_wallet_follows_the_chain` — both `#[ignore]`
  (`#[ignore = "run tool/regtest.py with a disposable local monerod"]`).
- `test/regtest.dart` — opt-in, requires `MONEROD_REGTEST_PORT`.

Run them with `python3 tool/regtest.py`, which starts a disposable chain on a
loopback port. Compiling these tests alone leaves daemon acceptance unverified.

## Gaps / not covered by tests

- **No standalone `rust/tests/signing.rs`.** The FROST signing round
  orchestration in `rust/src/signing.rs` is exercised only indirectly: the CLSAG
  algorithm by `rust/tests/clsag.rs`, the end-to-end two-role flow by
  `test/payment_contract.dart`/`offline_signing.dart`, and an on-chain spend by
  the ignored `rust/tests/regtest.rs`. There is no dedicated unit test of the
  preprocess/share state machine in isolation.
- **Consensus, daemon acceptance and network propagation** are not tested in the
  default suite; only the ignored regtest paths touch a real daemon, and even
  those do not assert network propagation (`README.md`,
  `test/offline_signing.dart` note: "Consensus, daemon acceptance and network
  propagation remain untested here").
- **Full-storage-medium rollback** is explicitly not defended against; the
  compare-and-set only prevents stale single-record writes.
- **`process_restart.dart` scope**: it recovers the reservation without a draft
  but does not restore a lost draft, exercise a real app database, or simulate
  power loss (stated in the test header).
- **`NodeConnection` transport hardening** (`lib/src/node_connection.dart`):
  `followRedirects = false`, the per-step and whole-request deadlines, and the
  response-size cap are enforced in code; `test/node_contract.dart` covers client
  lifecycle and the before-request policy, but proxy/Tor routing and TLS
  verification are host-supplied and not asserted by a test here.
- **`exchangePayments` memory use**: the native interface materializes local
  spend records in memory; the SDK bounds per-exchange transfer to 64 records but
  does not test memory behaviour with very large wallets (`README.md`).
