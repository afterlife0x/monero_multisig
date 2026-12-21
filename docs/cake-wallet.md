# Monero multisig in Cake Wallet

The [afterlife0x Cake Wallet fork](https://github.com/afterlife0x/cake_wallet/tree/main) contains the SDK, its Flutter adapter and the Monero wallet screens. Use `main` for the complete application. [Cupcake](https://github.com/afterlife0x/cupcake/tree/main) can join the test group as a second participant.

## Create a group and review a payment

Use disposable participants and a test chain. Stagenet exercises the interaction with a live test network. For a repeatable daemon test on the Mac, use the [standalone regtest runner](../tool/regtest.py) described in the [README](../README.md#optional-local-daemon-test).

For this walkthrough, add `--dart-define=hasDevOptions=true` to the [Cake Wallet iOS build](https://github.com/afterlife0x/cake_wallet/blob/main/docs/builds/IOS.md#9-build). The setting for new stagenet groups is available in development builds.

1. In a Monero wallet in Cake Wallet, switch to **Multisig**. Open **Multisig settings**, enable **Create groups on stagenet** and enter a test node in **Stagenet node**. Check the network on each participant before creating the group.
2. Open **Create group**. For a two-device demonstration, choose two members and two required signatures. Open **Join group** on the second device and complete the symbol comparison. After creation, use **Check the group in person** and verify the network, group fingerprint, membership and threshold on both devices.
3. Receive test coins and sync. Prepare a payment on Cake Wallet. Check the destination, amount, fee and network on each signing device. Reject one test proposal, then accept a fresh proposal and submit it from the proposing device.
4. Sync again. Check the transaction ID and confirmation state on both devices, then reopen the apps and check that the confirmed payment is still in the group's history. Use three separate participants and a 2-of-3 group when testing a member who did not sign.

<p>
  <img src="https://github.com/afterlife0x/cake_wallet/blob/main/docs/community/m08-create-group.png?raw=true" width="220" alt="Cake Wallet group creation screen configured for two members and two signatures">
  <img src="https://github.com/afterlife0x/cake_wallet/blob/main/docs/community/m22-waiting-approval.png?raw=true" width="220" alt="Cake Wallet waits for the other phone to approve the payment">
</p>

Screens from an earlier lab build. The [fork gallery](https://github.com/afterlife0x/cake_wallet/tree/main#monero-multisig) includes the second participant's screens.

```mermaid
flowchart LR
    A["Participants verify the group"] --> B["Cake Wallet proposes a test payment"]
    B --> C["Signers independently review and approve"]
    C --> D["Proposer submits to the test node"]
    D --> E["Participants sync and check confirmation"]
```

## Read the integration

| What to follow | Source |
|---|---|
| Screens, storage and coordination between participants | [Flutter adapter](https://github.com/afterlife0x/cake_wallet/tree/main/packages/cake_multisig) |
| App authentication, node and proxy policy | [Cake Wallet host](https://github.com/afterlife0x/cake_wallet/blob/main/lib/multisig/multisig_host.dart) |
| Native SDK, local checks and device acceptance | [Multisig implementation notes](https://github.com/afterlife0x/cake_wallet/blob/main/docs/multisig.md) |

The SDK can create a signed transaction. The app coordinates submission and monitors confirmation. In device reports, record approval, submission and confirmation as separate outcomes.
