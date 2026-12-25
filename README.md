# halo2-verifier in Move

A Halo2 verifier implemented in pure Move. It extracts the shape of a Halo2
circuit into an on-chain `Protocol` and verifies proofs with a shared verifier,
so many circuits can use the same verifier code.

## How it works

For a Halo2 circuit, the project extracts:

- Gates and their polynomial expressions
- Lookup and shuffle arguments
- Queries on advice, instance and fixed columns
- Fixed and permutation commitments
- Circuit parameters such as `k`, `cs_degree` and column counts

This information is stored as a `Protocol`. The Move verifier reconstructs the
transcript from the proof and checks it against the stored `Protocol` and the
KZG parameters.

Circuits are kept in a per-account `CircuitRegistry` keyed by a `u64`
`circuit_id`, so one account can publish and verify multiple circuits.
KZG variants are encoded as `0 = GWC` and `1 = SHPLONK`.

## Repository layout

- `packages/common` — shared field, curve and column utilities.
- `packages/verifier` — pure Move Halo2 verifier (`protocol`, `vanishing`,
  `shplonk`, `gwc`, ...).
- `packages/api` — verifier API (`param_store`, `verifier_api`) and the circuit
  registry.
- `crates/constraint-system-serialization` — compressed/serialized
  constraint-system representation.
- `crates/aptos-verifier-api` — builds Aptos transaction payloads for
  publishing params/circuits and verifying proofs.
- `crates/halo2` — proving and verifying helpers used by tests.
- `crates/vk-gen-examples` — example circuits used by tests.
- `crates/cli` — local testnet and verifier workflow CLI.

## Quick start

Prerequisites: Rust and the Aptos CLI. CI uses aptos-cli 9.6.0; the Move
packages pin the Aptos framework to the `aptos-cli-v9.6.0` tag commit, so a
different CLI version may require updating that pin.

```shell
# 1. Start a local Aptos testnet (runs in the background) and fund a profile
cargo run -p halo2-verifier-cli -- start-localnet

# 2. Publish common/verifier/api packages and the KZG params
cargo run -p halo2-verifier-cli -- install --params-file params.bin

# 3. Register a circuit (circuit.json holds the serialized constraint system)
cargo run -p halo2-verifier-cli -- register-circuit \
  --circuit-id 0 --circuit-file circuit.json

# 4. Verify a proof on the local testnet
cargo run -p halo2-verifier-cli -- verify-proof \
  --circuit-id 0 --proof-file proof.bin \
  --public-inputs-file public_inputs.json

# 5. Stop the local testnet
cargo run -p halo2-verifier-cli -- stop-localnet
```

The CLI is circuit-agnostic: it accepts serialized KZG params, circuit, proof
and public-input files. See [crates/cli/README.md](crates/cli/README.md) for command
details and file formats. For a complete working flow, the
`cli_workflow` test generates those files from an example circuit and drives
the CLI end to end. The `params.bin` passed to `install` must be the same KZG
SRS used to generate the circuit and proof.

## Rust SDK

`aptos-verifier-api` provides transaction payload builders:

- `build_publish_params_transaction_payload`
- `build_publish_circuit_transaction_payload` and
  `build_publish_circuit_transaction_payload_from_protocol`
- `build_verify_proof_transaction_payload` and
  `build_verify_proof_transaction_payload_from_encoded_public_inputs`

Each returns an `EntryFunctionArgumentsJSON` that can be serialized and passed
to `aptos move run --json-file`.

## Testing

```shell
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features

# Move unit tests
aptos move test --package-dir packages/common --skip-fetch-latest-git-deps --dev --experiments spec-check=off
aptos move test --package-dir packages/verifier --skip-fetch-latest-git-deps --dev --experiments spec-check=off
aptos move test --package-dir packages/api --skip-fetch-latest-git-deps --dev --experiments spec-check=off

# Local testnet integration tests (ignored by default)
cargo test -p aptos-verifier-api --test local_testnet -- --ignored --test-threads=1
cargo test -p halo2-verifier-cli --test cli_workflow -- --ignored --test-threads=1
```

The local testnet tests start their own Aptos testnet and require the `aptos`
CLI in `PATH` (or `APTOS_BIN` pointing to it).
