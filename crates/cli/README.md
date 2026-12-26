# halo2-verifier CLI

Local workflow for the Halo2 Move verifier. The CLI is circuit-agnostic: it
accepts serialized KZG params, circuit files, proof files and public-input files.

Prerequisites: an `aptos` CLI in `PATH` (v9.6.0 recommended), or pass
`--aptos-bin` / set `APTOS_BIN`.

```shell
# 1. Start a fresh local Aptos testnet (runs in the background)
cargo run -p halo2-verifier-cli -- start-localnet

# 2. Publish the verifier Move packages and KZG params
cargo run -p halo2-verifier-cli -- install --params-file params.bin

# 3. Register a circuit under circuit id 0
cargo run -p halo2-verifier-cli -- register-circuit \
  --circuit-id 0 --circuit-file circuit.json

# 4. Verify a proof for circuit id 0 on-chain
cargo run -p halo2-verifier-cli -- verify-proof \
  --circuit-id 0 --proof-file proof.bin \
  --public-inputs-file public_inputs.json

# Stop the local testnet
cargo run -p halo2-verifier-cli -- stop-localnet
```

The workdir defaults to `.halo2-verifier`. Use the same workdir for all commands.
The `params.bin` passed to `install` must be the same KZG SRS used to generate
the circuit and proof.

File formats:

- `params.bin`: serialized KZG params (SRS) in `SerdeFormat::RawBytes`, written
  with `ParamsKZG::write_custom` (for example the Umbra `params.bin`).
- `circuit.json`: JSON array of the serialized constraint-system sections
  (`Vec<Vec<Vec<u8>>>`), as produced by
  `constraint_system_serialization::generate_constraint_system(..).serialize()`.
- `proof.bin`: raw proof bytes.
- `public_inputs.json`: JSON nested arrays of little-endian field-element
  bytes (`Vec<Vec<Vec<u8>>>`).

`verify-proof` accepts `--kzg gwc` (default) or `--kzg shplonk`.

Larger circuits can need more gas; use the global `--max-gas` and
`--gas-unit-price` options to adjust the transaction limits.
Use the global `--print-gas` option to print the gas used by payload
transactions.

See `tests/cli_workflow.rs` for a complete workflow that generates the files
from the example circuits.
