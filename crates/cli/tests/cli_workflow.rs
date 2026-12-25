use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use constraint_system_serialization::generate_constraint_system;
use halo2::proofs::{prove_circuit, KZG};
use halo2_proofs::halo2curves::bn256::{Bn256, G1Affine};
use halo2_proofs::halo2curves::ff::PrimeField;
use halo2_proofs::plonk::{keygen_pk, keygen_vk};
use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use halo2_proofs::SerdeFormat;
use rand::rngs::mock::StepRng;
use vk_gen_examples::examples::serialization;

const K: u32 = 8;

struct TestnetGuard {
    workdir: PathBuf,
    aptos: String,
}

impl Drop for TestnetGuard {
    fn drop(&mut self) {
        if self.workdir.join("testnet.pid").exists() {
            let _ = run_cli(&self.workdir, &self.aptos, &["stop-localnet"]);
        }
        let _ = fs::remove_dir_all(&self.workdir);
    }
}

fn run_cli(workdir: &Path, aptos: &str, args: &[&str]) -> Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_halo2-verifier"))
        .args([
            "--workdir",
            workdir.to_str().context("workdir is not valid UTF-8")?,
            "--aptos-bin",
            aptos,
        ])
        .args(args)
        .output()
        .context("failed to run halo2-verifier CLI")
}

fn assert_success(out: &Output, what: &str) -> Result<()> {
    if out.status.success() {
        return Ok(());
    }
    bail!(
        "{what} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
#[ignore = "requires the aptos CLI and starts a local Aptos testnet"]
fn cli_workflow_with_examples() -> Result<()> {
    let workdir = std::env::temp_dir().join(format!(
        "halo2-verifier-cli-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&workdir)?;
    let aptos = std::env::var("APTOS_BIN").unwrap_or_else(|_| "aptos".to_string());

    // Generate the circuit, proof and public inputs from an example.
    let params = ParamsKZG::<Bn256>::setup(K, StepRng::new(0, 1));
    let params_file = workdir.join("params.bin");
    let mut params_file_handle = File::create(&params_file)?;
    params.write_custom(&mut params_file_handle, SerdeFormat::RawBytes)?;
    drop(params_file_handle);
    let (circuit, instances) = serialization::get_example_circuit();
    let vk = keygen_vk(&params, &circuit).map_err(|e| anyhow!("keygen vk failed: {e}"))?;
    let pk = keygen_pk(&params, vk, &circuit).map_err(|e| anyhow!("keygen pk failed: {e}"))?;
    let proof = prove_circuit(circuit.clone(), instances.clone(), &params, &pk, KZG::GWC)
        .map_err(|e| anyhow!("prove failed: {e}"))?;
    let sections = generate_constraint_system::<G1Affine, _, _>(&params, &circuit)
        .map_err(|e| anyhow!("generate constraint system failed: {e}"))?
        .serialize()
        .map_err(|e| anyhow!("serialize constraint system failed: {e}"))?;
    let public_inputs: Vec<Vec<Vec<u8>>> = instances
        .iter()
        .map(|column| {
            column
                .iter()
                .map(|field| field.to_repr().as_ref().to_vec())
                .collect()
        })
        .collect();

    let circuit_file = workdir.join("circuit.json");
    let proof_file = workdir.join("proof.bin");
    let public_inputs_file = workdir.join("public_inputs.json");
    fs::write(&circuit_file, serde_json::to_vec(&sections)?)?;
    fs::write(&proof_file, &proof)?;
    fs::write(&public_inputs_file, serde_json::to_vec(&public_inputs)?)?;

    let circuit_file = circuit_file.to_str().context("invalid circuit file path")?;
    let proof_file = proof_file.to_str().context("invalid proof file path")?;
    let public_inputs_file = public_inputs_file
        .to_str()
        .context("invalid public inputs file path")?;
    let params_file = params_file.to_str().context("invalid params file path")?;

    assert_success(
        &run_cli(&workdir, &aptos, &["start-localnet"])?,
        "start-localnet",
    )?;
    let _guard = TestnetGuard {
        workdir: workdir.clone(),
        aptos: aptos.clone(),
    };

    assert_success(
        &run_cli(&workdir, &aptos, &["install", "--params-file", params_file])?,
        "install",
    )?;
    assert_success(
        &run_cli(
            &workdir,
            &aptos,
            &[
                "register-circuit",
                "--circuit-id",
                "0",
                "--circuit-file",
                circuit_file,
            ],
        )?,
        "register-circuit",
    )?;
    assert_success(
        &run_cli(
            &workdir,
            &aptos,
            &[
                "verify-proof",
                "--circuit-id",
                "0",
                "--proof-file",
                proof_file,
                "--public-inputs-file",
                public_inputs_file,
                "--kzg",
                "gwc",
            ],
        )?,
        "verify-proof",
    )?;
    assert_success(
        &run_cli(&workdir, &aptos, &["stop-localnet"])?,
        "stop-localnet",
    )?;

    Ok(())
}
