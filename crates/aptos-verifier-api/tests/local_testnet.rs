//! End-to-end test for the Aptos transaction payload builders.
//!
//! Starts a local Aptos testnet and publishes the Move packages, then publishes
//! params and two circuits under the same account and verifies both proofs
//! on-chain. It also checks that duplicate circuit ids, unknown circuit ids and
//! invalid proofs are rejected.
//!
//! Run with:
//! `cargo test -p aptos-verifier-api --test local_testnet -- --ignored --test-threads=1`

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use aptos_verifier_api::verifier::{
    build_publish_circuit_transaction_payload, build_publish_params_transaction_payload,
    build_verify_proof_transaction_payload,
};
use aptos_verifier_api::EntryFunctionArgumentsJSON;
use halo2::proofs::{prove_circuit, KZG};
use halo2_proofs::halo2curves::bn256::{Bn256, Fr};
use halo2_proofs::plonk::{keygen_pk, keygen_vk, Circuit};
use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use rand::rngs::mock::StepRng;
use vk_gen_examples::examples::{serialization, simple_example};

const PROFILE: &str = "halo2-verifier";
const READINESS_ADDR: &str = "127.0.0.1:8070";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("halo2-verifier-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct LocalTestnet {
    aptos: String,
    child: Child,
    dir: TempDir,
    account: String,
    log_path: PathBuf,
}

impl LocalTestnet {
    fn start() -> Result<Self> {
        if TcpStream::connect(READINESS_ADDR).is_ok()
            || TcpStream::connect("127.0.0.1:8080").is_ok()
        {
            bail!("a local Aptos testnet is already running on the default ports");
        }

        let aptos = std::env::var("APTOS_BIN").unwrap_or_else(|_| "aptos".to_string());
        let dir = TempDir::new()?;
        let log_path = dir.path().join("testnet.log");
        let log = File::create(&log_path)?;
        let log_err = log.try_clone()?;

        let child = Command::new(&aptos)
            .args(["node", "run-local-testnet", "--force-restart", "--test-dir"])
            .arg(dir.path().join("testnet"))
            .arg("--assume-yes")
            .current_dir(dir.path())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .context("failed to start the local Aptos testnet")?;

        let mut net = Self {
            aptos,
            child,
            dir,
            account: String::new(),
            log_path,
        };
        net.wait_ready()?;
        let account = net.init_profile()?;
        net.account = account;
        Ok(net)
    }

    fn wait_ready(&self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            if readiness_response().is_some_and(|response| response.contains("\"not_ready\":[]")) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let log = fs::read_to_string(&self.log_path).unwrap_or_default();
                let tail = log
                    .lines()
                    .rev()
                    .take(30)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n");
                bail!("local Aptos testnet did not become ready in time:\n{tail}");
            }
            sleep(Duration::from_millis(500));
        }
    }

    fn init_profile(&self) -> Result<String> {
        let out = self.run_aptos(&[
            "init",
            "--network",
            "local",
            "--assume-yes",
            "--profile",
            PROFILE,
        ])?;
        assert_status_ok(&out, "aptos init")?;

        let out = self.run_aptos(&[
            "account",
            "fund-with-faucet",
            "--amount",
            "1000000000",
            "--profile",
            PROFILE,
        ])?;
        assert_status_ok(&out, "fund account")?;

        let config_path = self.dir.path().join(".aptos/config.yaml");
        let config = fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read {}", config_path.display()))?;
        let account = config
            .lines()
            .find_map(|line| line.trim().strip_prefix("account:"))
            .map(str::trim)
            .filter(|account| !account.is_empty())
            .context("failed to find the account in the aptos config")?;
        Ok(if account.starts_with("0x") {
            account.to_string()
        } else {
            format!("0x{account}")
        })
    }

    fn run_aptos(&self, args: &[&str]) -> Result<Output> {
        Command::new(&self.aptos)
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .with_context(|| format!("failed to run aptos {args:?}"))
    }

    fn publish(&self, package: &Path, named_addresses: &str) -> Result<()> {
        let package = package
            .to_str()
            .context("package path is not valid UTF-8")?;
        let out = self.run_aptos(&[
            "move",
            "publish",
            "--package-dir",
            package,
            "--profile",
            PROFILE,
            "--assume-yes",
            "--skip-fetch-latest-git-deps",
            "--connection-timeout-secs",
            "120",
            "--named-addresses",
            named_addresses,
        ])?;
        assert_tx_success(&out, &format!("publish {package}"))
    }

    fn run_payload(&self, payload: &EntryFunctionArgumentsJSON, name: &str) -> Result<Output> {
        let path = self.dir.path().join(format!("{name}.json"));
        fs::write(&path, serde_json::to_string_pretty(payload)?)?;
        let path = path.to_str().context("payload path is not valid UTF-8")?;
        self.run_aptos(&[
            "move",
            "run",
            "--json-file",
            path,
            "--profile",
            PROFILE,
            "--max-gas",
            "1000000",
            "--gas-unit-price",
            "100",
            "--assume-yes",
            "--connection-timeout-secs",
            "120",
        ])
    }
}

impl Drop for LocalTestnet {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn readiness_response() -> Option<String> {
    let mut stream = TcpStream::connect(READINESS_ADDR).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {READINESS_ADDR}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn assert_status_ok(out: &Output, what: &str) -> Result<()> {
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

fn tx_succeeded(out: &Output) -> bool {
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("\"success\": true")
}

fn assert_tx_success(out: &Output, what: &str) -> Result<()> {
    if tx_succeeded(out) {
        return Ok(());
    }
    bail!(
        "{what} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_tx_failure(out: &Output, what: &str) -> Result<()> {
    if tx_succeeded(out) {
        bail!(
            "{what} unexpectedly succeeded\nstdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    Ok(())
}

fn publish_and_verify<C>(
    net: &LocalTestnet,
    params: &ParamsKZG<Bn256>,
    circuit: C,
    instances: &[Vec<Fr>],
    account: &str,
    circuit_id: u64,
) -> Result<Vec<u8>>
where
    C: Circuit<Fr> + Clone,
{
    let vk = keygen_vk(params, &circuit).map_err(|e| anyhow!("keygen vk failed: {e}"))?;
    let pk = keygen_pk(params, vk, &circuit).map_err(|e| anyhow!("keygen pk failed: {e}"))?;
    let proof = prove_circuit(circuit.clone(), instances.to_vec(), params, &pk, KZG::GWC)
        .map_err(|e| anyhow!("prove failed: {e}"))?;

    let circuit_payload =
        build_publish_circuit_transaction_payload(params, &circuit, account, circuit_id)?;
    assert_tx_success(
        &net.run_payload(&circuit_payload, &format!("publish-circuit-{circuit_id}"))?,
        "publish circuit",
    )?;

    let verify_payload = build_verify_proof_transaction_payload(
        proof.clone(),
        KZG::GWC.to_u8(),
        instances.to_vec(),
        account,
        account,
        circuit_id,
        account,
    )?;
    assert_tx_success(
        &net.run_payload(&verify_payload, &format!("verify-proof-{circuit_id}"))?,
        "verify proof",
    )?;

    Ok(proof)
}

#[test]
#[ignore = "requires the aptos CLI and starts a local Aptos testnet"]
fn verifies_proof_on_local_testnet() -> Result<()> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .context("failed to resolve the repository root")?;

    let net = LocalTestnet::start()?;
    let account = net.account.clone();

    net.publish(
        &repo_root.join("packages/common"),
        &format!("halo2_common={account}"),
    )?;
    net.publish(
        &repo_root.join("packages/verifier"),
        &format!("halo2_common={account},halo2_verifier={account}"),
    )?;
    net.publish(
        &repo_root.join("packages/api"),
        &format!("halo2_common={account},halo2_verifier={account},verifier_api={account}"),
    )?;

    let params = ParamsKZG::<Bn256>::setup(5, StepRng::new(0, 1));
    let (serialization_circuit, serialization_instances) = serialization::get_example_circuit();
    let (simple_circuit, simple_instances) = simple_example::get_example_circuit();

    let params_payload = build_publish_params_transaction_payload(&params, &account)?;
    assert_tx_success(
        &net.run_payload(&params_payload, "publish-params")?,
        "publish params",
    )?;

    let duplicate_circuit = serialization_circuit.clone();
    let serialization_proof = publish_and_verify(
        &net,
        &params,
        serialization_circuit,
        &serialization_instances,
        &account,
        0,
    )?;
    publish_and_verify(
        &net,
        &params,
        simple_circuit,
        &simple_instances,
        &account,
        1,
    )?;

    // Re-publishing under an existing circuit id must abort.
    let duplicate_payload =
        build_publish_circuit_transaction_payload(&params, &duplicate_circuit, &account, 0)?;
    assert_tx_failure(
        &net.run_payload(&duplicate_payload, "publish-duplicate-circuit")?,
        "publish duplicate circuit",
    )?;

    // An unknown circuit id must abort.
    let unknown_payload = build_verify_proof_transaction_payload(
        serialization_proof.clone(),
        KZG::GWC.to_u8(),
        serialization_instances.clone(),
        &account,
        &account,
        42,
        &account,
    )?;
    assert_tx_failure(
        &net.run_payload(&unknown_payload, "verify-unknown-circuit")?,
        "verify unknown circuit",
    )?;

    // A tampered proof for circuit 0 must abort.
    let mut bad_proof = serialization_proof;
    bad_proof[0] ^= 0xff;
    let bad_payload = build_verify_proof_transaction_payload(
        bad_proof,
        KZG::GWC.to_u8(),
        serialization_instances,
        &account,
        &account,
        0,
        &account,
    )?;
    assert_tx_failure(
        &net.run_payload(&bad_payload, "verify-bad-proof")?,
        "verify invalid proof",
    )?;

    Ok(())
}
