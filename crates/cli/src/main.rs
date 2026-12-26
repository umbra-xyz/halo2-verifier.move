use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use aptos_verifier_api::verifier::{
    build_publish_circuit_transaction_payload_from_protocol,
    build_publish_params_transaction_payload,
    build_verify_proof_transaction_payload_from_encoded_public_inputs,
};
use aptos_verifier_api::EntryFunctionArgumentsJSON;
use clap::{Parser, Subcommand, ValueEnum};
use halo2_proofs::halo2curves::bn256::Bn256;
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use halo2_proofs::SerdeFormat;

const READINESS_ADDR: &str = "127.0.0.1:8070";
const REST_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_PROFILE: &str = "halo2-verifier";

#[derive(Parser)]
#[command(
    name = "halo2-verifier",
    version,
    about = "Halo2 verifier local testnet CLI"
)]
struct Cli {
    /// Path to the aptos CLI binary.
    #[arg(long, env = "APTOS_BIN", default_value = "aptos", global = true)]
    aptos_bin: String,
    /// Directory holding the localnet data, Aptos profile and CLI files.
    #[arg(long, default_value = ".halo2-verifier", global = true)]
    workdir: PathBuf,
    /// Aptos CLI profile name used in the workdir.
    #[arg(long, default_value = DEFAULT_PROFILE, global = true)]
    profile: String,
    /// Maximum gas for transactions built from payloads.
    #[arg(long, default_value_t = 1_000_000, global = true)]
    max_gas: u64,
    /// Gas unit price for transactions built from payloads.
    #[arg(long, default_value_t = 100, global = true)]
    gas_unit_price: u64,
    /// Print the gas used by transactions built from payloads.
    #[arg(long, global = true)]
    print_gas: bool,
    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Subcommand)]
enum CliCommand {
    /// Start a fresh local Aptos testnet and initialize a funded profile.
    StartLocalnet,
    /// Stop the local testnet started by `start-localnet`.
    StopLocalnet,
    /// Publish the verifier Move packages and the KZG params.
    Install {
        /// Path to the serialized KZG params (SRS) file.
        #[arg(long)]
        params_file: PathBuf,
    },
    /// Register a serialized circuit under a circuit id.
    RegisterCircuit {
        /// Circuit id in the publisher's on-chain registry.
        #[arg(long)]
        circuit_id: u64,
        /// JSON file containing the serialized constraint-system sections.
        #[arg(long)]
        circuit_file: PathBuf,
    },
    /// Verify a proof against a registered circuit on the local testnet.
    VerifyProof {
        /// Circuit id in the publisher's on-chain registry.
        #[arg(long)]
        circuit_id: u64,
        /// Raw proof bytes.
        #[arg(long)]
        proof_file: PathBuf,
        /// JSON file containing the public inputs as field-element bytes.
        #[arg(long)]
        public_inputs_file: PathBuf,
        #[arg(long, value_enum, default_value_t = KzgArg::Gwc)]
        kzg: KzgArg,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KzgArg {
    Gwc,
    Shplonk,
}

impl KzgArg {
    fn to_u8(self) -> u8 {
        match self {
            KzgArg::Gwc => 0,
            KzgArg::Shplonk => 1,
        }
    }
}

struct Ctx {
    aptos: String,
    workdir: PathBuf,
    profile: String,
    max_gas: u64,
    gas_unit_price: u64,
    print_gas: bool,
    repo_root: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let workdir = std::env::current_dir()?.join(&cli.workdir);
    fs::create_dir_all(&workdir)?;
    let workdir = workdir.canonicalize()?;
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .context("failed to resolve the repository root")?;
    let ctx = Ctx {
        aptos: cli.aptos_bin,
        workdir,
        profile: cli.profile,
        max_gas: cli.max_gas,
        gas_unit_price: cli.gas_unit_price,
        print_gas: cli.print_gas,
        repo_root,
    };

    match cli.command {
        CliCommand::StartLocalnet => start_localnet(&ctx),
        CliCommand::StopLocalnet => stop_localnet(&ctx),
        CliCommand::Install { params_file } => install(&ctx, &params_file),
        CliCommand::RegisterCircuit {
            circuit_id,
            circuit_file,
        } => register_circuit(&ctx, circuit_id, &circuit_file),
        CliCommand::VerifyProof {
            circuit_id,
            proof_file,
            public_inputs_file,
            kzg,
        } => verify_proof(&ctx, circuit_id, &proof_file, &public_inputs_file, kzg),
    }
}

impl Ctx {
    fn run_aptos(&self, args: &[String]) -> Result<Output> {
        Command::new(&self.aptos)
            .args(args)
            .current_dir(&self.workdir)
            .output()
            .with_context(|| format!("failed to run {} {}", self.aptos, args.join(" ")))
    }

    fn ensure_ready(&self) -> Result<()> {
        if readiness_response().is_some_and(|response| response.contains("\"not_ready\":[]")) {
            Ok(())
        } else {
            bail!("local testnet is not running; run `start-localnet` first")
        }
    }

    fn account(&self) -> Result<String> {
        let config_path = self.workdir.join(".aptos/config.yaml");
        let config = fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read {}", config_path.display()))?;
        let profile_line = format!("{}:", self.profile);
        let mut in_profile = false;
        for line in config.lines() {
            if !in_profile {
                if line.starts_with("  ")
                    && !line.starts_with("    ")
                    && line.trim() == profile_line
                {
                    in_profile = true;
                }
                continue;
            }
            if let Some(account) = line.trim_start().strip_prefix("account:") {
                let account = account.trim();
                if account.is_empty() {
                    break;
                }
                return Ok(if account.starts_with("0x") {
                    account.to_string()
                } else {
                    format!("0x{account}")
                });
            }
            if !line.starts_with("    ") && !line.trim().is_empty() {
                break;
            }
        }
        bail!(
            "profile `{}` not found in {}",
            self.profile,
            config_path.display()
        )
    }

    fn require_profile(&self) -> Result<String> {
        self.ensure_ready()?;
        self.account()
    }

    fn publish_package(&self, package: &Path, named_addresses: &str) -> Result<()> {
        let package = package
            .to_str()
            .context("package path is not valid UTF-8")?;
        let args = vec![
            "move".to_string(),
            "publish".to_string(),
            "--package-dir".to_string(),
            package.to_string(),
            "--profile".to_string(),
            self.profile.clone(),
            "--assume-yes".to_string(),
            "--skip-fetch-latest-git-deps".to_string(),
            "--connection-timeout-secs".to_string(),
            "120".to_string(),
            "--named-addresses".to_string(),
            named_addresses.to_string(),
        ];
        let out = self.run_aptos(&args)?;
        ensure_tx_success(&out, &format!("publish {package}"))
    }

    fn run_payload(&self, name: &str, payload: &EntryFunctionArgumentsJSON) -> Result<()> {
        let path = self.workdir.join(format!("{name}.json"));
        fs::write(&path, serde_json::to_string_pretty(payload)?)?;
        let path = path.to_str().context("payload path is not valid UTF-8")?;
        let args = vec![
            "move".to_string(),
            "run".to_string(),
            "--json-file".to_string(),
            path.to_string(),
            "--profile".to_string(),
            self.profile.clone(),
            "--max-gas".to_string(),
            self.max_gas.to_string(),
            "--gas-unit-price".to_string(),
            self.gas_unit_price.to_string(),
            "--assume-yes".to_string(),
            "--connection-timeout-secs".to_string(),
            "120".to_string(),
        ];
        let out = self.run_aptos(&args)?;
        ensure_tx_success(&out, name)?;
        if self.print_gas {
            match parse_gas_used(&out.stdout) {
                Some(gas_used) => println!("{name} gas_used: {gas_used}"),
                None => println!("{name} gas_used: unknown"),
            }
        }
        Ok(())
    }
}

fn start_localnet(ctx: &Ctx) -> Result<()> {
    if readiness_response().is_some_and(|response| response.contains("\"not_ready\":[]")) {
        println!("local testnet is already running");
        init_and_fund(ctx)?;
        let account = ctx.account()?;
        print_localnet(&account, ctx);
        return Ok(());
    }
    if TcpStream::connect(REST_ADDR).is_ok() || TcpStream::connect(READINESS_ADDR).is_ok() {
        println!("a local testnet is starting, waiting for it to become ready");
        wait_ready(ctx)?;
        init_and_fund(ctx)?;
        let account = ctx.account()?;
        print_localnet(&account, ctx);
        return Ok(());
    }

    let log_path = ctx.workdir.join("testnet.log");
    let log = File::create(&log_path)?;
    let log_err = log.try_clone()?;
    let child = Command::new("nohup")
        .arg(&ctx.aptos)
        .args(["node", "run-local-testnet", "--force-restart", "--test-dir"])
        .arg(ctx.workdir.join("testnet"))
        .arg("--assume-yes")
        .current_dir(&ctx.workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .context("failed to start the local Aptos testnet")?;
    fs::write(ctx.workdir.join("testnet.pid"), child.id().to_string())?;
    wait_ready(ctx)?;
    init_and_fund(ctx)?;
    let account = ctx.account()?;
    print_localnet(&account, ctx);
    Ok(())
}

fn wait_ready(ctx: &Ctx) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if readiness_response().is_some_and(|response| response.contains("\"not_ready\":[]")) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let log = fs::read_to_string(ctx.workdir.join("testnet.log")).unwrap_or_default();
            let tail = log
                .lines()
                .rev()
                .take(30)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            bail!("local testnet did not become ready in time:\n{tail}");
        }
        sleep(Duration::from_millis(500));
    }
}

fn init_and_fund(ctx: &Ctx) -> Result<()> {
    let init = ctx.run_aptos(&[
        "init".to_string(),
        "--network".to_string(),
        "local".to_string(),
        "--assume-yes".to_string(),
        "--profile".to_string(),
        ctx.profile.clone(),
    ])?;
    ensure_ok(&init, "aptos init")?;
    let fund = ctx.run_aptos(&[
        "account".to_string(),
        "fund-with-faucet".to_string(),
        "--amount".to_string(),
        "1000000000".to_string(),
        "--profile".to_string(),
        ctx.profile.clone(),
    ])?;
    ensure_ok(&fund, "fund account")
}

fn print_localnet(account: &str, ctx: &Ctx) {
    let bin = env!("CARGO_BIN_NAME");
    println!("local testnet is ready");
    println!("  account: {account}");
    println!("  profile: {}", ctx.profile);
    println!("  workdir: {}", ctx.workdir.display());
    println!("  REST: http://127.0.0.1:8080");
    println!("  next: {bin} install");
}

fn stop_localnet(ctx: &Ctx) -> Result<()> {
    let pid_path = ctx.workdir.join("testnet.pid");
    let pid = fs::read_to_string(&pid_path).with_context(|| {
        format!(
            "no pid file at {}; is the local testnet running?",
            pid_path.display()
        )
    })?;
    let pid = pid.trim();
    let status = Command::new("kill")
        .arg(pid)
        .status()
        .context("failed to run kill")?;
    if !status.success() {
        bail!("failed to stop local testnet pid {pid}");
    }
    let _ = fs::remove_file(&pid_path);
    println!("local testnet stopped (pid {pid})");
    Ok(())
}

fn install(ctx: &Ctx, params_file: &Path) -> Result<()> {
    let account = ctx.require_profile()?;
    let params = read_params(params_file)?;
    println!("publishing Move packages to {account}");

    ctx.publish_package(
        &ctx.repo_root.join("packages/common"),
        &format!("halo2_common={account}"),
    )?;
    ctx.publish_package(
        &ctx.repo_root.join("packages/verifier"),
        &format!("halo2_common={account},halo2_verifier={account}"),
    )?;
    ctx.publish_package(
        &ctx.repo_root.join("packages/api"),
        &format!("halo2_common={account},halo2_verifier={account},verifier_api={account}"),
    )?;

    let payload = build_publish_params_transaction_payload(&params, &account)?;
    ctx.run_payload("publish-params", &payload)?;

    println!("verifier packages and params installed");
    println!("  account: {account}");
    println!("  params k: {}", params.k());
    println!(
        "  next: {} register-circuit --circuit-id 0 --circuit-file circuit.json",
        env!("CARGO_BIN_NAME")
    );
    Ok(())
}

fn register_circuit(ctx: &Ctx, circuit_id: u64, circuit_file: &Path) -> Result<()> {
    let account = ctx.require_profile()?;
    let circuit_file = circuit_file
        .to_str()
        .context("circuit file path is not valid UTF-8")?;
    let protocol: Vec<Vec<Vec<u8>>> = serde_json::from_str(
        &fs::read_to_string(circuit_file)
            .with_context(|| format!("failed to read circuit file {circuit_file}"))?,
    )
    .with_context(|| format!("failed to parse circuit file {circuit_file}"))?;

    let payload =
        build_publish_circuit_transaction_payload_from_protocol(protocol, &account, circuit_id);
    ctx.run_payload("publish-circuit", &payload)?;
    println!("registered circuit id {circuit_id}");
    Ok(())
}

fn verify_proof(
    ctx: &Ctx,
    circuit_id: u64,
    proof_file: &Path,
    public_inputs_file: &Path,
    kzg: KzgArg,
) -> Result<()> {
    let account = ctx.require_profile()?;
    let proof = fs::read(proof_file)
        .with_context(|| format!("failed to read proof file {}", proof_file.display()))?;
    let public_inputs: Vec<Vec<Vec<u8>>> =
        serde_json::from_str(&fs::read_to_string(public_inputs_file).with_context(|| {
            format!(
                "failed to read public inputs file {}",
                public_inputs_file.display()
            )
        })?)
        .with_context(|| {
            format!(
                "failed to parse public inputs file {}",
                public_inputs_file.display()
            )
        })?;

    let payload = build_verify_proof_transaction_payload_from_encoded_public_inputs(
        proof,
        kzg.to_u8(),
        public_inputs,
        &account,
        &account,
        circuit_id,
        &account,
    );
    ctx.run_payload("verify-proof", &payload)?;
    println!("verified proof for circuit id {circuit_id}");
    Ok(())
}

fn read_params(path: &Path) -> Result<ParamsKZG<Bn256>> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open params file {}", path.display()))?;
    ParamsKZG::<Bn256>::read_custom(&mut file, SerdeFormat::RawBytes)
        .with_context(|| format!("failed to read params file {}", path.display()))
}

fn ensure_ok(out: &Output, what: &str) -> Result<()> {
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

fn ensure_tx_success(out: &Output, what: &str) -> Result<()> {
    if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("\"success\": true") {
        return Ok(());
    }
    bail!(
        "{what} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn parse_gas_used(stdout: &[u8]) -> Option<u64> {
    let stdout = String::from_utf8_lossy(stdout);
    let start = stdout.find('{')?;
    let end = stdout.rfind('}')?;
    let value: serde_json::Value = serde_json::from_str(&stdout[start..=end]).ok()?;
    value
        .get("Result")
        .and_then(|result| result.get("gas_used"))
        .and_then(|gas_used| gas_used.as_u64())
        .or_else(|| value.get("gas_used").and_then(|gas_used| gas_used.as_u64()))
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
