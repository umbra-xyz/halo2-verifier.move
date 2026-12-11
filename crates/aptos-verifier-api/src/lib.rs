use core::fmt;
use serde::{Deserialize, Serialize};

/// move verifier related APIs
pub mod verifier;

/// constants for move verifier.
/// These must match the module and function names in `packages/api`.
pub const MODULE_PARAMS: &str = "param_store";
pub const MODULE_VERIFIER: &str = "verifier_api";
pub const FUNC_PUBLISH_PARAMS: &str = "create";
pub const FUNC_PUBLISH_CIRCUIT: &str = "publish_circuit";
pub const FUNC_VERIFY_PROOF: &str = "verify_proof";

#[derive(Deserialize, Serialize)]
/// JSON file format for function arguments.
pub struct ArgWithTypeJSON {
    pub r#type: String,
    pub value: serde_json::Value,
}

#[derive(Deserialize, Serialize)]
/// JSON file format for entry function arguments.
pub struct EntryFunctionArgumentsJSON {
    pub function_id: String,
    pub type_args: Vec<String>,
    pub args: Vec<ArgWithTypeJSON>,
}

/// Hex encoded bytes to allow for having bytes represented in JSON
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HexEncodedBytes(pub Vec<u8>);

impl fmt::Display for HexEncodedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(&self.0))?;
        Ok(())
    }
}
