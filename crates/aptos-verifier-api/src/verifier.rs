use crate::{
    ArgWithTypeJSON, EntryFunctionArgumentsJSON, HexEncodedBytes, FUNC_PUBLISH_CIRCUIT,
    FUNC_PUBLISH_PARAMS, FUNC_VERIFY_PROOF, MODULE_PARAMS, MODULE_VERIFIER,
};
use anyhow::{Error, Result};
use constraint_system_serialization::generate_serialized_constraint_system;
use group::GroupEncoding;
use halo2_proofs::halo2curves::bn256::{Bn256, Fr};
use halo2_proofs::halo2curves::ff::PrimeField;
use halo2_proofs::plonk::Circuit;
use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use serde_json::json;

/// build publish kzg params transaction payload for aptos.
pub fn build_publish_params_transaction_payload(
    params: &ParamsKZG<Bn256>,
    params_contract_address: &str,
) -> Result<EntryFunctionArgumentsJSON, Error> {
    let g = params.g().first().unwrap();
    let g2 = params.g2();
    let s_g2 = params.s_g2();

    let g_bytes = g.to_bytes().as_ref().to_vec();
    let g2_bytes = g2.to_bytes().as_ref().to_vec();
    let s_g2_bytes = s_g2.to_bytes().as_ref().to_vec();

    let json = EntryFunctionArgumentsJSON {
        function_id: format!(
            "{}::{}::{}",
            params_contract_address, MODULE_PARAMS, FUNC_PUBLISH_PARAMS
        ),
        type_args: vec![],
        args: vec![
            ArgWithTypeJSON {
                r#type: "hex".to_string(),
                value: json!(HexEncodedBytes(g_bytes).to_string()),
            },
            ArgWithTypeJSON {
                r#type: "hex".to_string(),
                value: json!(HexEncodedBytes(g2_bytes).to_string()),
            },
            ArgWithTypeJSON {
                r#type: "hex".to_string(),
                value: json!(HexEncodedBytes(s_g2_bytes).to_string()),
            },
        ],
    };
    Ok(json)
}

/// build publish circuit transaction payload for aptos.
/// `circuit_id` is the key of the circuit in the publisher's on-chain registry.
/// Returns a structure which can be serialized to json string
pub fn build_publish_circuit_transaction_payload<ConcreteCircuit>(
    params: &ParamsKZG<Bn256>,
    circuit: &ConcreteCircuit,
    verifier_contract_address: &str,
    circuit_id: u64,
) -> Result<EntryFunctionArgumentsJSON, Error>
where
    ConcreteCircuit: Circuit<Fr>,
{
    let cs = generate_serialized_constraint_system(params, circuit).map_err(|e| {
        Error::msg(format!(
            "generate serialized constraint system failed: {}",
            e
        ))
    })?;

    Ok(build_publish_circuit_transaction_payload_from_protocol(
        cs,
        verifier_contract_address,
        circuit_id,
    ))
}

/// Build a publish-circuit payload from an already serialized protocol.
/// `circuit_id` is the key of the circuit in the publisher's on-chain registry.
pub fn build_publish_circuit_transaction_payload_from_protocol(
    protocol: Vec<Vec<Vec<u8>>>,
    verifier_contract_address: &str,
    circuit_id: u64,
) -> EntryFunctionArgumentsJSON {
    let mut args: Vec<ArgWithTypeJSON> = vec![ArgWithTypeJSON {
        r#type: "u64".to_string(),
        value: json!(circuit_id),
    }];
    args.extend(protocol.into_iter().map(|arg| ArgWithTypeJSON {
        r#type: "hex".to_string(),
        value: json!(arg
            .into_iter()
            .map(|i| HexEncodedBytes(i).to_string())
            .collect::<Vec<_>>()),
    }));
    EntryFunctionArgumentsJSON {
        function_id: format!(
            "{}::{}::{}",
            verifier_contract_address, MODULE_VERIFIER, FUNC_PUBLISH_CIRCUIT
        ),
        type_args: vec![],
        args,
    }
}

/// Build verify proof transaction payload for aptos.
/// `circuit_id` selects the circuit registered under `verifier_address`.
/// Returns a structure which can be serialized to json string,
pub fn build_verify_proof_transaction_payload(
    proof: Vec<u8>,
    proof_kzg_variant: u8,
    public_inputs: Vec<Vec<Fr>>,
    verifier_contract_address: &str,
    verifier_address: &str,
    circuit_id: u64,
    params_address: &str,
) -> Result<EntryFunctionArgumentsJSON, Error> {
    let public_inputs = public_inputs
        .into_iter()
        .map(|column| {
            column
                .into_iter()
                .map(|field| field.to_repr().as_ref().to_vec())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    Ok(
        build_verify_proof_transaction_payload_from_encoded_public_inputs(
            proof,
            proof_kzg_variant,
            public_inputs,
            verifier_contract_address,
            verifier_address,
            circuit_id,
            params_address,
        ),
    )
}

/// Build a verify-proof payload from already encoded public inputs.
/// Each public input element is the little-endian byte representation of the field element.
pub fn build_verify_proof_transaction_payload_from_encoded_public_inputs(
    proof: Vec<u8>,
    proof_kzg_variant: u8,
    public_inputs: Vec<Vec<Vec<u8>>>,
    verifier_contract_address: &str,
    verifier_address: &str,
    circuit_id: u64,
    params_address: &str,
) -> EntryFunctionArgumentsJSON {
    let instances = public_inputs
        .into_iter()
        .map(|column| {
            column
                .into_iter()
                .map(|element| HexEncodedBytes(element).to_string())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    EntryFunctionArgumentsJSON {
        function_id: format!(
            "{}::{}::{}",
            verifier_contract_address, MODULE_VERIFIER, FUNC_VERIFY_PROOF
        ),
        type_args: vec![],
        args: vec![
            ArgWithTypeJSON {
                r#type: "address".to_string(),
                value: json!(params_address),
            },
            ArgWithTypeJSON {
                r#type: "address".to_string(),
                value: json!(verifier_address),
            },
            ArgWithTypeJSON {
                r#type: "u64".to_string(),
                value: json!(circuit_id),
            },
            ArgWithTypeJSON {
                r#type: "hex".to_string(),
                value: json!(instances),
            },
            ArgWithTypeJSON {
                r#type: "hex".to_string(),
                value: json!(HexEncodedBytes(proof).to_string()),
            },
            ArgWithTypeJSON {
                r#type: "u8".to_string(),
                value: json!(proof_kzg_variant),
            },
        ],
    }
}
