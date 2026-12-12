use std::io::Cursor;

use halo2::proofs::{prove_circuit, verify_circuit, KZG};
use halo2_backend::plonk::ConstraintSystemBack as Halo2ConstraintSystem;
use halo2_proofs::arithmetic::CurveAffine;
use halo2_proofs::halo2curves::bn256::{Bn256, Fr, G1Affine};
use halo2_proofs::halo2curves::ff::Field;
use halo2_proofs::plonk::{keygen_pk, keygen_vk, Circuit, Error, ErrorFront, VerifyingKey};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use halo2_proofs::SerdeFormat;
use rand::rngs::mock::StepRng;
use vk_gen_examples::examples::{
    circuit_layout, serialization, shuffle, shuffle_api, simple_example, two_chip, vector_mul,
};

use crate::constraint_system::ConstraintSystem;
use crate::{generate_constraint_system, reconstruct_cs_from_constraint_system};

fn create_test_params(k: u32) -> ParamsKZG<Bn256> {
    let rng = StepRng::new(0, 1);
    ParamsKZG::<Bn256>::setup(k, rng)
}

fn load_default_kzg_params() -> Result<ParamsKZG<Bn256>, String> {
    const PARAMS_BYTES: &[u8] = include_bytes!("../../vk-gen-examples/params/kzg_bn254_12.srs");
    let mut cursor = Cursor::new(PARAMS_BYTES);
    ParamsKZG::<Bn256>::read_custom(&mut cursor, SerdeFormat::RawBytes)
        .map_err(|e| format!("Failed to deserialize KZG parameters: {e}"))
}

macro_rules! check_constraint_system {
    ($name:expr, $circuit_expr:expr, $params:expr) => {{
        let circuit = $circuit_expr;
        let constraint_system = generate_constraint_system($params, &circuit)
            .expect("Failed to generate constraint system");

        let serialized_constraint_system = constraint_system
            .serialize()
            .expect("Failed to serialize constraint system");

        let deserialized_constraint_system =
            ConstraintSystem::deserialize(&serialized_constraint_system)
                .expect("Failed to deserialize constraint system");

        assert_eq!(
            constraint_system, deserialized_constraint_system,
            "{}: Deserialized constraint system does not match original",
            $name
        );
        println!("✓ {} passed", $name);
    }};
}

#[test]
fn test_cs_serialization() {
    let params = create_test_params(8);

    check_constraint_system!(
        "circuit_layout",
        circuit_layout::get_example_circuit::<Fr>(),
        &params
    );
    check_constraint_system!(
        "serialization",
        serialization::get_example_circuit().0,
        &params
    );
    check_constraint_system!("shuffle", shuffle::get_example_circuit(), &params);
    check_constraint_system!("shuffle_api", shuffle_api::get_example_circuit(), &params);
    check_constraint_system!(
        "simple_example",
        simple_example::get_example_circuit().0,
        &params
    );
    check_constraint_system!("two_chip", two_chip::get_example_circuit().0, &params);
    check_constraint_system!("vector_mul", vector_mul::get_example_circuit().0, &params);
}

fn test_verifier<C>(
    circuit: C,
    instances: Vec<Vec<Fr>>,
    params: &ParamsKZG<Bn256>,
    kzg: KZG,
) -> Result<(), Error>
where
    C: Circuit<Fr> + Clone,
{
    let vk = keygen_vk(params, &circuit)?;
    let pk = keygen_pk(params, vk.clone(), &circuit)?;
    let proof = prove_circuit(circuit.clone(), instances.clone(), params, &pk, kzg)?;

    verify_circuit(
        instances.clone(),
        &params.verifier_params(),
        &vk,
        &proof,
        kzg,
    )?;

    // Check the serialized constraint-system roundtrip.
    let constraint_system = generate_constraint_system::<G1Affine, _, _>(params, &circuit)?;
    let constraint_system_bytes = constraint_system
        .to_bytes()
        .map_err(|e| ErrorFront::Other(format!("Serialize constraint system failed: {e}")))?;
    let deserialized_constraint_system =
        ConstraintSystem::<G1Affine>::from_bytes(&constraint_system_bytes)
            .map_err(|e| ErrorFront::Other(format!("Deserialize constraint system failed: {e}")))?;
    assert_eq!(constraint_system, deserialized_constraint_system);

    // Reconstruct the halo2 constraint system and compare it with the original.
    let original_cs = vk.cs().clone();
    let reconstructed_cs =
        reconstruct_cs_from_constraint_system::<G1Affine>(&deserialized_constraint_system)?;
    assert!(
        cs_eq::<G1Affine>(&original_cs, &reconstructed_cs),
        "Reconstructed constraint system is not equivalent to the original"
    );

    // Reconstruct the verification key from the serialized VK and reconstructed CS,
    // then verify the proof with it.
    let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
    let reconstructed_vk = VerifyingKey::<G1Affine>::from_bytes(
        vk_bytes.as_slice(),
        SerdeFormat::RawBytes,
        reconstructed_cs,
    )
    .map_err(|e| ErrorFront::Other(format!("Reconstruct vk failed: {e}")))?;
    assert_eq!(
        format!("{:?}", vk.pinned()),
        format!("{:?}", reconstructed_vk.pinned())
    );

    verify_circuit(
        instances,
        &params.verifier_params(),
        &reconstructed_vk,
        &proof,
        kzg,
    )?;

    Ok(())
}

#[test]
fn test_simple_circuit_vk_reconstruction() -> Result<(), Error> {
    let mut params = load_default_kzg_params().expect("Failed to load default KZG params");
    params.downsize(4);

    let (serialization_circuit, serialization_instances) = serialization::get_example_circuit();
    test_verifier(
        serialization_circuit,
        serialization_instances,
        &params,
        KZG::GWC,
    )?;
    println!("serialization reconstruction done");

    let (simple_circuit, simple_instances) = simple_example::get_example_circuit();
    test_verifier(simple_circuit, simple_instances, &params, KZG::GWC)?;
    println!("simple_example reconstruction done");

    let (two_chip_circuit, two_chip_instances) = two_chip::get_example_circuit();
    test_verifier(two_chip_circuit, two_chip_instances, &params, KZG::GWC)?;
    println!("two_chip reconstruction done");

    let (vector_mul_circuit, vector_mul_instances) = vector_mul::get_example_circuit();
    test_verifier(vector_mul_circuit, vector_mul_instances, &params, KZG::GWC)?;
    println!("vector_mul reconstruction done");

    Ok(())
}

// Helper function to check if two constraint systems are equivalent (for testing purposes).
fn cs_eq<C: CurveAffine>(
    a: &Halo2ConstraintSystem<C::Scalar>,
    b: &Halo2ConstraintSystem<C::Scalar>,
) -> bool
where
    C::Scalar: Field + std::fmt::Debug,
{
    if a.num_fixed_columns != b.num_fixed_columns {
        return false;
    }
    if a.num_advice_columns != b.num_advice_columns {
        return false;
    }
    if a.num_instance_columns != b.num_instance_columns {
        return false;
    }
    if a.num_challenges != b.num_challenges {
        return false;
    }
    if a.unblinded_advice_columns != b.unblinded_advice_columns {
        return false;
    }
    if a.advice_column_phase != b.advice_column_phase {
        return false;
    }
    if a.challenge_phase != b.challenge_phase {
        return false;
    }
    if a.advice_queries != b.advice_queries {
        return false;
    }
    if a.fixed_queries != b.fixed_queries {
        return false;
    }
    if a.instance_queries != b.instance_queries {
        return false;
    }
    if a.num_advice_queries != b.num_advice_queries {
        return false;
    }
    if a.permutation.columns != b.permutation.columns {
        return false;
    }
    if a.lookups.len() != b.lookups.len() {
        return false;
    }
    if a.shuffles.len() != b.shuffles.len() {
        return false;
    }
    if a.gates.len() != b.gates.len() {
        return false;
    }
    if a.minimum_degree != b.minimum_degree {
        return false;
    }

    let mut gates_match = true;
    for (i, (a_gate, b_gate)) in a.gates.iter().zip(b.gates.iter()).enumerate() {
        if a_gate.poly != b_gate.poly {
            println!(
                "gate[{i}] poly mismatch: a={:?} b={:?}",
                a_gate.poly, b_gate.poly
            );
            gates_match = false;
        }
    }
    if !gates_match {
        return false;
    }

    let mut lookups_match = true;
    for (i, (a_lookup, b_lookup)) in a.lookups.iter().zip(b.lookups.iter()).enumerate() {
        if a_lookup.input_expressions != b_lookup.input_expressions {
            println!(
                "lookup[{i}] input mismatch: a={:?} b={:?}",
                a_lookup.input_expressions, b_lookup.input_expressions
            );
            lookups_match = false;
        }
        if a_lookup.table_expressions != b_lookup.table_expressions {
            println!(
                "lookup[{i}] table mismatch: a={:?} b={:?}",
                a_lookup.table_expressions, b_lookup.table_expressions
            );
            lookups_match = false;
        }
    }
    if !lookups_match {
        return false;
    }

    let mut shuffles_match = true;
    for (i, (a_shuffle, b_shuffle)) in a.shuffles.iter().zip(b.shuffles.iter()).enumerate() {
        if a_shuffle.input_expressions != b_shuffle.input_expressions {
            println!(
                "shuffle[{i}] input mismatch: a={:?} b={:?}",
                a_shuffle.input_expressions, b_shuffle.input_expressions
            );
            shuffles_match = false;
        }
        if a_shuffle.shuffle_expressions != b_shuffle.shuffle_expressions {
            println!(
                "shuffle[{i}] shuffle mismatch: a={:?} b={:?}",
                a_shuffle.shuffle_expressions, b_shuffle.shuffle_expressions
            );
            shuffles_match = false;
        }
    }
    if !shuffles_match {
        return false;
    }

    true
}
