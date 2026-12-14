module verifier_api::verifier_api {
    use halo2_verifier::halo2_verifier::verify_single;
    use halo2_verifier::protocol::{Self, Protocol};

    use aptos_std::table::{Self, Table};
    use aptos_framework::event;
    use std::error;
    use std::signer;

    use verifier_api::param_store::get_params;

    const VERIFY_PROOF_FAILURE: u64 = 1;
    const E_CIRCUIT_ALREADY_EXISTS: u64 = 2;

    /// Circuits published under an account, keyed by circuit id.
    struct CircuitRegistry has key {
        circuits: Table<u64, Protocol>,
    }

    #[event]
    struct CircuitPublished has drop, store {
        owner: address,
        circuit_id: u64,
    }

    /// Publish a circuit under the sender account with the given circuit id.
    public entry fun publish_circuit(
        sender: &signer,
        circuit_id: u64,
        general_info: vector<vector<u8>>,
        advice_queries: vector<vector<u8>>,
        instance_queries: vector<vector<u8>>,
        fixed_queries: vector<vector<u8>>,
        permutation_columns: vector<vector<u8>>,
        fields_pool: vector<vector<u8>>,
        gates: vector<vector<u8>>,
        lookups_input_exprs: vector<vector<u8>>,
        lookups_table_exprs: vector<vector<u8>>,
        shuffle_input_exprs: vector<vector<u8>>,
        shuffle_exprs: vector<vector<u8>>,
    ) {
        let proto = protocol::from_bytes(
            general_info, advice_queries, instance_queries, fixed_queries, permutation_columns,
            fields_pool, gates, lookups_input_exprs, lookups_table_exprs, shuffle_input_exprs,
            shuffle_exprs
        );
        let owner = signer::address_of(sender);
        if (!exists<CircuitRegistry>(owner)) {
            move_to(sender, CircuitRegistry { circuits: table::new() });
        };
        let registry = borrow_global_mut<CircuitRegistry>(owner);
        assert!(!table::contains(&registry.circuits, circuit_id), E_CIRCUIT_ALREADY_EXISTS);
        table::add(&mut registry.circuits, circuit_id, proto);
        event::emit(CircuitPublished { owner, circuit_id });
    }

    public entry fun verify_proof_gwc(param_address: address,
                                  circuit_address: address,
                                  circuit_id: u64,
                                  instances: vector<vector<vector<u8>>>,
                                  proof: vector<u8>) acquires CircuitRegistry {
        assert!(verify(param_address,circuit_address,circuit_id,instances,proof, 0), error::aborted(VERIFY_PROOF_FAILURE));
    }
    public entry fun verify_proof_shplonk(param_address: address,
                                      circuit_address: address,
                                      circuit_id: u64,
                                      instances: vector<vector<vector<u8>>>,
                                      proof: vector<u8>) acquires CircuitRegistry {
        assert!(verify(param_address,circuit_address,circuit_id,instances,proof, 1), error::aborted(VERIFY_PROOF_FAILURE));
    }

    /// verify proof with given kzg variant, 0: gwc, 1: shplonk.
    /// `circuit_id` selects the circuit in the registry at `circuit_address`.
    public entry fun verify_proof(
        param_address: address,
        circuit_address: address,
        circuit_id: u64,
        instances: vector<vector<vector<u8>>>,
        proof: vector<u8>,
        kzg_variant: u8,
    ) acquires CircuitRegistry {
        assert!(verify(param_address,circuit_address,circuit_id,instances,proof, kzg_variant), error::aborted(VERIFY_PROOF_FAILURE));
    }

    /// verify a proof on the circuit `circuit_id` in `circuit_address`
    public fun verify(
        param_address: address,
        circuit_address: address,
        circuit_id: u64,
        instances: vector<vector<vector<u8>>>,
        proof: vector<u8>,
        kzg_variant: u8,
    ): bool acquires CircuitRegistry {
        let params = get_params(param_address);
        let registry = borrow_global<CircuitRegistry>(circuit_address);
        let protocol = table::borrow(&registry.circuits, circuit_id);
        verify_single(&params, protocol, instances, proof, kzg_variant)
    }

    /// remove a circuit from the sender's registry
    public entry fun remove_circuit(sender: &signer, circuit_id: u64) acquires CircuitRegistry {
        let owner = signer::address_of(sender);
        let registry = borrow_global_mut<CircuitRegistry>(owner);
        let _ = table::remove(&mut registry.circuits, circuit_id);
    }
}
