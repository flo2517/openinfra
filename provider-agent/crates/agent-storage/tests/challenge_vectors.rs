//! The ADR-080 vectors the Go package writes: the same trees, proofs and leaf
//! choice here.

use agent_storage::challenge::{
    answer_statement, challenge_statement, tls_statement, Blob, Challenge, Commitment, Step, Tree,
    LEAF_BYTES,
};
use serde_json::Value;

fn hash(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn file() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../sdk/vectors/storage-challenge.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn shared_vectors() {
    let file = file();
    assert_eq!(number(&file["leaf_bytes"]), LEAF_BYTES as u64);

    let mut commitments = Vec::new();
    for vector in file["commitments"].as_array().unwrap() {
        let mut data = std::collections::BTreeMap::new();
        let mut blobs = Vec::new();
        for blob in vector["blobs"].as_array().unwrap() {
            let (id, first) = (hash(&blob["id"]), number(&blob["first"]) as usize);
            let bytes: Vec<u8> = (0..number(&blob["size"]) as usize)
                .map(|i| ((i + first) % 251) as u8)
                .collect();
            let tree = Blob::new(id, &bytes).unwrap();
            assert_eq!(tree.root(), hash(&blob["challenge_root"]));
            data.insert(id, bytes);
            blobs.push(tree);
        }
        // Given in another order, the tree is the same.
        blobs.reverse();
        let tree = Tree::new(blobs).unwrap();
        let commitment = tree.commitment();
        assert_eq!(
            commitment,
            Commitment {
                root: hash(&vector["root"]),
                leaves: number(&vector["leaves"]),
            }
        );
        for answer in vector["answers"].as_array().unwrap() {
            let index = number(&answer["index"]);
            let proof = tree.prove(index).unwrap();
            let blob_path: Vec<_> = answer["blob_path"]
                .as_array()
                .unwrap()
                .iter()
                .map(hash)
                .collect();
            let steps: Vec<Step> = answer["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|step| Step {
                    hash: hash(&step["hash"]),
                    leaves: number(&step["leaves"]),
                    left: step["left"].as_bool().unwrap(),
                })
                .collect();
            assert_eq!(proof.blob_path, blob_path);
            assert_eq!(proof.path, steps);
            assert_eq!(proof.blob_leaves, number(&answer["blob_leaves"]));

            let bytes = &data[&proof.blob_id];
            let start = proof.local as usize * LEAF_BYTES;
            let leaf = &bytes[start..bytes.len().min(start + LEAF_BYTES)];
            let verify = |index, leaf: &[u8], count, steps: &[Step]| {
                commitment.verify(index, leaf, &proof.blob_path, count, steps)
            };
            assert!(verify(index, leaf, proof.blob_leaves, &proof.path));
            assert!(!verify(index + 1, leaf, proof.blob_leaves, &proof.path));
            assert!(!verify(index, b"x", proof.blob_leaves, &proof.path));
            assert!(!verify(index, leaf, proof.blob_leaves + 1, &proof.path));
            if let Some(first) = proof.path.first() {
                let mut wrong = proof.path.clone();
                wrong[0].left = !first.left;
                assert!(!verify(index, leaf, proof.blob_leaves, &wrong));
                wrong[0] = Step {
                    leaves: u64::MAX,
                    ..*first
                };
                assert!(!verify(index, leaf, proof.blob_leaves, &wrong));
            }
        }
        assert!(tree.prove(commitment.leaves).is_none());
        commitments.push(commitment);
    }

    let vector = &file["challenge"];
    let challenge = Challenge {
        genesis: hash(&vector["genesis"]),
        seed: hash(&vector["seed"]),
        node: hash(&vector["node"]),
        validator: hash(&vector["validator"]),
        nonce: hash(&vector["nonce"]),
    };
    let samples: Vec<(usize, u64)> = vector["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (number(&s["commitment"]) as usize, number(&s["leaf"])))
        .collect();
    assert_eq!(challenge.samples(&commitments).unwrap(), samples);
}

#[test]
fn nothing_and_the_same_blob_twice_are_refused() {
    let blob = Blob::new([1; 32], b"x").unwrap();
    assert!(Tree::new(Vec::new()).is_none());
    assert!(Tree::new(vec![blob.clone(), blob]).is_none());
    assert!(Blob::new([1; 32], b"").is_none());
    let challenge = Challenge {
        genesis: [1; 32],
        seed: [2; 32],
        node: [3; 32],
        validator: [4; 32],
        nonce: [5; 32],
    };
    assert!(challenge.samples(&[]).is_none());
    assert_eq!(
        agent_storage::challenge::deadline(257),
        std::time::Duration::from_secs(20)
    );
}

#[test]
fn the_statements_are_those_of_the_shared_vectors() {
    let file = file();
    let s = &file["statements"];
    let c = &file["challenge"];
    let challenge = Challenge {
        genesis: hash(&c["genesis"]),
        seed: hash(&c["seed"]),
        node: hash(&c["node"]),
        validator: hash(&c["validator"]),
        nonce: hash(&c["nonce"]),
    };
    let signed = challenge_statement(&challenge, number(&s["round"]), number(&s["time_unix"]));
    assert_eq!(hex::encode(&signed), s["challenge"].as_str().unwrap());
    let mut leaves = [0; 32];
    leaves[0] = 7;
    assert_eq!(
        hex::encode(answer_statement(&signed, &[6; 64], &leaves)),
        s["answer"].as_str().unwrap()
    );
    let mut tls_key = [0; 32];
    tls_key[0] = 8;
    assert_eq!(
        hex::encode(tls_statement(
            &challenge.genesis,
            &challenge.validator,
            &tls_key,
            number(&s["expires_unix"])
        )),
        s["tls"].as_str().unwrap()
    );
}
