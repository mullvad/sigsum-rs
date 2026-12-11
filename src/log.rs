// Implements types related to the sigsum log

use alloc::vec::Vec;

use crate::crypto::{Hash, PublicKey, Signature};

/// A signed tree head, as returned by the get-tree-head endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedTreeHead {
    pub size: u64,
    pub root_hash: Hash,
    pub signature: Signature,
    pub cosignatures: Vec<WitnessCosignature>,
}

/// A witness cosignature.
#[derive(Debug, Clone, PartialEq)]
pub struct WitnessCosignature {
    pub keyhash: Hash,
    pub timestamp: u64,
    pub cosignature: Signature,
}

/// An inclusion proof, as returned by the get-inclusion-proof endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub node_hashes: Vec<Hash>,
}

/// A protoleaf, which is the data submitted to the add-leaf endpoint of a Sigsum log.
#[derive(Debug, Clone, PartialEq)]
pub struct Protoleaf {
    pub message: Hash,
    pub signature: Signature,
    pub public_key: PublicKey,
}

/// A tree leaf, as stored in a sigsum log.
#[derive(Debug, Clone, PartialEq)]
pub struct Leaf {
    pub digest: Hash,
    pub signature: Signature,
    pub keyhash: Hash,
}

/// A list of tree leaves, as returned by the get-leaves endpoint.
///
/// A valid get-leaves response contains at least one leaf. This is checked when parsing, but not
/// when constructing a value directly.
#[derive(Debug, Clone, PartialEq)]
pub struct Leaves(pub Vec<Leaf>);

impl IntoIterator for Leaves {
    type Item = Leaf;
    type IntoIter = alloc::vec::IntoIter<Leaf>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Leaves {
    type Item = &'a Leaf;
    type IntoIter = core::slice::Iter<'a, Leaf>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
