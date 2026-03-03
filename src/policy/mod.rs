//! # Trust policies for tree-head verification.
//!
//! A [`Policy`] specifies of a set of logs, a set of witnesses, and what quorum of
//! witness cosignatures is required for a signed tree head to be considered valid.
//!
//! For more details about sigsum policies and the policy file syntax, see the
//! [sigsum-go policy documentation](https://git.glasklar.is/sigsum/core/sigsum-go/-/blob/main/doc/policy.md).
//!
//! ## Creating a Policy
//!
//! This module offers three ways to create a [`Policy`]:
//!
//! ### Built-in Policies
//!
//! The crate includes several built-in policies that can be used directly. They are
//! available as statics in this module, or can be looked up by name at runtime:
//!
//! ```
//! use sigsum::policy::{Policy, SIGSUM_GENERIC_2025_1};
//!
//! // Use the static directly
//! let policy = &SIGSUM_GENERIC_2025_1;
//!
//! // Or look up by name at runtime
//! let policy = Policy::builtin("sigsum-generic-2025-1").unwrap();
//! ```
//!
//! For more information about built-in policies, see
//! [named policies for Sigsum](https://www.glasklarteknik.se/post/named-policies-for-sigsum/)
//! and [procedure for maintenance of Sigsum builtin named trust policies](https://git.glasklar.is/sigsum/project/documentation/-/blob/main/policy-maintenance.md).
//!
//! ### Parsing a Policy File
//!
//! Policies can be parsed from their text representation using [`Policy::parse`]:
//!
//! ```
//! use sigsum::policy::Policy;
//!
//! let policy_text = "\
//! log 4644af2abd40f4895a003bca350f9d5912ab301a49c77f13e5b6d905c20a5fe6 https://log.example.org
//! witness mywitness 4a921b7caef58ae670cdc11ef4184f1c058f7b9259a9107a969f69fa54aa496f
//! quorum mywitness
//! ";
//!
//! let policy = Policy::parse(policy_text).unwrap();
//! ```
//!
//! ### Using PolicyBuilder
//!
//! For programmatic construction, use [`PolicyBuilder`]:
//!
//! ```
//! use sigsum::policy::PolicyBuilder;
//! use hex_literal::hex;
//!
//! let mut builder = PolicyBuilder::new();
//! builder
//!     .add_log(
//!         hex!("4644af2abd40f4895a003bca350f9d5912ab301a49c77f13e5b6d905c20a5fe6").into(),
//!         Some("https://log.example.org".into()),
//!     )
//!     .unwrap()
//!     .add_witness(
//!         "mywitness".into(),
//!         hex!("4a921b7caef58ae670cdc11ef4184f1c058f7b9259a9107a969f69fa54aa496f").into(),
//!         None,
//!     )
//!     .unwrap()
//!     .set_quorum("mywitness".into())
//!     .unwrap();
//!
//! let policy = builder.build();
//! ```

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use crate::crypto::{Hash, PublicKey, Signature};

mod builtin;
#[cfg(feature = "std")]
pub use builtin::*;

mod parsing;

pub use parsing::ParsePolicyError;

/// A Sigsum policy.
///
/// The Sigsum policy dictates if a signed tree head is considered valid (and by extension, if a
/// Sigsum signature is valid).
///
/// This library contains a bunch of built-in policies. They can be accessed as statics
/// in this module, or looked up at runtime via [`Policy::builtin`].
#[derive(Debug, Eq, PartialEq)]
pub struct Policy {
    // logs keeps the list of log keys and URLs indexed by keyhash.
    logs: BTreeMap<Hash, Entity>,

    // witnesses keeps the list of witness keys and URLs indexed by keyhash.
    witnesses: BTreeMap<Hash, Entity>,

    // quorums keeps the quorum entries (witnesses and groups), indexed by name.
    quorums: BTreeMap<String, Quorum>,

    // quorum is the quorum required by the policy. Invariant: if present, quorum must be an
    // existing key in quorums.
    quorum: Option<String>,
}

#[derive(Debug)]
pub struct Log {
    pub pubkey: PublicKey,
    pub url: Option<String>,
}

#[derive(Debug)]
pub struct Witness {
    pub name: String,
    pub pubkey: PublicKey,
    pub url: Option<String>,
}

impl Witness {
    pub fn verify_cosignature(
        &self,
        log_keyhash: &Hash,
        log_size: u64,
        root_hash: &Hash,
        timestamp: u64,
        cosignature: &Signature,
    ) -> bool {
        let msg =
            crate::serialization::cosigned_checkpoint(timestamp, log_keyhash, log_size, root_hash);
        self.pubkey.verify_signature(msg.as_bytes(), cosignature)
    }
}

pub struct Logs<'a> {
    inner: alloc::collections::btree_map::Iter<'a, Hash, Entity>,
}

impl Iterator for Logs<'_> {
    type Item = Log;

    fn next(&mut self) -> Option<Self::Item> {
        let (_, entity) = self.inner.next()?;
        Some(Log {
            pubkey: entity.0.clone(),
            url: entity.1.clone(),
        })
    }
}

impl Policy {
    /// Returns a built-in policy by name, if one exists.
    ///
    /// All built-in policies are also exposed as statics directly in the
    /// [`policy`](crate::policy) module.
    pub fn builtin(name: &str) -> Option<Policy> {
        builtin::builtin(name)
    }

    pub fn logs(&self) -> Logs<'_> {
        Logs {
            inner: self.logs.iter(),
        }
    }

    pub fn get_witness_by_keyhash(&self, keyhash: &Hash) -> Option<Witness> {
        let entity = self.witnesses.get(keyhash)?;
        let name = self
            .quorums
            .iter()
            .filter_map(|(n, q)| match q {
                Quorum::Witness(h) if h == keyhash => Some(n),
                _ => None,
            })
            .next()
            .unwrap();
        Some(Witness {
            name: name.clone(),
            pubkey: entity.0.clone(),
            url: entity.1.clone(),
        })
    }

    /// check_quorum checks whether a set of co-signatures by all witnesses corresponding
    /// to`keyhashes` would satisfy the quorum of this policy.
    /// This function does not check that those keyhashes actually signed anything.
    pub fn check_quorum(&self, keyhashes: &[Hash]) -> bool {
        match &self.quorum {
            None => true,
            Some(quorum_name) => {
                let root_quorum = self
                    .quorums
                    .get(quorum_name)
                    .expect("`quorum` must be in `qourums`");
                self.valid_quorum(keyhashes, root_quorum)
            }
        }
    }

    fn valid_quorum(&self, keyhashes: &[Hash], quorum: &Quorum) -> bool {
        match quorum {
            Quorum::Witness(hash) => keyhashes.contains(hash),
            Quorum::Group { k, members } => {
                let mut nb_valid = 0;
                for member in members {
                    let member = self
                        .quorums
                        .get(member)
                        .expect("group members of groups found in `quorums` must be in `quorums`");
                    if self.valid_quorum(keyhashes, member) {
                        nb_valid += 1;
                    }
                }
                nb_valid >= *k
            }
        }
    }
}

// Quorum is an internal enum that represent possible quorum values, i.e. witnesses and groups.
#[derive(Debug, Eq, PartialEq)]
enum Quorum {
    // A single witness, identified by its keyhash.
    // Invariant: if Witness(h) is in Policy.quorums, then h must be in Policy.witnesses.
    Witness(Hash),

    // A Group that requires at least k of its subquorums to pass.
    // Invariant: 1 <= k <= length(members)
    // Invariant: if a group is in Policy.quorums, then all its members must be in
    // Policy.quorums as well.
    Group { k: usize, members: Vec<String> },
}

// Entity is a struct that is used internally to keep track of log/witness keys and URLs.
#[derive(Debug, Eq, PartialEq)]
struct Entity(PublicKey, Option<String>);

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum PolicyError {
    #[error("duplicate log key: {0:x}")]
    DuplicateLogKey(PublicKey),

    #[error("duplicate witness")]
    DuplicateWitnessKey(PublicKey),

    #[error("duplicate name")]
    DuplicateName(String),

    #[error("invalid group threshold {threshold} for {members} members")]
    InvalidGroupThreshold { threshold: usize, members: usize },

    #[error("group/witness `{member}` is already a member of `{group}`")]
    GroupMemberAlreadyUsed { member: String, group: String },

    #[error("{0}: no such witness")]
    UnknownName(String),

    #[error("quorum already set")]
    QuorumAlreadySet,
}

#[derive(Debug)]
pub struct PolicyBuilder {
    policy: Policy,
    used_group_members: BTreeMap<String, String>,
}

impl Default for PolicyBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyBuilder {
    pub fn new() -> Self {
        Self {
            policy: Policy {
                logs: BTreeMap::new(),
                witnesses: BTreeMap::new(),
                quorums: BTreeMap::new(),
                quorum: None,
            },
            used_group_members: BTreeMap::new(),
        }
    }
    pub fn add_log(
        &mut self,
        key: PublicKey,
        url: Option<String>,
    ) -> Result<&mut Self, PolicyError> {
        let keyhash = Hash::new(&key);
        if self.policy.logs.contains_key(&keyhash) {
            return Err(PolicyError::DuplicateLogKey(key));
        }
        self.policy.logs.insert(keyhash, Entity(key, url));
        Ok(self)
    }

    pub fn add_witness(
        &mut self,
        name: String,
        key: PublicKey,
        url: Option<String>,
    ) -> Result<&mut Self, PolicyError> {
        if name == "none" {
            return Err(PolicyError::DuplicateName(name));
        }
        let keyhash = Hash::new(&key);
        if self.policy.witnesses.contains_key(&keyhash) {
            return Err(PolicyError::DuplicateWitnessKey(key));
        }
        if self.policy.quorums.contains_key(&name) {
            return Err(PolicyError::DuplicateName(name));
        }
        self.policy
            .witnesses
            .insert(keyhash.clone(), Entity(key, url));
        self.policy.quorums.insert(name, Quorum::Witness(keyhash));
        Ok(self)
    }

    pub fn add_group(
        &mut self,
        name: String,
        k: usize,
        members: Vec<String>,
    ) -> Result<&mut Self, PolicyError> {
        if name == "none" || self.policy.quorums.contains_key(&name) {
            return Err(PolicyError::DuplicateName(name));
        }

        if !(1..=members.len()).contains(&k) {
            return Err(PolicyError::InvalidGroupThreshold {
                threshold: k,
                members: members.len(),
            });
        }

        let mut new_members = BTreeSet::new();
        for member in members.iter() {
            if !self.policy.quorums.contains_key(member) {
                return Err(PolicyError::UnknownName(member.into()));
            }

            if let Some(previous_group) = self.used_group_members.get(member) {
                return Err(PolicyError::GroupMemberAlreadyUsed {
                    member: member.clone(),
                    group: previous_group.clone(),
                });
            }

            if !new_members.insert(member) {
                return Err(PolicyError::GroupMemberAlreadyUsed {
                    member: member.clone(),
                    group: name.clone(),
                });
            }
        }

        for member in members.iter() {
            self.used_group_members.insert(member.clone(), name.clone());
        }
        self.policy
            .quorums
            .insert(name, Quorum::Group { k, members });
        Ok(self)
    }

    pub fn set_quorum(&mut self, name: String) -> Result<&mut Self, PolicyError> {
        if self.policy.quorum.is_some() {
            return Err(PolicyError::QuorumAlreadySet);
        }
        if !self.policy.quorums.contains_key(&name) {
            return Err(PolicyError::UnknownName(name));
        }
        self.policy.quorum = Some(name);
        Ok(self)
    }

    pub fn build(self) -> Policy {
        self.policy
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, string::ToString, vec};
    use hex_literal::hex;

    use super::*;

    #[test]
    fn build_empty_policy() {
        let builder = PolicyBuilder::new();
        let expected = Policy {
            logs: BTreeMap::new(),
            witnesses: BTreeMap::new(),
            quorums: BTreeMap::new(),
            quorum: None,
        };
        assert_eq!(expected, builder.build());
    }

    #[test]
    fn build_policy() {
        let mut builder = PolicyBuilder::new();
        builder
            .add_log(
                hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into(),
                Some(String::from("https://log.example.org")),
            )
            .unwrap();
        builder
            .add_log(
                hex!("7808644343ae328487d1a9f226c2448af70c9517580217f5a4872f28ee7b94e2").into(),
                None,
            )
            .unwrap();
        builder
            .add_witness(
                String::from("witness01"),
                hex!("eb091ebb478efd464c38eaeccd0c20591d187cd461fb71bc0c1077acd2a6dc48").into(),
                Some(String::from("https://witness.example.org")),
            )
            .unwrap();
        builder
            .add_witness(
                String::from("witness02"),
                hex!("1f79dd39c4f08fa50236836aa931ab673476a6426eaec3c5927ca92f7c99d0d6").into(),
                None,
            )
            .unwrap();
        builder
            .add_group(
                String::from("mygroup"),
                2,
                vec![String::from("witness01"), String::from("witness02")],
            )
            .unwrap();
        builder.set_quorum(String::from("mygroup")).unwrap();
        let expected = Policy {
            logs: BTreeMap::from([
                (
                    hex!("e919506c3a798f2030f14046e39f03773c12b390e1010c95d2256d0ae594354e").into(),
                    Entity(
                        hex!("7808644343ae328487d1a9f226c2448af70c9517580217f5a4872f28ee7b94e2")
                            .into(),
                        None,
                    ),
                ),
                (
                    hex!("d05a4bb520e4699e424b0f7f891746bd176fd0d581a5fdc55cb5c2cb57e3adf2").into(),
                    Entity(
                        hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24")
                            .into(),
                        Some("https://log.example.org".into()),
                    ),
                ),
            ]),
            witnesses: BTreeMap::from([
                (
                    hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into(),
                    Entity(
                        hex!("1f79dd39c4f08fa50236836aa931ab673476a6426eaec3c5927ca92f7c99d0d6")
                            .into(),
                        None,
                    ),
                ),
                (
                    hex!("76d1d63740b74b4bb06f0d8c3a5eab35e07481b53df4c086eb3ae6f04f3922aa").into(),
                    Entity(
                        hex!("eb091ebb478efd464c38eaeccd0c20591d187cd461fb71bc0c1077acd2a6dc48")
                            .into(),
                        Some("https://witness.example.org".into()),
                    ),
                ),
            ]),
            quorums: BTreeMap::from([
                (
                    "witness01".into(),
                    Quorum::Witness(
                        hex!("76d1d63740b74b4bb06f0d8c3a5eab35e07481b53df4c086eb3ae6f04f3922aa")
                            .into(),
                    ),
                ),
                (
                    "witness02".into(),
                    Quorum::Witness(
                        hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747")
                            .into(),
                    ),
                ),
                (
                    "mygroup".into(),
                    Quorum::Group {
                        k: 2,
                        members: vec!["witness01".into(), "witness02".into()],
                    },
                ),
            ]),
            quorum: Some("mygroup".into()),
        };
        assert_eq!(expected, builder.build());
    }

    #[test]
    fn duplicate_log_key() {
        let key: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let mut builder = PolicyBuilder::new();
        builder.add_log(key.clone(), None).unwrap();
        let res = builder
            .add_log(key.clone(), Some("https://example.org".into()))
            .unwrap_err();
        assert_eq!(PolicyError::DuplicateLogKey(key), res);
        insta::assert_debug_snapshot!(builder.build());
    }

    #[test]
    fn duplicate_witness_key() {
        let key: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let mut builder = PolicyBuilder::new();
        builder
            .add_witness("mywitness1".into(), key.clone(), None)
            .unwrap();
        let res = builder
            .add_witness(
                "mywitness2".into(),
                key.clone(),
                Some("https://example.com".into()),
            )
            .unwrap_err();
        assert_eq!(PolicyError::DuplicateWitnessKey(key), res);
        insta::assert_debug_snapshot!(builder.build());
    }

    #[test]
    fn duplicate_quorum_name() {
        let key1: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key2: PublicKey =
            hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let name: String = "foo".into();
        let mut builder = PolicyBuilder::new();
        builder.add_witness(name.clone(), key1, None).unwrap();

        let res1 = builder
            .add_group(name.clone(), 1, vec!["foo".into()])
            .unwrap_err();
        assert_eq!(PolicyError::DuplicateName(name.clone()), res1);

        let res2 = builder.add_witness(name.clone(), key2, None).unwrap_err();
        assert_eq!(PolicyError::DuplicateName(name), res2);

        insta::assert_debug_snapshot!(builder.build());
    }

    #[test]
    fn none_is_a_reserved_name() {
        let key: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let mut builder = PolicyBuilder::new();

        assert_eq!(
            PolicyError::DuplicateName("none".into()),
            builder
                .add_witness("none".into(), key.clone(), None)
                .unwrap_err()
        );

        builder.add_witness("witness".into(), key, None).unwrap();
        assert_eq!(
            PolicyError::DuplicateName("none".into()),
            builder
                .add_group("none".into(), 1, vec!["witness".into()])
                .unwrap_err()
        );
        builder
            .add_group("group".into(), 1, vec!["witness".into()])
            .unwrap();
    }

    #[test]
    fn uplicate_unknown_member_name() {
        let mut builder = PolicyBuilder::new();
        let res = builder
            .add_group("mygroup".into(), 1, vec!["mywitness".into()])
            .unwrap_err();
        assert_eq!(PolicyError::UnknownName("mywitness".into()), res);
        insta::assert_debug_snapshot!(builder.build());
    }

    #[test]
    fn invalid_group_threshold() {
        let key: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let mut builder = PolicyBuilder::new();

        assert_eq!(
            PolicyError::InvalidGroupThreshold {
                threshold: 0,
                members: 0,
            },
            builder.add_group("empty".into(), 0, vec![]).unwrap_err()
        );

        builder.add_witness("mywitness".into(), key, None).unwrap();

        assert_eq!(
            PolicyError::InvalidGroupThreshold {
                threshold: 0,
                members: 1,
            },
            builder
                .add_group("zero".into(), 0, vec!["mywitness".into()])
                .unwrap_err()
        );
        assert_eq!(
            PolicyError::InvalidGroupThreshold {
                threshold: 2,
                members: 1,
            },
            builder
                .add_group("too-large".into(), 2, vec!["mywitness".into()])
                .unwrap_err()
        );
        builder
            .add_group("valid".into(), 1, vec!["mywitness".into()])
            .unwrap();
    }

    #[test]
    fn group_member_can_only_be_used_once() {
        let key1: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key2: PublicKey =
            hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let mut builder = PolicyBuilder::new();
        builder
            .add_witness("witness1".into(), key1, None)
            .unwrap()
            .add_witness("witness2".into(), key2, None)
            .unwrap();

        assert_eq!(
            PolicyError::GroupMemberAlreadyUsed {
                member: "witness1".into(),
                group: "duplicate".into(),
            },
            builder
                .add_group(
                    "duplicate".into(),
                    2,
                    vec!["witness1".into(), "witness1".into()],
                )
                .unwrap_err()
        );

        builder
            .add_group("group1".into(), 1, vec!["witness1".into()])
            .unwrap();
        assert_eq!(
            PolicyError::GroupMemberAlreadyUsed {
                member: "witness1".into(),
                group: "group1".into(),
            },
            builder
                .add_group(
                    "group2".into(),
                    2,
                    vec!["witness2".into(), "witness1".into()],
                )
                .unwrap_err()
        );
        builder
            .add_group("group2".into(), 1, vec!["witness2".into()])
            .unwrap();

        builder
            .add_group("parent1".into(), 1, vec!["group1".into()])
            .unwrap();
        assert_eq!(
            PolicyError::GroupMemberAlreadyUsed {
                member: "group1".into(),
                group: "parent1".into(),
            },
            builder
                .add_group("parent2".into(), 2, vec!["group2".into(), "group1".into()])
                .unwrap_err()
        );
        builder
            .add_group("parent2".into(), 1, vec!["group2".into()])
            .unwrap();
    }

    #[test]
    fn unknown_quorum_name() {
        let mut builder = PolicyBuilder::new();
        let res = builder.set_quorum("mywitness".into()).unwrap_err();
        assert_eq!(PolicyError::UnknownName("mywitness".into()), res);
        insta::assert_debug_snapshot!(builder.build());
    }

    #[test]
    fn quorum_set_twice() {
        let key1: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key2: PublicKey =
            hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let mut builder = PolicyBuilder::new();
        builder
            .add_witness("mywitness1".into(), key1, None)
            .unwrap();
        builder
            .add_witness("mywitness2".into(), key2, None)
            .unwrap();
        builder.set_quorum("mywitness1".into()).unwrap();
        let res = builder.set_quorum("mywitness2".into()).unwrap_err();
        assert_eq!(PolicyError::QuorumAlreadySet, res);
        assert_eq!(Some("mywitness1".into()), builder.build().quorum);
    }

    #[test]
    fn witness_quorum_satisfied() {
        let key1: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let mut builder = PolicyBuilder::new();
        builder
            .add_witness("mywitness1".into(), key1.clone(), None)
            .unwrap()
            .set_quorum("mywitness1".into())
            .unwrap();
        let policy = builder.build();

        assert!(policy.check_quorum(&[Hash::new(key1)]));
    }

    #[test]
    fn one_of_two_quorum_satisfied() {
        let key1: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key2: PublicKey =
            hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let mut builder = PolicyBuilder::new();
        builder
            .add_witness("mywitness1".into(), key1.clone(), None)
            .unwrap()
            .add_witness("mywitness2".into(), key2, None)
            .unwrap()
            .add_group(
                String::from("myquorum"),
                1,
                vec!["mywitness1".to_string(), "mywitness2".to_string()],
            )
            .unwrap()
            .set_quorum("myquorum".into())
            .unwrap();
        let policy = builder.build();

        assert!(policy.check_quorum(&[Hash::new(key1)]));
    }

    #[test]
    fn complex_quorum_satisfied() {
        let key1: PublicKey =
            hex!("ec5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key2: PublicKey =
            hex!("d9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let key3: PublicKey =
            hex!("ac5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key4: PublicKey =
            hex!("b9440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let key5: PublicKey =
            hex!("aa5681da2b676ab81df2daea3254cd8c4a5149318a62ae3bec6b4e80504b3b24").into();
        let key6: PublicKey =
            hex!("bc440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed747").into();
        let key7: PublicKey =
            hex!("bc440882ae2bd57076d4da2e7a12d4b26e137d56116419a69f8d6969709ed74a").into();

        let mut builder = PolicyBuilder::new();

        builder
            .add_witness("mywitness1".into(), key1.clone(), None)
            .unwrap()
            .add_witness("mywitness2".into(), key2.clone(), None)
            .unwrap()
            .add_group(
                String::from("group1"),
                1,
                vec!["mywitness1".to_string(), "mywitness2".to_string()],
            )
            .unwrap();

        builder
            .add_witness("mywitness3".into(), key3.clone(), None)
            .unwrap()
            .add_witness("mywitness4".into(), key4.clone(), None)
            .unwrap()
            .add_group(
                String::from("group2"),
                2,
                vec!["mywitness3".to_string(), "mywitness4".to_string()],
            )
            .unwrap();

        builder
            .add_witness("mywitness5".into(), key5.clone(), None)
            .unwrap()
            .add_witness("mywitness6".into(), key6.clone(), None)
            .unwrap()
            .add_witness("mywitness7".into(), key7.clone(), None)
            .unwrap()
            .add_group(
                String::from("group3"),
                2,
                vec![
                    "mywitness5".to_string(),
                    "mywitness6".to_string(),
                    "mywitness7".to_string(),
                ],
            )
            .unwrap();

        builder
            .add_group(
                String::from("finalgroup"),
                2,
                vec![
                    "group1".to_string(),
                    "group2".to_string(),
                    "group3".to_string(),
                ],
            )
            .unwrap()
            .set_quorum(String::from("finalgroup"))
            .unwrap();

        let policy = builder.build();

        assert!(policy.check_quorum(&[Hash::new(&key1), Hash::new(&key3), Hash::new(&key4)]));

        assert!(!policy.check_quorum(&[Hash::new(&key1), Hash::new(&key3), Hash::new(&key5)]));

        assert!(policy.check_quorum(&[
            Hash::new(&key1),
            Hash::new(&key3),
            Hash::new(&key5),
            Hash::new(&key6)
        ]));

        assert!(!policy.check_quorum(&[Hash::new(&key3), Hash::new(&key4)]));

        assert!(policy.check_quorum(&[
            Hash::new(&key3),
            Hash::new(&key4),
            Hash::new(&key5),
            Hash::new(&key7)
        ]));

        assert!(policy.check_quorum(&[
            Hash::new(&key1),
            Hash::new(&key3),
            Hash::new(&key4),
            Hash::new(&key7),
            Hash::new(&key5)
        ]));

        assert!(!policy.check_quorum(&[Hash::new(&key3), Hash::new(&key4), Hash::new(&key6)]));
    }
}
