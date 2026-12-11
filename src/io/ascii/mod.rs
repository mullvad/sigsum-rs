mod parser;

// This needs to be in scope to write!() to a String
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write as _;

use crate::{
    Hash, InclusionProof, Leaf, Leaves, Protoleaf, Signature, SignedTreeHead, SigsumSignature,
    WitnessCosignature,
};
pub use parser::ParseAsciiError;
use parser::{Parser, Result};

const LOG_FIELD: &str = "log";
const SIZE_FIELD: &str = "size";
const LEAF_FIELD: &str = "leaf";
const MESSAGE_FIELD: &str = "message";
const VERSION_FIELD: &str = "version";
const ROOT_HASH_FIELD: &str = "root_hash";
const SIGNATURE_FIELD: &str = "signature";
const NODE_HASH_FIELD: &str = "node_hash";
const LEAF_INDEX_FIELD: &str = "leaf_index";
const PUBLIC_KEY_FIELD: &str = "public_key";
const COSIGNATURE_FIELD: &str = "cosignature";

impl SignedTreeHead {
    pub fn from_ascii(input: &str) -> Result<Self> {
        let mut p = Parser::new(input);
        let size: u64 = p.parse(SIZE_FIELD)?;
        let root_hash: Hash = p.parse(ROOT_HASH_FIELD)?;
        let signature: Signature = p.parse(SIGNATURE_FIELD)?;
        let mut cosignatures = Vec::new();
        while !p.at_end() {
            let (keyhash, timestamp, cosignature): (Hash, u64, Signature) =
                p.parse(COSIGNATURE_FIELD)?;
            cosignatures.push(WitnessCosignature {
                keyhash,
                timestamp,
                cosignature,
            });
        }
        Ok(SignedTreeHead {
            size,
            root_hash,
            signature,
            cosignatures,
        })
    }

    #[expect(unused_must_use)]
    pub fn to_ascii(&self) -> String {
        let mut ascii = String::new();
        writeln!(ascii, "{SIZE_FIELD}={}", self.size);
        writeln!(ascii, "{ROOT_HASH_FIELD}={:x}", self.root_hash);
        writeln!(ascii, "{SIGNATURE_FIELD}={:x}", self.signature);
        for cosig in self.cosignatures.iter() {
            writeln!(
                ascii,
                "{COSIGNATURE_FIELD}={:x} {} {:x}",
                cosig.keyhash, cosig.timestamp, cosig.cosignature
            );
        }
        ascii
    }
}

impl InclusionProof {
    pub fn from_ascii(input: &str) -> Result<Self> {
        let mut p = Parser::new(input);
        let leaf_index = p.parse(LEAF_INDEX_FIELD)?;
        let mut node_hashes = Vec::new();
        while !p.at_end() {
            let hash = p.parse(NODE_HASH_FIELD)?;
            node_hashes.push(hash);
        }
        Ok(Self {
            leaf_index,
            node_hashes,
        })
    }

    #[expect(unused_must_use)]
    pub fn to_ascii(&self) -> String {
        let mut ascii = String::new();
        writeln!(ascii, "{LEAF_INDEX_FIELD}={}", self.leaf_index);
        for h in self.node_hashes.iter() {
            writeln!(ascii, "{NODE_HASH_FIELD}={h:x}");
        }
        ascii
    }
}

impl Protoleaf {
    pub fn from_ascii(input: &str) -> Result<Self> {
        let mut p = Parser::new(input);
        let message = p.parse(MESSAGE_FIELD)?;
        let signature = p.parse(SIGNATURE_FIELD)?;
        let public_key = p.parse(PUBLIC_KEY_FIELD)?;
        Ok(Protoleaf {
            message,
            signature,
            public_key,
        })
    }

    #[expect(unused_must_use)]
    pub fn to_ascii(&self) -> String {
        let mut ascii = String::new();
        writeln!(ascii, "{MESSAGE_FIELD}={:x}", self.message);
        writeln!(ascii, "{SIGNATURE_FIELD}={:x}", self.signature);
        writeln!(ascii, "{PUBLIC_KEY_FIELD}={:x}", self.public_key);
        ascii
    }
}

impl Leaves {
    /// Parses a get-leaves response, which must contain at least one leaf.
    pub fn from_ascii(input: &str) -> Result<Self> {
        let mut p = Parser::new(input);
        let mut leaves = Vec::new();
        while !p.at_end() {
            let (digest, signature, keyhash) = p.parse(LEAF_FIELD)?;
            leaves.push(Leaf {
                digest,
                signature,
                keyhash,
            });
        }
        if leaves.is_empty() {
            return Err(ParseAsciiError("expected at least one leaf".into()));
        }
        Ok(Leaves(leaves))
    }

    /// Serializes a get-leaves response. This does not check that there is at least one leaf.
    #[expect(unused_must_use)]
    pub fn to_ascii(&self) -> String {
        let mut ascii = String::new();
        for leaf in self {
            writeln!(
                ascii,
                "{LEAF_FIELD}={:x} {:x} {:x}",
                leaf.digest, leaf.signature, leaf.keyhash
            );
        }
        ascii
    }
}

impl SigsumSignature {
    pub fn from_ascii(input: &str) -> Result<Self> {
        let mut parts = input.split("\n\n");
        let mut p = Parser::new(
            parts
                .next()
                .expect("str.split() should return at least one part"),
        );
        let version: u64 = p.parse(VERSION_FIELD)?;
        if version != 2 {
            return Err(ParseAsciiError(format!("version {version} not supported")));
        }
        let log_keyhash = p.parse(LOG_FIELD)?;
        let (leaf_keyhash, leaf_signature) = p.parse(LEAF_FIELD)?;
        if !p.at_end() {
            return Err(ParseAsciiError(
                "expected an empty line after 'leaf'".into(),
            ));
        }

        // Parsing the tree head part
        let Some(sth_part) = parts.next() else {
            return Err(ParseAsciiError("missing tree head".into()));
        };
        let sth = SignedTreeHead::from_ascii(sth_part)?;

        // Parsing the inclusion proof iff the tree size is not 1
        let proof;
        if sth.size > 1 {
            let Some(proof_part) = parts.next() else {
                return Err(ParseAsciiError("missing inclusion proof".into()));
            };
            proof = InclusionProof::from_ascii(proof_part)?;
        } else if sth.size == 1 {
            proof = InclusionProof {
                leaf_index: 0,
                node_hashes: Vec::new(),
            };
        } else {
            return Err(ParseAsciiError("empty tree".into()));
        }
        if parts.next().is_some() {
            return Err(ParseAsciiError("trailing data".into()));
        };

        Ok(Self {
            log_keyhash,
            leaf_keyhash,
            leaf_signature,
            sth,
            proof,
        })
    }

    #[expect(unused_must_use)]
    pub fn to_ascii(&self) -> String {
        let mut ascii = String::new();
        writeln!(ascii, "{VERSION_FIELD}=2");
        writeln!(ascii, "{LOG_FIELD}={:x}", self.log_keyhash);
        writeln!(
            ascii,
            "{LEAF_FIELD}={:x} {:x}",
            self.leaf_keyhash, self.leaf_signature
        );
        writeln!(ascii);
        writeln!(ascii, "{SIZE_FIELD}={}", self.sth.size);
        writeln!(ascii, "{ROOT_HASH_FIELD}={:x}", self.sth.root_hash);
        writeln!(ascii, "{SIGNATURE_FIELD}={:x}", self.sth.signature);
        for cosig in self.sth.cosignatures.iter() {
            writeln!(
                ascii,
                "{COSIGNATURE_FIELD}={:x} {} {:x}",
                cosig.keyhash, cosig.timestamp, cosig.cosignature
            );
        }
        if self.sth.size > 1 {
            writeln!(ascii);
            writeln!(ascii, "{LEAF_INDEX_FIELD}={}", self.proof.leaf_index);
            for h in self.proof.node_hashes.iter() {
                writeln!(ascii, "{NODE_HASH_FIELD}={h:x}");
            }
        }
        ascii
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec};
    use hex_literal::hex;
    use lazy_static::lazy_static;

    // --- ProtoLeaf ---------------------------------------------------------

    lazy_static! {
        static ref PROTOLEAF: Protoleaf = Protoleaf {
            message: hex!("084c799cd551dd1d8d5c5f9a5d593b2e931f5e36122ee5c793c1d08a19839cc0").into(),
            signature: hex!("e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900").into(),
            public_key: hex!("16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245").into(),
        };
    }

    const PROTOLEAF_ASCII: &str = "\
    message=084c799cd551dd1d8d5c5f9a5d593b2e931f5e36122ee5c793c1d08a19839cc0\n\
    signature=e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
    public_key=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245\n\
    ";

    #[test]
    fn protoleaf_from_ascii() {
        assert_eq!(*PROTOLEAF, Protoleaf::from_ascii(PROTOLEAF_ASCII).unwrap());
    }

    #[test]
    fn protoleaf_to_ascii() {
        assert_eq!(PROTOLEAF_ASCII, (*PROTOLEAF).to_ascii());
    }

    // --- SignedTreeHead ----------------------------------------------------

    lazy_static!{
        static ref STH: SignedTreeHead = SignedTreeHead {
            size: 1285,
            root_hash: hex!("8100f29c0e9017a7512dab0911bf06a4b5b99cd77d8c710635307b5d217af1f6").into(),
            signature: hex!("e327fe13e5c3d2043cbf69fe1b778f77cb10a8e14fc09309dd375c9af25903f9ec35906cfb2c36ab2d210329eb538a6673487d2d101800370c978634b6f9f70d").into(),
            cosignatures: vec![
                WitnessCosignature {
                    keyhash: hex!("1a450ecf1f49a4e4580c35e4d83316a74deda949dbb7d338e89d4315764d88de").into(),
                    timestamp: 1687170591,
                    cosignature: hex!("cacc54d315609b796f72ac1d71d1bbc15667853ed980bd3e0f957de7a875b84bd2dcde6489fc3ed66428190ce588ac1061b0d5748e73cfb887ebf38d0b53060a").into(),
                },
                WitnessCosignature {
                    keyhash: hex!("73b6cbe5e3c8e679fb5967b78c59e95db2969a5c13b3423b5e69523e3d52f531").into(),
                    timestamp: 1687170591,
                    cosignature: hex!("7f568da17c57ea322a9c2668ae9fc2c1d6ab5556d9a997e7bfa1cbc4dc5cf7b94e0cead42d481bf0d3d90ad2ee0d272e9e687f8f82fddf76d37d722c6815fe0f").into(),
                },
            ],
        };
    }

    const STH_ASCII: &str = "\
    size=1285\n\
    root_hash=8100f29c0e9017a7512dab0911bf06a4b5b99cd77d8c710635307b5d217af1f6\n\
    signature=e327fe13e5c3d2043cbf69fe1b778f77cb10a8e14fc09309dd375c9af25903f9ec35906cfb2c36ab2d210329eb538a6673487d2d101800370c978634b6f9f70d\n\
    cosignature=1a450ecf1f49a4e4580c35e4d83316a74deda949dbb7d338e89d4315764d88de 1687170591 cacc54d315609b796f72ac1d71d1bbc15667853ed980bd3e0f957de7a875b84bd2dcde6489fc3ed66428190ce588ac1061b0d5748e73cfb887ebf38d0b53060a\n\
    cosignature=73b6cbe5e3c8e679fb5967b78c59e95db2969a5c13b3423b5e69523e3d52f531 1687170591 7f568da17c57ea322a9c2668ae9fc2c1d6ab5556d9a997e7bfa1cbc4dc5cf7b94e0cead42d481bf0d3d90ad2ee0d272e9e687f8f82fddf76d37d722c6815fe0f\n\
    ";

    #[test]
    fn sth_from_ascii() {
        assert_eq!(*STH, SignedTreeHead::from_ascii(STH_ASCII).unwrap());
    }

    #[test]
    fn sth_to_ascii() {
        assert_eq!(STH_ASCII, (*STH).to_ascii());
    }

    // --- InclusionProof ----------------------------------------------------

    lazy_static! {
        static ref PROOF: InclusionProof = InclusionProof {
            leaf_index: 2,
            node_hashes: vec![
                hex!("35fd6eb70d46d60679775c346225688e6e84c02c3c7978e5c51daf8decc22d2f").into(),
                hex!("11a2b46fb34efed4abbd144f8666bda8b83ee2ee6f7685062ed5cd68d616412a").into(),
            ],
        };
    }

    const PROOF_ASCII: &str = "\
    leaf_index=2\n\
    node_hash=35fd6eb70d46d60679775c346225688e6e84c02c3c7978e5c51daf8decc22d2f\n\
    node_hash=11a2b46fb34efed4abbd144f8666bda8b83ee2ee6f7685062ed5cd68d616412a\n\
    ";

    #[test]
    fn proof_from_ascii() {
        assert_eq!(*PROOF, InclusionProof::from_ascii(PROOF_ASCII).unwrap());
    }

    #[test]
    fn proof_to_ascii() {
        assert_eq!(PROOF_ASCII, (*PROOF).to_ascii());
    }

    // --- Leaves ------------------------------------------------------------

    lazy_static! {
        static ref LEAVES: Leaves = Leaves(vec![
            Leaf {
                digest: hex!("3d07493a9639ad8ddfedfcb4198cc4166fca5927420e4b8a042913559b0941d3").into(),
                signature: hex!("2778a109413411a81dac4e4978abbc9cd68d6d4233ff6b3769fe3757af8da6c6d2eb4da8d7035236fe09a4b754c92fc2efa61bac98814561b64af9c29da0ca0a").into(),
                keyhash: hex!("2ca612aaa355c19a0cc7ebaacb04723b97e873df4dbadd0f97a2e00a13d8f76a").into(),
            },
            Leaf {
                digest: [0x11; 32].into(),
                signature: [0x22; 64].into(),
                keyhash: [0x33; 32].into(),
            },
        ]);
    }

    const LEAVES_ASCII: &str = "\
    leaf=3d07493a9639ad8ddfedfcb4198cc4166fca5927420e4b8a042913559b0941d3 2778a109413411a81dac4e4978abbc9cd68d6d4233ff6b3769fe3757af8da6c6d2eb4da8d7035236fe09a4b754c92fc2efa61bac98814561b64af9c29da0ca0a 2ca612aaa355c19a0cc7ebaacb04723b97e873df4dbadd0f97a2e00a13d8f76a\n\
    leaf=1111111111111111111111111111111111111111111111111111111111111111 22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222 3333333333333333333333333333333333333333333333333333333333333333\n\
    ";

    #[test]
    fn leaves_from_ascii() {
        assert_eq!(*LEAVES, Leaves::from_ascii(LEAVES_ASCII).unwrap());
    }

    #[test]
    fn leaves_to_ascii() {
        assert_eq!(LEAVES_ASCII, (*LEAVES).to_ascii());
    }

    #[test]
    fn leaves_from_ascii_single() {
        let first_line = LEAVES_ASCII.lines().next().unwrap();
        let leaves = Leaves::from_ascii(first_line).unwrap();
        assert_eq!(&LEAVES.0[..1], &leaves.0[..]);
    }

    #[test]
    fn leaves_from_ascii_empty() {
        assert_eq!(
            "expected at least one leaf",
            Leaves::from_ascii("").unwrap_err().to_string()
        );
    }

    #[test]
    fn leaves_from_ascii_bad_trailing_line() {
        let input = format!("{LEAVES_ASCII}size=3\n");
        assert_eq!(
            "expected field leaf",
            Leaves::from_ascii(&input).unwrap_err().to_string()
        );
    }

    // --- SigsumSignature ---------------------------------------------------

    lazy_static! {
        static ref SSIG: SigsumSignature = SigsumSignature {
            log_keyhash: hex!("4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d")
                .into(),
            leaf_keyhash: hex!("16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245").into(),
            leaf_signature: hex!("e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900").into(),
            sth: (*STH).clone(),
            proof: (*PROOF).clone(),
        };
    }

    const SSIG_ASCII:&str = "\
    version=2\n\
    log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
    leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
    \n\
    size=1285\n\
    root_hash=8100f29c0e9017a7512dab0911bf06a4b5b99cd77d8c710635307b5d217af1f6\n\
    signature=e327fe13e5c3d2043cbf69fe1b778f77cb10a8e14fc09309dd375c9af25903f9ec35906cfb2c36ab2d210329eb538a6673487d2d101800370c978634b6f9f70d\n\
    cosignature=1a450ecf1f49a4e4580c35e4d83316a74deda949dbb7d338e89d4315764d88de 1687170591 cacc54d315609b796f72ac1d71d1bbc15667853ed980bd3e0f957de7a875b84bd2dcde6489fc3ed66428190ce588ac1061b0d5748e73cfb887ebf38d0b53060a\n\
    cosignature=73b6cbe5e3c8e679fb5967b78c59e95db2969a5c13b3423b5e69523e3d52f531 1687170591 7f568da17c57ea322a9c2668ae9fc2c1d6ab5556d9a997e7bfa1cbc4dc5cf7b94e0cead42d481bf0d3d90ad2ee0d272e9e687f8f82fddf76d37d722c6815fe0f\n\
    \n\
    leaf_index=2\n\
    node_hash=35fd6eb70d46d60679775c346225688e6e84c02c3c7978e5c51daf8decc22d2f\n\
    node_hash=11a2b46fb34efed4abbd144f8666bda8b83ee2ee6f7685062ed5cd68d616412a\n\
    ";

    #[test]
    fn ssig_from_ascii() {
        assert_eq!(*SSIG, SigsumSignature::from_ascii(SSIG_ASCII).unwrap());
    }

    #[test]
    fn ssig_to_ascii() {
        assert_eq!(SSIG_ASCII, (*SSIG).to_ascii());
    }

    lazy_static! {
        static ref SSIG_SIZE1: SigsumSignature = SigsumSignature {
            log_keyhash: hex!("4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d")
                .into(),
            leaf_keyhash: hex!("16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245").into(),
            leaf_signature: hex!("e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900").into(),
            sth: SignedTreeHead {
            size: 1,
            root_hash: hex!("8100f29c0e9017a7512dab0911bf06a4b5b99cd77d8c710635307b5d217af1f6").into(),
            signature: hex!("e327fe13e5c3d2043cbf69fe1b778f77cb10a8e14fc09309dd375c9af25903f9ec35906cfb2c36ab2d210329eb538a6673487d2d101800370c978634b6f9f70d").into(),
            cosignatures: vec![
                WitnessCosignature {
                    keyhash: hex!("1a450ecf1f49a4e4580c35e4d83316a74deda949dbb7d338e89d4315764d88de").into(),
                    timestamp: 1687170591,
                    cosignature: hex!("cacc54d315609b796f72ac1d71d1bbc15667853ed980bd3e0f957de7a875b84bd2dcde6489fc3ed66428190ce588ac1061b0d5748e73cfb887ebf38d0b53060a").into(),
                },
                WitnessCosignature {
                    keyhash: hex!("73b6cbe5e3c8e679fb5967b78c59e95db2969a5c13b3423b5e69523e3d52f531").into(),
                    timestamp: 1687170591,
                    cosignature: hex!("7f568da17c57ea322a9c2668ae9fc2c1d6ab5556d9a997e7bfa1cbc4dc5cf7b94e0cead42d481bf0d3d90ad2ee0d272e9e687f8f82fddf76d37d722c6815fe0f").into(),
                },
            ],
        },
            proof: InclusionProof {
            leaf_index: 0,
            node_hashes: vec![],
        },
        };
    }

    const SSIG_SIZE1_ASCII:&str = "\
    version=2\n\
    log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
    leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
    \n\
    size=1\n\
    root_hash=8100f29c0e9017a7512dab0911bf06a4b5b99cd77d8c710635307b5d217af1f6\n\
    signature=e327fe13e5c3d2043cbf69fe1b778f77cb10a8e14fc09309dd375c9af25903f9ec35906cfb2c36ab2d210329eb538a6673487d2d101800370c978634b6f9f70d\n\
    cosignature=1a450ecf1f49a4e4580c35e4d83316a74deda949dbb7d338e89d4315764d88de 1687170591 cacc54d315609b796f72ac1d71d1bbc15667853ed980bd3e0f957de7a875b84bd2dcde6489fc3ed66428190ce588ac1061b0d5748e73cfb887ebf38d0b53060a\n\
    cosignature=73b6cbe5e3c8e679fb5967b78c59e95db2969a5c13b3423b5e69523e3d52f531 1687170591 7f568da17c57ea322a9c2668ae9fc2c1d6ab5556d9a997e7bfa1cbc4dc5cf7b94e0cead42d481bf0d3d90ad2ee0d272e9e687f8f82fddf76d37d722c6815fe0f\n\
    ";

    #[test]
    fn ssig_size1_from_ascii() {
        assert_eq!(
            *SSIG_SIZE1,
            SigsumSignature::from_ascii(SSIG_SIZE1_ASCII).unwrap()
        );
    }

    #[test]
    fn ssig_size1_to_ascii() {
        assert_eq!(SSIG_SIZE1_ASCII, (*SSIG_SIZE1).to_ascii());
    }

    macro_rules! test_ssig_parse_error {
        ($testname:ident, $errormsg:literal, $input:literal) => {
            #[test]
            fn $testname() {
                assert_eq!(
                    $errormsg,
                    SigsumSignature::from_ascii($input).unwrap_err().to_string()
                );
            }
        };
    }

    test_ssig_parse_error! { ssig_empty, "unexpected end of input", "" }

    test_ssig_parse_error! {
        ssig_missing_sth,
        "missing tree head",
        "\
        version=2\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        "
    }

    test_ssig_parse_error! {
        ssig_missing_proof,
        "missing inclusion proof",
        "\
        version=2\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        \n\
        size=4898\n\
        root_hash=5a2221ac3be281d2403abb44f9b6a8b1b1b2db97e5838d029a2df19db5e708bd\n\
        signature=67de0c13f8ae8a13ca2ad2aaab35326ba55186d240cbb48f4872a79847a41b5d2b43820dc8f4ae43030d432bbf753c365ba7a248fc12ea7be53f05bb72829409\n\
        "
    }

    test_ssig_parse_error! {
        ssig_empty_tree,
        "empty tree",
        "\
        version=2\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        \n\
        size=0\n\
        root_hash=5a2221ac3be281d2403abb44f9b6a8b1b1b2db97e5838d029a2df19db5e708bd\n\
        signature=67de0c13f8ae8a13ca2ad2aaab35326ba55186d240cbb48f4872a79847a41b5d2b43820dc8f4ae43030d432bbf753c365ba7a248fc12ea7be53f05bb72829409\n\
        "
    }

    test_ssig_parse_error! {
        ssig_trailing_data,
        "trailing data",
        "\
        version=2\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        \n\
        size=2\n\
        root_hash=5a2221ac3be281d2403abb44f9b6a8b1b1b2db97e5838d029a2df19db5e708bd\n\
        signature=67de0c13f8ae8a13ca2ad2aaab35326ba55186d240cbb48f4872a79847a41b5d2b43820dc8f4ae43030d432bbf753c365ba7a248fc12ea7be53f05bb72829409\n\
        \n\
        leaf_index=1\n\
        node_hash=35fd6eb70d46d60679775c346225688e6e84c02c3c7978e5c51daf8decc22d2f\n\
        \n\
        abc=123\n\
        "
    }

    test_ssig_parse_error! {
        ssig_size1_trailing_data,
        "trailing data",
        "\
        version=2\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        \n\
        size=1\n\
        root_hash=5a2221ac3be281d2403abb44f9b6a8b1b1b2db97e5838d029a2df19db5e708bd\n\
        signature=67de0c13f8ae8a13ca2ad2aaab35326ba55186d240cbb48f4872a79847a41b5d2b43820dc8f4ae43030d432bbf753c365ba7a248fc12ea7be53f05bb72829409\n\
        \n\
        leaf_index=0\n\
        "
    }

    test_ssig_parse_error! { sigsum_signature_version_not_supported,
        "version 666 not supported",
        "\
        version=666\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        \n\
        size=1\n\
        root_hash=5a2221ac3be281d2403abb44f9b6a8b1b1b2db97e5838d029a2df19db5e708bd\n\
        signature=67de0c13f8ae8a13ca2ad2aaab35326ba55186d240cbb48f4872a79847a41b5d2b43820dc8f4ae43030d432bbf753c365ba7a248fc12ea7be53f05bb72829409\n\
        \n\
        leaf_index=1\n\
        "
    }

    test_ssig_parse_error! { sigsum_signature_extra_line,
        "expected an empty line after 'leaf'",
        "\
        version=2\n\
        log=4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d\n\
        leaf=16e8e5005d909e941b34d040b646dba5b6608e5e3353c7db860f9b8849eae245 e82c007b640da6375657e95bd9e3768017cd9b9478dffb7496a7de69b2e8608ceb35d336b44a3b1a3b0d4493cbc694bf87daf279684473024557dd427d34d900\n\
        abc=123\n\
        \n\
        size=1\n\
        root_hash=5a2221ac3be281d2403abb44f9b6a8b1b1b2db97e5838d029a2df19db5e708bd\n\
        signature=67de0c13f8ae8a13ca2ad2aaab35326ba55186d240cbb48f4872a79847a41b5d2b43820dc8f4ae43030d432bbf753c365ba7a248fc12ea7be53f05bb72829409\n\
        \n\
        leaf_index=1\n\
        "
    }
}
