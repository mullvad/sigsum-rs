/// A signed-note verifier key ("vkey"), see c2sp.org/signed-note.
#[doc(alias = "vkey")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierKey {
    name: String, // private: validated in new() / from_str()
    key: VerifierPublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifierPublicKey {
    /// 0x01: Ed25519 note signature (log signatures).
    Ed25519(PublicKey),
    /// 0x04: timestamped Ed25519 checkpoint cosignature.
    Ed25519Cosignature(PublicKey),
    // Later, without a breaking change:
    // /// 0x06: timestamped ML-DSA-44 checkpoint cosignature.
    // MlDsa44Cosignature(Box<MlDsa44PublicKey>),
}

impl VerifierKey {
    pub fn new(name: impl Into<String>, key: VerifierPublicKey) -> Result<Self, VerifierKeyError>;
    pub fn name(&self) -> &str;
    pub fn key(&self) -> &VerifierPublicKey;
    pub fn key_id(&self) -> [u8; 4]; // derived, not stored
}
impl VerifierPublicKey {
    pub fn type_byte(&self) -> u8;
    pub fn as_bytes(&self) -> &[u8];
}
impl core::str::FromStr for VerifierKey {
    /* checks the key ID */
}
impl core::fmt::Display for VerifierKey {
    /* canonical vkey form */
}
