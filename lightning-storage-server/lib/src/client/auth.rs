use bitcoin_hashes::sha256::Hash as Sha256Hash;
use secp256k1::ecdh::SharedSecret;
use secp256k1::{PublicKey, SecretKey};

/// A non-priviledged authentication token.
/// This token cannot be used for HMAC operations, so is suitable
/// for an untrusted proxy.
pub struct Auth {
    /// Client pubkey
    pub client_id: PublicKey,
    /// SHA256 of ECDH of client and server keys
    pub token: Vec<u8>,
}

impl Auth {
    pub fn auth_token(&self) -> Vec<u8> {
        self.token.clone()
    }
}

/// A priviledged authentication token.
/// This allows authentication to the server and also performing HMAC operations.
/// For non-privileged access, use [`Auth`].
#[derive(Clone)]
pub struct PrivAuth {
    /// Client pubkey
    pub client_id: PublicKey,
    /// ECDH of client and server keys
    pub shared_secret: Vec<u8>,
}

impl PrivAuth {
    pub fn new_for_client(client_key: &SecretKey, server_id: &PublicKey) -> Self {
        let shared_secret = SharedSecret::new(server_id, client_key).to_secret_bytes().to_vec();
        let client_id = PublicKey::from_secret_key(client_key);
        Self { client_id, shared_secret }
    }

    pub fn new_for_server(server_key: &SecretKey, client_id: &PublicKey) -> Self {
        let shared_secret = SharedSecret::new(client_id, server_key).to_secret_bytes().to_vec();
        Self { client_id: client_id.clone(), shared_secret }
    }

    /// Unpriviledged authentication token
    pub fn auth(&self) -> Auth {
        let token = self.auth_token();
        Auth { client_id: self.client_id.clone(), token }
    }

    /// SHA256 of shared_secret
    pub fn auth_token(&self) -> Vec<u8> {
        Sha256Hash::hash(&self.shared_secret).to_byte_array().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_matches_legacy_vectors() {
        // Captured with secp256k1 0.29.1 and bitcoin_hashes 0.14.0.
        let client_key = SecretKey::from_secret_bytes([1; 32]).unwrap();
        let server_key = SecretKey::from_secret_bytes([2; 32]).unwrap();
        let server_id = PublicKey::from_secret_key(&server_key);
        let client = PrivAuth::new_for_client(&client_key, &server_id);
        let server = PrivAuth::new_for_server(&server_key, &client.client_id);

        assert_eq!(
            hex::encode(client.client_id.serialize()),
            "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"
        );
        assert_eq!(
            hex::encode(&client.shared_secret),
            "b7c99dee100e6844572a8d9ee91975af09e602491d4ba32f6781261cd9c99173"
        );
        assert_eq!(
            hex::encode(client.auth_token()),
            "38a133802db6d45d65dfb208818e1e18edfe9b4fc12438685be5db1277846c6a"
        );
        assert_eq!(client.shared_secret, server.shared_secret);
        assert_eq!(client.auth_token(), server.auth_token());
    }
}
