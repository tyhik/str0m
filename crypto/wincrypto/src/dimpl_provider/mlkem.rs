//! X25519MLKEM768 hybrid key exchange using Windows CNG.
//!
//! The ML-KEM-768 half uses CNG's `"ML-KEM"` algorithm provider (Windows 11
//! 24H2+ / recent SymCrypt). `BCryptEncapsulate`/`BCryptDecapsulate` are not in
//! the `windows` crate, so they are resolved from `bcrypt.dll` at runtime via
//! `GetProcAddress`; if absent (older OS) the hybrid group is unavailable.
//! The X25519 half reuses the sibling `x25519` CNG implementation.
//!
//! Wire format (draft-ietf-tls-ecdhe-mlkem, ML-KEM first):
//! - client key_share = mlkem768_ek(1184) || x25519_pub(32)
//! - server key_share = mlkem768_ct(1088) || x25519_pub(32)
//! - shared secret     = mlkem768_ss(32)  || x25519_ss(32)
//!
//! DTLS 1.3 only; compiled out under `fips140` (X25519 is not NIST-approved).

use std::mem::transmute;
use std::sync::LazyLock;

use dimpl::crypto::Buf;
use dimpl::crypto::{ActiveKeyExchange, NamedGroup, SupportedKxGroup};
use dimpl::{CryptoError, CryptoOperation};

use windows::Win32::Foundation::NTSTATUS;
use windows::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS;
use windows::Win32::Security::Cryptography::BCryptExportKey;
use windows::Win32::Security::Cryptography::BCryptFinalizeKeyPair;
use windows::Win32::Security::Cryptography::BCryptGenerateKeyPair;
use windows::Win32::Security::Cryptography::BCryptImportKeyPair;
use windows::Win32::Security::Cryptography::BCryptOpenAlgorithmProvider;
use windows::Win32::Security::Cryptography::BCryptSetProperty;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::LibraryLoader::GetProcAddress;
use windows::core::Owned;
use windows::core::PCWSTR;
use windows::core::{s, w};

use crate::WinCryptoError;

/// ML-KEM-768 encapsulation key length (client key_share KEM portion), bytes.
const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (server key_share KEM portion), bytes.
const MLKEM768_CT_LEN: usize = 1088;
/// ML-KEM-768 shared secret length, bytes.
const MLKEM768_SS_LEN: usize = 32;
/// X25519 public key / shared secret length, bytes.
const X25519_LEN: usize = 32;

const BCRYPT_MLKEM_ALGORITHM: PCWSTR = w!("ML-KEM");
const BCRYPT_PARAMETER_SET_NAME: PCWSTR = w!("ParameterSetName");
const BCRYPT_MLKEM_PUBLIC_BLOB: PCWSTR = w!("MLKEMPUBLICBLOB");

// ============================================================================
// Runtime-resolved ML-KEM entry points (absent from the `windows` crate)
// ============================================================================

type BCryptEncapsulateFn = unsafe extern "system" fn(
    BCRYPT_KEY_HANDLE,
    *mut u8,
    u32,
    *mut u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> NTSTATUS;

type BCryptDecapsulateFn = unsafe extern "system" fn(
    BCRYPT_KEY_HANDLE,
    *mut u8,
    u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> NTSTATUS;

struct MlKemFns {
    encapsulate: BCryptEncapsulateFn,
    decapsulate: BCryptDecapsulateFn,
}

// SAFETY: the fields are plain function pointers into the process-resident
// bcrypt.dll; they are immutable and safe to share across threads.
unsafe impl Send for MlKemFns {}
unsafe impl Sync for MlKemFns {}

/// Resolve `BCryptEncapsulate`/`BCryptDecapsulate` once from bcrypt.dll, or
/// `None` if this OS build lacks them (pre-24H2).
static MLKEM_FNS: LazyLock<Option<MlKemFns>> = LazyLock::new(|| {
    // SAFETY: bcrypt.dll is already loaded (the crate statically imports other
    // BCrypt functions), so `GetModuleHandleW` returns its base; the resolved
    // pointers are transmuted to fn types whose signatures match the documented
    // CNG ABI.
    // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptencapsulate
    // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptdecapsulate
    unsafe {
        let module = GetModuleHandleW(w!("bcrypt.dll")).ok()?;
        let enc = GetProcAddress(module, s!("BCryptEncapsulate"))?;
        let dec = GetProcAddress(module, s!("BCryptDecapsulate"))?;
        Some(MlKemFns {
            encapsulate: transmute::<unsafe extern "system" fn() -> isize, BCryptEncapsulateFn>(
                enc,
            ),
            decapsulate: transmute::<unsafe extern "system" fn() -> isize, BCryptDecapsulateFn>(
                dec,
            ),
        })
    }
});

/// Cached ML-KEM algorithm provider handle (or `None` if unavailable).
struct MlKemAlg(BCRYPT_ALG_HANDLE);

// SAFETY: `BCRYPT_ALG_HANDLE` is an opaque CNG handle documented by Microsoft
// Learn for the BCrypt APIs; this wrapper never dereferences it and only passes
// it back to those APIs.
// Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/
unsafe impl Send for MlKemAlg {}
unsafe impl Sync for MlKemAlg {}

static MLKEM_PROVIDER: LazyLock<Option<MlKemAlg>> = LazyLock::new(|| {
    // SAFETY: `BCryptOpenAlgorithmProvider` borrows the output handle for the
    // duration of the call; the handle outlives this block.
    // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptopenalgorithmprovider
    unsafe {
        let mut handle = BCRYPT_ALG_HANDLE::default();
        let status = BCryptOpenAlgorithmProvider(
            &mut handle,
            BCRYPT_MLKEM_ALGORITHM,
            None,
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        );
        if WinCryptoError::from_ntstatus(status).is_err() {
            return None;
        }
        Some(MlKemAlg(handle))
    }
});

/// Cached prefix (header + parameter-set name) of an ML-KEM-768 public-key blob.
///
/// CNG public-key blobs are `BCRYPT_MLKEM_KEY_BLOB` = dwMagic(4) +
/// cbParameterSet(4) + cbKey(4), then the parameter-set name, then the raw key.
/// We capture the prefix from a one-time export so we can re-import a peer's raw
/// encapsulation key by appending it to this exact CNG-produced header — avoiding
/// any need to hardcode the blob magic.
static MLKEM_PUBLIC_PREFIX: LazyLock<Option<Vec<u8>>> = LazyLock::new(|| {
    let key = generate_keypair().ok()?;
    let blob = export_public_blob(*key).ok()?;
    if blob.len() < 12 {
        return None;
    }
    let cb_param = u32::from_le_bytes(blob[4..8].try_into().ok()?) as usize;
    let cb_key = u32::from_le_bytes(blob[8..12].try_into().ok()?) as usize;
    if cb_key != MLKEM768_EK_LEN || blob.len() < 12 + cb_param + cb_key {
        return None;
    }
    Some(blob[..12 + cb_param].to_vec())
});

/// Generate and finalize an ML-KEM-768 key pair (holds the private key).
fn generate_keypair() -> Result<Owned<BCRYPT_KEY_HANDLE>, String> {
    let alg = MLKEM_PROVIDER
        .as_ref()
        .ok_or("ML-KEM is not available on this OS (needs Windows 11 24H2+)")?
        .0;

    // SAFETY: `BCryptGenerateKeyPair`/`BCryptSetProperty`/`BCryptFinalizeKeyPair`
    // borrow the key handle and property buffer for the duration of each call;
    // both outlive this block.
    // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptgeneratekeypair
    unsafe {
        let mut key = Owned::new(BCRYPT_KEY_HANDLE::default());
        WinCryptoError::from_ntstatus(BCryptGenerateKeyPair(alg, &mut *key, 0, 0))
            .map_err(|e| format!("BCryptGenerateKeyPair ML-KEM failed: {e}"))?;

        // Select the ML-KEM-768 parameter set (wide string incl. terminator).
        let pset: Vec<u16> = "768\0".encode_utf16().collect();
        let pset_bytes = std::slice::from_raw_parts(pset.as_ptr() as *const u8, pset.len() * 2);
        WinCryptoError::from_ntstatus(BCryptSetProperty(
            BCRYPT_HANDLE((*key).0),
            BCRYPT_PARAMETER_SET_NAME,
            pset_bytes,
            0,
        ))
        .map_err(|e| format!("BCryptSetProperty ML-KEM parameter set failed: {e}"))?;

        WinCryptoError::from_ntstatus(BCryptFinalizeKeyPair(*key, 0))
            .map_err(|e| format!("BCryptFinalizeKeyPair ML-KEM failed: {e}"))?;

        Ok(key)
    }
}

/// Export an ML-KEM public-key blob (header + parameter set + raw key).
fn export_public_blob(key: BCRYPT_KEY_HANDLE) -> Result<Vec<u8>, String> {
    // SAFETY: `BCryptExportKey` borrows the key handle and optional output
    // buffer for the duration of each call; both outlive this block.
    // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptexportkey
    unsafe {
        let mut size = 0u32;
        WinCryptoError::from_ntstatus(BCryptExportKey(
            key,
            None,
            BCRYPT_MLKEM_PUBLIC_BLOB,
            None,
            &mut size,
            0,
        ))
        .map_err(|e| format!("BCryptExportKey ML-KEM size query failed: {e}"))?;

        let mut blob = vec![0u8; size as usize];
        WinCryptoError::from_ntstatus(BCryptExportKey(
            key,
            None,
            BCRYPT_MLKEM_PUBLIC_BLOB,
            Some(&mut blob),
            &mut size,
            0,
        ))
        .map_err(|e| format!("BCryptExportKey ML-KEM failed: {e}"))?;
        blob.truncate(size as usize);
        Ok(blob)
    }
}

/// Extract the raw encapsulation key bytes from an exported public-key blob.
fn ek_from_public_blob(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 12 {
        return Err("ML-KEM public blob too small".into());
    }
    let cb_param = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let cb_key = u32::from_le_bytes(blob[8..12].try_into().unwrap()) as usize;
    let key_off = 12 + cb_param;
    if blob.len() < key_off + cb_key {
        return Err("ML-KEM public blob truncated".into());
    }
    Ok(blob[key_off..key_off + cb_key].to_vec())
}

/// Import a peer's raw encapsulation key into an ML-KEM public-key handle.
fn import_ek(ek: &[u8]) -> Result<Owned<BCRYPT_KEY_HANDLE>, String> {
    if ek.len() != MLKEM768_EK_LEN {
        return Err(format!("Invalid ML-KEM-768 ek length: {}", ek.len()));
    }
    let prefix = MLKEM_PUBLIC_PREFIX
        .as_ref()
        .ok_or("ML-KEM public-key blob template unavailable")?;
    let alg = MLKEM_PROVIDER
        .as_ref()
        .ok_or("ML-KEM is not available on this OS")?
        .0;

    let mut blob = Vec::with_capacity(prefix.len() + ek.len());
    blob.extend_from_slice(prefix);
    blob.extend_from_slice(ek);

    // SAFETY: `BCryptImportKeyPair` borrows the blob and output handle only for
    // the duration of the call; both outlive this block.
    // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptimportkeypair
    unsafe {
        let mut key = Owned::new(BCRYPT_KEY_HANDLE::default());
        WinCryptoError::from_ntstatus(BCryptImportKeyPair(
            alg,
            None,
            BCRYPT_MLKEM_PUBLIC_BLOB,
            &mut *key,
            &blob,
            0,
        ))
        .map_err(|e| format!("BCryptImportKeyPair ML-KEM failed: {e}"))?;
        Ok(key)
    }
}

/// Encapsulate against a public key: returns (ciphertext, shared secret).
fn encapsulate(public_key: BCRYPT_KEY_HANDLE) -> Result<(Vec<u8>, Vec<u8>), String> {
    let fns = MLKEM_FNS
        .as_ref()
        .ok_or("BCryptEncapsulate is not available on this OS (needs Windows 11 24H2+)")?;

    let mut secret = vec![0u8; MLKEM768_SS_LEN];
    let mut ciphertext = vec![0u8; MLKEM768_CT_LEN];
    let mut got_secret = 0u32;
    let mut got_ct = 0u32;

    // SAFETY: the CNG ABI takes the key handle plus caller-owned output buffers
    // sized exactly as ML-KEM-768 requires; all outlive the call.
    unsafe {
        let status = (fns.encapsulate)(
            public_key,
            secret.as_mut_ptr(),
            secret.len() as u32,
            &mut got_secret,
            ciphertext.as_mut_ptr(),
            ciphertext.len() as u32,
            &mut got_ct,
            0,
        );
        WinCryptoError::from_ntstatus(status)
            .map_err(|e| format!("BCryptEncapsulate failed: {e}"))?;
    }
    secret.truncate(got_secret as usize);
    ciphertext.truncate(got_ct as usize);
    Ok((ciphertext, secret))
}

/// Decapsulate a ciphertext with the private key, returning the shared secret.
fn decapsulate(private_key: BCRYPT_KEY_HANDLE, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let fns = MLKEM_FNS
        .as_ref()
        .ok_or("BCryptDecapsulate is not available on this OS")?;
    if ciphertext.len() != MLKEM768_CT_LEN {
        return Err(format!(
            "Invalid ML-KEM-768 ciphertext length: {}",
            ciphertext.len()
        ));
    }

    let mut ct = ciphertext.to_vec();
    let mut secret = vec![0u8; MLKEM768_SS_LEN];
    let mut got_secret = 0u32;

    // SAFETY: the CNG ABI takes the key handle plus caller-owned buffers; all
    // outlive the call. `ct` is a private mutable copy of the ciphertext.
    unsafe {
        let status = (fns.decapsulate)(
            private_key,
            ct.as_mut_ptr(),
            ct.len() as u32,
            secret.as_mut_ptr(),
            secret.len() as u32,
            &mut got_secret,
            0,
        );
        WinCryptoError::from_ntstatus(status)
            .map_err(|e| format!("BCryptDecapsulate failed: {e}"))?;
    }
    secret.truncate(got_secret as usize);
    Ok(secret)
}

// ============================================================================
// Hybrid key exchange
// ============================================================================

/// X25519MLKEM768 hybrid key exchange (client / decapsulation role).
struct X25519MlKem768KeyExchange {
    /// ML-KEM-768 key pair (holds the private key for decapsulation).
    mlkem_key: Owned<BCRYPT_KEY_HANDLE>,
    /// X25519 half, reusing the sibling CNG implementation.
    x25519: Box<dyn ActiveKeyExchange>,
    /// Public key share: mlkem768_ek(1184) || x25519_pub(32).
    public_key: Buf,
}

// SAFETY: `BCRYPT_KEY_HANDLE` is an opaque CNG handle (see above); the boxed
// X25519 exchange is itself `Send + Sync` per the `ActiveKeyExchange` bound.
unsafe impl Send for X25519MlKem768KeyExchange {}
unsafe impl Sync for X25519MlKem768KeyExchange {}

impl std::fmt::Debug for X25519MlKem768KeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519MlKem768KeyExchange")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl X25519MlKem768KeyExchange {
    fn new(mut buf: Buf) -> Result<Self, CryptoError> {
        // ML-KEM-768 key pair + exported encapsulation key (1184 bytes).
        let mlkem_key = generate_keypair()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let blob = export_public_blob(*mlkem_key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        let ek = ek_from_public_blob(&blob)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        if ek.len() != MLKEM768_EK_LEN {
            return Err(CryptoError::OperationFailed(CryptoOperation::ComputePublicKey));
        }

        // X25519 ephemeral keypair (reuse the CNG X25519 group).
        let x25519 = super::x25519::KX_GROUP_X25519.start_exchange(Buf::new())?;
        let x_pub = x25519.pub_key();
        if x_pub.len() != X25519_LEN {
            return Err(CryptoError::OperationFailed(CryptoOperation::ComputePublicKey));
        }

        // Client key_share body = mlkem768_ek(1184) || x25519_pub(32).
        buf.clear();
        buf.extend_from_slice(&ek);
        buf.extend_from_slice(x_pub);

        Ok(Self {
            mlkem_key,
            x25519,
            public_key: buf,
        })
    }
}

impl ActiveKeyExchange for X25519MlKem768KeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        // Server key_share body = mlkem768_ct(1088) || x25519_pub(32).
        if peer_pub.len() != MLKEM768_CT_LEN + X25519_LEN {
            return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
        }
        let (ct, x25519_peer) = peer_pub.split_at(MLKEM768_CT_LEN);

        // ML-KEM-768 decapsulation -> ss1 (32).
        let ml_secret = decapsulate(*self.mlkem_key, ct)
            .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;

        // X25519 agreement -> ss2 (32). Reuses the CNG path (endianness + zero check).
        let mut x25519_secret = Buf::new();
        self.x25519.complete(x25519_peer, &mut x25519_secret)?;

        // Shared secret = mlkem768_ss(32) || x25519_ss(32). ML-KEM first.
        out.clear();
        out.extend_from_slice(&ml_secret);
        out.extend_from_slice(&x25519_secret);
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// X25519MLKEM768 hybrid key exchange group.
#[derive(Debug)]
pub(super) struct X25519MlKem768Kx;

impl SupportedKxGroup for X25519MlKem768Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(X25519MlKem768KeyExchange::new(buf)?))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
        out_share: &mut Buf,
        out_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        // Server role (encapsulation). client_share = ek(1184) || x25519_pub(32).
        if client_share.len() != MLKEM768_EK_LEN + X25519_LEN {
            return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
        }
        let (ek, x25519_peer) = client_share.split_at(MLKEM768_EK_LEN);

        // ML-KEM-768 encapsulate against the client's encapsulation key.
        let public_handle =
            import_ek(ek).map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
        let (ciphertext, ml_secret) = encapsulate(*public_handle)
            .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;

        // Server X25519 ephemeral keypair + agreement (reuse CNG X25519).
        let x25519 = super::x25519::KX_GROUP_X25519.start_exchange(Buf::new())?;
        let x25519_server_pub = x25519.pub_key().to_vec();
        let mut x25519_secret = Buf::new();
        x25519.complete(x25519_peer, &mut x25519_secret)?;

        // Server key_share body = mlkem768_ct(1088) || x25519_pub(32).
        out_share.clear();
        out_share.extend_from_slice(&ciphertext);
        out_share.extend_from_slice(&x25519_server_pub);

        // Shared secret = mlkem768_ss(32) || x25519_ss(32). ML-KEM first.
        out_secret.clear();
        out_secret.extend_from_slice(&ml_secret);
        out_secret.extend_from_slice(&x25519_secret);
        Ok(())
    }
}

pub(super) static KX_GROUP_X25519_ML_KEM_768: X25519MlKem768Kx = X25519MlKem768Kx;

#[cfg(test)]
mod tests {
    use super::*;

    /// Full hybrid round-trip: client share -> server start_and_complete ->
    /// client complete; both secrets must match. Validates the CNG ML-KEM
    /// export/import blob handling and the hybrid wiring end to end.
    #[test]
    fn hybrid_roundtrip() {
        if MLKEM_PROVIDER.is_none() || MLKEM_FNS.is_none() {
            eprintln!("ML-KEM not available on this OS; skipping hybrid_roundtrip");
            return;
        }

        let client = X25519MlKem768Kx.start_exchange(Buf::new()).unwrap();
        let client_share = client.pub_key().to_vec();
        assert_eq!(client_share.len(), MLKEM768_EK_LEN + X25519_LEN);

        let mut server_share = Buf::new();
        let mut server_secret = Buf::new();
        X25519MlKem768Kx
            .start_and_complete(&client_share, &mut server_share, &mut server_secret)
            .unwrap();
        assert_eq!(server_share.len(), MLKEM768_CT_LEN + X25519_LEN);
        assert_eq!(server_secret.len(), MLKEM768_SS_LEN + X25519_LEN);

        let mut client_secret = Buf::new();
        client.complete(&server_share, &mut client_secret).unwrap();

        assert_eq!(&client_secret[..], &server_secret[..]);
    }
}
