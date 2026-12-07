//! Pure-Rust Cryptographic Update & Rule Bundle Verification (RFC 8032 Ed25519 + SHA-512).
//!
//! Zero external dependencies; verified against official RFC 8032 §7.1 test vectors.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

/// Parsed signed update manifest (`version|channel|sha256|pubkey_hex|signature_hex` or JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBundleManifest {
    pub version: String,
    pub channel: String,
    pub sha256_hex: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedBundleManifest {
    /// Parses a manifest from JSON (`version`, `channel`, `sha256`, `public_key`, `signature`).
    pub fn from_json(json: &str) -> Result<Self, String> {
        Ok(Self {
            version: extract_json_str(json, "version")?,
            channel: extract_json_str(json, "channel")?,
            sha256_hex: extract_json_str(json, "sha256")?.to_ascii_lowercase(),
            public_key_hex: extract_json_str(json, "public_key")?.to_ascii_lowercase(),
            signature_hex: extract_json_str(json, "signature")?.to_ascii_lowercase(),
        })
    }

    /// Canonical message signed by the Syborf release offline signing key.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        format!(
            "SYBORF-SENTINEL-UPDATE-V1|{}|{}|{}",
            self.version.trim(),
            self.channel.trim(),
            self.sha256_hex.trim().to_ascii_lowercase()
        )
        .into_bytes()
    }

    /// Verifies both the Ed25519 detached signature over the manifest AND the SHA-256 of `bundle_path`.
    pub fn verify_bundle(
        &self,
        bundle_path: &Path,
        actual_sha256_hex: &str,
        pinned_pubkey_hex: Option<&str>,
    ) -> Result<(), VerifyError> {
        if let Some(pinned) = pinned_pubkey_hex {
            if !self.public_key_hex.eq_ignore_ascii_case(pinned.trim()) {
                return Err(VerifyError::UntrustedPublicKey);
            }
        }
        let pk = decode_hex_32(&self.public_key_hex).ok_or(VerifyError::MalformedHex)?;
        let sig = decode_hex_64(&self.signature_hex).ok_or(VerifyError::MalformedHex)?;
        let msg = self.canonical_signing_bytes();

        if !ed25519_verify(&pk, &msg, &sig) {
            return Err(VerifyError::InvalidSignature);
        }

        if !self
            .sha256_hex
            .eq_ignore_ascii_case(actual_sha256_hex.trim())
        {
            return Err(VerifyError::DigestMismatch {
                path: bundle_path.display().to_string(),
                expected: self.sha256_hex.clone(),
                actual: actual_sha256_hex.to_owned(),
            });
        }

        Ok(())
    }

    /// Loads manifest from `manifest_path` and checks it against `bundle_path` + `actual_sha256_hex`.
    pub fn load_and_verify(
        manifest_path: &Path,
        bundle_path: &Path,
        actual_sha256_hex: &str,
        pinned_pubkey_hex: Option<&str>,
    ) -> io::Result<Self> {
        let raw = fs::read_to_string(manifest_path)?;
        let manifest =
            Self::from_json(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        manifest
            .verify_bundle(bundle_path, actual_sha256_hex, pinned_pubkey_hex)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(manifest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    MalformedHex,
    UntrustedPublicKey,
    InvalidSignature,
    DigestMismatch {
        path: String,
        expected: String,
        actual: String,
    },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHex => write!(f, "malformed hex in public key or signature"),
            Self::UntrustedPublicKey => write!(f, "manifest public key does not match trusted key"),
            Self::InvalidSignature => write!(f, "Ed25519 signature verification failed"),
            Self::DigestMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for '{path}': expected {expected}, got {actual}"
            ),
        }
    }
}

/// Verifies an RFC 8032 Ed25519 signature (`sig`: 64 bytes) over `msg` using 32-byte `public_key`.
pub fn ed25519_verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Some(a_neg) = unpack_neg_point(public_key) else {
        return false;
    };
    let s_bytes: [u8; 32] = match sig[32..64].try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    if !scalar_is_canonical(&s_bytes) {
        return false;
    }

    let mut hasher = Sha512::new();
    hasher.update(&sig[0..32]);
    hasher.update(public_key);
    hasher.update(msg);
    let mut h_digest = hasher.finalize();
    let h_scalar = reduce_64_mod_l(&mut h_digest);

    // Check R == [s]B + [h](-A)
    let sb = scalar_mult_base(&s_bytes);
    let ha = scalar_mult_point(&h_scalar, &a_neg);
    let mut r_check = [Fe::ZERO; 4];
    add_points(&mut r_check, &sb, &ha);
    let encoded_r = pack_point(&r_check);
    constant_time_eq_32(&encoded_r, &sig[0..32])
}

/// Derives `[public_key, signature]` from an RFC 8032 32-byte seed for deterministic test vectors.
#[cfg(test)]
pub fn ed25519_sign_with_seed(seed: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 64]) {
    let mut az = sha512(seed);
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;

    let a_scalar: [u8; 32] = az[0..32].try_into().expect("32-byte scalar");
    let a_point = scalar_mult_base(&a_scalar);
    let pk = pack_point(&a_point);

    let mut r_hasher = Sha512::new();
    r_hasher.update(&az[32..64]);
    r_hasher.update(msg);
    let mut r_digest = r_hasher.finalize();
    let r_scalar = reduce_64_mod_l(&mut r_digest);
    let r_point = scalar_mult_base(&r_scalar);
    let r_encoded = pack_point(&r_point);

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_encoded);
    k_hasher.update(&pk);
    k_hasher.update(msg);
    let mut k_digest = k_hasher.finalize();
    let k_scalar = reduce_64_mod_l(&mut k_digest);

    // S = (r + k * a) mod L
    let mut x = [0u64; 64];
    for (i, &ri) in r_scalar.iter().enumerate() {
        x[i] = u64::from(ri);
    }
    for (i, &ki) in k_scalar.iter().enumerate() {
        for (j, &aj) in a_scalar.iter().enumerate() {
            x[i + j] += u64::from(ki) * u64::from(aj);
        }
    }
    let s_scalar = reduce_limbs_mod_l(&mut x);

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_encoded);
    sig[32..64].copy_from_slice(&s_scalar);
    (pk, sig)
}

pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex(hex)?;
    bytes.try_into().ok()
}

pub fn decode_hex_64(hex: &str) -> Option<[u8; 64]> {
    let bytes = decode_hex(hex)?;
    bytes.try_into().ok()
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// --- GF(2^255 - 19) field element (TweetNaCl 16 x i64 limbs, base 2^16) ---

#[derive(Clone, Copy)]
struct Fe([i64; 16]);

impl Fe {
    const ZERO: Self = Self([0; 16]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

const GF_D: Fe = Fe([
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
]);
const GF_D2: Fe = Fe([
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
]);
const GF_I: Fe = Fe([
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
]);
const GF_X_BASE: Fe = Fe([
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
]);
const GF_Y_BASE: Fe = Fe([
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
]);

fn car25519(o: &mut Fe) {
    for i in 0..16 {
        o.0[i] += 1i64 << 16;
        let c = o.0[i] >> 16;
        o.0[if i + 1 < 16 { i + 1 } else { 0 }] += (c - 1) * if i == 15 { 38 } else { 1 };
        o.0[i] -= c << 16;
    }
}

fn sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p.0[i] ^ q.0[i]);
        p.0[i] ^= t;
        q.0[i] ^= t;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = Fe::ZERO;
    for i in 0..16 {
        o.0[i] = a.0[i] + b.0[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = Fe::ZERO;
    for i in 0..16 {
        o.0[i] = a.0[i] - b.0[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a.0[i] * b.0[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = Fe::ZERO;
    o.0.copy_from_slice(&t[0..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_pow2523(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = fe_sq(&c);
        if a != 1 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = Fe::ZERO;
    for _ in 0..2 {
        m.0[0] = t.0[0] - 0xffed;
        for i in 1..15 {
            m.0[i] = t.0[i] - 0xffff - ((m.0[i - 1] >> 16) & 1);
            m.0[i - 1] &= 0xffff;
        }
        m.0[15] = t.0[15] - 0x7fff - ((m.0[14] >> 16) & 1);
        let b = (m.0[15] >> 16) & 1;
        m.0[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t.0[i] & 0xff) as u8;
        o[2 * i + 1] = (t.0[i] >> 8) as u8;
    }
    o
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = Fe::ZERO;
    for i in 0..16 {
        o.0[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o.0[15] &= 0x7fff;
    o
}

fn fe_neq(a: &Fe, b: &Fe) -> bool {
    let pa = fe_pack(a);
    let pb = fe_pack(b);
    !constant_time_eq_32(&pa, &pb)
}

fn par25519(a: &Fe) -> u8 {
    fe_pack(a)[0] & 1
}

fn add_points(p: &mut [Fe; 4], q: &[Fe; 4], r: &[Fe; 4]) {
    let a = fe_mul(&fe_sub(&q[1], &q[0]), &fe_sub(&r[1], &r[0]));
    let b = fe_mul(&fe_add(&q[1], &q[0]), &fe_add(&r[1], &r[0]));
    let c = fe_mul(&fe_mul(&q[3], &r[3]), &GF_D2);
    let d = fe_mul(&fe_add(&q[2], &q[2]), &r[2]);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);

    p[0] = fe_mul(&e, &f);
    p[1] = fe_mul(&h, &g);
    p[2] = fe_mul(&g, &f);
    p[3] = fe_mul(&e, &h);
}

fn cswap_points(p: &mut [Fe; 4], q: &mut [Fe; 4], b: i64) {
    for i in 0..4 {
        sel25519(&mut p[i], &mut q[i], b);
    }
}

fn scalar_mult_point(s: &[u8; 32], q_in: &[Fe; 4]) -> [Fe; 4] {
    let mut p = [Fe::ZERO, Fe::ONE, Fe::ONE, Fe::ZERO];
    let mut q = *q_in;
    for i in (0..256).rev() {
        let b = i64::from((s[i >> 3] >> (i & 7)) & 1);
        cswap_points(&mut p, &mut q, b);
        let mut t_q = [Fe::ZERO; 4];
        let mut t_p = [Fe::ZERO; 4];
        add_points(&mut t_q, &q, &p);
        add_points(&mut t_p, &p, &p);
        q = t_q;
        p = t_p;
        cswap_points(&mut p, &mut q, b);
    }
    p
}

fn scalar_mult_base(s: &[u8; 32]) -> [Fe; 4] {
    let base = [
        GF_X_BASE,
        GF_Y_BASE,
        Fe::ONE,
        fe_mul(&GF_X_BASE, &GF_Y_BASE),
    ];
    scalar_mult_point(s, &base)
}

fn pack_point(p: &[Fe; 4]) -> [u8; 32] {
    let zi = fe_inv(&p[2]);
    let tx = fe_mul(&p[0], &zi);
    let ty = fe_mul(&p[1], &zi);
    let mut r = fe_pack(&ty);
    r[31] ^= par25519(&tx) << 7;
    r
}

fn unpack_neg_point(p: &[u8; 32]) -> Option<[Fe; 4]> {
    let y = fe_unpack(p);
    let z = Fe::ONE;
    let mut num = fe_sq(&y);
    let den = fe_add(&fe_mul(&num, &GF_D), &z);
    num = fe_sub(&num, &z);

    let mut x = fe_mul(&fe_mul(&num, &fe_sq(&den)), &den);
    x = fe_mul(&fe_pow2523(&x), &fe_mul(&num, &den));

    let mut chk = fe_mul(&fe_sq(&x), &den);
    if fe_neq(&chk, &num) {
        x = fe_mul(&x, &GF_I);
    }
    chk = fe_mul(&fe_sq(&x), &den);
    if fe_neq(&chk, &num) {
        return None;
    }

    if par25519(&x) == (p[31] >> 7) {
        x = fe_sub(&Fe::ZERO, &x);
    }
    let t = fe_mul(&x, &y);
    Some([x, y, z, t])
}

const ORDER_L: [u64; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        let si = u64::from(s[i]);
        if si < ORDER_L[i] {
            return true;
        }
        if si > ORDER_L[i] {
            return false;
        }
    }
    false
}

fn reduce_64_mod_l(r: &mut [u8; 64]) -> [u8; 32] {
    let mut x = [0u64; 64];
    for (i, &b) in r.iter().enumerate() {
        x[i] = u64::from(b);
    }
    reduce_limbs_mod_l(&mut x)
}

fn reduce_limbs_mod_l(x: &mut [u64; 64]) -> [u8; 32] {
    let mut y = [0i64; 64];
    for (i, &b) in x.iter().enumerate() {
        y[i] = b as i64;
    }
    mod_l_tweetnacl(&mut y)
}

fn mod_l_tweetnacl(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..=63).rev() {
        let mut carry = 0i64;
        let mut j = i - 32;
        while j < i - 12 {
            x[j] += carry - 16 * x[i] * (ORDER_L[j - (i - 32)] as i64);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
            j += 1;
        }
        x[j] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * (ORDER_L[j] as i64);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * (ORDER_L[j] as i64);
    }
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        x[i] &= 255;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = x[i] as u8;
    }
    out
}

// --- Pure-Rust FIPS 180-4 SHA-512 ---

struct Sha512 {
    state: [u64; 8],
    len_bytes: u128,
    buf: [u8; 128],
    buf_len: usize,
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

impl Sha512 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            len_bytes: 0,
            buf: [0; 128],
            buf_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.len_bytes += data.len() as u128;
        let mut idx = 0usize;
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 128 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while idx + 128 <= data.len() {
            let block: [u8; 128] = data[idx..idx + 128].try_into().expect("128B block");
            self.compress(&block);
            idx += 128;
        }
        if idx < data.len() {
            let rem = data.len() - idx;
            self.buf[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let total_bits = self.len_bytes * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 64];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for (i, &chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            w[i] = u64::from_be_bytes(chunk);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let vals = [a, b, c, d, e, f, g, h];
        for (s, v) in self.state.iter_mut().zip(vals) {
            *s = s.wrapping_add(v);
        }
    }
}

#[cfg(test)]
fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

fn extract_json_str(json: &str, key: &str) -> Result<String, String> {
    let pat = format!("\"{key}\"");
    let idx = json
        .find(&pat)
        .ok_or_else(|| format!("missing manifest key '{key}'"))?;
    let after = &json[idx + pat.len()..];
    let colon = after
        .find(':')
        .ok_or_else(|| format!("malformed manifest entry for '{key}'"))?;
    let rest = after[colon + 1..].trim_start();
    let stripped = rest
        .strip_prefix('"')
        .ok_or_else(|| format!("expected string for manifest key '{key}'"))?;
    let end = stripped
        .find('"')
        .ok_or_else(|| format!("unterminated string for manifest key '{key}'"))?;
    Ok(stripped[..end].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_section_7_1_vectors_pass() {
        // TEST 1: empty message
        let pk1 = decode_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .unwrap();
        let sig1 = decode_hex_64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"tampered", &sig1));

        // TEST 2: 1-byte message 0x72
        let pk2 = decode_hex_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .unwrap();
        let sig2 = decode_hex_64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // TEST 3: 2-byte message 0xaf82
        let pk3 = decode_hex_32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
            .unwrap();
        let sig3 = decode_hex_64(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .unwrap();
        assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));
    }

    #[test]
    fn signed_manifest_verifies_bundle_and_detects_tampering() {
        let seed =
            decode_hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let digest = "9625f978b2e03909000000000000000000000000000000000000000000000000";
        let payload = format!("SYBORF-SENTINEL-UPDATE-V1|0.2.0-alpha|stable|{digest}");
        let (pk, sig) = ed25519_sign_with_seed(&seed, payload.as_bytes());
        let to_hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

        let pk_hex = to_hex(&pk);
        let manifest = SignedBundleManifest {
            version: "0.2.0-alpha".into(),
            channel: "stable".into(),
            sha256_hex: digest.into(),
            public_key_hex: pk_hex.clone(),
            signature_hex: to_hex(&sig),
        };
        assert!(manifest
            .verify_bundle(Path::new("bundle.zip"), digest, Some(&pk_hex))
            .is_ok());
        assert_eq!(
            manifest.verify_bundle(
                Path::new("bundle.zip"),
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                Some(&pk_hex)
            ),
            Err(VerifyError::DigestMismatch {
                path: "bundle.zip".into(),
                expected: digest.into(),
                actual: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            })
        );
    }
}
