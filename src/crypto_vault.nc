mod crypto_vault

import merkle

// Pure Cryptographic Engine for Veil (uses [] — zero FS/Net/Clock effects).
// XChaCha20-Poly1305 AEAD + Keyed BLAKE2b-256 Encrypt-then-MAC + ct_eq.

pub fn hex_nibble(ch: str) -> u8 {
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return 0
}

pub fn hex_to_bytes16(hex_s: str) -> bytes[16] {
    let mut out: bytes[16] = bytes_zero()
    let mut i: i64 = 0
    while i < 16 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            out.set(i, hi * 16 + lo)
        }
        i = i + 1
    }
    return out
}

pub fn hex_to_bytes24(hex_s: str) -> bytes[24] {
    let mut out: bytes[24] = bytes_zero()
    let mut i: i64 = 0
    while i < 24 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            out.set(i, hi * 16 + lo)
        }
        i = i + 1
    }
    return out
}

pub fn veil_derive_key(passphrase: secret[str], version: i64, label: str) -> secret[bytes[32]] {
    let salt_in: str = str_concat("VEIL1KDF|v", str_concat(i64_to_str(version), str_concat("|", label)))
    let salt_hex: str = veil_blake2b_hex(salt_in)
    let salt: bytes[16] = hex_to_bytes16(str_slice(salt_hex, 0, 32))
    let rounds: u32 = 32
    return crypto_kdf(passphrase, salt, rounds)
}

pub fn veil_nonce_hex(seq: i64, tenant: str, name: str, ver: i64) -> str {
    let mut mat: str = "VEIL1NONCE|"
    mat = str_concat(mat, i64_to_str(seq))
    mat = str_concat(mat, "|")
    mat = str_concat(mat, tenant)
    mat = str_concat(mat, "|")
    mat = str_concat(mat, name)
    mat = str_concat(mat, "|v")
    mat = str_concat(mat, i64_to_str(ver))
    return str_slice(veil_blake2b_hex(mat), 0, 48)
}

pub fn veil_mac_hex(key: secret[bytes[32]], tenant: str, name: str, ver: i64, nonce_hex: str, ct_hex: str) -> str {
    let mut mat: str = "VEIL1MAC|"
    mat = str_concat(mat, tenant)
    mat = str_concat(mat, "|")
    mat = str_concat(mat, name)
    mat = str_concat(mat, "|v")
    mat = str_concat(mat, i64_to_str(ver))
    mat = str_concat(mat, "|")
    mat = str_concat(mat, nonce_hex)
    mat = str_concat(mat, "|")
    mat = str_concat(mat, ct_hex)
    return str_slice(crypto_bytes_to_hex(crypto_blake2b_keyed(key, mat)), 0, 32)
}

pub fn veil_aead_seal(
    key: secret[bytes[32]],
    seq: i64,
    tenant: str,
    name: str,
    ver: i64,
    plaintext: str
) -> str
    pre ver >= 1
    post (out) => str_starts_with(out, "VENC1:")
{
    let nonce_hex: str = veil_nonce_hex(seq, tenant, name, ver)
    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)
    let ct_hex: str = crypto_aead_encrypt(key, nonce, plaintext)
    let mac_hex: str = veil_mac_hex(key, tenant, name, ver, nonce_hex, ct_hex)
    let mut env: str = "VENC1:"
    env = str_concat(env, i64_to_str(ver))
    env = str_concat(env, ":")
    env = str_concat(env, nonce_hex)
    env = str_concat(env, ":")
    env = str_concat(env, ct_hex)
    env = str_concat(env, ":")
    return str_concat(env, mac_hex)
}

pub fn veil_aead_open(
    key: secret[bytes[32]],
    tenant: str,
    name: str,
    stored: str
) -> res[str, str] {
    if !str_starts_with(stored, "VENC1:") {
        return Err("invalid veil envelope prefix")
    }
    let p1: i64 = find_char(stored, ":", 6)
    if p1 < 0 { return Err("corrupt envelope: missing version") }
    let ver: i64 = parse_i64(str_slice(stored, 6, p1))
    let p2: i64 = find_char(stored, ":", p1 + 1)
    if p2 < 0 { return Err("corrupt envelope: missing nonce") }
    let nonce_hex: str = str_slice(stored, p1 + 1, p2)
    let p3: i64 = find_char(stored, ":", p2 + 1)
    if p3 < 0 { return Err("corrupt envelope: missing ciphertext") }
    let ct_hex: str = str_slice(stored, p2 + 1, p3)
    let mac_hex: str = str_slice(stored, p3 + 1, str_len(stored))
    if str_len(nonce_hex) != 48 || str_len(mac_hex) != 32 {
        return Err("corrupt envelope: invalid lengths")
    }
    let expected: str = veil_mac_hex(key, tenant, name, ver, nonce_hex, ct_hex)
    if !ct_eq(mac_hex, expected) {
        return Err("authentication failed: wrong key, tampered ciphertext, or tenant mismatch")
    }
    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)
    return crypto_aead_decrypt(key, nonce, ct_hex)
}
