// bomb.rs — recursive zip archive bomb: build, analyze, bounded extract.
//
// Layers can be encrypted, either with traditional ZipCrypto or WinZip AES
// (AE-2, AES-256). Passwords are assigned per layer outermost-first:
// passwords[0] protects the outermost archive, passwords[1] the next one
// in, and so on (a short list cycles). Unencrypted layers are written with
// the `zip` crate; encrypted layers are hand-built (see enc.rs) so the
// exact on-disk format stays compatible with standard tools.

use crate::enc;
use anyhow::{bail, Result};
use std::io::{Read, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncMode {
    None,
    ZipCrypto,
    Aes256,
}

#[derive(Debug, Default, Clone)]
pub struct Analysis {
    pub layers: usize,
    pub inner_size: usize,
    pub disk_size: usize,
    pub truncated: bool,
    pub encrypted_layers: usize,
    pub password_error: Option<String>,
    // Central-directory facts: a single-layer bomb can still expand hugely by
    // overlapping many entries over the same compressed data.
    pub entries: usize,
    pub declared_size: u64,
    pub overlapping: bool,
    pub zip64: bool,
}

/// Parse the central directory: entry count, total declared uncompressed
/// size, whether entries share/overlap their local data, and whether Zip64
/// markers are present.
fn zip_stats(data: &[u8]) -> (usize, u64, bool, bool) {
    let none = (0, 0, false, false);
    if data.len() < 22 {
        return none;
    }
    // EOCD signature 0x06054b50, scanned from the end (comment may follow).
    let min = data.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    let mut i = data.len() - 22;
    loop {
        if data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let Some(e) = eocd else { return none };
    let total = u16::from_le_bytes([data[e + 10], data[e + 11]]) as usize;
    let cd_size = u32::from_le_bytes([data[e + 12], data[e + 13], data[e + 14], data[e + 15]]) as usize;
    let cd_off = u32::from_le_bytes([data[e + 16], data[e + 17], data[e + 18], data[e + 19]]) as usize;
    let cd_end = cd_off.saturating_add(cd_size).min(data.len());
    let mut pos = cd_off;
    let mut declared: u64 = 0;
    let mut ranges: Vec<(usize, u64)> = Vec::new();   // (data start, compressed size)
    let mut count = 0usize;
    let mut zip64 = false;
    while count < total && pos + 46 <= cd_end {
        if data[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let u32at = |o: usize| u32::from_le_bytes([data[pos + o], data[pos + o + 1], data[pos + o + 2], data[pos + o + 3]]);
        let csize = u32at(20) as u64;
        let usize_ = u32at(24) as u64;
        if usize_ == 0xFFFF_FFFF {
            zip64 = true;
        }
        let lho = u32at(42) as usize;
        if lho == 0xFFFF_FFFF {
            zip64 = true;
        }
        declared = declared.saturating_add(usize_);
        // Local header gives the real start of the entry's compressed data.
        let mut data_start = lho;
        if lho + 30 <= data.len() && data[lho..lho + 4] == [0x50, 0x4b, 0x03, 0x04] {
            let lname = u16::from_le_bytes([data[lho + 26], data[lho + 27]]) as usize;
            let lextra = u16::from_le_bytes([data[lho + 28], data[lho + 29]]) as usize;
            data_start = lho + 30 + lname + lextra;
        }
        ranges.push((data_start, csize));
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        pos += 46 + name_len + extra_len + comment_len;
        count += 1;
    }
    ranges.sort_unstable();
    let mut overlap_end: u64 = 0;
    let mut overlapping = false;
    for (start, csize) in &ranges {
        if (*start as u64) < overlap_end {
            overlapping = true;
            break;
        }
        let end = *start as u64 + csize;
        if end > overlap_end {
            overlap_end = end;
        }
    }
    (count, declared, overlapping, zip64)
}

fn deflate(data: &[u8]) -> Result<Vec<u8>> {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(data)?;
    Ok(e.finish()?)
}

fn inflate(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    use flate2::read::DeflateDecoder;
    let mut out = Vec::new();
    let mut dec = DeflateDecoder::new(std::io::Cursor::new(data));
    dec.by_ref().take((cap as u64).saturating_add(1)).read_to_end(&mut out)?;
    if out.len() > cap {
        bail!("inner entry exceeds the cap ({} > {} bytes)", out.len(), cap);
    }
    Ok(out)
}

fn le16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}
fn le32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
}

/// Build one encrypted single-entry zip layer around `payload`
/// (entry name "42", deflated payload).
fn build_encrypted_layer(payload: &[u8], mode: EncMode, password: &str) -> Result<Vec<u8>> {
    let compressed = deflate(payload)?;
    let crc = enc::crc32(payload);
    let name: &[u8] = b"42";
    let (version_needed, flags, method, crc_field, data, extra): (u16, u16, u16, u32, Vec<u8>, Vec<u8>) =
        match mode {
            EncMode::ZipCrypto => {
                let mut plain = enc::random_bytes(11);
                plain.push((crc >> 24) as u8);
                let mut stream = plain;
                stream.extend_from_slice(&compressed);
                enc::ZipCrypto::new(password.as_bytes()).encrypt(&mut stream);
                (20, 1, 8, crc, stream, Vec::new())
            }
            EncMode::Aes256 => {
                let salt = enc::random_bytes(16);
                let derived = enc::pbkdf2_hmac_sha1(password.as_bytes(), &salt, 1000, 66);
                let (enc_key, mac_key, pv) = (&derived[0..32], &derived[32..64], &derived[64..66]);
                let mut ct = compressed.clone();
                enc::aes_ctr_crypt(enc_key, &mut ct);
                let auth_full = enc::hmac_sha1(mac_key, &compressed);
                let mut data = salt.clone();
                data.extend_from_slice(pv);
                data.extend_from_slice(&ct);
                data.extend_from_slice(&auth_full[..10]);
                let mut extra = Vec::new();
                extra.extend_from_slice(&0x9901u16.to_le_bytes());
                extra.extend_from_slice(&7u16.to_le_bytes());
                extra.extend_from_slice(&2u16.to_le_bytes()); // AE-2
                extra.extend_from_slice(b"AE");
                extra.push(3); // AES-256
                extra.extend_from_slice(&8u16.to_le_bytes()); // actual method: deflate
                (51, 1, 99, 0, data, extra)
            }
            EncMode::None => unreachable!("build_encrypted_layer called with EncMode::None"),
        };

    let comp_size = data.len() as u32;
    let uncomp_size = payload.len() as u32;
    let mut out = Vec::new();
    // local file header
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&version_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x21u16.to_le_bytes()); // mod date 1980-01-01
    out.extend_from_slice(&crc_field.to_le_bytes());
    out.extend_from_slice(&comp_size.to_le_bytes());
    out.extend_from_slice(&uncomp_size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&extra);
    out.extend_from_slice(&data);
    let central_offset = out.len() as u32;
    // central directory
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&50u16.to_le_bytes()); // version made by (5.0)
    out.extend_from_slice(&version_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc_field.to_le_bytes());
    out.extend_from_slice(&comp_size.to_le_bytes());
    out.extend_from_slice(&uncomp_size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name);
    out.extend_from_slice(&extra);
    let central_size = out.len() as u32 - central_offset;
    // end of central directory
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

/// Build `layers` nested zips around a zeros payload of `inner_size` bytes.
/// `passwords` are assigned outermost-first (see module docs).
pub fn build_opts(layers: usize, inner_size: usize, mode: EncMode, passwords: &[String]) -> Result<Vec<u8>> {
    if layers == 0 {
        bail!("layers must be >= 1");
    }
    if inner_size == 0 {
        bail!("inner size must be > 0");
    }
    if mode != EncMode::None && passwords.is_empty() {
        bail!("encryption needs a password (--password or --passwords)");
    }
    let mut payload = vec![0u8; inner_size];
    for i in 0..layers {
        if mode == EncMode::None {
            let mut buf = Vec::new();
            {
                let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
                let opts = zip::write::FileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated);
                zw.start_file("42", opts)?;
                zw.write_all(&payload)?;
                zw.finish()?;
            }
            payload = buf;
        } else {
            let from_outside = layers - 1 - i;
            let pw = &passwords[from_outside % passwords.len()];
            payload = build_encrypted_layer(&payload, mode, pw)?;
        }
    }
    Ok(payload)
}

/// Build `layers` nested zips around a zeros payload of `inner_size` bytes.
pub fn build(layers: usize, inner_size: usize) -> Result<Vec<u8>> {
    build_opts(layers, inner_size, EncMode::None, &[])
}

enum Step {
    NotSingle,
    Plain(Vec<u8>),
    Encrypted(Vec<u8>),
    NeedsPassword(String),
    WrongPassword(String),
    TooBig(String),
}

/// Decrypt one encrypted entry by parsing its local file header directly.
/// Returns the still-compressed plaintext stream and the actual method.
fn decrypt_entry(data: &[u8], password: &str) -> std::result::Result<(Vec<u8>, u16), String> {
    if data.len() < 30 || &data[0..4] != b"PK\x03\x04" {
        return Err("encrypted entry: unsupported layout (local header not at offset 0)".to_string());
    }
    let flags = le16(data, 6);
    let method = le16(data, 8);
    let mod_time = le16(data, 10);
    let crc = le32(data, 14);
    let comp_size = le32(data, 18) as usize;
    let name_len = le16(data, 26) as usize;
    let extra_len = le16(data, 28) as usize;
    let start = 30 + name_len + extra_len;
    let enc_data = data
        .get(start..start + comp_size)
        .ok_or_else(|| "encrypted entry: truncated data".to_string())?
        .to_vec();
    let extra = &data[30 + name_len..start];

    if method == 99 {
        // WinZip AES: find the 0x9901 extra field
        let mut p = 0usize;
        let mut aes_meta: Option<(u16, u8, u16)> = None;
        while p + 4 <= extra.len() {
            let id = le16(extra, p);
            let len = le16(extra, p + 2) as usize;
            if id == 0x9901 && len >= 7 && p + 4 + len <= extra.len() {
                let d = &extra[p + 4..p + 4 + len];
                aes_meta = Some((le16(d, 0), d[4], le16(d, 5)));
                break;
            }
            p += 4 + len;
        }
        let (_, strength, actual_method) =
            aes_meta.ok_or_else(|| "AES entry without 0x9901 extra field".to_string())?;
        let (salt_len, key_len) = match strength {
            1 => (8, 16),
            2 => (12, 24),
            3 => (16, 32),
            _ => return Err(format!("unknown AES strength {}", strength)),
        };
        if enc_data.len() < salt_len + 2 + 10 {
            return Err("AES entry too short".to_string());
        }
        let salt = &enc_data[..salt_len];
        let pv = &enc_data[salt_len..salt_len + 2];
        let ct = &enc_data[salt_len + 2..enc_data.len() - 10];
        let auth = &enc_data[enc_data.len() - 10..];
        let derived = enc::pbkdf2_hmac_sha1(password.as_bytes(), salt, 1000, 2 * key_len + 2);
        if derived[2 * key_len..2 * key_len + 2] != *pv {
            return Err("wrong password (AES verifier mismatch)".to_string());
        }
        let mut plain = ct.to_vec();
        enc::aes_ctr_crypt(&derived[..key_len], &mut plain);
        let mac = enc::hmac_sha1(&derived[key_len..2 * key_len], &plain);
        if mac[..10] != *auth {
            return Err("wrong password (AES authentication failed)".to_string());
        }
        Ok((plain, actual_method))
    } else {
        // Traditional ZipCrypto
        if enc_data.len() < 12 {
            return Err("ZipCrypto entry too short".to_string());
        }
        let mut dec = enc_data.clone();
        enc::ZipCrypto::new(password.as_bytes()).decrypt(&mut dec);
        let check = if flags & 0x08 != 0 {
            (mod_time >> 8) as u8
        } else {
            (crc >> 24) as u8
        };
        if dec[11] != check {
            return Err("wrong password (ZipCrypto header check failed)".to_string());
        }
        Ok((dec[12..].to_vec(), method))
    }
}

/// Read the single entry of a zip held in memory, decrypting if needed.
/// `password` is the candidate for this layer (outermost-first order).
fn read_step(data: &[u8], cap: usize, password: Option<&str>) -> Step {
    // Encryption flag (bit 0) and uncompressed size from the local header.
    // zip 0.6 refuses to hand out encrypted entries through by_index, so
    // encrypted layers are detected and decrypted manually below.
    let encrypted = data.len() >= 8 && &data[0..4] == b"PK\x03\x04" && le16(data, 6) & 1 == 1;
    if encrypted {
        let size = le32(data, 22) as usize;
        if size > cap {
            return Step::TooBig(format!("inner entry exceeds the cap ({} > {} bytes)", size, cap));
        }
    } else {
        let mut archive = match zip::ZipArchive::new(std::io::Cursor::new(data)) {
            Ok(a) => a,
            Err(_) => return Step::NotSingle,
        };
        if archive.len() != 1 {
            return Step::NotSingle;
        }
        let size = match archive.by_index(0) {
            Ok(e) => e.size() as usize,
            Err(_) => return Step::NotSingle,
        };
        if size > cap {
            return Step::TooBig(format!("inner entry exceeds the cap ({} > {} bytes)", size, cap));
        }
        let _ = &mut archive;
    }
    if !encrypted {
        let mut archive = match zip::ZipArchive::new(std::io::Cursor::new(data)) {
            Ok(a) => a,
            Err(_) => return Step::NotSingle,
        };
        let size = match archive.by_index(0) {
            Ok(e) => e.size() as usize,
            Err(_) => return Step::NotSingle,
        };
        let mut entry = match archive.by_index(0) {
            Ok(e) => e,
            Err(_) => return Step::NotSingle,
        };
        let mut out = Vec::with_capacity(size.min(cap));
        return match entry.read_to_end(&mut out) {
            Ok(_) => Step::Plain(out),
            Err(e) => Step::TooBig(format!("read failed: {}", e)),
        };
    }
    let Some(pw) = password else {
        return Step::NeedsPassword("encrypted layer needs a password (--password/--passwords)".to_string());
    };
    match decrypt_entry(data, pw) {
        Ok((plain_compressed, actual_method)) => {
            let inflated = if actual_method == 8 {
                inflate(&plain_compressed, cap)
            } else if actual_method == 0 {
                if plain_compressed.len() > cap {
                    Err(anyhow::anyhow!("inner entry exceeds the cap ({} > {} bytes)", plain_compressed.len(), cap))
                } else {
                    Ok(plain_compressed)
                }
            } else {
                Err(anyhow::anyhow!("unsupported compression method {}", actual_method))
            };
            match inflated {
                Ok(bytes) => Step::Encrypted(bytes),
                Err(e) => Step::TooBig(e.to_string()),
            }
        }
        Err(m) => Step::WrongPassword(m),
    }
}

fn password_for(passwords: &[String], depth_outside: usize) -> Option<&str> {
    if passwords.is_empty() {
        None
    } else if depth_outside < passwords.len() {
        Some(passwords[depth_outside].as_str())
    } else {
        passwords.last().map(|s| s.as_str())
    }
}

fn is_zip(data: &[u8]) -> bool {
    data.len() >= 2 && &data[0..2] == b"PK"
}

/// Walk the nested archive without exceeding `cap` per layer.
/// `passwords` are tried outermost-first, one per layer.
pub fn analyze_pw(data: &[u8], cap: usize, passwords: &[String]) -> Analysis {
    let (entries, declared, overlapping, zip64) = zip_stats(data);
    let mut an = Analysis {
        disk_size: data.len(),
        entries,
        declared_size: declared,
        overlapping,
        zip64,
        ..Default::default()
    };
    let mut cur = data.to_vec();
    loop {
        if !is_zip(&cur) {
            break;
        }
        let pw = password_for(passwords, an.layers);
        match read_step(&cur, cap, pw) {
            Step::Plain(next) => {
                an.layers += 1;
                cur = next;
            }
            Step::Encrypted(next) => {
                an.layers += 1;
                an.encrypted_layers += 1;
                cur = next;
            }
            Step::NeedsPassword(m) | Step::WrongPassword(m) => {
                an.encrypted_layers += 1;
                an.password_error = Some(m);
                an.inner_size = cur.len();
                return an;
            }
            Step::TooBig(_) => {
                an.truncated = true;
                an.inner_size = cur.len();
                return an;
            }
            Step::NotSingle => break,
        }
    }
    an.inner_size = cur.len();
    an
}

/// Walk the nested archive (unencrypted convenience wrapper).
pub fn analyze(data: &[u8], cap: usize) -> Analysis {
    analyze_pw(data, cap, &[])
}

/// Fully expand the bomb (bounded by `cap` per layer).
/// `passwords` are tried outermost-first, one per layer.
pub fn extract_pw(data: &[u8], cap: usize, passwords: &[String]) -> Result<Vec<u8>> {
    let mut cur = data.to_vec();
    let mut depth = 0usize;
    loop {
        if !is_zip(&cur) {
            return Ok(cur);
        }
        let pw = password_for(passwords, depth);
        match read_step(&cur, cap, pw) {
            Step::Plain(next) | Step::Encrypted(next) => {
                depth += 1;
                cur = next;
            }
            Step::NeedsPassword(m) => bail!("layer {}: {}", depth, m),
            Step::WrongPassword(m) => bail!("layer {}: {}", depth, m),
            Step::TooBig(m) => bail!("layer {}: {}", depth, m),
            Step::NotSingle => return Ok(cur),
        }
    }
}

/// Fully expand the bomb (bounded by `cap` per layer, no passwords).
pub fn extract(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    extract_pw(data, cap, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> Vec<String> {
        vec![s.to_string()]
    }

    #[test]
    fn build_analyze_extract() {
        let data = build(3, 4096).unwrap();
        let an = analyze(&data, 1 << 20);
        assert_eq!(an.layers, 3);
        assert_eq!(an.inner_size, 4096);
        assert!(!an.truncated);
        assert_eq!(an.encrypted_layers, 0);
        assert!(an.disk_size < 4096, "disk={}", an.disk_size);

        let inner = extract(&data, 1 << 20).unwrap();
        assert_eq!(inner.len(), 4096);
        assert!(inner.iter().all(|&b| b == 0));
    }

    #[test]
    fn cap_truncates() {
        let data = build(3, 4096).unwrap();
        let an = analyze(&data, 100);
        assert!(an.truncated);
        assert!(extract(&data, 100).is_err());
    }

    #[test]
    fn deeper_bomb() {
        let data = build(5, 8192).unwrap();
        let an = analyze(&data, 1 << 20);
        assert_eq!(an.layers, 5);
        assert_eq!(an.inner_size, 8192);
    }

    #[test]
    fn invalid_parameters() {
        assert!(build(0, 100).is_err());
        assert!(build(2, 0).is_err());
        assert!(build_opts(2, 100, EncMode::ZipCrypto, &[]).is_err());
    }

    #[test]
    fn non_zip_input() {
        let an = analyze(b"not a zip at all", 1024);
        assert_eq!(an.layers, 0);
        assert_eq!(an.inner_size, 16);
        assert_eq!(extract(b"plain", 1024).unwrap(), b"plain");
    }

    #[test]
    fn zipcrypto_chain() {
        let data = build_opts(3, 4096, EncMode::ZipCrypto, &pw("hunter2")).unwrap();
        // no password: walk stops at the outermost encrypted layer
        let an = analyze(&data, 1 << 20);
        assert!(an.password_error.is_some(), "{:?}", an.password_error);
        assert_eq!(an.encrypted_layers, 1);
        assert!(extract(&data, 1 << 20).is_err());

        let an = analyze_pw(&data, 1 << 20, &pw("hunter2"));
        assert_eq!(an.layers, 3);
        assert_eq!(an.encrypted_layers, 3);
        assert_eq!(an.inner_size, 4096);
        assert!(an.password_error.is_none());
        let inner = extract_pw(&data, 1 << 20, &pw("hunter2")).unwrap();
        assert_eq!(inner.len(), 4096);
        assert!(inner.iter().all(|&b| b == 0));

        // wrong password is reported, not silently accepted
        let an = analyze_pw(&data, 1 << 20, &pw("wrong"));
        assert!(an.password_error.unwrap().contains("wrong password"));
        assert!(extract_pw(&data, 1 << 20, &pw("wrong")).is_err());
    }

    #[test]
    fn aes256_chain() {
        let data = build_opts(2, 2048, EncMode::Aes256, &pw("s3cret")).unwrap();
        let an = analyze_pw(&data, 1 << 20, &pw("s3cret"));
        assert_eq!(an.layers, 2);
        assert_eq!(an.encrypted_layers, 2);
        assert_eq!(an.inner_size, 2048);
        let inner = extract_pw(&data, 1 << 20, &pw("s3cret")).unwrap();
        assert!(inner.iter().all(|&b| b == 0));
        let an = analyze_pw(&data, 1 << 20, &pw("nope"));
        assert!(an.password_error.unwrap().contains("wrong password"));
    }

    #[test]
    fn per_layer_passwords_outermost_first() {
        let passwords = vec!["outer".to_string(), "mid".to_string(), "inner".to_string()];
        let data = build_opts(3, 1024, EncMode::ZipCrypto, &passwords).unwrap();
        let inner = extract_pw(&data, 1 << 20, &passwords).unwrap();
        assert_eq!(inner.len(), 1024);
        // reversed order must fail at the outermost layer
        let reversed = vec!["inner".to_string(), "mid".to_string(), "outer".to_string()];
        assert!(extract_pw(&data, 1 << 20, &reversed).is_err());
        let an = analyze_pw(&data, 1 << 20, &reversed);
        assert!(an.password_error.is_some());
    }
}
