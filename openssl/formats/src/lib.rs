//! Offline format-specific extraction and content hashing for Authenticode.
use base64::{engine::general_purpose::STANDARD, Engine};
use psign_core::{
    cab_digest, msi_digest, msix_digest, pe_digest::PeAuthenticodeHashKind, ps_script, rdp,
};
use std::{
    collections::BTreeSet,
    io::{Cursor, Read},
    panic::catch_unwind,
    slice,
};

const MAX_SIGNATURE: usize = 8 << 20;
const MAX_EXPANDED: u64 = 128 << 20;
const MAX_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug)]
#[repr(i32)]
enum Error {
    Malformed = 0,
    Unsigned,
    Limit,
    Unsupported,
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Default)]
struct Extracted {
    signature: Vec<u8>,
    digest: Vec<u8>,
    detached: Vec<u8>,
    scope: String,
    legacy_script: bool,
}

fn signed(signature: &[u8]) -> Result<Extracted> {
    if signature.len() > MAX_SIGNATURE {
        return Err(Error::Limit);
    }
    if signature.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(Extracted {
        signature: signature.to_vec(),
        ..Default::default()
    })
}

fn installer(bytes: &[u8]) -> Result<Extracted> {
    let cfb = cfb::CompoundFile::open(Cursor::new(bytes)).map_err(|_| Error::Malformed)?;
    let path = "/\u{5}DigitalSignature";
    if !cfb.is_stream(path) {
        return Err(Error::Unsigned);
    }
    if cfb.entry(path).map_err(|_| Error::Malformed)?.len() > MAX_SIGNATURE as u64 {
        return Err(Error::Limit);
    }
    let mut remaining = MAX_EXPANDED;
    for (index, entry) in cfb.walk().enumerate() {
        if index >= MAX_ENTRIES || entry.path().components().count() > 64 {
            return Err(Error::Limit);
        }
        remaining = remaining.checked_sub(entry.len()).ok_or(Error::Limit)?;
    }
    let der = msi_digest::msi_digital_signature_pkcs7_der(bytes).map_err(|_| Error::Malformed)?;
    signed(&der)
}

// Bound both the declared and the actual expanded bytes, including bundle members.
fn package_parts(
    bytes: &[u8],
    outer: bool,
    remaining: &mut u64,
    entries: &mut usize,
) -> Result<(Vec<u8>, bool)> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::Malformed)?;
    *entries = entries.checked_sub(archive.len()).ok_or(Error::Limit)?;
    let mut names = BTreeSet::new();
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(|_| Error::Malformed)?;
        *remaining = remaining.checked_sub(entry.size()).ok_or(Error::Limit)?;
        if !names.insert(entry.name().to_ascii_lowercase()) {
            return Err(Error::Malformed);
        }
    }
    let bundle = outer && names.contains("appxmetadata/appxbundlemanifest.xml");
    if outer && !bundle && !names.contains("appxmanifest.xml") {
        return Err(Error::Unsupported);
    }
    if outer && !names.contains("appxsignature.p7x") {
        return Err(Error::Unsigned);
    }
    let mut signature = Vec::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(|_| Error::Malformed)?;
        let size = entry.size();
        let name = entry.name().to_ascii_lowercase();
        let mut bounded = entry.take(size + 1);
        let child = bundle && (name.ends_with(".appx") || name.ends_with(".msix"));
        if child || (outer && name == "appxsignature.p7x") {
            if !child && size > MAX_SIGNATURE as u64 {
                return Err(Error::Limit);
            }
            let mut data = Vec::new();
            bounded
                .read_to_end(&mut data)
                .map_err(|_| Error::Malformed)?;
            if data.len() as u64 != size {
                return Err(Error::Malformed);
            }
            if child {
                package_parts(&data, false, remaining, entries)?;
            } else {
                signature = data.strip_prefix(b"PKCX").ok_or(Error::Malformed)?.to_vec();
            }
        } else if std::io::copy(&mut bounded, &mut std::io::sink()).map_err(|_| Error::Malformed)?
            != size
        {
            return Err(Error::Malformed);
        }
    }
    Ok((signature, bundle))
}

fn package(bytes: &[u8], verify: bool) -> Result<Extracted> {
    let (mut remaining, mut entries) = (MAX_EXPANDED, MAX_ENTRIES);
    let (signature, bundle) = package_parts(bytes, true, &mut remaining, &mut entries)?;
    let mut output = signed(&signature)?;
    if verify {
        let ext = if bundle { "msixbundle" } else { "msix" };
        if let Ok((der, digest)) = msix_digest::msix_verified_signature(bytes, ext) {
            if der == signature {
                output.digest = digest;
            }
        }
    }
    Ok(output)
}

// Some BOM-less scripts were signed after an ANSI conversion, even when
// the same bytes are valid UTF-8. Keep the fallback reversible.
fn windows_1252(bytes: &[u8]) -> String {
    const C1: [u16; 32] = [
        0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039,
        0x152, 0x8d, 0x17d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
        0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0x9d, 0x17e, 0x178,
    ];
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0x9f => char::from_u32(C1[usize::from(b - 0x80)] as u32).unwrap(),
            _ => char::from(b),
        })
        .collect()
}

fn script(bytes: &[u8], ext: &str) -> Result<Extracted> {
    if bytes.len() > 2 * MAX_SIGNATURE {
        return Err(Error::Limit);
    }
    let utf16 = bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]);
    if utf16 && bytes.len() % 2 != 0 {
        return Err(Error::Malformed);
    }
    let (begin, end) = if ext == "wsf" {
        ("<signature>", "</signature>")
    } else {
        ("Begin signature block", "End signature block")
    };
    let text = String::from_utf16_lossy(&ps_script::file_utf16_units(bytes));
    let (_, tail) = text.split_once(begin).ok_or(Error::Unsigned)?;
    if utf16 || std::str::from_utf8(bytes).is_ok() {
        if let Ok(report) = psign_core::script_digest_report(bytes, ext) {
            let mut output = signed(&report.pkcs7_der)?;
            output.digest = report.computed_digest;
            return Ok(output);
        }
    }
    if !utf16 && !bytes.starts_with(&[0xef, 0xbb, 0xbf]) && !bytes.is_ascii() {
        let legacy = windows_1252(bytes);
        if let Ok(report) = psign_core::script_digest_report(legacy.as_bytes(), ext) {
            let mut output = signed(&report.pkcs7_der)?;
            output.digest = report.computed_digest;
            output.legacy_script = true;
            return Ok(output);
        }
    }
    // Recover signer metadata after content changes. No digest is asserted on this path.
    let (block, _) = tail.split_once(end).ok_or(Error::Malformed)?;
    let mut encoded = String::new();
    for line in block.lines() {
        let Some(body) = [
            "'' SIG '' ",
            "// SIG // ",
            "** SIG ** ",
            "#",
            "//",
            "'",
            "/*",
            "<!--",
        ]
        .iter()
        .find_map(|prefix| line.trim().strip_prefix(prefix)) else {
            continue;
        };
        let body = body
            .trim()
            .trim_end_matches("*/")
            .trim_end_matches("-->")
            .trim();
        if body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            encoded.push_str(body);
        }
    }
    signed(&STANDARD.decode(encoded).map_err(|_| Error::Malformed)?)
}

fn remote_desktop(bytes: &[u8]) -> Result<Extracted> {
    if bytes.len() > MAX_SIGNATURE {
        return Err(Error::Limit);
    }
    let text = rdp::decode_rdp_text(bytes);
    if text.lines().take(1025).count() > 1024 {
        return Err(Error::Limit);
    }
    let records = rdp::parse_records(&text);
    if records.len() > 1024 {
        return Err(Error::Limit);
    }
    let names: BTreeSet<_> = records
        .iter()
        .map(|r| r.name.to_ascii_lowercase())
        .collect();
    if !names.contains("signature") {
        return Err(Error::Unsigned);
    }
    if names.len() != records.len() {
        return Err(Error::Malformed);
    }
    let scope = &records
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case("signscope"))
        .ok_or(Error::Malformed)?
        .value;
    if scope.is_empty() {
        return Err(Error::Malformed);
    }
    if scope.len() > 4096 {
        return Err(Error::Limit);
    }
    let mut seen = BTreeSet::new();
    for name in scope.split(',') {
        let key = name.to_ascii_lowercase();
        if key.is_empty() || key == "signature" || key == "signscope" || !seen.insert(key) {
            return Err(Error::Malformed);
        }
    }
    let mut output = signed(&rdp::signature_record_pkcs7(&records).map_err(|_| Error::Malformed)?)?;
    output.detached = rdp::secure_settings_blob(&records, scope).map_err(|_| Error::Malformed)?;
    output.scope = scope.clone();
    Ok(output)
}

fn extract(subject: &[u8], extension: &[u8], bytes: &[u8], verify: bool) -> Result<Extracted> {
    match subject {
        b"cab" => {
            let context = cab_digest::parse_cab_context(bytes).map_err(|_| Error::Malformed)?;
            if context.siglen == 0 && context.sigpos == 0 {
                return Err(Error::Unsigned);
            }
            if context.sigpos < 60 {
                return Err(Error::Malformed);
            }
            signed(cab_digest::cab_signature_pkcs7_der(bytes).map_err(|_| Error::Malformed)?)
        }
        b"installer" => installer(bytes),
        b"script" => script(
            bytes,
            std::str::from_utf8(extension).map_err(|_| Error::Malformed)?,
        ),
        b"remote_desktop" => remote_desktop(bytes),
        b"app_package" => package(bytes, verify),
        _ => Err(Error::Unsupported),
    }
}

fn digest(subject: &[u8], bytes: &[u8], size: usize) -> Option<Vec<u8>> {
    let kind = PeAuthenticodeHashKind::from_digest_byte_len(size).ok()?;
    match subject {
        b"cab" => {
            let context = cab_digest::parse_cab_context(bytes).ok()?;
            cab_digest::compute_cab_authenticode_digest(bytes, &context, kind).ok()
        }
        b"installer" => {
            let cfb = cfb::CompoundFile::open(Cursor::new(bytes)).ok()?;
            if cfb.is_stream("/\u{5}MsiDigitalSignatureEx") {
                msi_digest::compute_prepared_msi_authenticode_digest(bytes, kind).ok()
            } else {
                msi_digest::compute_msi_authenticode_digest(bytes, kind).ok()
            }
        }
        _ => None,
    }
}

#[repr(C)]
struct View {
    data: *const u8,
    size: usize,
}

impl From<&[u8]> for View {
    fn from(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            size: bytes.len(),
        }
    }
}

impl View {
    // Caller owns each input buffer for the entire call.
    unsafe fn bytes(&self) -> &[u8] {
        if self.size == 0 {
            &[]
        } else {
            slice::from_raw_parts(self.data, self.size)
        }
    }
}

#[repr(C)]
struct Fields {
    signature: View,
    digest: View,
    detached: View,
    scope: View,
    legacy_script: bool,
}

// The C++ caller owns one opaque handle. No Rust allocation is freed by C++.
#[no_mangle]
unsafe extern "C" fn pesign_extract(
    subject: View,
    extension: View,
    input: View,
    verify: bool,
    fields: &mut Fields,
    status: &mut i32,
) -> *mut Extracted {
    match catch_unwind(|| extract(subject.bytes(), extension.bytes(), input.bytes(), verify))
        .unwrap_or(Err(Error::Malformed))
    {
        Ok(value) => {
            let owner = Box::new(value);
            *fields = Fields {
                signature: owner.signature.as_slice().into(),
                digest: owner.digest.as_slice().into(),
                detached: owner.detached.as_slice().into(),
                scope: owner.scope.as_bytes().into(),
                legacy_script: owner.legacy_script,
            };
            Box::into_raw(owner)
        }
        Err(error) => {
            *status = error as i32;
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
unsafe extern "C" fn pesign_release(owner: *mut Extracted) {
    if !owner.is_null() {
        drop(Box::from_raw(owner));
    }
}

#[no_mangle]
unsafe extern "C" fn pesign_format_digest(
    subject: View,
    input: View,
    out: *mut u8,
    size: usize,
) -> bool {
    let Ok(Some(value)) = catch_unwind(|| digest(subject.bytes(), input.bytes(), size)) else {
        return false;
    };
    if value.len() != size {
        return false;
    }
    std::ptr::copy_nonoverlapping(value.as_ptr(), out, size);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn msi(content: &[u8], signature: &[u8], enhanced: bool) -> Vec<u8> {
        let mut cfb = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        cfb.create_stream("/contents")
            .unwrap()
            .write_all(content)
            .unwrap();
        cfb.create_stream("/\u{5}DigitalSignature")
            .unwrap()
            .write_all(signature)
            .unwrap();
        if enhanced {
            cfb.create_stream("/\u{5}MsiDigitalSignatureEx")
                .unwrap()
                .write_all(&[0; 32])
                .unwrap();
        }
        cfb.into_inner().into_inner()
    }

    #[test]
    fn installer_binds_streams_and_checks_extended_metadata() {
        let original = msi(b"contents", b"signature", false);
        let signed = installer(&original).unwrap();
        assert_eq!(signed.signature, b"signature");
        let hash = |bytes: &[u8]| digest(b"installer", bytes, 32);
        assert!(hash(&original).is_some());
        assert_eq!(hash(&original), hash(&msi(b"contents", b"other", false)));
        assert_ne!(
            hash(&original),
            hash(&msi(b"changed!", b"signature", false))
        );
        assert!(hash(&msi(b"contents", b"signature", true)).is_none());
    }

    fn zip_bytes(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in parts {
            zip.start_file(*name, zip::write::FileOptions::default())
                .unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn package_binds_only_verified_block_maps() {
        let file = zip_bytes(&[
            ("AppxManifest.xml", b"x"),
            ("AppxSignature.p7x", b"PKCXdata"),
        ]);
        let parsed = package(&file, true).unwrap();
        assert_eq!(parsed.signature, b"data");
        assert!(parsed.digest.is_empty());
        let duplicate = zip_bytes(&[("AppxManifest.xml", b"x"), ("APPXMANIFEST.xml", b"y")]);
        assert!(matches!(package(&duplicate, true), Err(Error::Malformed)));
        let bundle = zip_bytes(&[
            ("AppxMetadata/AppxBundleManifest.xml", b"x"),
            ("AppxSignature.p7x", b"PKCXdata"),
            ("app.msix", &file),
        ]);
        let (mut bytes, mut entries) = (MAX_EXPANDED, 4);
        assert!(matches!(
            package_parts(&bundle, true, &mut bytes, &mut entries),
            Err(Error::Limit)
        ));
    }

    #[test]
    fn unsigned_scripts_and_ambiguous_scope_are_distinct() {
        assert!(matches!(
            script(b"Write-Output 1", "ps1"),
            Err(Error::Unsigned)
        ));
        let text =
            b"Full Address:s:host\r\nSignScope:s:Full Address,full address\r\nSignature:s:ignored";
        assert!(matches!(remote_desktop(text), Err(Error::Malformed)));
    }
}
