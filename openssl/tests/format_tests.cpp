#include "formats.h"
#include "verification_fixtures.h"
#include "package_zip.h"

#include <zlib.h>

#include <iostream>

namespace {
using namespace pesign::detail;
using namespace pesign::detail::formats;

template<class F>
void expect(const char* status, F fn) {
    try { fn(); }
    catch (const Error& error) {
        if (std::string_view(error.status) == status) return;
        throw;
    }
    throw std::runtime_error("Expected rejected input");
}

using verification_fixture::put16;
using verification_fixture::put32;
using verification_fixture::Fixtures;

pesign::Analysis analyze(const Fixtures& fixtures, const Bytes& file, const std::string& name) {
    pesign::Options options;
    options.filename_hint = name;
    options.verify = true;
    options.use_system_roots = false;
    options.ca_file = fixtures.directory / "root.pem";
    options.verification_time = 1800000000;
    return pesign::analyze_bytes(file, options);
}

void installers(const Fixtures& fixtures) {
    constexpr std::uint32_t end = 0xfffffffe, none = 0xffffffff;
    // V3 compound file. The root mini stream holds the data, metadata and signature.
    Bytes b(13 * 512);
    std::copy_n("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8, b.begin());
    put16(b, 26, 3);
    put16(b, 28, 0xfffe);
    put16(b, 30, 9);
    put16(b, 32, 6);
    put32(b, 44, 1);
    put32(b, 48, 1);
    put32(b, 56, 4096);
    put32(b, 60, 2);
    put32(b, 64, 1);
    put32(b, 68, end);
    std::fill(b.begin() + 80, b.begin() + 1024, 0xff);
    put32(b, 512, 0xfffffffd);
    for (unsigned i = 1; i < 12; ++i)
        put32(b, 512 + i * 4, i < 3 || i == 11 ? end : i + 1);
    const auto entry = [&](int id, std::u16string_view name, std::uint32_t sector, std::uint32_t size) {
        const auto p = 1024 + id * 128;
        for (std::size_t i = 0; i < name.size(); ++i) put16(b, p + i * 2, name[i]);
        put16(b, p + 64, static_cast<std::uint16_t>(name.size() * 2 + 2));
        b[p + 66] = id ? 2 : 5;
        put32(b, p + 68, none);
        put32(b, p + 72, id && id < 3 ? id + 1 : none);
        put32(b, p + 76, id ? none : 1);
        put32(b, p + 116, sector);
        put32(b, p + 120, size);
    };
    entry(0, u"Root Entry", 3, 4608);
    entry(1, u"x", 0, 1);
    entry(2, u"\005DigitalSignature", 2, 0);
    entry(3, u"\005MsiDigitalSignatureEx", 1, 32);
    put32(b, 1536, end);
    put32(b, 1540, end);
    b[2048] = 'x';

    Bytes metadata(20 + 2 + 4 + 20);
    metadata[20] = 'x';
    metadata[22] = 1;
    const auto expected = hash(EVP_sha256(), metadata);
    std::copy(expected.begin(), expected.end(), b.begin() + 2112);
    Bytes content(17);
    content[0] = 'x';
    const auto sign = [&](Bytes payload) {
        auto sig = signed_digest(fixtures, hash(EVP_sha256(), payload), "1.3.6.1.4.1.311.2.1.30");
        check(sig.size() < 4096, "Test signature too large");
        put32(b, 1024 + 2 * 128 + 120, static_cast<std::uint32_t>(sig.size()));
        const auto last = 1 + (sig.size() + 63) / 64;
        for (std::uint32_t i = 2; i <= last; ++i) put32(b, 1536 + i * 4, i == last ? end : i + 1);
        std::copy(sig.begin(), sig.end(), b.begin() + 2176);
    };
    sign(verification_fixture::concat(expected, content));
    check(analyze(fixtures, b, "test.msi").status == "valid", "Enhanced MSI");
    // An encoded stream name can sort before U+0005 MsiDigitalSignatureEx.
    // Its content must then precede the independently verified metadata hash.
    auto original = b;
    put16(b, 1024 + 128, 0x3801);
    put16(metadata, 20, 0x3801);
    const auto sorted_hash = hash(EVP_sha256(), metadata);
    std::copy(sorted_hash.begin(), sorted_hash.end(), b.begin() + 2112);
    auto sorted = content;
    sorted.insert(sorted.begin() + 1, sorted_hash.begin(), sorted_hash.end());
    sign(sorted);
    check(analyze(fixtures, b, "sorted.msi").verification.overall == "valid", "MSI metadata stream order");
    b[2048] ^= 1;
    check(analyze(fixtures, b, "sorted.msi").verification.overall == "invalid", "MSI leading stream changed");
    b[2048] ^= 1;
    sign(verification_fixture::concat(sorted_hash, content));
    check(analyze(fixtures, b, "sorted.msi").verification.overall == "invalid", "MSI accepted unsorted prefix");
    b = std::move(original);
    b[2112] ^= 1;
    check(analyze(fixtures, b, "test.msp").status == "invalid", "Incorrect MSI metadata hash");
    put32(b, 1024 + 2 * 128 + 72, none);
    sign(content);
    check(analyze(fixtures, b, "test.mst").status == "valid", "Plain installer");
    b[2048] ^= 1;
    check(analyze(fixtures, b, "test.msi").status == "invalid", "Changed installer stream");
    auto unsigned_msi = b;
    put32(unsigned_msi, 1024 + 128 + 72, none);
    put32(unsigned_msi, 1024 + 128 + 120, max_expanded + 1);
    check(analyze(fixtures, unsigned_msi, "test.msi").status == "unsigned", "Unsigned MSI content was read");
    put32(b, 512 + 4 * 4, 4);
    check(analyze(fixtures, b, "test.msi").status == "malformed", "Repeated installer sector");
}

struct Zip {
    Bytes payload, directory;
    unsigned count = 0;

    void add(std::string name, const Bytes& data) {
        Bytes local(30), central(46);
        put32(local, 0, 0x04034b50);
        put16(local, 4, 20);
        put32(local, 14, static_cast<std::uint32_t>(crc32(0, data.data(), static_cast<uInt>(data.size()))));
        put32(local, 18, static_cast<std::uint32_t>(data.size()));
        put32(local, 22, static_cast<std::uint32_t>(data.size()));
        put16(local, 26, static_cast<std::uint16_t>(name.size()));
        put32(central, 0, 0x02014b50);
        put16(central, 4, 45);
        std::copy(local.begin() + 4, local.end(), central.begin() + 6);
        put32(central, 42, static_cast<std::uint32_t>(payload.size()));
        append(payload, local, 0, local.size());
        payload.insert(payload.end(), name.begin(), name.end());
        append(payload, data, 0, data.size());
        append(directory, central, 0, central.size());
        directory.insert(directory.end(), name.begin(), name.end());
        ++count;
    }

    Bytes tail() const {
        Bytes end(98);
        put32(end, 0, 0x06064b50);
        put32(end, 4, 44);
        put16(end, 12, 45);
        put16(end, 14, 45);
        put32(end, 24, count);
        put32(end, 32, count);
        put32(end, 40, static_cast<std::uint32_t>(directory.size()));
        put32(end, 48, static_cast<std::uint32_t>(payload.size()));
        put32(end, 56, 0x07064b50);
        put32(end, 64, static_cast<std::uint32_t>(payload.size() + directory.size()));
        put32(end, 72, 1);
        put32(end, 76, 0x06054b50);
        std::fill(end.begin() + 84, end.begin() + 96, 0xff);
        return verification_fixture::concat(directory, end);
    }
    Bytes bytes() const { return verification_fixture::concat(payload, tail()); }
};

void packages(const Fixtures& fixtures) {
    const std::string xml = R"(<BlockMap HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">)"
        R"(<File Name="AppxManifest.xml" Size="1"><Block Hash="LXEWQrcmsEQBYnyp+6wy9chTD7GQPMTbAiWHF5IaSIE="/>)"
        "</File></BlockMap>";
    const std::string types = R"(<Types><Default Extension="xml" ContentType="application/vnd.ms-appx.manifest+xml"/>)"
        R"(<Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/>)"
        R"(<Default Extension="p7x" ContentType="application/vnd.ms-appx.signature"/></Types>)";
    const Bytes map(xml.begin(), xml.end()), ct(types.begin(), types.end());
    Zip zip;
    zip.add(appx::manifest, {'x'});
    zip.add(appx::types, ct);
    zip.add(appx::blocks, map);
    auto plain = zip.bytes();
    put32(plain, plain.size() - 18, 0xffffffff);
    check(analyze(fixtures, plain, "test.appx").status == "unsigned", "Unsigned ZIP64 control");

    // Construct the expected APPX blob independently, before adding the signature.
    Bytes claim{'A','P','P','X'};
    const auto field = [&](std::string name, const Bytes& value) {
        claim.insert(claim.end(), name.begin(), name.end());
        auto h = hash(EVP_sha256(), value);
        append(claim, h, 0, h.size());
    };
    field("AXPC", zip.payload);
    field("AXCD", zip.tail());
    field("AXCT", ct);
    field("AXBM", map);
    const auto der = signed_digest(fixtures, claim, "1.3.6.1.4.1.311.2.1.30");
    const auto pkcx = verification_fixture::concat(Bytes{'P','K','C','X'}, der);
    zip.add(appx::signature, pkcx);
    auto file = zip.bytes();
    auto result = analyze(fixtures, file, "test.msix");
    check(result.status == "valid" && result.signatures.at(0).computed_digest == hex_bytes(claim),
          "ZIP64 package digest");

    // A signed block-map-only claim still requires full block coverage.
    auto block_claim = claim;
    const Bytes mode{0x43,0xda,0x04,0xfa,0xfe,0xa9,0x5d,0xf4,0x29,0xd0,0xf9,0xfe,0x86,0x59,0x75,0xd8,
                     0x37,0x51,0xe4,0x93,0x03,0x25,0x4a,0xe9,0x99,0x9d,0x89,0x5b,0xe2,0x6f,0xf4,0x18};
    std::copy(mode.begin(), mode.end(), block_claim.begin() + 8);
    AnalysisContext only_blocks(pesign::Options{});
    package(file, only_blocks, true);
    pesign::Signature block_item;
    block_item.digest_algorithm.oid = sha256_oid;
    block_item.embedded_digest = hex_bytes(block_claim);
    check(package_digest(only_blocks, block_item), "Block-map-only package");
    block_claim.back() ^= 1;
    block_item.embedded_digest = hex_bytes(block_claim);
    check(!package_digest(only_blocks, block_item), "Changed block map digest");

    Zip changed;
    changed.add(appx::manifest, {'y'});
    changed.add(appx::types, ct);
    changed.add(appx::blocks, map);
    changed.add(appx::signature, pkcx);
    auto bad = analyze(fixtures, changed.bytes(), "test.msix");
    check(bad.status == "invalid" && bad.signatures.at(0).signers.at(0).verification.cms_signature == "valid",
          "Block map mismatch lost signer evidence");

    AnalysisContext invalid(pesign::Options{});
    package(changed.bytes(), invalid, true);
    check(invalid.format.binding_error == "Package block hash mismatch" && invalid.digests.empty(),
          "Unverified block map accepted");
    Zip dtd;
    dtd.add(appx::manifest, {'x'});
    dtd.add(appx::types, ct);
    const std::string unexpected = "<!DOCTYPE BlockMap>" + xml;
    dtd.add(appx::blocks, {unexpected.begin(), unexpected.end()});
    dtd.add(appx::signature, pkcx);
    AnalysisContext rejected(pesign::Options{});
    package(dtd.bytes(), rejected, true);
    check(!rejected.format.binding_error.empty() && rejected.digests.empty(), "Unexpected DTD accepted");

    Zip lower;
    lower.add("appxmanifest.xml", {'x'});
    lower.add("appxsignature.p7x", pkcx);
    auto identity = analyze(fixtures, lower.bytes(), "test.appx");
    check(!identity.signatures.empty() && identity.status == "invalid", "Noncanonical package lost signer");

    file[30] ^= 1;
    check(analyze(fixtures, file, "test.appx").status == "malformed", "Mismatched ZIP names");
    file = zip.bytes();
    put16(file, zip.payload.size() + 8, 1);
    check(analyze(fixtures, file, "test.appx").status == "unsupported", "Encrypted package");
    put16(file, zip.payload.size() + 8, 0);
    put32(file, zip.payload.size() + 24, max_expanded + 1);
    check(analyze(fixtures, file, "test.appx").status == "resource_exhausted", "Package budget");
    auto duplicate = zip;
    duplicate.add("APPXMANIFEST.xml", {'z'});
    check(analyze(fixtures, duplicate.bytes(), "test.appx").status == "malformed", "Duplicate ZIP part");

    Zip bundle;
    bundle.add(appx::bundle, {'x'});
    bundle.add(appx::signature, pkcx);
    bundle.add("test.msix", zip.bytes());
    appx::Budget budget{max_expanded, 4};
    auto parent = bundle.bytes();
    appx::Archive outer(parent, budget);
    expect("resource_exhausted", [&] { appx::Archive child(outer.get("test.msix").data, budget); });

    Zip missing;
    missing.add(appx::manifest, {'x'});
    missing.add(appx::signature, pkcx);
    AnalysisContext context(pesign::Options{});
    check(package(missing.bytes(), context, true) == der && context.digests.empty(), "Missing block map");
}

void scripts() {
    SubjectData data;
    expect("unsigned", [&] { script({'1'}, "ps1", data); });
    const std::string duplicate = "Full Address:s:host\r\nSignScope:s:Full Address,full address\r\nSignature:s:ignored";
    Bytes detached;
    std::string scope;
    expect("malformed", [&] { rdp({duplicate.begin(), duplicate.end()}, detached, scope); });
    const std::string js = "\xef\xbb\xbfx\r\n// SIG // Begin signature block\r\n// SIG // YQ==\r\n"
                           "// SIG // End signature block\r\n";
    check(script({js.begin(), js.end()}, "js", data) == Bytes{'a'} &&
          data.content == Bytes{'x', 0, 1, 0, 0, 0}, "WSH offset or BOM");
    SubjectData truncated;
    check(script({js.begin(), js.end() - 2}, "js", truncated) == Bytes{'a'} &&
          !truncated.binding_error.empty(), "Missing WSH terminator must retain evidence only");
    check(decode_base64("YQ==") == Bytes{'a'} && decode_base64("YWI=") == Bytes{'a','b'} &&
          decode_base64("YWJj") == Bytes{'a','b','c'}, "Base64 padding");
    expect("malformed", [&] { decode_base64("a==="); });
    expect("malformed", [&] { decode_base64("a=b="); });
}

} // namespace

int main() {
    try {
        scripts();
        const Fixtures fixtures;
        installers(fixtures);
        packages(fixtures);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
