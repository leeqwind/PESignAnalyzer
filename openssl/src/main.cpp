#include "pesign/analyzer.h"

#include <exception>
#include <iostream>
#include <string>

namespace {
void usage() {
    std::cout << "PESignAnalyzerOpenSSL " << pesign::version << "\n"
              << "Usage: PESignAnalyzerOpenSSL [options] <file>\n"
              << "Default: parse metadata and resolve local certificate chains; use --verify to validate.\n"
              << "  --batch                     Analyze multiple files; --json writes one object per file.\n"
              << "  --json                      Print JSON.\n"
              << "  --verify                    Verify Authenticode.\n"
              << "  --strict-timestamps         Enforce all Microsoft ESS references; implies --verify.\n"
              << "  --revocation <mode>         none, cache, online; implies --verify.\n"
              << "  -c, --catalog <file>        Catalog fallback.\n"
              << "  --catalog-evidence <file>   Verify a catalog separately; implies --verify.\n"
              << "  --discover-catalog-evidence Verify all matching catalogs separately; implies --verify.\n"
              << "  --verify-duplicate-members  Require all duplicate PE bindings and page hashes (evidence only).\n"
              << "  --windows-signature-source  Also observe Windows catalog-first selection (native policy, may use network).\n"
                << "                              With --strict-timestamps, select independent catalog evidence separately.\n"
              << "  --catalog-dir <directory>   Search catalogs recursively; repeatable.\n"
              << "  --embedded-only             Disable catalog fallback.\n"
              << "  --offline-roots <file>      Verify with self-signed PEM roots only, without downloads.\n"
              << "  --revoked-certificates <file>  Deny listed signer SHA-1/SHA-256 fingerprints.\n"
              << "  --ca-file <file>            Additional trusted PEM roots.\n"
              << "  --ca-dir <directory>        Trusted PEM/DER root directory.\n"
              << "  --no-system-roots           Use only explicit trusted roots.\n"
              << "  --crl-file <file>           PEM/DER CRL input.\n"
              << "  --crl-dir <directory>       Local CRL directory.\n"
              << "  --revocation-cache <dir>    Issuer/CRL/OCSP cache directory.\n"
              << "  --network-timeout <seconds> Per-chain network budget, 1..300 (default 10).\n"
              << "  -h, --help, /?              Show help.\n"
              << "  -V, --version               Show version.\n"
              << "  --                          Stop processing options.\n";
}

bool known_option(const std::string& argument) {
    static const char* const flags[] = {"--", "--json", "--batch", "--help", "-h", "/?", "--version",
        "-V", "--verify", "--strict-timestamps", "--embedded-only", "--no-system-roots", "--catalog",
        "-c", "--catalog-dir", "--catalog-evidence", "--discover-catalog-evidence", "--windows-signature-source",
        "--verify-duplicate-members",
        "--ca-file", "--ca-dir", "--crl-file", "--crl-dir", "--revocation-cache",
        "--revocation", "--network-timeout", "--offline-roots", "--revoked-certificates"};
    for (const auto* flag : flags) if (argument == flag) return true;
    return argument.compare(0, 10, "--catalog=") == 0;
}

int analyze(const std::filesystem::path& file, const pesign::Options& settings, bool json) {
    pesign::Analysis result;
    try {
        result = pesign::analyze_file(file, settings);
    } catch (const pesign::ParseError& error) {
        result.file = file.u8string();
        result.signature_type = "unknown";
        result.subject = error.issue_code.empty() ? "unknown" : "pe";
        if (!error.issue_code.empty()) {
            result.status = error.issue_code == "signature_limit_exceeded" ? "resource_exhausted" : "malformed";
            pesign::Issue issue;
            issue.code = error.issue_code;
            issue.reason = error.what();
            result.issues.push_back(issue);
        }
        result.errors.push_back(error.what());
        if (!json) {
            std::cerr << "Error: " << result.file << ": " << error.what() << '\n';
            return 3;
        }
    }
    std::cout << (json ? pesign::to_json(result) : pesign::to_text(result)) << '\n';
    if (!result.errors.empty()) return 3;
    if (result.signatures.empty()) return result.status == "unsigned" ? 1 : 3;
    if (settings.verify || settings.revocation != pesign::RevocationMode::none) {
        if (result.verification.overall == "indeterminate") return 4;
        if (result.verification.overall != "valid") return 3;
    }
    return 0;
}

template <typename Char>
int run(int argc, Char** argv) {
    bool json = false;
    bool options = true;
    pesign::Options settings;
    bool batch = false;
    std::vector<std::filesystem::path> paths;
    for (int i = 1; i < argc; ++i) {
        const auto utf8_argument = std::filesystem::path(argv[i]).u8string();
        const std::string argument(utf8_argument.begin(), utf8_argument.end());
        if (options && argument == "--") options = false;
        else if (options && argument == "--batch") batch = true;
        else if (options && argument == "--json") json = true;
        else if (options && (argument == "--help" || argument == "-h" || argument == "/?")) {
            usage();
            return 0;
        } else if (options && (argument == "--version" || argument == "-V")) {
            std::cout << "PESignAnalyzerOpenSSL " << pesign::version << '\n';
            return 0;
        } else if (options && argument == "--verify") settings.verify = true;
        else if (options && argument == "--strict-timestamps") {
            settings.strict_timestamps = true;
            settings.verify = true;
        }
        else if (options && argument == "--embedded-only") settings.embedded_only = true;
        else if (options && argument == "--verify-duplicate-members") settings.verify_duplicate_members = true;
        else if (options && (argument == "--discover-catalog-evidence" || argument == "--windows-signature-source")) {
            if (argument == "--windows-signature-source") settings.windows_signature_source = true;
            settings.discover_catalog_evidence = true;
            settings.verify = true;
        }
        else if (options && argument == "--no-system-roots") settings.use_system_roots = false;
        else if (options && (argument == "--catalog" || argument == "-c" ||
            argument == "--catalog-dir" || argument == "--catalog-evidence" || argument == "--ca-file" || argument == "--ca-dir" ||
            argument == "--crl-file" || argument == "--crl-dir" || argument == "--revocation-cache" ||
            argument == "--offline-roots" || argument == "--revoked-certificates" ||
            argument == "--revocation" || argument == "--network-timeout")) {
            if (++i >= argc || !*argv[i] || known_option(std::filesystem::path(argv[i]).u8string())) {
                std::cerr << "Error: " << argument << " requires a value.\n"; return 2;
            }
            const std::filesystem::path value(argv[i]);
            const auto utf8_value = value.u8string();
            const std::string value_text(utf8_value.begin(), utf8_value.end());
            if (argument == "--catalog" || argument == "-c") settings.catalog = value;
            else if (argument == "--catalog-evidence") { settings.catalog_evidence = value; settings.verify = true; }
            else if (argument == "--catalog-dir") settings.catalog_directories.push_back(value);
            else if (argument == "--offline-roots") { settings.offline_roots = value; settings.verify = true; }
            else if (argument == "--revoked-certificates") { settings.revoked_certificates = value; settings.verify = true; }
            else if (argument == "--ca-file") settings.ca_file = value;
            else if (argument == "--ca-dir") settings.ca_directory = value;
            else if (argument == "--crl-file") settings.crl_file = value;
            else if (argument == "--crl-dir") settings.crl_directory = value;
            else if (argument == "--revocation-cache") settings.revocation_cache = value;
            else if (argument == "--revocation") {
                if (value_text == "none") settings.revocation = pesign::RevocationMode::none;
                else if (value_text == "cache") settings.revocation = pesign::RevocationMode::cache;
                else if (value_text == "online") settings.revocation = pesign::RevocationMode::online;
                else {std::cerr << "Error: invalid revocation mode.\n"; return 2;}
                settings.verify = true;
            } else {
                if (value_text.size() > 3 || value_text.find_first_not_of("0123456789") != std::string::npos) {
                    std::cerr << "Error: network timeout must be 1..300 seconds.\n"; return 2;
                }
                const auto seconds = std::stoul(value_text);
                if (!seconds || seconds > 300) {std::cerr << "Error: network timeout must be 1..300 seconds.\n"; return 2;}
                settings.network_timeout_seconds = static_cast<unsigned>(seconds);
            }
        } else if (options && argument.compare(0, 10, "--catalog=") == 0) {
            if (argument.size() == 10) {std::cerr << "Error: catalog path is empty.\n"; return 2;}
            settings.catalog = std::filesystem::path(std::basic_string<Char>(argv[i]).substr(10));
        } else if (options && !argument.empty() && argument.front() == '-') {
            std::cerr << "Error: unknown option: " << argument << '\n';
            return 2;
        } else if (argument.empty()) {
            std::cerr << "Error: input path is empty.\n";
            return 2;
        } else paths.emplace_back(argv[i]);
    }
    if (!batch && paths.size() > 1) { std::cerr << "Error: use --batch for multiple files.\n"; return 2; }
    if (paths.empty()) {
        usage();
        return 2;
    }
    if (settings.verify_duplicate_members && !settings.discover_catalog_evidence && settings.catalog_evidence.empty()) {
        std::cerr << "Error: --verify-duplicate-members requires independent catalog evidence.\n"; return 2;
    }
    if (settings.windows_signature_source && (!settings.catalog_directories.empty() || !settings.offline_roots.empty())) {
        std::cerr << "Error: --windows-signature-source conflicts with --catalog-dir and --offline-roots.\n";
        return 2;
    }
    if (settings.discover_catalog_evidence &&
        (settings.embedded_only || !settings.catalog.empty() || !settings.catalog_evidence.empty())) {
        std::cerr << "Error: --discover-catalog-evidence conflicts with --embedded-only, --catalog and --catalog-evidence.\n";
        return 2;
    }
    if (!settings.catalog_evidence.empty() &&
        (settings.embedded_only || !settings.catalog.empty() || !settings.catalog_directories.empty())) {
        std::cerr << "Error: --catalog-evidence conflicts with --embedded-only and catalog fallback.\n"; return 2;
    }
    if (settings.embedded_only && (!settings.catalog.empty() || !settings.catalog_directories.empty())) {
        std::cerr << "Error: --embedded-only conflicts with catalog options.\n"; return 2;
    }
    if (!settings.offline_roots.empty() && (!settings.ca_file.empty() || !settings.ca_directory.empty() ||
        settings.revocation != pesign::RevocationMode::none)) {
        std::cerr << "Error: --offline-roots conflicts with other root sources and cache/online checks.\n";
        return 2;
    }
    int status = 0;
    for (const auto& path : paths) {
        const int current = analyze(path, settings, json);
        if (!status && current) status = current;
    }
    return status;
}

template <typename Char>
int entry(int argc, Char** argv) {
    try { return run(argc, argv); }
    catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 3;
    }
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) { return entry(argc, argv); }
#else
int main(int argc, char** argv) { return entry(argc, argv); }
#endif
