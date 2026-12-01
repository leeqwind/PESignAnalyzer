#include "internal.h"
#include <sstream>
VOID PrintUsage()
{
    std::cout
        << "PESignAnalyzer " PESIGNANALYZER_VERSION << endl
        << "Usage: PESignAnalyzer.exe [options] <file>" << endl
        << endl
        << "Options:" << endl
        << "  -c, --catalog <file>  Use a specific catalog as fallback." << endl
        << "      --embedded-only   Require an embedded signature." << endl
        << "      --batch           Analyze multiple files in one process." << endl
        << "      --verify          Verify the Authenticode signature." << endl
        << "      --revocation <mode>" << endl
        << "                        Revocation mode: none, cache, or online." << endl
        << "  -h, --help, /?        Show this help and exit." << endl
        << "  -V, --version         Show version information and exit." << endl
        << "      --                Stop processing options." << endl;
}

INT CommandLineError(LPCWSTR Message)
{
    if (Message && *Message)
    {
        std::cerr << "Error: " << Utf8(Message) << endl << endl;
    }
    PrintUsage();
    return 0x02;
}

static bool IsOption(LPCWSTR arg) {
    static LPCWSTR const flags[] = {L"--", L"-c", L"--catalog", L"--embedded-only", L"--verify",
        L"--revocation", L"--batch", L"-h", L"--help", L"/?", L"-V", L"--version"};
    for (const auto& flag : flags) if (!wcscmp(arg, flag)) return true;
    return !wcsncmp(arg, L"--catalog=", 10);
}

static int AnalyzeOne(LPCWSTR pwzFilePath, LPCWSTR pwzCatalogPath, BOOL bVerify,
    REVOCATION_MODE revocation, std::ostream& out) {
    PeImage image(pwzFilePath);
    std::wstring CataFile;
    std::string SignType;
    std::list<SIGN_NODE_INFO> SignChain;
    out << "filepath: " << Utf8(pwzFilePath) << endl;
    if (!AnalyzePe(image, pwzCatalogPath, CataFile, SignType, SignChain)) {
        DWORD error = GetLastError();
        if (error == (DWORD)TRUST_E_NOSIGNATURE) {
            out << "signtype: none" << endl;
            return 1;
        }
        const char* reason = error == ERROR_BAD_EXE_FORMAT ? "Invalid PE format" :
            error == (DWORD)CRYPT_E_NO_MATCH ? "File is not a member of the specified catalog" :
            error == (DWORD)CRYPT_E_BAD_ENCODE ? "Cannot decode signature" : "Cannot read or analyze file";
        out << "error: " << reason << " (0x" << std::hex << error << std::dec << ")" << endl;
        if (pwzCatalogPath && *pwzCatalogPath) out << "catalog: " << Utf8(pwzCatalogPath) << endl;
        return 3;
    }
    out << "signtype: " << SignType << endl;
    out << "catafile: " << Utf8(CataFile.c_str()) << endl;
    int status = 0;
    if (bVerify) {
        VERIFY_RESULT verification;
        if (SignType == "cataloged")
        {
            VerifyCatalogPe(image, CataFile.c_str(),
                revocation, verification);
        }
        else
        {
            VerifyEmbeddedPe(image, revocation,
                verification);
        }
        out << "verification.overall: "
            << verification.Overall << endl;
        out << "verification.contentDigest: "
            << verification.ContentDigest << endl;
        out << "verification.cmsSignature: "
            << verification.CmsSignature << endl;
        out << "verification.certificateChain: "
            << verification.CertificateChain << endl;
        out << "verification.timestamp: "
            << verification.TimeStamp << endl;
        out << "verification.revocation: "
            << verification.Revocation << endl;
        if (verification.Error) out << "verification.errorCode: 0x" << std::hex
            << verification.Error << std::dec << endl;
        if (verification.Overall == "invalid") status = 3;
        if (verification.Overall == "indeterminate") status = 4;
    } else out << "verification.overall: not_performed" << endl;
    out  << "-----------------------" << endl;
    UINT idx = 0;
    std::list<SIGN_NODE_INFO>::iterator iter = SignChain.begin();
    for (; iter != SignChain.end(); iter++)
    {
        out << "[ The "               << ++idx << " Sign Info ]" << endl;
        out << "timestamp:       "    << iter->CounterSign.TimeStamp << endl;
        out << "version:         "    << iter->Version << endl;
        out << "digestAlgorithm: "    << iter->DigestAlgorithm << endl;

        if (iter->CertChain.empty()) out << "signerCertificate: unavailable" << endl;
        std::list<CERT_NODE_INFO>::iterator iter1 = iter->CertChain.begin();
        for (; iter1 != iter->CertChain.end(); iter1++)
        {
            out  <<  " |--" <<  "-------------------" << endl;
            out  <<  " |- " <<  "subject:       " << iter1->SubjectName << endl;
            out  <<  " |- " <<  "issuer:        " << iter1->IssuerName << endl;
            out  <<  " |- " <<  "serial:        " << iter1->Serial << endl;
            out  <<  " |- " <<  "thumbprint:    " << iter1->Thumbprint << endl;
            out  <<  " |- " <<  "signAlgorithm: " << iter1->SignAlgorithm << endl;
            out  <<  " |- " <<  "version:       " << iter1->Version << endl;
            out  <<  " |- " <<  "notbefore:     " << iter1->NotBefore << endl;
            out  <<  " |- " <<  "notafter:      " << iter1->NotAfter << endl;
            out << " |- CRLpoint:      " << Utf8(iter1->CRLpoint.c_str()) << endl;
        }
        out << "-----------------------" << endl;
    }
    return status;
}

static void PrintReport(const std::string& report) {
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (!GetConsoleMode(output, &mode)) { std::cout << report; return; }
    int length = MultiByteToWideChar(CP_UTF8, 0, report.data(), (int)report.size(), NULL, 0);
    std::vector<WCHAR> wide(length);
    if (length) MultiByteToWideChar(CP_UTF8, 0, report.data(), (int)report.size(), wide.data(), length);
    for (size_t offset = 0; offset < wide.size(); ) {
        DWORD written = 0;
        if (!WriteConsoleW(output, wide.data() + offset,
                (DWORD)(std::min)(size_t(16384), wide.size() - offset), &written, NULL) || !written) break;
        offset += written;
    }
}

INT wmain(INT argc, WCHAR *argv[])
{
    std::vector<LPCWSTR> paths;
    bool batch = false;
    LPCWSTR pwzCatalogPath = NULL;
    BOOL bEmbeddedOnly = FALSE;
    BOOL bVerify = FALSE;
    BOOL bProcessOptions = TRUE;
    REVOCATION_MODE revocation = REVOCATION_NONE;

    for (INT index = 1; index < argc; index++)
    {
        LPCWSTR argument = argv[index];
        if (bProcessOptions && !lstrcmpW(argument, L"--"))
        {
            bProcessOptions = FALSE;
        }
        else if (bProcessOptions && (!lstrcmpW(argument, L"-h") ||
            !lstrcmpW(argument, L"--help") || !lstrcmpW(argument, L"/?")))
        {
            PrintUsage();
            return 0x00;
        }
        else if (bProcessOptions && (!lstrcmpW(argument, L"-V") ||
            !lstrcmpW(argument, L"--version")))
        {
            std::cout << "PESignAnalyzer " PESIGNANALYZER_VERSION << endl;
            return 0x00;
        }
        else if (bProcessOptions && !lstrcmpW(argument, L"--batch")) batch = true;
        else if (bProcessOptions && (!lstrcmpW(argument, L"-c") ||
            !lstrcmpW(argument, L"--catalog")))
        {
            if (++index >= argc || IsOption(argv[index]))
            {
                return CommandLineError(L"--catalog requires a file path.");
            }
            pwzCatalogPath = argv[index];
            if (!*pwzCatalogPath)
            {
                return CommandLineError(L"The catalog path cannot be empty.");
            }
        }
        else if (bProcessOptions &&
            !wcsncmp(argument, L"--catalog=", 10))
        {
            pwzCatalogPath = argument + 10;
            if (!*pwzCatalogPath)
            {
                return CommandLineError(L"The catalog path cannot be empty.");
            }
        }
        else if (bProcessOptions &&
            !lstrcmpW(argument, L"--embedded-only"))
        {
            bEmbeddedOnly = TRUE;
        }
        else if (bProcessOptions && !lstrcmpW(argument, L"--verify"))
        {
            bVerify = TRUE;
        }
        else if (bProcessOptions && !lstrcmpW(argument, L"--revocation"))
        {
            if (++index >= argc)
            {
                return CommandLineError(
                    L"--revocation requires none, cache, or online.");
            }
            if (!lstrcmpW(argv[index], L"none"))
            {
                revocation = REVOCATION_NONE;
            }
            else if (!lstrcmpW(argv[index], L"cache"))
            {
                revocation = REVOCATION_CACHE;
            }
            else if (!lstrcmpW(argv[index], L"online"))
            {
                revocation = REVOCATION_ONLINE;
            }
            else
            {
                return CommandLineError(
                    L"Invalid revocation mode; use none, cache, or online.");
            }
            bVerify = TRUE;
        }
        else if (bProcessOptions && argument[0] == L'-')
        {
            std::wstring message = L"Unknown option: ";
            message += argument;
            return CommandLineError(message.c_str());
        }
        else if (!*argument) return CommandLineError(L"An input path cannot be empty.");
        else paths.push_back(argument);
    }
    if (paths.empty()) return CommandLineError(L"An input file is required.");
    if (!batch && paths.size() != 1) return CommandLineError(L"Use --batch to analyze multiple input files.");
    if (bEmbeddedOnly && pwzCatalogPath)
    {
        return CommandLineError(
            L"--embedded-only cannot be combined with --catalog.");
    }
    if (bEmbeddedOnly)
    {
        pwzCatalogPath = L"";
    }

    int status = 0;
    for (LPCWSTR file : paths) {
        std::ostringstream report;
        int current = AnalyzeOne(file, pwzCatalogPath, bVerify, revocation, report);
        PrintReport(report.str());
        if (!status && current) status = current;
    }
    return status;
}
