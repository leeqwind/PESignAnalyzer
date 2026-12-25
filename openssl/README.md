# PESignAnalyzerOpenSSL

基于 OpenSSL 的跨平台 Windows Authenticode 解析和验证库，版本 **0.4.0**。
使用 C++17、OpenSSL libcrypto 和 libcurl，目标平台为 Windows、Linux、macOS。
默认支持 PE、CAT、WIM/ESD、安装包、应用包、脚本和 RDP 文件。

本目录使用独立 CMake 入口，根目录 Windows CryptoAPI 版本保留独立构建方式。
两套实现的运行包均通过 GitHub Releases 分发；本目录不调用 WinTrust 或 CryptCATAdmin。

## 功能

| 功能 | OpenSSL 版本 |
|---|---|
| PE32 / PE32+、全部 WIN_CERTIFICATE | 有界读取、8 字节对齐 |
| 多签名者、多记录、嵌套签名 | 解析并逐个验证，保留父签名索引 |
| 签名、证书、算法、摘要、CRL URL 元数据 | 支持文本及 UTF-8 JSON |
| Authenticode 内容摘要 | 按原 Windows 文件顺序排除校验和、安全目录项、证书表，覆盖节间填充 |
| CMS/PKCS#7 验签 | 内容及 signed attributes，RSA、RSA-PSS、ECDSA、DSA |
| RFC 3161 时间戳 | CMS、TSTInfo、签名值绑定、ESS 签者身份及链，额外 ESS 约束可严格检查 |
| PKCS#9 countersignature | 签名值绑定及时间戳证书链 |
| 证书链 | 构链、有效期、代码签名/TSA 用途、密钥用途、系统及显式根 |
| 吊销检查 | none / cache / online，签者及 TSA 非根证书逐级检查 |
| Catalog | 显式文件、递归目录查找、已签名 CTL 成员摘要匹配 |
| Windows 系统 Catalog 自动发现 | CatRoot，兼容 32 位进程 Sysnative |
| 退出码 | 0 成功、1 无签名、2 参数错误、3 失败、4 无法确定 |

默认解析元数据并离线构建签名者证书链，从签名证书集合、系统证书库、显式 CA 和本地发行者缓存补齐根证书。
启用 --verify、--revocation、--strict-timestamps、--offline-roots 或 --revoked-certificates 时才执行验证。
certificates 是内嵌证书集合。
signingTime 和时间戳元数据本身是声明。只有通过签名绑定、TSA 信任和有效期检查的
时间戳才能决定历史链验证时间，签名者自述的 signingTime 不能恢复过期证书的信任。

## 构建

依赖 CMake 3.20+、C++17 编译器、OpenSSL 3.0+、libcurl 7.68+、zlib 和 Expat 开发包。
建议 GCC 9+、Clang 9+、Apple Clang 12+ 或 Visual Studio 2019+。
Python 3 可选，用于本地 HTTP 测试。

### 支持的格式

所有格式均由 C++17 实现。应用包使用 zlib 解压 DEFLATE 数据，用 Expat 读取块映射与内容类型。
PKCS#7、证书链、时间戳与吊销均由同一套 OpenSSL 代码验证。

| 输入 | 报告中的 subject | 验证范围 |
|---|---|---|
| PE32 / PE32+ | pe | 内嵌映像摘要或指定目录中的 CTL 成员 |
| 独立 .cat | catalog | 目录自身的 CTL 和签名。检查特定 PE 的成员关系需用 `--catalog` |
| WIM / ESD | wim | 208 字节头布局，签名区必须位于文件末尾 |
| CAB | cab | 单卷 CAB 的 Authenticode 摘要 |
| MSI / MSP / MST | installer | 安装包流及可选的 MsiDigitalSignatureEx 元数据 |
| AppX / MSIX 及 bundle | app_package | 明文包、块映射和签名内容。加密包不支持 |
| PowerShell / WSH | script | 按扩展名识别签名块和编码。无 BOM 脚本使用 Windows-1252 兼容解码匹配时会给出警告 |
| RDP | remote_desktop | 仅验证 `signedScope` 列出的设置，其他设置可能被修改 |

文件接口自动读取扩展名。内存接口对依赖扩展名的格式需设置
`Options::filename_hint`，例如 `"sample.msi"`。
脚本扩展名包括 ps1、psd1、psm1、ps1xml、psc1、cdxml、mof、js、jse、vbs、vbe、wsf。

增强 MSI 单独校验 `MsiDigitalSignatureEx` 中的元数据摘要。计算内容摘要时，
该流按原始 UTF-16LE 名称字节的排序位置参与计算，即使有其他流排在它之前。
签名流 `DigitalSignature` 本身不参与内容摘要。

### Linux（Ubuntu / Debian）

```sh
sudo apt-get install build-essential cmake libssl-dev libcurl4-openssl-dev zlib1g-dev libexpat1-dev
cmake -S openssl -B .build/openssl-linux -DCMAKE_BUILD_TYPE=Release
cmake --build .build/openssl-linux --parallel
ctest --test-dir .build/openssl-linux --output-on-failure
```

### macOS（Homebrew）

```sh
brew install cmake openssl@3 curl expat
cmake -S openssl -B .build/openssl-macos -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" \
  -DCURL_ROOT="$(brew --prefix curl)" -DEXPAT_ROOT="$(brew --prefix expat)"
cmake --build .build/openssl-macos --parallel
ctest --test-dir .build/openssl-macos --output-on-failure
```

### Windows（Visual Studio + vcpkg）

```powershell
$vcpkgRoot = 'C:\dev\vcpkg'
& "$vcpkgRoot\vcpkg.exe" install openssl:x64-windows curl:x64-windows zlib:x64-windows expat:x64-windows
cmake -S openssl -B .build/openssl-windows -A x64 `
  "-DCMAKE_TOOLCHAIN_FILE=$vcpkgRoot/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build .build/openssl-windows --config Release --parallel
ctest --test-dir .build/openssl-windows -C Release --output-on-failure
```

也可指定 OPENSSL_ROOT_DIR 和 CURL_ROOT 使用匹配架构的开发包。
动态构建需要 libcrypto、libcurl、zlib、Expat 及其运行时依赖；vcpkg CMake 集成处理依赖复制。
32 位 Windows 可使用 x86-windows triplet 和 -A Win32；两种架构均解析 PE32/PE32+。
本机 Windows x64 Release 运行包位于 .build/openssl-native/package/windows-x64，包含程序及所需 DLL；
解压后保留同目录 DLL 即可运行。当前包使用静态 MSVC 运行库，无需单独安装 VC Runtime。
本地编译输出及压缩包放在 Git 忽略的 .build 下，不纳入版本控制。
Windows 链接 Crypt32，macOS 链接 Security/CoreFoundation 读取系统信任来源；
验签和构链均由 OpenSSL 执行。使用 -DBUILD_TESTING=OFF 关闭测试，
或 cmake --install <build-dir> --prefix <目录> 安装。

## GitHub Release 发布

`.github/workflows/release.yml` 独立执行发布构建。推送新的 `v*` 版本 tag 会自动发布；
已有 tag 可在 Actions → Release analyzers → Run workflow 中选择 `master`，
在 `tag` 输入框填写已有 tag（例如 `v1.4.0`）。GitHub 的手动输入框不提供动态 tag 下拉列表。
也可使用命令：

```sh
gh workflow run release.yml --ref master -f tag=v1.4.0
```

发布工具使用所选工作流版本，产品源码严格使用 tag 对应的提交，因此不必移动旧 tag。
OpenSSL 四个平台和原生 Windows 两个架构全部构建、测试及解压后冒烟检查通过，
才会创建 Release 并上传附件。OpenSSL 包如下：

| 包 | 运行要求 |
|---|---|
| `PESignAnalyzerOpenSSL-<tag>-windows-x64.zip` | Windows x64；静态链接依赖和 MSVC 运行库 |
| `PESignAnalyzerOpenSSL-<tag>-windows-x86.zip` | Windows x86/x64；静态链接依赖和 MSVC 运行库 |
| `PESignAnalyzerOpenSSL-<tag>-linux-x64.tar.gz` | Ubuntu 24.04+、glibc 2.39+，安装 `libssl3t64 libcurl4t64 zlib1g libexpat1 ca-certificates` |
| `PESignAnalyzerOpenSSL-<tag>-macos-arm64.tar.gz` | macOS 15+、Apple Silicon；附带非系统 dylib，使用 ad-hoc 签名，未经公证 |

这些是解压运行包；当前不生成 MSI/DMG，也不包含 macOS Intel 或 Linux arm64。
同一 Release 中的 `PESignAnalyzer-<tag>-windows-x64.zip` 和
`PESignAnalyzer-<tag>-windows-x86.zip` 是原生 Windows CryptoAPI 版本，无需 OpenSSL 或 curl。
附件提供独立的 `.sha256` 校验文件，包内 `BUILD-INFO.json` 记录 tag、源码提交、平台及
OpenSSL 子项目版本。仓库 tag 与 OpenSSL 子项目版本独立，例如 `v1.4.0` 中子项目仍为 `0.3.0`。
安装包也会保存在该次 Actions 的 artifacts 中，保留 14 天。
重跑同一 tag 会替换同名 Release 附件；发布前会再次检查远端 tag 未移动。

## 使用

```sh
# 元数据解析和本地证书链
.build/openssl-linux/PESignAnalyzerOpenSSL --json sample.exe

# 验证嵌入式签名，明确选择信任根
.build/openssl-linux/PESignAnalyzerOpenSSL --verify --embedded-only \
  --no-system-roots --ca-file roots.pem sample.exe

# 显式 Catalog 或指定目录查找
.build/openssl-linux/PESignAnalyzerOpenSSL --verify --catalog package.cat sample.exe
.build/openssl-linux/PESignAnalyzerOpenSSL --json --catalog-evidence package.cat sample.vbs
.build/openssl-linux/PESignAnalyzerOpenSSL --json --discover-catalog-evidence --catalog-dir catalogs sample.exe
.build/openssl-linux/PESignAnalyzerOpenSSL --verify --catalog-dir catalogs sample.exe

# 在线检查，然后使用同一缓存离线检查
.build/openssl-linux/PESignAnalyzerOpenSSL --revocation online \
  --revocation-cache cache sample.exe
.build/openssl-linux/PESignAnalyzerOpenSSL --revocation cache \
  --revocation-cache cache sample.exe
```

使用 `--batch --json a.exe b.exe` 在同一进程复用 Catalog 索引，每个文件输出一行 JSON，
并返回遇到的第一个非零退出码。显式 Catalog 在元数据模式下也检查文件成员关系。
输入读取或 PE 解析失败时，JSON 的 parseStatus 为 error，并列出文件和原因。

完整参数查看 --help。还支持 --ca-dir（PEM/DER 根目录）、--crl-file、--crl-dir、
--network-timeout 1..300（每链累计网络预算，默认 10 秒）、--version、--。
--catalog-dir 可重复指定；--embedded-only 与 Catalog 选项冲突。
Catalog 是没有嵌入式签名时的回退。Windows 默认扫描已安装的 CatRoot；
Linux/macOS 需提供 Catalog 或目录，可直接验证从 Windows 复制的文件和 Catalog。
Catalog 的内容类型 1.3.6.1.4.1.311.10.1 表示 CTL，属于正常格式；
顶层内容是成员列表，单个条目可包含 SpcIndirectDataContent。文本输出不显示目录的 imageDigestAlgorithm 和 embeddedDigest。
JSON 的 digestAlgorithm 和 embeddedDigest 元数据仍为空，验证结果由 verification.contentDigest 表示。
对 Microsoft v1 Catalog 的旧式成员标识，要求以 NUL 结尾的 UTF-16LE 十六进制标签、
同一条目中唯一的 PE SpcIndirectDataContent 的 SHA-1 值，以及文件的 Authenticode
摘要三者一致。手动指定和自动发现使用相同的成员检查。成员匹配后仍验证 Catalog 签名。

需要同时调查文件与系统目录签名时，使用 `--catalog-evidence <file>` 或 C++ 的
`Options::catalog_evidence`。此选项隐含验证，关闭自动回退，与 `--catalog`、
`--catalog-dir`、`--embedded-only` 互斥。主结果和退出码仅反映文件自身。
附加结果在 JSON 的 `catalogEvidence` 中，调用方需单独读取其 `verification`。
即使目录有效，文件的内嵌签名也可能失败。目录缺失或无效也不改变主结果。

要自动查找并逐一验证候选项，使用 `--discover-catalog-evidence` 或
`Options::discover_catalog_evidence`。Windows 默认按本次输入的摘要查询系统 Catalog
数据库。所有平台均可用一个或多个 `--catalog-dir` 限定搜索目录，此时只递归查询指定目录。
该选项隐含验证，与 `--embedded-only`、`--catalog`、`--catalog-evidence` 互斥。
它关闭主结果的目录回退。没有直接签名时，主结果仍为 unsigned，退出码为 1。

```powershell
PESignAnalyzerOpenSSL.exe --strict-timestamps --discover-catalog-evidence --json sample.dll
```

`catalogDiscovery.source` 区分 windows 与 directories。列表 `catalogDiscovery.candidates`
中每一项使用与 `catalogEvidence` 相同的字段，按目录文件路径排序。同一个路径只检查一次。
搜索完成（complete）不代表签名有效，须分别读取每项的 verification。
没有命中时为 no_match。遇到扫描限制、目录访问错误等情况时检查 partial 和 warnings。
缺少系统查询接口时为 unavailable，无法计算对应成员摘要时为 unsupported。
每个输入最多检查 64 份候选，目录递归扫描最多检查 100,000 个目录文件。
系统索引和本地缓存仅提供线索。分析器重新读取候选并验证签名内容，不推测系统在其他 API
中选择了哪份签名。直接验证、自动选择签名来源和显式目录验证可能产生不同结果。

两种对照模式均要求 Microsoft v2 Catalog 中的 SHA-256 条目。PE 使用无重叠布局的
Authenticode 摘要，有签名布局的 CAB 使用其格式摘要。脚本、MSI 系列和作为成员的
CAT 使用完整文件字节，包括签名本身。默认要求唯一的成员标识、
同一条目的唯一间接摘要以及文件计算值一致，并核对摘要算法和对象类型。
目录签名、时间戳、证书链和吊销检查沿用本次验证选项。
默认也会拒绝完全相同的重复条目。对仅有旧式 v1 PE 标签的候选，
匹配后输出 `legacyMemberSha1` 供诊断，contentDigest 为 unsupported，不授予独立信任。
这不改变已有的普通 PE 目录回退规则。

独立对照时可分别检查以下证据。

- `catalogVerification` 表示目录签名本身的验证结果，包括 CTL 结构、所有签名者、时间戳、
  信任链和配置的吊销检查。判断文件与目录的配对仍须读取 `verification`。
- 每份签名的 `signatures[].catalogMembership` 记录用于查找的 `algorithm`、
  命中标识数 `identifiers` 以及同条目内类型与摘要都相符的数量 `matchingIndirectData`。
  `verified` 表示唯一绑定通过。启用下述全量核验后，`verified_duplicates` 也满足成员要求。
  单凭成员状态无法证明目录可信。
- `legacy_sha1_only` 表示仅匹配旧式 SHA-1。`duplicate_identical`
  表示完整 DER 相同。`duplicate_hint_only` 表示每条记录都绑定相同的 PE SHA-256，
  只有单个已识别的 `Hint` 路径值及相应长度编码不同。`duplicate_file_only` 表示差异仅在
  单个 `File` 文件名及相应长度编码，允许存在一个逐字节相同的 `OSAttr`。两种诊断均要求其他
  属性及其顺序完全相同。路径、文件名和枚举顺序不参与消歧。
  `duplicate_pe_metadata` 表示每条记录的 PE SHA-256 都匹配，但 `SpcPeImageData` 的原始
  DER 不同，其他属性也可能有差异。该分类本身只比较编码。
  其余 DER 差异归入 `duplicate_conflicting`。`indirect_mismatch` 表示标识命中但同条目缺少唯一、
  匹配的间接数据。无命中、类型不支持、列表损坏分别为 `missing`、`unsupported_profile`、
  `malformed_ctl`。未能解析签名时可能没有成员信息。
- 严格时间戳的诊断保留独立失败原因。计时属性证书越界时给出原始时间字段，
  只有一个额外 ESS 引用且摘要不符时列出签名内的值和随附证书完整 DER 的摘要。
  即使 genTime 位于有效期内，也会在摘要不匹配时给出该结论和三个原始时间字段。
  不进行时区修正，也不以目录或其他签名的时间代替失败的时间戳。

#### 全量核验重复 PE 成员

```powershell
PESignAnalyzerOpenSSL.exe --strict-timestamps --verify-duplicate-members --discover-catalog-evidence --json sample.dll
PESignAnalyzerOpenSSL.exe --strict-timestamps --verify-duplicate-members --catalog-evidence package.cat --json sample.dll
```

`--verify-duplicate-members` 或 C++ 的 `Options::verify_duplicate_members` 仅用于独立目录对照，
也可配合 `--windows-signature-source`。默认关闭。开启后，每份签名的 CTL 单独计数。
仅支持 Microsoft v2 PE SHA-256 重复成员，必须同时满足以下条件。

- 每条记录都具有唯一的 PE 成员信息和唯一的同条目间接数据，算法、类型和摘要匹配。
  完整记录相同也逐条检查。不同的 `Hint` 或 `File` 值仅作名称，不能选择记录。
  成员 `OSAttr` 必须一致。未知属性、不支持的编码或元数据冲突均拒绝。
- 映像数据必须是支持的空文件链接或 SHA-256 页哈希形式。对带页表的记录使用 4 KiB PE
  布局重算头部和节数据，逐字节比较偏移、摘要、末页补零结果和终止记录。任一页表不匹配、
  无法重算或有多余内容即失败。无页表记录不能覆盖其他记录的页哈希要求。
- `catalogMembership.duplicateCheck` 保留原分类 `kind`、属性检查 `consistentMetadata`、
  支持的映像数 `supportedImages`、带页表的记录数 `pageHashEntries` 和页表核验通过的记录数
  `verifiedPageHashEntries`。这些计数按成员记录统计。唯一成员仍沿用原规则。
  目录签名、时间戳、链和吊销验证独立生效，主文件结果及普通目录回退不变。

对带 [Protected Environment 附加标记](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-signatureattributes-section)
的重复成员，仅支持同一已签名 CTL 内的以下组合，记录顺序不限。

- 目录扩展含唯一的 `PE=TRUSTED`，只允许另有各一个 `PackageName` 和 `OSAttr`。
  这些扩展及下述附加 `File` 的[属性标志](https://learn.microsoft.com/en-us/windows/win32/api/mscat/ns-mscat-cryptcatattribute)
  必须为 `0x00010001`。它们在 CTL 签名覆盖范围内，未设置属性级认证位。
- 恰好两条记录。普通记录含空映像链接和 `Hint`，附加记录含已验证的页表、
  `PETrusted=1`、`File` 和 `Hint`。`PETrusted` 与两个 `Hint` 的标志均须为 `0x10010001`。
  两条不同的 `组件名\文件名` 提示必须与 `File` 的文件名逐字节相符。两段仅允许 ASCII
  字母、数字、下划线、连字符及内部点号。验证器不访问提示路径。
- `duplicateCheck.peTrustProfile` 的 `metadata_only` 仅表示识别了属性组合。仍须检查配对的
  `verification`。即使通过也仅证明普通 Authenticode 文件绑定，不授予受保护环境权限。

### 观察 Windows 选取的签名来源

`windowsSource.observedMemberTag` 记录本机 SIP 提供程序返回的成员标识。仅当标识为 40 或
64 位十六进制字符串且与提供程序的间接数据摘要逐字节一致时才输出。同一份 CTL 中可能同时
存在 SHA-1 与 SHA-256 记录。系统选择的签名和所用成员标识分别记录，前者匹配不代表后者相同。
这个字段不参与判定。独立验证仍要求 SHA-256，`legacy_sha1_only` 不能使配对通过。

当微软时间戳的首项 ESS 与 TSA 身份验证成功，且能够明确比较唯一一项附加引用与随附计时属性
证书时，验证结果中会给出 `timingCertificates` 数组。每项按验证顺序记录从零开始的
`timestampIndex`、`essVersion`、`hashAlgorithm`、`signedDigest`、`attachedDigest` 和
`digestMatch`。同时保留原始 UTC 时间及 `validity`、签名算法、字节数和 `signatureProfile`。
双 ESS 属性优先展示 v2 比较。多个附加引用时不推断对应关系。即使签名字段损坏，只要证书
边界和主体可解析，仍比较原始 DER 摘要。`supported` 仅表示签名字段符合格式要求，不能证明
属性签发者的签名有效。以每个签者的 `verification` 和配对的 `verification` 判断最终结果。

```powershell
PESignAnalyzerOpenSSL.exe --json --strict-timestamps --windows-signature-source sample.sys
```

`--windows-signature-source`（C++ 的 `Options::windows_signature_source`）隐含系统目录发现与验证。
此选项单独调用 Windows 的目录优先查询，可能由系统策略触发网络访问，默认关闭。
不能与 `--catalog-dir`、`--offline-roots`、`--embedded-only`、`--catalog` 或
`--catalog-evidence` 同用。只需要离线枚举时仍可使用 `--discover-catalog-evidence`。

结果位于 `catalogDiscovery.windowsSource`。系统 API 返回的签名者证书 SHA-256 和 CMS 签名值
SHA-256 必须同时对应候选中已校验 CMS 的顶层 CTL 签名者。`matchingCandidates` 是
`candidates` 的零基下标数组。还需分别检查对应项的 `verification`，即使另一项验证通过也不会替换它。

| 状态 | 含义 |
| --- | --- |
| `unique` | 发现的候选中仅一个路径与签名对应 |
| `identical_copies` | 多个路径与签名对应，完整目录 SHA-256 相同，不能唯一确定路径 |
| `ambiguous` | 对应签名相同，目录文件内容不同 |
| `incomplete` | 枚举或读取不完整，已匹配的下标仅供参考 |
| `unmatched` | 观察到目录签名，但无法对应到已验证 CMS 的候选 |
| `not_catalog` | 原生查询返回内嵌签名 |
| `unavailable` | 当前平台、文件或原生接口未提供可用证据，详见 `diagnostic` |

Windows 观察依赖可选导出 `WTGetSignatureInfo`，其接口不具备公开 SDK 的稳定性保证。
仅对有路径且与已读内容逐字节一致的文件查询。此处记录目录优先查询的结果。
PowerShell 还可能在该查询失败后回退到直接文件验证。分析器不在缺少原生证据时猜测来源。

#### MUI 资源与主模块

在 Windows 上启用 `--windows-signature-source` 时，如果系统能识别输入 PE 的分离资源配置，
`catalogDiscovery.windowsSource.muiResource` 提供该文件的 `type`（`main` 或
`language_specific`）、`language`、`checksum` 和 `serviceChecksum`。未取得信息时省略该对象。
语言和两项 128 位校验值来自 [GetFileMUIInfo](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getfilemuiinfo)。
它们用于[资源版本关联](https://learn.microsoft.com/windows/win32/intl/mui-resource-management)，不参与签名验证。

对比时可将主模块和语言文件一同传给 `--batch`。每个输入单独验证，工具不会按文件名推断或打开
另一个模块。即使两个校验值都一致、Windows 能定位资源、主模块已受信，语言文件仍须有自己的
签名证据。严格目录选取会再次核对候选配对的成员 SHA-256 与当前输入的摘要。
来自其他输入的配对会得到 `unavailable` 和 `different_catalog_member`。

#### 自动选取独立的严格验证证据

同时开启 `--windows-signature-source --strict-timestamps` 后，读取
`catalogDiscovery.strictSelection`。原生来源仍在 `windowsSource`。选取过程只引用同一次分析中
已验证的候选，不改写原生匹配项、任何配对的判定、主文件结果或退出码。常规模式不提供严格选取。

| `status` | 选取规则 |
| --- | --- |
| `windows` | 系统所选配对已严格通过，保留其优先权 |
| `alternative` | 系统所选配对仍失败，单独选出另一份严格通过的证据 |
| `no_alternative` | 原配对符合查找条件，但没有合格候选 |
| `ineligible` | 原配对的问题超出可另选的范围，如仅有 SHA-1 成员 |
| `unavailable` | 发现不完整、原生来源无法唯一定位到一份内容，或副本判定不一致 |

仅前两种状态有 `candidateIndex`。这是 `candidates` 的零基下标，0 也有效。
`eligibleCandidates` 按优先级列出本次可以选取的下标。原生配对通过时仅列出其匹配项。
字节相同的副本可选一个代表路径，不据此断言 Windows 使用了该路径。

另选目录仅限原生配对的微软时间戳出现明确的 ESS v2 SHA-256 附加引用不匹配，TSA 链满足当前策略。
失去可信时间后允许原签名者链报告过期，该配对仍判失败。原配对和候选都必须有系统 SHA-256
索引、唯一且匹配的 PE 成员与间接数据、单一顶层 CTL 签名和一个 SHA-256 签名者。
候选须有不同的目录摘要和签名值，并独立通过严格时间戳、证书链、吊销策略及完整配对验证。
另选不采用重复成员，即使显式启用了重复成员验证。严格模式下，唯一 SHA-256 PE 成员的
`catalogMembership.peImageCheck` 区分普通空链接（`plain`）、完整重算匹配的 SHA-256 页表
（`verified_pages`）、页表不匹配（`page_mismatch`）和不支持的映像属性（`unsupported`）。
另选时双方都只允许前两种。该额外条件不改写已有配对结果。

候选的签名证书主体 DER 摘要与链末证书指纹均须与原签名者对应值一致。优先选相同证书
（`same_certificate`），否则标为 `same_subject_and_chain_end`。后者不证明公钥相同，也不向
其他签名传递信任。同级按目录完整 SHA-256、路径升序排列。重新打开文件时应重新验证，勿将
报告中的路径视为长期授权。

#### 从严格通过的来源中选取一份签名

同一组选项还会报告顶层 `strictSignatureSelection`（C++ 的 `Analysis::strict_signature_selection`）。
它只引用一份完整证据，不改变 `verification`、退出码或目录报告。核查 Windows 实际选签时仍读取
`catalogDiscovery.windowsSource.matchingCandidates`，并查看对应候选的 `issues` 和 `verificationResult`。

| `source`（按优先级） | 引用位置 |
| --- | --- |
| `windows_catalog` | 严格通过的原生配对，使用 `catalogDiscovery.candidates[candidateIndex]` |
| `alternative_catalog` | 上述规则选出的其他目录，使用相同下标字段 |
| `embedded` | 当前文件的 `signatures[signatureIndex].signers[signerIndex]`，可为嵌套签名 |
| `none` | 无符合条件的证据，查看 `reason`，无下标 |

下标从 0 开始。项目中的嵌套顺序可能与 Windows 不同，跨工具比对应核对
`certificateSha256` 和 `signatureValueSha256`。选择内嵌签名要求系统发现完整、原生 Catalog
可唯一归属且没有选出合格目录。仅限上述 ESS v2 失败，或 CTL 自身通过且唯一问题为旧式
SHA-1 成员绑定。后者还要求原生标签、唯一成员及间接摘要一致，且内嵌签名使用同一张证书。
SHA-1 配对仍失败。

文件及所有签名须严格通过且无异常。被选中的签名必须独立通过 PE Authenticode SHA-256、
SHA-256 CMS、证书链、配置的吊销策略和单个 SHA-256 消息印记的 RFC 3161 时间戳验证。
内嵌 `peImageCheck` 只允许空标志位的普通空链接或逐字节复算匹配的 SHA-256 页表。
签名值须区别于目录签名，主体 DER 与链末证书须一致，优先相同叶证书。最高优先级有多项时
不选取。只有 SHA-1 的文件即使主验证通过也不能据此另选。常规模式不提供此字段。

独立目录报告中的 `catalogSize` 和 `catalogSha256` 覆盖整个目录文件。
`windowsSha256Rank` 和 `windowsSha1Rank` 分别为各索引本次枚举的位置，从 1 开始，
未命中则省略。候选仍按路径排序。枚举顺序、目录大小与时间戳新旧均不参与信任决定。

带有 MD5 内容摘要的旧脚本仅重算摘要供诊断。摘要不符时记录 `image_digest_mismatch`，
相符时 `contentDigest` 为 `unsupported`，两者均验证失败。无法重算时不推断摘要不符。
WSH 的内嵌摘要使用去掉签名块的 UTF-16LE 内容和签名起始位置，区别于上述目录摘要。

Windows 上默认显示系统文件的签名者完整链及根证书；加上 --verify 执行验证：

```powershell
.\PESignAnalyzerOpenSSL.exe C:\Windows\notepad.exe
.\PESignAnalyzerOpenSSL.exe --verify C:\Windows\notepad.exe
```

Windows 程序位于 .build/openssl-windows/Release/PESignAnalyzerOpenSSL.exe。
CLI 使用宽字符入口，库使用 std::filesystem::path，支持 Unicode 路径。
JSON 非法 UTF-8 字节替换为 Unicode 替换字符；日期为 UTC，时间戳小数秒保留精度。

## 信任和吊销策略

```sh
PESignAnalyzerOpenSSL --json --offline-roots roots.pem --revoked-certificates revoked.txt sample.exe
```

`--offline-roots` 只信任指定的自签 CA，禁用系统根、中间证书缓存和联网补链。
仅允许含 1 到 512 个证书块、最大 2 MiB 的 PEM 文件，重复根按 SHA-256 去重。
叶证书必须为非 CA 且显式具有代码签名 EKU，若有 Key Usage 则必须允许数字签名。
签名者链按当前时间检查，链深度限制为 8，OpenSSL 认证级别为 1。
时间戳单独验证，不回溯签名者链的校验时间。此模式不能同时使用其他 CA 输入或 cache/online 吊销模式。

`--revoked-certificates` 接受最大 2 MiB 的本地文本，每行一个十六进制 SHA-1 或 SHA-256
签名者证书指纹，忽略大小写、空行及 `#` 注释。仅匹配实际签名者。
命中时即使链可信也报告 `revoked`，最终校验失败。未命中不代表已通过 CRL 或 OCSP 检查。

常规模式的策略如下。

- Windows：当前用户和计算机 ROOT、Disallowed、根证书用途限制。
- Windows HTTPS 在支持 CURLSSLOPT_NATIVE_CA 的 libcurl 上也使用系统 CA，避免依赖
  DLL 原安装目录中的 CA bundle；当前 Windows 发布包已验证该行为。
- macOS：系统锚点及用户、管理员、系统信任设置，应用用途和显式拒绝。
- Linux：OpenSSL 默认 CA 文件/目录，取决于安装环境及 OpenSSL 配置。
- --ca-file / --ca-dir 增加显式根，--no-system-roots 仅使用这些根。
  不把签名内嵌的自签证书自动视为可信。
- 1997 年的 Microsoft Root Authority 缺少 Basic Constraints。仅在 OpenSSL 已从
  信任库选中该链末端锚点，且证书 SHA-256 与历史证书完全一致时，按信任锚处理
  这一项缺失。指纹本身不授予信任。中间 CA、用途、有效期、签名和显式拒绝检查仍生效。
  `--offline-roots` 仍要求输入的每张根证书满足自签 CA 约束。
- 对代码签名叶证书的关键 Microsoft Application Policies（`1.3.6.1.4.1.311.21.10`），
  仅支持无限定符、无重复、与关键 EKU 集合完全一致且明确包含代码签名用途的形式。
  排除通配用途、CA 和时间戳签名者。其他无法处理的关键扩展仍会导致拒绝。
- 签者链检查代码签名用途；RFC 3161 TSA 叶证书要求唯一的 timeStamping EKU，
  PKCS#9 叶证书也必须允许时间戳用途。兼容 Microsoft 非 critical EKU 的时间戳。
  可信时间戳允许在历史时刻验证签者链。
- 对旧版 Windows PKCS#9 副署，只有具备 signingTime、contentType=data 和正确
  messageDigest 的三个签名属性，才检查 `CRYPT_NOHASHOID` 编码。要求 rsaEncryption、
  至少 2048 位密钥、完整 PKCS#1 v1.5 填充和签名属性集摘要。仅 SHA-1 兼容路径
  可继续验证 TSA 用途和信任链。PKCS#9 副署使用 MD5 时，无论是标准 DigestInfo
  还是 CRYPT_NOHASHOID 编码，都不能建立可信时间。父签名绑定和副署值通过后，
  details 会注明未采信的 signingTime。无其他可信时间戳时仍在验证时刻检查签名证书。
  此兼容处理不适用于主签名、RFC 3161 或 RSA-PSS。
- Microsoft Authenticode 时间戳 OID 默认使用原 Windows 兼容语义：ESS 第一项必须
  绑定实际 TSA 签名证书，额外 ESS 证书/属性证书引用不强制决定信任。
  此类兼容情况在 details 中明确输出。--strict-timestamps 要求全部额外引用满足约束，
  不匹配或无法验证时失败。标准 RFC 3161 时间戳 OID 始终执行严格 ESS 检查。
- 对 Authenticode 中策略为 `1.3.6.1.4.1.601.10.3.1` 的计时令牌，支持签名属性
  SigningCertificateV2 中的计时属性证书引用。只从同一令牌的 CertificateSet 取证，
  还原隐式标签后按 SHA-256、SHA-384 或 SHA-512 核对完整 DER。检查持有者名称和
  TSA 证书指纹、签发者名称、可选 issuerSerial、计时属性及 genTime 有效期。
  对结构可解析的计时属性证书，严格模式在 details 中分别报告持有者或签发者不符、
  genTime 早于生效时间或晚于截止时间、签名算法与字节数、ESS 摘要不匹配等问题。
  要求签名字段为 sha256WithRSAEncryption 且长度为 256 至 1024 字节。
  独立的属性签发机构和旧式内部时钟策略 `1.3.6.1.4.1.601.10.3.1` 仅用于诊断，
  支持的内部时钟策略仍为 `1.3.6.1.4.1.601.10.3.2`。任一约束失败即拒绝该时间戳。
  摘要始终按所附证书计算，不调整有效期或重试其他时区。
  首项和所有其余公钥证书引用仍须通过 OpenSSL 链匹配。严格模式拒绝缺失、
  重复、未知或不一致的引用。
- 同时存在 SigningCertificate 和 SigningCertificateV2 时，两组首项都必须绑定实际
  TSA。仅当 v2 的 SHA-2 引用已绑定符合上述约束的计时属性证书时，才允许 v1
  补充引用同一份 DER。两组可选 issuerSerial 和其余证书链引用仍须分别通过。
- 若计时令牌只使用 ESS v1，且额外引用无法通过公钥证书链检查，严格模式还会
  核对随附计时属性证书的 SHA-1 摘要、可选 issuerSerial、有效期和签名字段。
  摘要相符也不能代替 SHA-2 绑定。未附属性证书时，单凭额外摘要无法确认目标类型。
- 计时属性证书只作为 TSA 已签名摘要绑定的元数据。此检查不独立验证属性签发机构的签名，
  不采信属性授权，也不将属性证书加入证书链或信任库。
- none 不查吊销、不联网、不读取本工具的中间证书缓存；
  cache 读取本地 CRL/OCSP 和缓存中间证书、不联网；
  online 允许 AIA 补链及 CRL/OCSP 请求，保存经验证的响应。
- CRL 优先，无法给出状态时使用 OCSP；校验证书标识、签名、授权、有效期和状态。
  缺失、过期、不可信或无法处理的响应返回 unknown；要求吊销检查时汇总为
  indeterminate。确认吊销为 revoked，汇总为 invalid。certificateChain 的
  trusted 表示路径信任，吊销状态单独输出。
- 缓存属于本工具，不直接复用 CryptoAPI 缓存。默认 Windows
  %LOCALAPPDATA%/PESignAnalyzer/revocation、macOS
  ~/Library/Caches/PESignAnalyzer/revocation、Linux
  $XDG_CACHE_HOME/PESignAnalyzer/revocation 或 ~/.cache/PESignAnalyzer/revocation。

各平台根库和策略不同，结果不保证逐位等同 Windows Authenticode 策略。
Linux/macOS CA 集合可能缺少 Microsoft 根；通过 --ca-file 提供明确受信任的根，
不应直接把全部内嵌证书当作根导入。

## 输出及库 API

JSON schemaVersion 为 2，parseStatus 为 ok、partial 或 error。
顶层 verification 是汇总字符串；verificationResult 包含 contentDigest、
cmsSignature、certificateChain、timestamp、revocation、overall、errorCode、
verificationTime、实际 chain 及 details。
每个 signature/signer 都有独立结果。`signatures[].verification.overall` 汇总该
SignedData 下的全部 SignerInfo，其他验证字段描述其中的首个签名者。
从 0.4.0 起，顶层 `verification` 与
`verificationResult.overall` 要求结构完整且所有签名、所有签名者均通过。
其余顶层 verificationResult 字段仍表示首个签名的首个签名者。
任一无效签名都导致验签失败，其他项均通过而吊销状态未知时返回 indeterminate。
同一文件的其他签名通过时，仍需检查每个签名者的 `verification.details` 和
`issues` 中的签名及签名者索引。链不完整时报告缺失的签发者，自签叶证书未获信任时
报告对应主体。这些身份信息也会写入对应的链错误及结构化问题。
时间戳验证失败时另列 `timestamp_invalid`，可与签名证书过期同时出现。
Windows 默认选中的签名通过并不保证其余签名也通过。
外层 PKCS#7 后最多允许 7 个零字节，嵌套签名不接受尾随字节。非零尾部按 PKCS#7
载荷起点报告首个异常字节的偏移，与 WIN_CERTIFICATE 记录外的对齐填充分开检查。
若 PE 记录中的外层 PKCS#7 可以完整解码，且尾部不超过 7 字节但包含非零值，
保留外层证书和签名者声明，报告异常字节及文件偏移。该记录标为 malformed，
不继续处理嵌套签名，不用截短的载荷验签。即使其他记录通过，文件验证仍失败。
未验证时 verification 为 not_performed，退出 0 仅表示解析成功。

| 字段 | 解释 |
|---|---|
| `status` | 内容完整性。正常布局下至少一份签名完整可为 valid。其他状态包括 invalid、unsigned、malformed、unsupported、resource_exhausted、not_checked |
| `trust` | 至少一条签名者链可信时为 trusted，无根且未尝试验证为 not_checked |
| `authentihashSha256` | 验证时按严格 PE 布局重算，无签名也可用。节重叠时为 null |
| `signatures[].embeddedDigest / computedDigest` | 签名中声明的摘要与独立核对的摘要。格式不适用或无法重算时留空 |
| `signers[].commonName / issuerCommonName / certificateSha1 / certificateSha256` | 按签发者与序列号唯一匹配的实际签名证书身份。缺失或有歧义时留空 |
| `signers[].timestampPresent` | 时间戳属性存在标志，检查结果见 verification.timestamp |
| `signers[].verification.signedContent / signatureValue` | 分开验证 contentType、messageDigest 对内容的绑定和公钥签名值。两者均通过时 cmsSignature 才有效 |
| `issues[]` | 结构化问题，按需附从零开始的 signatureIndex、signerIndex、状态及失败原因 |

完整性与信任可能来自不同签名。判断最终结果请使用 `verification`，RDP 还需检查 `signedScope`。
节区重叠时 `pe_section_raw_overlap` 记录首对节索引及左闭右开文件区间
`[overlapStart, overlapEnd)`。可安全定位的签名仍会验证，但文件状态为 malformed。
后续证书记录损坏时停止枚举并保留已解析结果。常见问题还包括
`pe_certificate_table_malformed`、`image_digest_mismatch`、`signed_content_failure`、
`signature_value_failure`、`certificate_chain_untrusted` 和 `signature_limit_exceeded`。

signers[].certificateChain 包含 status、certificates、details。certificates 按叶证书、
中间证书、根证书排列，并包含完整的主题、发行者、序列号、指纹、有效期及 CRL 地址。
built 表示链到达经自签名确认的根；partial 表示发行者缺失或达到限制；
unavailable 表示无法获取签名者证书。构链状态不代表信任，不检查有效期、用途、吊销或签名文件摘要。
此过程只读取本地来源，不下载证书。--verify 的信任结论仍位于 verification.certificateChain，
通过在线 AIA 补齐的链位于 verification.chain。

signatures[].certificateRecord 指向记录；parentSignature、parentSigner 标识
嵌套来源，顶层为 -1；signers[].certificateIndex 指向该消息的证书集合。
读取、PE 结构、解析或验证失败返回 3；无签名返回 1；无法确认吊销状态返回 4。

```cpp
#include <pesign/analyzer.h>
#include <iostream>

pesign::Options options;
options.verify = true;
options.ca_file = "roots.pem";
auto result = pesign::analyze_file("sample.exe", options);
std::cout << pesign::to_json(result) << '\n';
```

链接 CMake 目标 pesign::openssl，或安装后的静态库及 OpenSSL、libcurl、zlib、Expat 和平台信任库。
公开头文件不暴露 OpenSSL 或 Windows 类型。文件重载及带 Options 的字节重载默认离线构链；
Options 可配置 Catalog、根、CRL、缓存及库级验证时间。
analyze_bytes(bytes) 只解析嵌入式元数据，不读取本地证书库，其 certificateChain.status 为 not_built。

## 测试与边界

pe_reader_tests.cpp 检查 PE32/PE32+、目录、节和证书表边界。
pkcs7_tests.cpp 检查真实 ASN.1、证书匹配、嵌套、两类时间戳、资源限制。
verification_tests.cpp 生成根、中间证书、签者/TSA、PE、Catalog、CRL/OCSP，
覆盖离线根证书补齐、链不完整、多签者/嵌套构链，以及正确结果、篡改、过期、用途错误、不可信根、错误成员和时间戳绑定。
format_tests.cpp 覆盖安装包流和元数据、应用包 ZIP64 及块映射、脚本编码和 RDP 签名范围。
可选 Python 使用本地 HTTP 服务检查 AIA、CRL、OCSP、缓存及断网行为，
不依赖外部 CA 服务或系统信任库。CI 配置包括 Windows x64/x86、Linux、macOS。

| 源文件 | 职责 |
|---|---|
| pe_reader.cpp / pkcs7_parser.cpp | 有界 PE 和签名元数据 |
| digest.cpp / catalog.cpp / system_catalogs.cpp | PE 摘要、CTL 成员、Catalog 查找 |
| subjects.cpp / scripts.cpp | 格式识别、WIM、CAB、脚本和 RDP |
| installer.cpp | MSI 复合文件、签名流和扩展元数据 |
| package_zip.cpp / package.cpp | AppX/MSIX 容器、块映射和包摘要 |
| verification.cpp / evidence.cpp | 签名、时间戳、逐签者检查及汇总 |
| timing_certificate.cpp / der.h | 时间戳计时属性证书引用和有界 DER 解析 |
| trust.cpp / network.cpp | 信任来源、构链、吊销、缓存、HTTP |
| report.cpp / main.cpp | 文本/JSON、CLI 和退出码 |

输入上限 1 GiB，PE 证书表最多 8 MiB、32 条记录。内嵌签名累计解析上限 16 MiB，
嵌套深度 4，签名总数 16，每条最多 8 个签名者和 64 张证书，每签者最多 64 个时间戳。
签名属性最多 128 项、编码长度最多 256 KiB。安装包和应用包限制为 10000 个条目和
128 MiB 展开数据。应用包和子包共用额度，块映射和内容类型 XML 各限 8 MiB。
脚本最多 16 MiB，RDP 最多 8 MiB。
解析元数据预算 16 MiB（最坏 JSON 转义估算），字段最大 4 KiB。
单个 Catalog 文件最多 64 MiB，扫描最多 100000 个文件，每个 CTL 最多 100000 个成员。
独立 CAT 超过 8 MiB 时，先按 DER 结构定位 SignedData 内的 Microsoft CTL，
其余数据仍限 8 MiB，嵌套签名另限累计 8 MiB。验签仍需核对完整 CTL 内容和签名。
网络仅 HTTP/HTTPS、最多 3 次重定向、
每链最多 32 请求，响应大小及累计时间受限。文件当前整体读取。
支持完整 direct IDP 范围和 base/delta CRL 配对、freshestCRL 检索及认证的 hold/release。
分区理由、间接 CRL 或无法安全确认的扩展返回 unknown。

格式依据：[Microsoft PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)、
[Authenticode 时间戳](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures)、
[OpenSSL 证书链验证](https://docs.openssl.org/3.0/man3/X509_verify_cert/)。

## English overview

An independent C++17 / OpenSSL 3 / libcurl Authenticode analyzer and verifier.
Build with zlib and Expat. All builds support standalone catalogs, WIM/ESD, CAB, MSI,
AppX/MSIX, scripts and RDP. RDP verification covers only the listed settings.
Use `--offline-roots` for exclusive PEM roots and `--revoked-certificates` for
a local signer fingerprint list. File verification requires all signers to pass.
The independent integrity and trust summaries may refer to different signers.
`--strict-timestamps` requires all ESS references to match. A supported timing
attribute certificate is bound to the TSA by its signed ESSCertIDv2 digest.
Its issuer signature is not independently verified. It conveys no authorization
and never supplies trust anchors or public-key chain candidates.
Strict mode reports validity, signature profile and ESS digest failures separately
when the certificate can be parsed. Any of these failures rejects the timestamp.
ESS v1 timing attribute comparisons are diagnostic only. Legacy Windows
CRYPT_NOHASHOID encoding is checked only for PKCS#9 countersignatures with
bound signed attributes. Neither PKCS#9 MD5 encoding establishes a trusted time.
Each SignedData verdict covers all its SignerInfos. A bounded nonzero tail in a
PE certificate record preserves outer metadata for diagnostics only. The record
is malformed and the file fails verification even when another record passes.
Enhanced MSI content includes the verified metadata hash stream in sorted order.
Legacy Microsoft v1 catalog tags must match both the PE indirect digest in the
same entry and the computed file digest.
For an independent comparison, `--catalog-evidence file.cat` implies verification
and disables fallback. Only the direct file result determines the exit code.
Read `catalogEvidence.verification` separately. By default the comparison requires a unique
Microsoft v2 SHA-256 identifier and matching typed indirect data in the same entry.
The member digest covers the PE Authenticode stream, the signed CAB layout,
or the whole file for scripts, installers and standalone catalogs. A matching
legacy v1 PE SHA-1 tag is diagnostic only.
Use `--discover-catalog-evidence` for independent verification of all candidates
from the Windows catalog database or from explicit `--catalog-dir` locations.
It implies verification, disables primary fallback and preserves the direct exit
code. Inspect `catalogDiscovery.status` for search completeness and each
`catalogDiscovery.candidates[].verification` for its own verdict. The same trust,
timestamp and revocation settings apply throughout.

For each comparison, `catalogVerification` covers the signed CTL, including all
signers, independently of membership. Use `verification` for the pair verdict.
Each `signatures[].catalogMembership` reports the lookup algorithm, the number
of matching identifiers and how many have matching typed indirect data in that
entry. `verified` indicates a unique binding. `legacy_sha1_only`, `missing`,
`indirect_mismatch`, `unsupported_profile` and `malformed_ctl` fail the pair.
Duplicate identifiers fail by default. `duplicate_identical` means identical DER.
`duplicate_hint_only` requires matching typed PE SHA-256 data in every entry
with differences confined to a single recognized signed `Hint` path and the
associated lengths. `duplicate_file_only` applies the same check to a single
`File` name, allowing one byte-identical `OSAttr`. All other attributes must
match in order and encoding. Neither names nor enumeration order select a member.
`duplicate_pe_metadata` means all typed PE SHA-256 digests match but the
`SpcPeImageData` encodings differ, possibly alongside other changes. This
classification alone does not verify page hashes. Remaining DER differences are reported
as `duplicate_conflicting`.

With independent evidence only, `--verify-duplicate-members` (C++
`Options::verify_duplicate_members`) can return `verified_duplicates` for
Microsoft v2 PE SHA-256 members. Every record must bind the same image with
unique typed indirect data, supported member information and compatible
attributes. Only recognized name values may vary within an ordinary
profile. Unknown attributes, inconsistent member OS constraints and
malformed encodings fail.
Each supported PE image link is either empty or carries a SHA-256 page table.
Every declared table must match the recomputed 4 KiB header and section
pages, offsets and terminal record. `catalogMembership.duplicateCheck`
retains the original `kind`, `consistentMetadata`, `supportedImages`,
`pageHashEntries` and `verifiedPageHashEntries`. Counts refer to entries.
This option leaves unique members, primary verification, fallback and all
signature, chain, revocation and timestamp requirements unchanged.

For duplicates carrying a [Protected Environment annotation](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-signatureattributes-section),
only the following combination within one signed CTL is supported in either order.

- One `PE=TRUSTED` catalog extension, optionally one each of `PackageName` and
  `OSAttr`. These and the supplementary `File` require [flags](https://learn.microsoft.com/en-us/windows/win32/api/mscat/ns-mscat-cryptcatattribute)
  `0x00010001`. The CTL signature covers them even though the attribute-level
  authentication bit is clear.
- Exactly two records. The ordinary entry has an empty image link and a
  `Hint`. The additional entry has a verified page table, `PETrusted=1`,
  `File` and `Hint`. Both hints and `PETrusted` require flags `0x10010001`.
  The two distinct `component\basename` hints must match `File` byte for byte
  on the basename. Each part permits only ASCII letters, digits, underscores,
  hyphens and interior dots. No hint is resolved on disk.
- `duplicateCheck.peTrustProfile` of `metadata_only` describes the attribute
  combination. Check the pair's `verification` for the actual verdict.
  Success establishes ordinary Authenticode membership only and grants
  no Protected Environment authorization.

Strict timestamp diagnostics include the original times for validity failures
and both digests for a single additional ESS reference that does not match the
attached timing certificate. The mismatch also shows the original times when
genTime falls inside the validity interval. No clock adjustment is applied.

`--windows-signature-source` opts into a separate native catalog-first query
and implies system discovery. Windows policy may cause network access.
It conflicts with explicit catalog directories, offline roots, embedded-only
mode and explicit catalogs. The optional `WTGetSignatureInfo` export has no
stable SDK contract. Its result can differ from PowerShell's final result
when PowerShell falls back to direct verification.

`catalogDiscovery.windowsSource.matchingCandidates` lists zero-based indexes
whose top-level CTL signer certificate and CMS signature value both match
by SHA-256 after CMS verification. Inspect each pair's `verification` separately.
`unique` means one match, `identical_copies` means the whole catalog hashes
agree and `ambiguous` means matching signatures occur in different files.
Other states are `incomplete`, `unmatched`, `not_catalog` and `unavailable`.
Catalog file size, SHA-256 and the one-based Windows SHA-256/SHA-1 enumeration
positions do not establish trust. The candidate list remains sorted by path.
No observed source grants trust or changes the main verdict or exit code.

On Windows, the optional `catalogDiscovery.windowsSource.muiResource`
describes the input's split resource configuration when available.
[GetFileMUIInfo](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getfilemuiinfo)
supplies the `type` (`main` or `language_specific`), `language`, `checksum`
and `serviceChecksum`. These 128-bit checksums describe
[resource compatibility](https://learn.microsoft.com/windows/win32/intl/mui-resource-management).
They never establish trust. Pass both files explicitly with `--batch` to compare
them. The analyzer does not infer a companion path. Each input needs its own
signature evidence, even when both resource checksums match. Strict catalog
selection rechecks the member SHA-256 against the current input and reports
`unavailable` with `different_catalog_member` for a pair from a different member.

Combining `--windows-signature-source` and `--strict-timestamps` automatically
reports `catalogDiscovery.strictSelection` separately from `windowsSource`.
Only `windows` (a verified native pair) and `alternative` (a different,
independently verified pair) supply a zero-based `candidateIndex`. Index 0
is valid. `eligibleCandidates` lists the eligible indexes in preference order.
A valid native pair always wins, with only its own matches listed. Identical
copies are represented by one path without claiming Windows opened that copy.
Incomplete discovery, ambiguous attribution or inconsistent copies yield
`unavailable`. Other failures outside the policy yield `ineligible`. An
eligible search with no qualifying pair yields `no_alternative`.

Alternative catalogs require a Microsoft timestamp with a mismatched additional
ESS v2 SHA-256 reference and an accepted TSA chain (`tsaChainAccepted`).
Expiry after loss of trusted time is allowed as a concurrent finding on the
failed pair. Both catalogs must have a Windows SHA-256 index entry, one
matching SHA-256 PE member and indirect digest, one top-level CTL and one
SHA-256 signer. Duplicate members cannot be used for substitution.
Strict single-member PE evidence reports `catalogMembership.peImageCheck`.
Only an exact empty link (`plain`) or a fully recomputed SHA-256 page table
(`verified_pages`) on both sides permits substitution. A `page_mismatch` or
`unsupported` image blocks selection without rewriting the pair's verdict.
The alternative must have a different catalog hash and signature value,
pass all independent checks including a valid timestamp and the configured
revocation policy, and match both the full DER subject hash and the final
chain certificate fingerprint. The same leaf certificate takes priority
(`same_certificate`). A match on subject and chain end alone
(`same_subject_and_chain_end`) does not establish key continuity.
Whole-file SHA-256 then path break ties in ascending order. No verdict or
native observation is changed. Reverify files if reopening them later.

The same options expose a separate top-level `strictSignatureSelection`.
In priority order, `source` is `windows_catalog` or `alternative_catalog`
(using `catalogDiscovery.candidates[candidateIndex]`), `embedded` (using
`signatures[signatureIndex].signers[signerIndex]`), or `none` (no indexes).
All indexes are zero-based. Nested signature order can differ from Windows.
Compare `certificateSha256` and `signatureValueSha256` across providers.
Inspect `windowsSource.matchingCandidates` and the corresponding candidate's
`issues` and `verificationResult` for the original decision. Primary verification,
catalog verdicts and exit codes remain unchanged.

Embedded selection requires complete discovery, unambiguous attribution,
no selected catalog and either the ESS failure above or a trusted CTL with
only a legacy SHA-1 member binding. In the latter case the observed tag,
unique member and indirect digest must agree and the embedded leaf must be
identical. The legacy pair remains invalid. The PE and all signers must pass
strict verification without diagnostics. The selected signer must independently
verify the SHA-256 PE digest, SHA-256 CMS, chain, configured revocation policy
and a single valid RFC 3161 timestamp with a SHA-256 imprint. Embedded
`peImageCheck` requires empty flags and either an exact empty link or a fully
recomputed SHA-256 page table. The signature value must differ from the
catalog's. Subject DER and chain end must match. Identical leaf certificates
take priority and ties at the highest priority are rejected. SHA-1 alone
cannot qualify. Regular mode omits the selection.

`windowsSource.observedMemberTag` is present only for a 40- or 64-digit hex
member tag matching the native SIP provider's indirect digest. The same
catalog signature may cover both SHA-1 and SHA-256 entries. Independent
verification still requires a SHA-256 binding even if Windows used SHA-1.

After checking the TSA identity and first ESS reference, the verifier reports
`timingCertificates` when it can compare a single additional reference to an
attached timing attribute certificate. Each entry includes the zero-based
verification index `timestampIndex`, `essVersion`, `hashAlgorithm`,
`signedDigest`, `attachedDigest`, `digestMatch`, UTC times, `validity`,
signature algorithm, size and `signatureProfile`. The v2 comparison is shown
when both ESS attributes exist. No comparison is inferred from multiple
additional IDs. Malformed signature fields still allow a digest comparison
when the certificate body and boundaries are readable. A `supported`
signature profile checks encoding and size only. It conveys no independent
attribute authority trust. Consult the signer and pair verdicts separately.

Embedded script MD5 digests are recomputed for diagnosis only. A measured
mismatch is invalid and even a match remains unsupported.
It supports embedded/catalog signatures, multiple/nested signers, image integrity,
cryptographic signatures, RFC 3161/PKCS#9 timestamps, certificate chains, and
cached/online CRL/OCSP. Native APIs supply Windows/macOS trust settings; OpenSSL
performs verification. Use --verify to validate and --ca-file for explicit roots.
JSON schema 2 separates metadata from verdicts. Default file analysis resolves
local signer chains, including available roots, without network or trust validation.
