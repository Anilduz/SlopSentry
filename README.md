<p align="center">
  <img src="assets/logo.svg" width="110" alt="SlopSentry logo">
</p>

<h1 align="center">SlopSentry</h1>

<p align="center">
  <strong>Stop AI coding agents from installing hallucinated or typosquatted NuGet, npm, and PyPI packages.</strong>
</p>

<p align="center">
  <a href="https://github.com/Anilduz/SlopSentry/actions/workflows/ci.yml"><img src="https://github.com/Anilduz/SlopSentry/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Anilduz/SlopSentry/releases"><img src="https://img.shields.io/github/v/release/Anilduz/SlopSentry?color=ef4444" alt="Release"></a>
  <img src="https://img.shields.io/badge/ecosystems-NuGet%20%7C%20npm%20%7C%20PyPI-blue" alt="Ecosystems">
  <img src="https://img.shields.io/badge/MCP-stdio%20server-111827" alt="MCP Server">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
</p>

<p align="center">
  <img src="assets/demo.svg" alt="SlopSentry catching hallucinated and typosquatted NuGet, npm, and PyPI packages">
</p>

SlopSentry checks **NuGet, npm, and PyPI** package ids before they get installed. It catches hallucinated ids that don't exist (*slopsquatting*), typosquats and homoglyph lookalikes, unverified NuGet vendor prefixes, brand-new packages published in the last few days, deprecated/yanked releases, and known vulnerabilities via **OSV.dev** (CVE / GHSA / PYSEC). It runs in four places:

- **as an MCP server (`slopsentry mcp`)**: works out-of-the-box in Claude Desktop, Cursor, GitHub Copilot, Windsurf, and any MCP client (`vet_packages`, `vet_command`, `scan_manifests`);
- **as an agent hook (`slopsentry hook` / `guard`)**: a Claude Code `PreToolUse` hook (or shell guard) that denies `dotnet add package Newtonsoft.Jsonn`, `npm install expresss`, or `pip install reqeusts` and tells the agent what it probably meant;
- **in CI (`Anilduz/SlopSentry` GitHub Action)**: scans `.csproj`, `Directory.Packages.props`, `package.json`, `requirements.txt`, and `pyproject.toml` (or only new PR additions) with PR table comments, text, JSON, or SARIF output;
- **in the .NET build**: an MSBuild package (`SlopSentry.MSBuild`) that fails the build when a project references a risky NuGet package.

```text
$ slopsentry check Newtonsoft.Jsonn Microsoft.Extensions.Logging.Abstraction EntityFrameworkCore.SqlServer
BLOCK Newtonsoft.Jsonn
      SLOP001 block: 'Newtonsoft.Jsonn' does not exist on nuget.org. It may be a hallucinated name that anyone could register. It is 1 edit away from 'Newtonsoft.Json'.
      did you mean: Newtonsoft.Json
BLOCK Microsoft.Extensions.Logging.Abstraction
      SLOP001 block: 'Microsoft.Extensions.Logging.Abstraction' does not exist on nuget.org. ... It is 1 edit away from 'Microsoft.Extensions.Logging.Abstractions'.
      did you mean: Microsoft.Extensions.Logging.Abstractions
BLOCK EntityFrameworkCore.SqlServer
      SLOP001 block: 'EntityFrameworkCore.SqlServer' does not exist on nuget.org. ... It is 'Microsoft.EntityFrameworkCore.SqlServer' without its 'Microsoft.' prefix.
      did you mean: Microsoft.EntityFrameworkCore.SqlServer
3 package(s) checked: 3 blocked, 0 warning(s).
```

## The problem: slopsquatting

Code-generating models regularly suggest packages that don't exist. Because the same prompt tends to produce the same fake name, an attacker can register that name and wait for agents to install it. Seth Larson of the Python Software Foundation named this *slopsquatting*.

- In the study the Register reports on, about **5.2%** of package suggestions from commercial models and **21.7%** from open models did not exist. When a prompt that produced a hallucination was re-run ten times, **43%** of the hallucinated names came back every time ([The Register, April 2025](https://www.theregister.com/2025/04/12/ai_code_suggestions_sabotage_supply_chain/); the paper is Spracklen et al., *We Have a Package for You!*, USENIX Security 2025, [arXiv:2406.10279](https://arxiv.org/abs/2406.10279)).
- Bar Lanyado published an empty package under a name models kept hallucinating (`huggingface-cli`). It got more than 30,000 downloads in three months ([Snyk: Package hallucination](https://snyk.io/articles/package-hallucinations/)).

Most of that research covers npm and PyPI. NuGet has the same weak spot: anyone can publish an id that isn't taken or under a reserved prefix, and agents now run `dotnet add package` without asking anyone.

## How it differs from existing tools

| | SlopSentry | [`dotnet-pkg-age`](https://www.nuget.org/packages/dotnet-pkg-age/) | OSSGadget `oss-find-squats` | `dotnet list package --vulnerable` |
|---|---|---|---|---|
| Flags packages that don't exist (hallucinated) | yes | no | no | no |
| Lookalike / typosquat detection | yes, against the ~1,300 most used ids | no | lists existing squats of a package you name | no |
| Package age | yes | yes | no | no |
| Deprecation, vulnerabilities, unlisted | yes | no | no | vulnerabilities |
| Hooks into coding agents before the install runs | yes (Claude Code hook, shell guard) | no | no | no |
| Gates the build | yes, packaged MSBuild targets | with a target you copy into your build | no | no (NuGetAudit warns at restore) |

`oss-find-squats` answers "which squats of *my* package exist?" and `dotnet-pkg-age` answers "is this version old enough for our cooldown policy?". SlopSentry answers "is *this* id that an agent wants to install safe?", and it gives the answer at the moment the install is attempted.

## Quick start

### Option A: Standalone binary (no .NET runtime required)
Download the single-file executable for **Linux (`linux-x64`)**, **macOS (`osx-arm64`)**, or **Windows (`win-x64`)** from the [Releases page](https://github.com/Anilduz/SlopSentry/releases).

### Option B: .NET Global Tool
```bash
dotnet tool install --global SlopSentry
```

### One-command setup (`slopsentry init`)
Configure your AI coding tools and CI in seconds (merges cleanly into existing configs without overwriting):

```bash
slopsentry init --claude          # adds PreToolUse hook to .claude/settings.json
slopsentry init --cursor          # adds MCP server to .cursor/mcp.json
slopsentry init --vscode          # adds MCP server to .vscode/mcp.json
slopsentry init --github-action   # adds .github/workflows/slopsentry.yml with PR comments
slopsentry init --all             # configures all of the above at once
```

### Vet packages & scan repositories
```bash
# NuGet, npm, and PyPI checks (with live OSV.dev CVE/GHSA lookups)
slopsentry check Serilog.Sinks.Consol
slopsentry check --ecosystem npm expresss @tyeps/node
slopsentry check --ecosystem pypi reqeusts
slopsentry check npm:lodash@4.17.21 pypi:requests==2.32.3 nuget:Newtonsoft.Json

# Scan a polyglot repo (.csproj, Directory.Packages.props, package.json, requirements.txt, pyproject.toml)
slopsentry scan .
slopsentry scan . --changed --base origin/main   # only packages new compared to a git ref
slopsentry scan . --format markdown              # GitHub PR summary table
slopsentry scan . --format sarif --output slopsentry.sarif

# Run as a zero-dependency stdio MCP server
slopsentry mcp
```

Registry and OSV.dev responses are cached on disk for 12 hours (`--cache-ttl-hours`, `--cache-dir`, `--no-cache`, `--no-osv`).

## MCP Server (Cursor, Claude Desktop, GitHub Copilot, Windsurf)

`slopsentry mcp` runs a zero-dependency stdio MCP server exposing three read-only tools:

- **`vet_packages`** — vet NuGet, npm, or PyPI package ids (with optional versions) before installing.
- **`vet_command`** — inspect any install command (`dotnet add package`, `npm/pnpm/yarn/bun install|add`, `npx`, `pip/uv/poetry/pipx install|add`) without running it.
- **`scan_manifests`** — scan a project folder or manifest file across NuGet, npm, and PyPI.

Add it to your MCP client config (e.g. Claude Desktop `claude_desktop_config.json`, Cursor `~/.cursor/mcp.json`, or VS Code `.vscode/mcp.json`):

```json
{
  "mcpServers": {
    "slopsentry": {
      "command": "slopsentry",
      "args": ["mcp"]
    }
  }
}
```

## GitHub Action

Drop SlopSentry into any C#, Node.js, Python, or polyglot PR workflow (or run `slopsentry init --github-action`):

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0

  - uses: Anilduz/SlopSentry@v0.2.0
    with:
      path: .
      changed-only: true
      base-ref: origin/${{ github.base_ref }}
      fail-on: block
      comment-on-pr: true
```

When `comment-on-pr: true` is enabled, SlopSentry posts (and updates in place) a clean Markdown audit table directly on the Pull Request. Set `sarif-file: slopsentry.sarif` and upload it with `github/codeql-action/upload-sarif@v3` to surface findings in GitHub Code Scanning.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing at or above the `--fail-on` level (default `block`) |
| 1 | Warnings, when run with `--fail-on warn` |
| 2 | At least one package blocked |
| 64 | Usage error |
| 70 | Internal error (e.g. `--changed` outside a git repository) |

### Allowlist

Internal packages from a private feed don't exist on nuget.org, so SlopSentry would block them. List them in a `.slopsentry-allow` file at the repository root (SlopSentry looks for it from the working directory up to the repository root), or pass `--allowlist <file>`:

```text
# internal feed
Contoso.*
Legacy.Thing@1.2.3     # only this version
```

To vet against your own feed instead, pass `--source https://my.feed/v3/index.json`. The feed must implement the NuGet v3 registration and package base address resources.

## Agent hooks

### Claude Code

`slopsentry hook` implements a [Claude Code `PreToolUse` hook](https://code.claude.com/docs/en/hooks). It reads the hook input JSON on stdin and looks at:

- `Bash` / `PowerShell` tool calls:
  - **NuGet:** `dotnet add [project] package X`, `dotnet package add X`, `dotnet tool install|update|exec X`, `dnx X`, `nuget install X`, `Install-Package X`, `paket add X`;
  - **npm:** `npm install|i|add X`, `pnpm add|install X`, `yarn add X`, `bun add|install X`, `npx X`;
  - **PyPI:** `pip|pip3 install X`, `python -m pip install X`, `uv add|pip install X`, `uvx X`, `poetry add X`, `pipx install|run X`.
  It also understands chains (`cd src && npm install X`), env prefixes, `bash -c "..."` / `pwsh -Command '...'`, and version specifiers;
- `Edit`, `MultiEdit` and `Write` calls on `*.csproj`, `*.fsproj`, `*.vbproj`, `*.props`, `*.targets`, `packages.config`, `package.json`, `requirements*.txt`, and `pyproject.toml`. Only ids that are new to the file are checked, so bumping a version is left alone.

When something is blocked it prints the documented decision object and exits 0:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "SlopSentry blocked this package install.\n- Newtonsoft.Jsonn: 'Newtonsoft.Jsonn' does not exist on nuget.org. ... Did you mean 'Newtonsoft.Json'?\nDo not retry with a similar name. ..."
  }
}
```

Claude Code shows the reason to the model, which usually corrects itself on the next turn. Warnings (a young package, few downloads, deprecated) return `"ask"` by default, which puts the decision in front of you. Use `--on-warn allow` to let them through or `--on-warn deny` to block them too. Tool calls that add no packages produce no output, so the normal permission flow is unaffected. Input that isn't JSON exits 1, which Claude Code treats as a non-blocking error.

Add this to `.claude/settings.json` in the repository (or `~/.claude/settings.json` for every project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Edit|MultiEdit|Write",
        "hooks": [
          { "type": "command", "command": "slopsentry hook", "timeout": 30 }
        ]
      }
    ]
  }
}
```

The same file is in [`samples/claude/settings.json`](samples/claude/settings.json). The schema is from the [hooks reference](https://code.claude.com/docs/en/hooks): `hookSpecificOutput.permissionDecision` is one of `allow`, `deny`, `ask` or `defer`, and `permissionDecisionReason` is shown to Claude on a deny.

### Codex CLI, Gemini CLI, Cursor and other agents

Their hook formats differ and keep changing, so SlopSentry provides a schema-free option, `guard`:

```bash
slopsentry guard -- dotnet add package Foo        # vets, then runs the command (exit 2 and not run if blocked)
slopsentry guard --check-only "dotnet add package Foo"   # vets only; exit code tells the caller
```

The simplest setup is a shim that runs ahead of the real `dotnet` on the agent's `PATH`:

```bash
export PATH="$PWD/samples/shims:$PATH"   # contains a `dotnet` (sh) and `dotnet.cmd` (Windows) shim
codex                                    # or gemini, cursor-agent, aider, ...
```

The shims in [`samples/shims`](samples/shims) send `dotnet add`, `dotnet package add` and `dotnet tool install|update|exec` through `slopsentry guard --check-only` first, then `exec` the real `dotnet`. If your agent has a pre-command hook that can run a program and read its exit code (Cursor's `beforeShellExecution`, for example), point it at `slopsentry guard --check-only "<command>"`. A non-zero exit means "don't run it", and the reason is on stderr.

## MSBuild integration

```xml
<ItemGroup>
  <PackageReference Include="SlopSentry.MSBuild" Version="0.1.0" PrivateAssets="all" />
</ItemGroup>
```

Put it in `Directory.Build.props` to cover every project. After restore and before compilation (`BeforeTargets="ResolvePackageAssets"`), the targets write the project's `PackageReference` items, with Central Package Management versions filled in, to `obj/slopsentry.packages.txt`. They then run the bundled CLI with `dotnet`. Findings come back as normal MSBuild warnings and errors with file names, so they show up in the IDE error list:

```text
/src/Api/Api.csproj : error SLOP001: 'Microsft.Extensions.Logging' does not exist on nuget.org. ... Did you mean 'Microsoft.Extensions.Logging'?
```

The check is incremental: it runs again only when the package list or the allowlist changes. Restore never fails because of SlopSentry, so `dotnet restore` stays usable for diagnosis. The gate is on build.

| Property | Default | Meaning |
|---|---|---|
| `SlopSentryEnabled` | `true` | Set to `false` to skip, e.g. for offline builds |
| `SlopSentryFailOn` | `block` | `block`: errors for blocking findings, warnings otherwise. `warn`: everything is an error. `never`: everything is a warning |
| `SlopSentryAllowlist` | nearest `.slopsentry-allow` | Allowlist file |
| `SlopSentryWarnAgeDays` | `30` | Warn if the first version is younger than this |
| `SlopSentryBlockAgeDays` | `3` | Block if the first version is younger than this (`0` = off) |
| `SlopSentryMinDownloads` | `1000` | Warn below this many total downloads |
| `SlopSentryArguments` | | Extra CLI arguments, e.g. `--source <url>` |

If nuget.org can't be reached, the build gets a `SLOP090` warning, not an error.

## Heuristics

| Rule | Default | Fires when |
|---|---|---|
| `SLOP001` PackageNotFound | block | The id doesn't exist on the feed (flat container 404). The message says what it looks like and suggests the likely intended package. |
| `SLOP002` VersionNotFound | block | The id exists but the requested version doesn't. Suggests the latest listed version. |
| `SLOP003` InvalidPackageId | block | The id isn't a valid NuGet id, usually because of non-ASCII look-alike letters (`Newtonsoft.Jsоn` with a Cyrillic `о`). Checked offline. |
| `SLOP010` LookalikeOfPopularPackage | block / warn | A near miss of one of the ~1,300 most used ids: one edit away (`Serilog.Sinks.Consol`), same letters with different separators (`Newtonsoft-Json`, `MicrosoftExtensions.Logging`), the same visual skeleton (`Seri1og`, `Newtonsoft.Js0n`), reordered segments (`Json.Newtonsoft`), a dropped vendor prefix (`EntityFrameworkCore.SqlServer`, warn), or an "endorsement" suffix (`Newtonsoft.Json.Official`, warn). |
| `SLOP011` LookalikeOfReservedPrefix | block / warn | A misspelt vendor segment (`Microsft.`, `Sytem.`), a misspelt namespace family (`Microsoft.Extentions.`), or a vendor glued to the next word (`MicrosoftContoso.Http`, warn). |
| `SLOP012` UnverifiedReservedPrefix | block | The id starts with `Microsoft.`, `System.`, `Azure.`, `AWSSDK.`, `AWS.`, `Google.Cloud.` and so on, but nuget.org search doesn't mark it as verified. |
| `SLOP020` RecentlyPublished | warn / block | The first version is younger than 30 days (warn) or 3 days (block). |
| `SLOP021` LowDownloadCount | warn | Fewer than 1,000 total downloads. |
| `SLOP030` DeprecatedVersion | warn | The selected version is deprecated. Suggests the alternate package if the owner named one. |
| `SLOP031` VulnerableVersion | warn | The selected version has advisories in the registration metadata. Use `BlockVulnerabilitySeverity` in the library to block instead. |
| `SLOP032` UnlistedVersion | warn | The selected version, or every version, is unlisted. |
| `SLOP090` LookupFailed | warn / info | The feed couldn't be read (warn), or only the search service was unreachable (info: download and verification checks are skipped). |

Lookalike findings are downgraded to **info** when the package itself is established (verified prefix owner, or at least 1,000,000 downloads). Without download data they are capped at **warn** once the package is more than a year old. Against the 2,000 ids ranked just below the reference list, the detector flags about 0.5% (e.g. `bunit` vs `xunit`), and those are all established enough to be downgraded.

### Where the data comes from

| Data | NuGet v3 resource |
|---|---|
| Endpoints | service index (`/v3/index.json`) |
| Exists, version list | `PackageBaseAddress/3.0.0` (flat container) |
| Publish dates, listed, deprecation, vulnerabilities | `RegistrationsBaseUrl/3.6.0` (SemVer 2 registration, including out-of-line pages) |
| Total downloads, verified prefix, owners | `SearchQueryService/3.5.0` |

The reference list in [`src/SlopSentry.Core/Data/top-packages.txt`](src/SlopSentry.Core/Data/top-packages.txt) is generated by [`scripts/UpdateTopPackages.cs`](scripts/UpdateTopPackages.cs) (`dotnet run scripts/UpdateTopPackages.cs`). It takes the top 1,000 by total downloads, then adds packages nuget.org hides from default search even though they are among the most installed (`Microsoft.NET.Test.Sdk`, `Microsoft.EntityFrameworkCore.SqlServer`, `Microsoft.Extensions.Options`, ...). These come from the gallery statistics page, the dependencies of the top 300, and [`scripts/seed-packages.txt`](scripts/seed-packages.txt).

## Limitations

- **Popular-list coverage.** Lookalike detection only knows the ~1,300 ids on the reference list. A typo of a less popular package is still caught when the typo doesn't exist (SLOP001) or is young or barely downloaded, but not by name alone.
- **One edit.** The typo check allows a single edit. Two-edit squats of long names are left to the age and download checks, because two-edit matches between long ids are mostly legitimate siblings.
- **Search can be blocked.** Some corporate proxies only allow `api.nuget.org`. Without the search host there are no download counts and no prefix verification (`SLOP090` info).
- **The MSBuild gate runs after restore.** NuGet deliberately doesn't import package targets during restore, so the earliest a package-delivered check can run is the start of the build. By then a malicious package's own `build/` targets are already imported. The build still fails before compilation, but for real protection run `slopsentry scan --changed` in CI *before* `dotnet restore`, and use the agent hook locally.
- **The hook sees commands, not intent.** Packages pulled in by scripts, `curl | sh`, or a `dotnet restore` of a file the agent wrote some other way are only caught by the MSBuild gate or CI scan, so use them as well.
- **Transitive packages aren't vetted.** SlopSentry checks what you (or the agent) asked for. A malicious dependency of a legitimate package is a different problem; NuGetAudit and lock files help there.
- **Not a malware scanner.** An old, popular, legitimately named package that gets compromised passes every check here.

## Building

```bash
dotnet build
dotnet test            # offline: all HTTP is served from tests/SlopSentry.Tests/Fixtures
dotnet pack -c Release -o artifacts
```

The test fixtures are trimmed copies of real nuget.org responses (`dotnet run scripts/RecordFixtures.cs` re-records them) plus synthetic packages for the edge cases.

## Türkçe özet

SlopSentry, yapay zekâ kodlama ajanlarının uydurduğu (halüsinasyon), isim benzerliğiyle taklit edilen (typosquatting) ya da şüpheli **NuGet, npm ve PyPI** paketlerini kurulmadan önce yakalar. Bu saldırıya "slopsquatting" deniyor: modeller var olmayan paket adları öneriyor, saldırganlar da bu adları kaydedip zararlı kod yayınlıyor.

- `slopsentry check <paket>` (veya `--ecosystem npm|pypi` / `npm:paket`, `pypi:paket`) paketleri kontrol eder. `slopsentry scan .` projedeki tüm `.csproj`, `Directory.Packages.props`, `package.json`, `requirements.txt` ve `pyproject.toml` dosyalarını tarar. `--changed` ile sadece yeni eklenenler raporlanır.
- `slopsentry mcp` sıfır-bağımlılık stdio MCP sunucusu olarak Cursor, Claude Desktop, GitHub Copilot ve Windsurf'te doğrudan çalışır (`vet_packages`, `vet_command`, `scan_manifests`).
- `slopsentry hook`, Claude Code `PreToolUse` kancasıdır; `dotnet add package`, `npm install`, `pip install`, `uv add` gibi komutları ve manifest düzenlemelerini yakalayıp riskli paketi engeller ve doğru paketi önerir.
- `Anilduz/SlopSentry@v0.1.0` GitHub Action'ı ve `SlopSentry.MSBuild` paketi ile CI ve build aşamasında otomatik koruma sağlar.

## License

[MIT](LICENSE)
