# dotnet-callflow-01

An Umbraco CMS test application (targeting Umbraco `10.8.0`) used for CVE reachability research. It invokes `AuthenticationController` methods directly to exercise CVE-2025-46736 and CVE-2025-49147.

It also contains two longer, transitive call chains, where the app only calls a component whose own dependency holds the vulnerable method (the vulnerable library is never referenced from app code):

| App calls | Intermediate component | Vulnerable method (component) | Issue |
| --- | --- | --- | --- |
| `Program.CallCakeGZipUncompress` | `Cake.Compression` 0.2.4 (`GZip.Uncompress`) | `TarArchive.ExtractContents` (`SharpZipLib` 1.2.0) | CVE-2021-32840 (tar path traversal) |
| `Program.CallSquirrelFullInstall` | `Clowd.Squirrel` 2.8.40 (`UpdateManager.FullInstall`, then internal install code) | `IReaderExtensions.WriteAllToDirectory` (`SharpCompress` 0.30.1) | CVE-2026-44788 (zip-slip, `WriteToDirectory` family) |

## Prerequisites

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (the project targets `net8.0`)
- Access to nuget.org (or a configured NuGet feed) to restore `Umbraco.Cms.Web.BackOffice` 10.8.0

## Build

From the repository root:

```bash
dotnet restore
dotnet build
```

The output is written to `bin/Debug/net8.0/UmbracoTestApp.dll`.

The build prints warnings that are expected for this project:

- `NU1902` – `Umbraco.Cms.Web.BackOffice` 10.8.0 has known vulnerabilities (that is the purpose of this test project).

## Run

```bash
dotnet run
```

## Reachability analysis with Bomxray

The Bomxray CLI (built locally at `~/projects/bomxray`, see its README for `./build rebuild`) can check whether the vulnerable `AuthenticationController` methods are reachable from `Main` and export the call-path evidence to `evidence.json`.

### Prerequisites

- Java 17+ and the .NET 8 SDK on the `PATH`
- The Bomxray CLI built: `~/projects/bomxray/cli/target/bomxray-cli-<version>-executable.jar`

### Steps

1. Build the app (see [Build](#build)). The build output directory `bin/Debug/net8.0` already contains all assemblies, including `Umbraco.Web.BackOffice.dll`, so no separate `dotnet publish` is needed. (`bin/Release/net8.0` from `dotnet build -c Release` works the same way.)

2. Run the analysis (adjust the jar version if needed):

   ```bash
   java -jar ~/projects/bomxray/cli/target/bomxray-cli-1.3.1-SNAPSHOT-executable.jar \
       --quiet \
       scan dotnet \
       resolve-project bin/Debug/net8.0 \
       workspace-resolve \
       callflow-entrypoint-strategy DOTNET_MAIN --namespace UmbracoTestApp \
       callflow-analyze --algorithm RTA_PLUS \
       callflow-method-sinks \
         'System.Threading.Tasks.Task`1<Microsoft.AspNetCore.Mvc.ActionResult`1<Umbraco.Cms.Core.Models.ContentEditing.UserDetail>> Umbraco.Cms.Web.BackOffice.Controllers.AuthenticationController::PostLogin(Umbraco.Cms.Web.Common.Models.LoginModel)' \
         'System.Collections.Generic.IDictionary`2<System.String,System.Object> Umbraco.Cms.Web.BackOffice.Controllers.AuthenticationController::GetPasswordConfig(System.Int32)' \
         'System.Void ICSharpCode.SharpZipLib.Tar.TarArchive::ExtractContents(System.String)' \
         'System.Void SharpCompress.Readers.IReaderExtensions::WriteAllToDirectory(SharpCompress.Readers.IReader,System.String,SharpCompress.Common.ExtractionOptions)' \
       callflow-compressed-evidence \
       json-export --pretty evidence.json
   ```

3. Inspect `evidence.json`, the compressed evidence (same format as the Java one). It is keyed by sink signature under `evidence`; each sink (CVE-2025-46736 `PostLogin`, CVE-2025-49147 `GetPasswordConfig`) lists the call paths from `Program.Main` via `Program.CallXxx`. A sink missing from `evidence` is not reachable.

   ```bash
   jq -r '.evidence | to_entries[] | .key, (.value.evidence[].segments[].method | "  " + .)' evidence.json
   ```

### Notes

- `RTA_PLUS` (and `RTA`) work with `Activator.CreateInstance(typeof(AuthenticationController), true)` as of Bomxray INT-11166, which treats `typeof(X)` passed to `Activator.CreateInstance` as an instantiation of `X`. With an older Bomxray build the reflection variant (`GetAuthController`) yields no sinks under `RTA_PLUS`/`RTA` (an empty graph and a `Node filter is empty` warning); `--algorithm CHA` finds them but inspects ~67k methods instead of ~70.
- `Program.Main` calls `GetAuthControllerDirect()` (a plain `new`, which any algorithm sees as an instantiation). To exercise the reflection path alone, remove that call from `Main` so only `GetAuthController()` creates the controller.
- `callflow-method-sinks` accepts any number of signatures; the next subcommand (`callflow-compressed-evidence`) ends the list.
- Sink signatures use the Mono.Cecil `FullName` format (`ReturnType Type::Method(Params)`). The `evidence.json` keys are the sink signatures as passed; the `method` values inside the segments use Bomxray's internal `Namespace/Type.Method(Params)Return` format, and `filePath` is relative to the parent of the scanned directory (e.g. `net8.0/UmbracoTestApp.dll`).

## Reachability analysis with Sonatype IQ CLI

The IQ CLI (built locally at `~/projects/iq-cli`, see its README for build instructions) can scan the build output, run .NET reachability analysis, and report the results to an IQ Server as policy evaluation results with a `Reachable` / `Not-reachable` / `Unknown` marker per vulnerability.

### Prerequisites

- Java 17+ and the .NET 8 SDK on the `PATH` (use `-rdnp` if `dotnet` is not on the `PATH`)
- The IQ CLI built: `~/projects/iq-cli/target/nexus-iq-cli-<version>.jar`
- A running IQ Server (e.g. `http://localhost:8070`) with an application whose public ID is `dotnet-callflow-01`, and credentials that can evaluate it

### Steps

1. Build the app (see [Build](#build)) so `bin/Debug/net8.0` contains all assemblies.

2. Run the scan from the repository root (adjust the jar version, server URL and credentials):

   ```bash
   java -jar ~/projects/iq-cli/target/nexus-iq-cli-2.16.3-SNAPSHOT.jar \
       -s http://localhost:8070 \
       -a "$IQ_USER:$IQ_PASSWORD" \
       -i dotnet-callflow-01 \
       -t build \
       -radn \
       -resdn DOTNET_MAIN \
       -rndn UmbracoTestApp \
       bin/Debug/net8.0
   ```

   | Option | Meaning |
   | --- | --- |
   | `-s` | IQ Server URL |
   | `-a` | `user:password` credentials |
   | `-i` | Application public ID |
   | `-t` | Policy evaluation stage (`build`) |
   | `-radn` | Enable .NET reachability analysis (`--reachability-dotnet`) |
   | `-rndn` | Application namespace(s) to analyze; repeat for more than one (`--reachability-dotnet-namespaces`) |
   | `-resdn` | Optional entrypoint strategy (`--reachability-dotnet-entrypoint-strategy`) |
   | `-rdnp` | Optional path to the `dotnet` executable (`--reachability-dotnet-path`) |
   | `-X` | Optional debug output |

3. Read the output. Each policy violation is followed by `➔ Reachable`, `➔ Not-reachable` or `➔ Unknown`. For this project, CVE-2025-46736 and CVE-2025-49147 on `Umbraco.Web.BackOffice.dll` are expected to be `Reachable`. The summary ends with links to the application report and developer priorities in IQ Server.

### Notes

- The CLI exits with code `1` (`POLICY_VIOLATION`) when the evaluation fails policy. This is expected for this intentionally vulnerable project and does not mean the analysis failed.
- Keep credentials out of the repository: export `IQ_USER` and `IQ_PASSWORD` in your shell (or use a user token) rather than hard-coding them.
