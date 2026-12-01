# dotnet-callflow-01

An Umbraco CMS test application (targeting Umbraco `10.8.0`) used for CVE reachability research. It invokes `AuthenticationController` methods directly to exercise CVE-2025-46736 and CVE-2025-49147.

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
       callflow-evidence-graph \
       json-export --pretty evidence.json
   ```

3. Inspect `evidence.json`, the evidence graph. Each sink (CVE-2025-46736 `PostLogin`, CVE-2025-49147 `GetPasswordConfig`) is a node reached from `Program.Main` via `Program.CallXxx`. A sink missing from the `nodes` is not reachable.

   ```bash
   jq -r '.nodes[].signature' evidence.json | grep -E 'AuthenticationController.(PostLogin|GetPasswordConfig)'
   ```

### Notes

- `RTA_PLUS` (and `RTA`) work with `Activator.CreateInstance(typeof(AuthenticationController), true)` as of Bomxray INT-11166, which treats `typeof(X)` passed to `Activator.CreateInstance` as an instantiation of `X`. With an older Bomxray build the reflection variant (`GetAuthController`) yields no sinks under `RTA_PLUS`/`RTA` (an empty graph and a `Node filter is empty` warning); `--algorithm CHA` finds them but inspects ~67k methods instead of ~70.
- `Program.Main` calls `GetAuthControllerDirect()` (a plain `new`, which any algorithm sees as an instantiation). To exercise the reflection path alone, remove that call from `Main` so only `GetAuthController()` creates the controller.
- `callflow-method-sinks` accepts any number of signatures, so the next subcommand must be `callflow-evidence-graph`. `callflow-compressed-evidence` is not usable here: it is read as one more sink (`Skipping unparseable .NET signature` warning) and the export is the full call graph instead of the evidence.
- Sink signatures use the Mono.Cecil `FullName` format (`ReturnType Type::Method(Params)`). The `evidence.json` node signatures use Bomxray's internal `Namespace/Type.Method(Params)Return` format.
