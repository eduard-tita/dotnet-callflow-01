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
       callflow-compressed-evidence \
       json-export --pretty evidence.json
   ```

3. Inspect `evidence.json`. Each sink (CVE-2025-46736 `PostLogin`, CVE-2025-49147 `GetPasswordConfig`) has a path `Program.Main` → `Program.CallXxx` → `AuthenticationController.Xxx`. A sink missing from `evidence` is not reachable.

   ```bash
   jq '.evidence | keys' evidence.json
   ```

### Notes

- Use `--algorithm CHA`. The app creates the controller with `Activator.CreateInstance` (reflection), which the default `RTA_PLUS` and `RTA` algorithms do not treat as an instantiation, so they report an empty `evidence` object.
- Sink signatures use the Mono.Cecil `FullName` format (`ReturnType Type::Method(Params)`). The `evidence.json` keys use Bomxray's internal `Namespace/Type.Method(Params)Return` format.
