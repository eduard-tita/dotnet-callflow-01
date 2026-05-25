# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

An Umbraco CMS test application for CVE research/vulnerability testing targeting Umbraco version 10.8.0. The project demonstrates CVE-2025-46736 and CVE-2025-49147 by directly invoking `AuthenticationController` methods.

## Build & Run Commands

```bash
dotnet build           # Build the project
dotnet run             # Run the test application
dotnet restore         # Restore NuGet packages
```

## Architecture

- **Target Framework**: .NET 6.0
- **Output Type**: Console application
- **Primary Dependency**: `Umbraco.Cms.Web.BackOffice` v10.8.0

The `Program.cs` main entry point invokes Umbraco's `AuthenticationController` directly via reflection to test authentication-related CVEs. The controller is instantiated without dependency injection for reachability testing purposes.
