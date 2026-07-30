# InsuranceVuln — ASP.NET Core MVC Intentionally Vulnerable Benchmark App

> ⚠️ **DO NOT DEPLOY. DO NOT USE IN PRODUCTION.**
> Intentionally vulnerable benchmark application (OWASP Benchmark / WebGoat
> style) for evaluating SAST/SCA/Secret-scanning tools during commercial
> product POCs. Every vulnerability is intentional and marked with a
> `// VULN:` comment and CWE ID. Every secret is fake.

## Business Scenario
A fictional insurance company portal: policy management, claims search,
document (claim evidence) upload, an admin console, and a session/state
backup feature used to demonstrate legacy .NET (de)serialization issues.

## Stack
- ASP.NET Core MVC (.NET 7)
- Entity Framework Core + SQLite
- JWT auth (deliberately weak validation)
- Razor views (deliberately unencoded output in places)

## Running

```bash
cp appsettings.Example.json appsettings.json
docker compose up --build
```

App available at `http://localhost:8082`.

## Default (Intentionally Hardcoded) Accounts
| username | password    | role  |
|----------|-------------|-------|
| admin    | admin123    | Admin |
| pholder  | Password1   | User  |

See `docs/FINDINGS.md` for the full expected SAST/SCA/Secret-detection
results, CWE/OWASP/ASVS mapping, SBOM, and license notes.

## Layout
```
Controllers/   AuthController, PolicyController, AdminController,
               ClaimUploadController, ClaimSearchController, StateBackupController
Models/        Policy, Claim, ApplicationUser
Data/          EF Core DbContext + seed data, raw ADO.NET vulnerable queries
Views/         Razor views (reflected/stored XSS via @Html.Raw)
docs/          Expected findings, CWE/OWASP mapping, SBOM/license notes
.github/workflows/  CI pipeline stub incl. SAST/SCA/secret-scan stages
Jenkinsfile    Jenkins pipeline stub with severity gate
```

## Not Included Yet
Seed version. Planned expansion on request: full CRUD Razor pages, Web Forms
sibling project for genuine ViewState MAC/encryption findings, additional
SSRF/XXE endpoints, CycloneDX/SPDX SBOM wired into CI.
