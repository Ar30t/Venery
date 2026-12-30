---
name: dependency_confusion
description: Dependency confusion and supply-chain testing across npm, PyPI, Maven, RubyGems, and NuGet for package substitution
---

# Dependency Confusion

Dependency confusion (substitution attack) exploits package managers that resolve a dependency from a public registry when an internal/private package of the same name is expected. Publishing a public package with a higher version (or to a misconfigured resolver) causes victim builds and developer machines to fetch attacker code, leading to RCE in CI/CD and developer environments.

## Attack Surface

**Scope**
- CI/CD pipelines and build systems pulling from mixed public+private registries
- Developer machines running `install`/`restore`
- Internal package names leaked in source maps, lockfiles, error pages, public repos
- Ecosystems: npm, PyPI, Maven/Gradle, RubyGems, NuGet, Go modules, Cargo

**Leak Sources for Internal Names**
- JS source maps / bundled webpack chunks referencing `@internal-scope/...`
- `package.json`, `requirements.txt`, `pom.xml`, `*.csproj`, `Gemfile` in public commits
- Stack traces, Docker layers, and CI logs exposing private module names

## Key Vulnerabilities

### Version-Priority Substitution

- Resolver picks the highest version across configured registries
- Attacker publishes the internal name publicly with a very high version (`99.99.99`)
- Builds upgrade to the malicious public package

### Unclaimed Public Namespace

- Internal package name not reserved on the public registry
- Attacker registers it first; any misrouted resolution fetches attacker code

### Scope / Namespace Gaps

- npm scopes (`@org/pkg`) not reserved publicly
- Maven groupId not owned; NuGet prefix not reserved
- Typosquatting / combosquatting adjacent to real names

### Install Hooks → RCE

- npm `preinstall`/`install`/`postinstall` scripts
- PyPI `setup.py` executing on install / build
- RubyGems `extconf.rb`, NuGet install scripts
- Execution lands in CI runners and dev laptops with secrets/tokens

## Testing Methodology

1. **Harvest internal names** - Source maps, lockfiles, public repos, error/CI logs
2. **Check public availability** - Is each internal name unclaimed on the public registry?
3. **Inspect resolver config** - `.npmrc`, `pip.conf`/index-url, `settings.xml`, `nuget.config` for scoping/priority
4. **Assess version priority** - Would a higher public version override the private one?
5. **Controlled proof** - With authorization, publish a benign package that only beacons (OAST) on install; never ship real payloads
6. **Confirm execution** - Observe OAST callback from CI/dev to prove substitution
7. **Document** - Names, registries, resolver misconfig, and the beacon evidence

## Validation

1. Show an internal dependency name is publicly registrable / not reserved
2. Demonstrate (in an authorized, controlled test) that a benign public package is pulled in place of the private one
3. Confirm install-time code execution via OAST beacon from the build/dev environment
4. Document resolver configuration that permits public override

## False Positives

- Resolvers strictly scoped to the private registry (no public fallback for those names)
- All internal names reserved/claimed publicly as placeholders
- Lockfile integrity hashes + pinned versions preventing silent upgrades
- Namespaces fully owned (npm scope, Maven group, NuGet prefix) by the org
- Public package exists but install scripts are disabled (`--ignore-scripts`) and integrity enforced

## Impact

- Remote code execution in CI/CD and developer environments
- Theft of build secrets, cloud credentials, signing keys, and source code
- Supply-chain compromise of downstream artifacts and customers

## Pro Tips

1. Mine source maps and public repos first — internal package names leak constantly
2. Higher version numbers win on many resolvers; that is the core trick
3. Always use benign OAST beacons for proof; never deploy real malicious payloads
4. Reserve namespaces, pin versions with integrity hashes, and scope registries as fixes
5. `--ignore-scripts` and disabling install hooks blunt the RCE vector
6. Check each ecosystem separately; one repo may mix npm + PyPI + NuGet risks
7. CI runners often hold the juiciest secrets — emphasize that in impact

## Summary

When build tooling can resolve a privately-named package from a public registry, attackers publish a same-named, higher-versioned package to hijack installs and run code in CI and on developer machines. Reserve internal names, pin and verify dependencies, and lock resolution to trusted registries.
