---
name: android
description: Android app security testing covering IPC components, storage, WebViews, deep links, crypto, and network security config
---

# Android Security

Security testing for Android applications, aligned with OWASP MASVS/MASTG. Focus on exported IPC components, insecure local storage, WebView and deep-link abuse, weak cryptography, and certificate/network misconfigurations that expose data or grant unauthorized access.

## Attack Surface

**App Components (IPC)**
- Activities, Services, Broadcast Receivers, Content Providers
- `exported="true"` (explicit or implicit via intent-filter) components callable by other apps
- Intents, PendingIntents, and deep links / App Links

**Storage**
- SharedPreferences, SQLite DBs, internal/external files, `MODE_WORLD_*`
- Keystore usage, backup (`allowBackup`), logs

**Web & Network**
- WebView (`addJavascriptInterface`, `setJavaScriptEnabled`, `file://`/`content://` access)
- Network security config, certificate pinning, cleartext traffic

## Reconnaissance

**Static (APK)**
- Decompile: `apktool d app.apk`, `jadx app.apk`
- `AndroidManifest.xml`: permissions, exported components, `allowBackup`, `debuggable`, `usesCleartextTraffic`, intent filters, `android:networkSecurityConfig`
- Search for secrets/keys, endpoints, Firebase configs, `strings.xml`, native libs
- Source-aware: grep for `addJavascriptInterface`, `loadUrl`, `MODE_WORLD_READABLE`, `getExternalStorageDirectory`, crypto APIs

**Dynamic**
- Tools: Frida, objection, drozer, MobSF, adb
- Intercept traffic (Burp/mitmproxy) with user CA; bypass pinning via Frida/objection
- Inspect runtime storage: `adb shell run-as <pkg>`, `/data/data/<pkg>/`

## Key Vulnerabilities

### Exported Component Abuse

- Exported Activities launched with crafted intents → auth bypass, internal screen access
- Exported Services/Receivers triggering privileged actions
- Content Providers without permissions → SQL injection in `query()`, path traversal in `openFile()`
- `grantUriPermissions` and `FileProvider` misconfig exposing private files
- Test with drozer: `run app.provider.query`, `run app.activity.start`

### Insecure Storage

- Sensitive data (tokens, PII, keys) in SharedPreferences/SQLite in cleartext
- Secrets on external storage (world-readable historically)
- `allowBackup=true` enabling `adb backup` data extraction
- Sensitive data in logs (`Log.d`) and crash reports

### Deep Link / Intent Vulnerabilities

- Deep links / App Links reaching authenticated screens without auth checks
- Intent redirection: app forwards an attacker-supplied intent to a privileged component
- PendingIntent with mutable flags hijacked to perform actions as the app
- Implicit intents leaking sensitive extras to other apps

### WebView Issues

- `addJavascriptInterface` exposing methods to JS (RCE/data access on older targets; verify `@JavascriptInterface` scoping)
- `setAllowFileAccess`/`setAllowUniversalAccessFromFileURLs` enabling `file://` reads → local file theft
- Loading untrusted URLs / no origin checks → XSS in app context (load skill `xss`)
- Deep-link to WebView with attacker URL

### Cryptography & Auth

- Hardcoded keys/secrets in code or resources
- ECB mode, static IVs, weak hashing, custom crypto
- Keystore not used / keys exportable; biometric auth bypass (no cryptographic binding)
- JWT/session handling flaws (load skills `authentication_jwt`, `session_management`)

### Network

- Cleartext HTTP (`usesCleartextTraffic`); missing/weak certificate pinning
- Trusting user-added CAs in production; pinning easily bypassed
- API authorization flaws (load skill `mobile_api`)

## Testing Methodology

1. **Unpack & map** - Decompile; review manifest, permissions, exported components, flags
2. **Static secrets** - Hunt keys, endpoints, Firebase, tokens in resources/code
3. **Component testing** - drozer/adb to invoke exported activities, services, receivers, providers
4. **Storage** - Inspect `/data/data/<pkg>/`, backups, logs for sensitive data
5. **Deep links/intents** - Craft intents/links to reach protected functionality; test intent redirection
6. **WebView** - Review JS bridges, file access, untrusted URL loading
7. **Network** - Intercept traffic, bypass pinning, test API authz
8. **Crypto/auth** - Review key handling, modes, biometric/session binding

## Validation

1. Demonstrate the action with concrete steps (adb/drozer/Frida commands or crafted intent)
2. Show extracted sensitive data, bypassed auth, or triggered privileged action
3. Tie WebView/file findings to actual data access or code execution in app context
4. Document component names, intents, file paths, and exact commands

## False Positives

- Components not actually exported (default `exported=false`, no intent-filter on API 31+)
- Storage in app-private internal dirs not readable without root
- `@JavascriptInterface` methods that are benign and origin-restricted
- Pinning that holds against user CAs (interception fails legitimately)
- Debug-only flags absent in the release build

## Impact

- Local data theft (tokens, PII, credentials) and account takeover
- Unauthorized actions via exported components and intent redirection
- Code execution/data access through WebView bridges
- MitM and traffic tampering where pinning/cleartext are weak

## Pro Tips

1. Start with the manifest — exported components and flags reveal most of the surface fast
2. Content Providers are an under-tested SQLi/path-traversal goldmine — query them with drozer
3. `allowBackup=true` is a quick data-extraction win via `adb backup`
4. Frida/objection make pinning bypass and storage inspection routine
5. Mutable PendingIntents and intent redirection are high-impact, commonly missed
6. Always test deep links straight into authenticated screens
7. Pair with `mobile_api` since most logic flaws live in the backend API

## Summary

Android risk concentrates in exported IPC components, local storage, WebView bridges, and network/crypto configuration. Decompile and read the manifest first, exercise every exported entry point, and verify that sensitive data and privileged actions are protected on-device and over the wire.
