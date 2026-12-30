---
name: ios
description: iOS app security testing covering Keychain, data protection, URL schemes, WebViews, pinning, and IPC
---

# iOS Security

Security testing for iOS applications, aligned with OWASP MASVS/MASTG. Focus on insecure local storage (Keychain/Data Protection), custom URL scheme and universal link abuse, WKWebView issues, weak transport security, and runtime/jailbreak protections.

## Attack Surface

**Storage & Data Protection**
- Keychain (accessibility classes), NSUserDefaults, Core Data/SQLite, plist files
- Data Protection classes (`NSFileProtectionComplete` vs none), iCloud/iTunes backups
- Caches, snapshots (app backgrounding screenshot), pasteboard, logs

**IPC / Entry Points**
- Custom URL schemes (`myapp://`), Universal Links
- App Extensions, `UIActivity`/share, `openURL`, document providers
- Inter-app communication via pasteboard

**Web & Network**
- WKWebView/UIWebView (legacy), JS bridges (`WKScriptMessageHandler`)
- App Transport Security (ATS), certificate pinning

## Reconnaissance

**Static (IPA)**
- Obtain decrypted IPA (Frida/`frida-ios-dump` on jailbroken device); class-dump, Hopper/Ghidra/IDA
- `Info.plist`: URL schemes, ATS exceptions (`NSAllowsArbitraryLoads`), associated domains, permissions
- Search binary/resources for secrets, endpoints, API keys, embedded certs
- Source-aware (if available): grep for `kSecAttrAccessible`, `NSUserDefaults`, `loadRequest`, `evaluateJavaScript`

**Dynamic**
- Tools: Frida, objection, MobSF, Burp/mitmproxy
- Jailbroken or instrumented device; bypass jailbreak detection and pinning via objection/Frida
- Inspect Keychain, files, pasteboard at runtime

## Key Vulnerabilities

### Insecure Storage

- Sensitive data in NSUserDefaults/plist/Core Data in cleartext
- Keychain items with weak accessibility (`kSecAttrAccessibleAlways`) readable when locked/backed up
- Data without `NSFileProtectionComplete` readable from backups/forensics
- Secrets in logs, crash reports, and app snapshots (no privacy screen on background)
- Sensitive data left on the system pasteboard

### URL Scheme / Universal Link Abuse

- Custom URL schemes invoking sensitive actions without validating the caller
- Deep links reaching authenticated screens without auth checks
- Universal Link / associated-domain misconfig allowing hijack
- Parameter injection through scheme handlers

### WebView Vulnerabilities

- Loading untrusted content → XSS in app context (load skill `xss`)
- `WKScriptMessageHandler` bridges exposing native functionality to JS
- `allowFileAccessFromFileURLs`/`allowUniversalAccess` enabling local file reads
- Legacy UIWebView weaknesses

### Transport Security

- ATS disabled (`NSAllowsArbitraryLoads=true`) allowing cleartext/weak TLS
- Missing/weak certificate pinning; bypassable via objection
- API authorization flaws (load skill `mobile_api`)

### Runtime / Anti-Tamper

- No jailbreak detection or trivially bypassable detection
- No anti-hooking/anti-debug; secrets recoverable at runtime
- Biometric (Face/Touch ID) not bound to Keychain via `SecAccessControl` (bypassable)

### Cryptography & Auth

- Hardcoded keys/secrets in the binary
- Weak modes/custom crypto; keys not protected by Secure Enclave
- Session/JWT handling flaws (load skills `authentication_jwt`, `session_management`)

## Testing Methodology

1. **Acquire & analyze** - Decrypt IPA; review Info.plist (schemes, ATS, associated domains), class-dump
2. **Static secrets** - Search binary/resources for keys, endpoints, certs
3. **Storage** - Inspect Keychain accessibility, files/Data Protection, pasteboard, snapshots, logs
4. **URL/Universal links** - Invoke schemes/links to reach protected actions; test validation
5. **WebView** - Review JS message handlers, file access, untrusted content loading
6. **Network** - Check ATS, bypass pinning, test API authz
7. **Runtime** - Bypass jailbreak detection, hook with Frida, verify biometric/Keychain binding

## Validation

1. Demonstrate the issue with concrete steps (objection/Frida commands or crafted URL)
2. Show extracted Keychain/file data, bypassed auth, or triggered action
3. Tie WebView/file findings to real data access or code execution in app context
4. Document plist entries, scheme URLs, file paths, and commands

## False Positives

- Keychain items with appropriate accessibility (`...ThisDeviceOnly`, `...WhenUnlocked`)
- Files protected with `NSFileProtectionComplete` unreadable from backups
- URL schemes that validate input and enforce auth
- Pinning that holds (interception fails) and ATS properly enforced
- Jailbreak detection that meaningfully impedes (note effort, not absolute)

## Impact

- Local data theft (Keychain secrets, tokens, PII) and account takeover
- Unauthorized actions via URL schemes/links and JS bridges
- MitM and tampering where ATS/pinning are weak
- Data access/code execution through WebView

## Pro Tips

1. Info.plist (URL schemes, ATS exceptions, associated domains) maps the surface quickly
2. Check Keychain accessibility classes — `Always`/`AlwaysThisDeviceOnly` are red flags
3. objection automates pinning and jailbreak-detection bypass plus storage inspection
4. Bind biometric auth to the Keychain via `SecAccessControl`; otherwise it is bypassable
5. App snapshots and pasteboard leak sensitive data — test backgrounding behavior
6. Universal Link / associated-domain misconfig can enable link hijacking
7. Most business-logic bugs are server-side — pair with `mobile_api`

## Summary

iOS risk centers on local storage protection (Keychain/Data Protection), URL-scheme and link handling, WebView bridges, and transport security. Analyze the decrypted binary and Info.plist, verify on-device data protection and caller validation, and confirm that anti-tamper and pinning meaningfully resist instrumentation.
