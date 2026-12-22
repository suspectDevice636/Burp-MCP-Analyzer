"""OWASP MASVS v2.1.0 for iOS engagements: finding tags and a testing checklist.

Control IDs and statements are from the OWASP Mobile Application Security Verification Standard,
(c) The OWASP Foundation, licensed CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/).
The "how to check" steps are this project's own short summaries, guided by the MASTG iOS test list.
They are a starting point, not the full test procedure: follow each control's link for that.

Finding tags are derived from the finding type, so only types with an honest match get one.
Backend API problems (IDOR, injection, ...) are tracked with their WSTG tags instead.
"""

VERSION = "2.1.0"
URL = "https://mas.owasp.org/MASVS/controls/{}/"
MANUAL_STATUSES = ("", "tested", "na")
OPEN_STATUSES = ("candidate", "confirmed", "reported")

# category code -> (name, [(number, statement, [how to check])])
CATEGORIES = {
    "STORAGE": ("Storage", [
        (1, "The app securely stores sensitive data.", [
            "After logging in and using the app, look through its sandbox: Library/Preferences plists, Documents, Library/Caches and any SQLite, Realm or Core Data files (objection or SSH on a test device).",
            "Dump the Keychain items (objection: ios keychain dump) and note their accessibility class. Tokens should not be in NSUserDefaults or plain files.",
            "Check the data protection class of files that hold personal data.",
        ]),
        (2, "The app prevents leakage of sensitive data.", [
            "Watch the device log while using the app (idevicesyslog or Console) for tokens, passwords and personal data.",
            "Check what is cached: Cache.db (URL responses), cookies, the keyboard cache, and pasteboard use on sensitive fields.",
            "Check whether sensitive files are included in backups, and what App Group containers share with other apps.",
        ]),
    ]),
    "CRYPTO": ("Cryptography", [
        (1, "The app employs current strong cryptography and uses it according to industry best practices.", [
            "Look for MD5, SHA1, DES, 3DES, RC4 or ECB mode in MobSF's results, and check what they protect.",
            "Check that security-relevant random values come from SecRandomCopyBytes or CryptoKit, not rand or srand.",
        ]),
        (2, "The app performs key management according to industry best practices.", [
            "Search the unzipped app (plists, JSON, JavaScript bundles, binary strings) for hardcoded keys, secrets and private key blocks.",
            "Check that keys are generated on the device and kept in the Keychain or Secure Enclave, not derived from fixed values.",
        ]),
    ]),
    "AUTH": ("Authentication and authorization", [
        (1, "The app uses secure authentication and authorization protocols and follows the relevant best practices.", [
            "In Burp, check token lifetime, refresh and revocation, and that logout invalidates the token on the server.",
            "Replay requests with no token and with another user's token (authorization is enforced by the backend).",
            "For OAuth logins, check for PKCE and that the redirect cannot be captured by another app's URL scheme.",
        ]),
        (2, "The app performs local authentication securely according to the platform best practices.", [
            "If there is Face ID, Touch ID or a PIN, try to bypass it (objection: ios ui biometrics_bypass).",
            "Biometrics should release a Keychain item with access control, not just return true from LAContext.",
            "Enroll a new finger or face and check that previously protected data needs re-authentication.",
        ]),
        (3, "The app secures sensitive operations with additional authentication.", [
            "Identify sensitive actions (payments, changing email or password, viewing secrets) and check they ask again.",
            "Check the server enforces the step-up, not only the app's screen.",
        ]),
    ]),
    "NETWORK": ("Network communication", [
        (1, "The app secures all network traffic according to the current best practices.", [
            "Read NSAppTransportSecurity in Info.plist: note NSAllowsArbitraryLoads and per-domain exceptions.",
            "Look for plain http:// requests, and check TLS settings with nscurl --ats-diagnostics against the app's hosts.",
            "With Burp's CA NOT trusted on the device, the app should refuse to connect through the proxy.",
        ]),
        (2, "The app performs identity pinning for all remote endpoints under the developer's control.", [
            "With Burp's CA trusted, see whether traffic is visible. If it is, those hosts are not pinned.",
            "If it is pinned, check whether it can be bypassed (objection: ios sslpinning disable) and that all first-party hosts are covered.",
        ]),
    ]),
    "PLATFORM": ("Platform interaction", [
        (1, "The app uses IPC mechanisms securely.", [
            "List custom URL schemes (CFBundleURLTypes) and universal links; open each with crafted parameters and see what the app does without confirmation.",
            "Check app extensions, share sheets and the general pasteboard for sensitive data.",
        ]),
        (2, "The app uses WebViews securely.", [
            "Find where WebViews load content: can a deep link or server value choose the URL?",
            "Check JavaScript bridges (message handlers) and file URL access; anything a loaded page can call is attack surface.",
        ]),
        (3, "The app uses the user interface securely.", [
            "Background the app on a sensitive screen and check the app switcher snapshot.",
            "Check password and card fields are masked and have autocorrect off.",
        ]),
    ]),
    "CODE": ("Code quality", [
        (1, "The app requires an up-to-date platform version.", [
            "Read MinimumOSVersion in Info.plist and compare it with currently supported iOS releases.",
        ]),
        (2, "The app has a mechanism for enforcing app updates.", [
            "Look for a forced-update check (a version call at launch) and whether it can be skipped or tampered with in Burp.",
        ]),
        (3, "The app only uses software components without known vulnerabilities.", [
            "List bundled frameworks and their versions (the Frameworks folder, MobSF) and check them for known CVEs.",
        ]),
        (4, "The app validates and sanitizes all untrusted inputs.", [
            "Send crafted input through deep links, files opened in the app, QR codes and server responses.",
            "Check build protections on the binary: PIE, stack canaries and ARC (MobSF, or otool -hv and otool -Iv).",
        ]),
    ]),
    "RESILIENCE": ("Resilience", [
        (1, "The app validates the integrity of the platform.", [
            "Run it on a jailbroken device: is it detected, and can the check be bypassed (objection: ios jailbreak disable)?",
        ]),
        (2, "The app implements anti-tampering mechanisms.", [
            "Re-sign a modified copy and see whether it still runs.",
            "Check entitlements (codesign -d --entitlements -): get-task-allow should be false in a release build.",
        ]),
        (3, "The app implements anti-static analysis mechanisms.", [
            "Check whether debug symbols, verbose class names, test code or debug menus are left in the build.",
        ]),
        (4, "The app implements anti-dynamic analysis techniques.", [
            "Attach a debugger or Frida and see whether the app notices or reacts.",
        ]),
    ]),
    "PRIVACY": ("Privacy", [
        (1, "The app minimizes access to sensitive data and resources.", [
            "Compare the permissions requested in Info.plist and the entitlements with what features actually need.",
        ]),
        (2, "The app prevents identification of the user.", [
            "In Burp, look for advertising or hardware identifiers, especially sent to third parties.",
        ]),
        (3, "The app is transparent about data collection and usage.", [
            "Read PrivacyInfo.xcprivacy and the usage description strings, and compare them with the traffic and the App Store privacy label.",
            "Check for contact with tracking domains before consent.",
        ]),
        (4, "The app offers user control over their data.", [
            "Check that the user can withdraw consent and delete their account and data, and that it takes effect.",
        ]),
    ]),
}

CONTROLS = {f"MASVS-{code}-{n}": text for code, (_, items) in CATEGORIES.items() for n, text, _ in items}

TAGS = {
    "secret_exposure": ["MASVS-STORAGE-1"],
    "url_sensitive_data": ["MASVS-STORAGE-2"],
    "cache_control_missing": ["MASVS-STORAGE-2"],
    "jwt_alg_none": ["MASVS-AUTH-1", "MASVS-CRYPTO-1"],
    "long_lived_token": ["MASVS-AUTH-1"],
    "auth_issue": ["MASVS-AUTH-1"],
    "unauthenticated_access": ["MASVS-AUTH-1"],
    "session_not_rotated": ["MASVS-AUTH-1"],
    "device_data_sent": ["MASVS-PRIVACY-1"],
}


def labels(ftype: str) -> list[dict]:
    return [{"id": t, "name": CONTROLS[t]} for t in TAGS.get(ftype, [])]


def types_for(control: str) -> set[str]:
    return {ftype for ftype, ids in TAGS.items() if control in ids}


def build_view(findings: list[dict], notes: dict[str, dict]) -> dict:
    """Checklist status per control. Nothing is ever marked clear automatically: passive traffic
    analysis cannot show that a mobile control is met."""
    summary = {"findings": 0, "tested": 0, "na": 0, "untested": 0}
    cats = []
    for code, (name, items) in CATEGORIES.items():
        rows = []
        for n, statement, how in items:
            cid = f"MASVS-{code}-{n}"
            types = types_for(cid)
            open_n = sum(f["type"] in types and f["status"] in OPEN_STATUSES for f in findings)
            manual = notes.get(cid, {"status": "", "note": ""})
            status = "findings" if open_n else manual["status"] or "untested"
            summary[status] += 1
            rows.append({"id": cid, "statement": statement, "how": how, "url": URL.format(cid),
                         "open": open_n, "manual": manual, "status": status})
        cats.append({"code": code, "name": name, "controls": rows})
    return {"version": VERSION, "summary": summary, "categories": cats}
