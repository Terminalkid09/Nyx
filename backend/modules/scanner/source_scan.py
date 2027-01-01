"""Bounded, text-only source review for issues a black-box scan cannot see.

The OWASP Benchmark's weak-hash and weak-crypto cases write the digest or
ciphertext to ``testfiles/passwordFile.txt`` and never return it over HTTP; the
vulnerable and safe responses are identical. No DAST probe can distinguish
them. This module is the source-assisted half of the scanner: callers send
source text (never a path the backend opens), and the review reports weak hash,
weak cryptography, weak randomness and trust-boundary sinks.

The rules are intentionally conservative and language-aware. They do not try
to be a compiler: a finding is a review lead with a line number, not proof.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 50
MAX_TOTAL_BYTES = 5_000_000

_LANGUAGE_BY_EXT = {
    ".java": "java",
    ".kt": "kotlin",
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".jsx": "javascript",
    ".php": "php",
    ".cs": "csharp",
    ".go": "go",
    ".rb": "ruby",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
}

_CATEGORY_ALIASES = {
    "hash": "hash",
    "weak_hash": "hash",
    "crypto": "crypto",
    "weak_crypto": "crypto",
    "weak_random": "random",
    "weak_randomness": "random",
    "random": "random",
    "trust": "trust",
    "trust_boundary": "trust",
}

# A line is a comment when its first non-space characters are a comment
# opener. Inline comments are left alone: the algorithm name inside a string
# is exactly what these rules need to see.
_COMMENT_PREFIXES = ("//", "#", "/*", "*", "<!--", "--")


@dataclass(frozen=True)
class SourceFile:
    path: str
    content: str
    language: str | None = None


@dataclass
class SourceFinding:
    rule_id: str
    category: str
    cwe: str
    severity: str
    title: str
    description: str
    path: str
    line: int
    evidence: str
    confidence: str
    remediation: str = ""


@dataclass
class SourceScanResult:
    findings: list[SourceFinding]
    scanned_files: int
    skipped_files: list[str]
    total: int


def detect_language(path: str, content: str = "") -> str:
    lower = (path or "").lower()
    for ext, language in _LANGUAGE_BY_EXT.items():
        if lower.endswith(ext):
            return language
    if re.search(r"\bpackage\s+[\w.]+\s*;", content):
        return "java"
    if re.search(r"^\s*(?:def|class)\s+\w+.*:", content, re.MULTILINE):
        return "python"
    if "<?php" in content:
        return "php"
    if re.search(r"\b(?:using\s+System|namespace\s+\w+)\s*;", content):
        return "csharp"
    if re.search(r"^\s*package\s+\w+", content, re.MULTILINE):
        return "go"
    return "text"


def _normalise_categories(categories: list[str] | None) -> set[str] | None:
    if not categories:
        return None
    normalised = {
        _CATEGORY_ALIASES.get(str(item).strip().lower(), str(item).strip().lower())
        for item in categories
    }
    return normalised or None


def _code_lines(content: str) -> list[tuple[int, str]]:
    """Return non-comment lines with their original numbers.

    Block comments are tracked across lines so a commented-out weak call does
    not become a finding. Line comments are skipped only when they start the
    line; a trailing comment cannot hide a real call from the regex.
    """
    lines: list[tuple[int, str]] = []
    in_block = False
    for number, raw in enumerate(content.splitlines(), start=1):
        stripped = raw.strip()
        if in_block:
            if "*/" in stripped or "-->" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*") or stripped.startswith("<!--"):
            if ("*/" not in stripped and "-->" not in stripped):
                in_block = True
            continue
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        lines.append((number, raw))
    return lines


def _resolve_lines(
    lines: list[tuple[int, str]], properties: dict[str, str]
) -> list[tuple[int, str, str]]:
    """Resolve simple string constants and ``getProperty`` calls per line.

    The benchmark loads the algorithm from ``benchmark.properties`` and passes
    it to ``Cipher.getInstance(algorithm)``. Resolving that one level is enough
    to see whether the algorithm is MD5/DES or SHA-256/AES/GCM, and it keeps
    the original line number and evidence.
    """
    consts: dict[str, str] = {}
    property_pattern = re.compile(
        r'\b(?:String|var|let|const)\s+(\w+)\s*=\s*[^;]*?getProperty\s*'
        r'\(\s*"([^"]+)"\s*(?:,\s*"([^"]*)"\s*)?\)',
        re.IGNORECASE,
    )
    literal_pattern = re.compile(
        r'\b(?:String|var|let|const)\s+(\w+)\s*=\s*"([^"]*)"\s*;'
    )
    for _, line in lines:
        match = property_pattern.search(line)
        if match:
            consts[match.group(1)] = properties.get(
                match.group(2), match.group(3) or ""
            )
            continue
        match = literal_pattern.search(line)
        if match:
            consts[match.group(1)] = match.group(2)

    resolved: list[tuple[int, str, str]] = []
    for number, original in lines:
        text = re.sub(
            r'getProperty\s*\(\s*"([^"]+)"\s*(?:,\s*"([^"]*)"\s*)?\)',
            lambda match: '"'
            + properties.get(match.group(1), match.group(2) or "")
            + '"',
            original,
        )

        def replace_variable(match: re.Match[str]) -> str:
            variable = match.group(2)
            if variable in consts:
                return f'{match.group(1)}"{consts[variable]}"{match.group(3)}'
            return match.group(0)

        text = re.sub(
            r'(getInstance\s*\(\s*)(\w+)(\s*\))', replace_variable, text
        )
        resolved.append((number, original, text))
    return resolved


def _finding(
    *,
    rule_id: str,
    category: str,
    cwe: str,
    severity: str,
    title: str,
    description: str,
    path: str,
    line: int,
    evidence: str,
    confidence: str,
    remediation: str,
) -> SourceFinding:
    return SourceFinding(
        rule_id=rule_id,
        category=category,
        cwe=cwe,
        severity=severity,
        title=title,
        description=description,
        path=path,
        line=line,
        evidence=evidence.strip()[:500],
        confidence=confidence,
        remediation=remediation,
    )


_HASH_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(
            r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-?1)["\']',
            re.IGNORECASE,
        ),
        "hash.java.weak_digest",
        "MD5 or SHA-1 passed to MessageDigest",
    ),
    (
        re.compile(r'\bDigestUtils\.(?:md5|sha1)(?:Hex)?\s*\(', re.IGNORECASE),
        "hash.java.digestutils",
        "DigestUtils MD5/SHA-1 helper",
    ),
    (
        re.compile(r'\bhashlib\.(?:md5|sha1)\s*\(', re.IGNORECASE),
        "hash.python.hashlib",
        "hashlib MD5/SHA-1 constructor",
    ),
    (
        re.compile(
            r'\bhashlib\.new\s*\(\s*["\'](?:md5|sha1)["\']', re.IGNORECASE
        ),
        "hash.python.hashlib_new",
        "hashlib.new with MD5/SHA-1",
    ),
    (
        re.compile(
            r'\bcreateHash\s*\(\s*["\'](?:md5|sha1)["\']', re.IGNORECASE
        ),
        "hash.node.createhash",
        "crypto.createHash with MD5/SHA-1",
    ),
    (
        re.compile(r'\bCrypto\.Hash\.(?:MD5|SHA1)\b', re.IGNORECASE),
        "hash.pycryptodome",
        "PyCryptodome MD5/SHA-1",
    ),
)

_PHP_HASH = re.compile(r'\b(?:md5|sha1)\s*\(', re.IGNORECASE)

_WEAK_CRYPTO = re.compile(
    r"\b(?:DES|DESede|RC2|RC4|Blowfish|IDEA|SEED)\b", re.IGNORECASE
)
_ECB_MODE = re.compile(r"\bECB\b|MODE_ECB|[-_]ecb\b", re.IGNORECASE)
_CRYPTO_CONTEXT = re.compile(
    r"Cipher|createCipher|createDecipher|EVP_|Crypto\.Cipher|MODE_", re.IGNORECASE
)
_SAFE_CRYPTO = re.compile(
    r"OAEP|GCM|CCM|ChaCha20|Poly1305|AES/CBC|AES/CFB|AES/OFB|"
    r"Crypto\.Cipher\.AES|MODE_GCM|MODE_CCM",
    re.IGNORECASE,
)

_WEAK_RANDOM = re.compile(
    r"java\.util\.Random|java\.lang\.Math\.random|Math\.random\s*\(|"
    r"\bnew\s+Random\s*\(|random\.(?:random|randint|choice|randrange)\s*\(|"
    r"\bmt_rand\s*\(|\brand\s*\(",
    re.IGNORECASE,
)
_SAFE_RANDOM = re.compile(
    r"SecureRandom|secrets\.|os\.urandom|SystemRandom|randomBytes|"
    r"gen_random_bytes|uuid4|UUID\.randomUUID",
    re.IGNORECASE,
)
_SECURITY_CONTEXT = re.compile(
    r"token|secret|password|passwd|session|cookie|csrf|otp|nonce|reset|"
    r"remember|auth|salt|\biv\b|verification|api[_-]?key|verification",
    re.IGNORECASE,
)

_TAINT_SOURCE = re.compile(
    r"getParameter|getParameterMap|getParameterValues|getHeader|getHeaders|"
    r"getCookies|getQueryString|getInputStream|"
    r"request\.(?:args|form|json|values|GET|POST|cookies)|"
    r"req\.(?:body|query|params|cookies)|"
    r"\$_(?:GET|POST|REQUEST|COOKIE)",
    re.IGNORECASE,
)
_ASSIGNMENT = re.compile(
    r"\b(?:String|var|let|const)?\s*([A-Za-z_]\w*)\s*=\s*([^;]+);"
)
_SESSION_SINK = re.compile(
    r"(?:setAttribute|putValue|set\s*\(|"
    r"\bsession\s*\[[^\]]+\]\s*=|"
    r"\breq\.session\.[\w\[\]\"']+\s*=|"
    r"\$_SESSION\s*\[[^\]]+\]\s*=)",
    re.IGNORECASE,
)
_SET_ATTRIBUTE = re.compile(
    r"(?:setAttribute|putValue)\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)",
    re.IGNORECASE,
)
_DIRECT_SESSION_ASSIGNMENT = re.compile(
    r"(?:session\s*\[[^\]]+\]|req\.session\.[\w\[\]\"']+|\$_SESSION\s*\[[^\]]+\])"
    r"\s*=\s*([^;]+);",
    re.IGNORECASE,
)


def _scan_hash(path: str, language: str, lines: list[tuple[int, str, str]]) -> list[SourceFinding]:
    findings: list[SourceFinding] = []
    for number, original, text in lines:
        matched: tuple[str, str] | None = None
        for pattern, rule_id, reason in _HASH_RULES:
            if pattern.search(text):
                matched = (rule_id, reason)
                break
        if matched is None and language == "php" and _PHP_HASH.search(text):
            matched = ("hash.php.md5", "PHP md5()/sha1() call")
        if matched is None:
            continue
        findings.append(
            _finding(
                rule_id=matched[0],
                category="hash",
                cwe="CWE-328",
                severity="medium",
                title="Weak hash algorithm",
                description=(
                    "The source uses MD5 or SHA-1 for a digest. These algorithms "
                    "are not collision-resistant and are unsuitable for "
                    "passwords, signatures or integrity checks."
                ),
                path=path,
                line=number,
                evidence=original,
                confidence="firm",
                remediation=(
                    "Use SHA-256/384/512 for integrity, and a password hash "
                    "(argon2id, bcrypt, scrypt or PBKDF2) for passwords."
                ),
            )
        )
    return findings


def _scan_crypto(path: str, lines: list[tuple[int, str, str]]) -> list[SourceFinding]:
    findings: list[SourceFinding] = []
    for index, (number, original, text) in enumerate(lines):
        previous = lines[index - 1][2] if index else ""
        window = f"{previous} {text}"
        if not _CRYPTO_CONTEXT.search(window):
            continue
        if _SAFE_CRYPTO.search(text) and not _ECB_MODE.search(text):
            continue
        weak_algorithm = _WEAK_CRYPTO.search(text)
        weak_ecb = _ECB_MODE.search(text) and not re.search(
            r"OAEP|GCM|CCM", text, re.IGNORECASE
        )
        if not weak_algorithm and not weak_ecb:
            continue
        reason = (
            "ECB mode or a broken/legacy algorithm is used for encryption"
            if weak_ecb or weak_algorithm
            else "weak cryptography"
        )
        findings.append(
            _finding(
                rule_id="crypto.weak_algorithm",
                category="crypto",
                cwe="CWE-327",
                severity="high",
                title="Weak cryptography",
                description=(
                    f"The source uses {reason}. DES/3DES/RC4 and ECB mode are "
                    "not safe for new designs; RSA PKCS#1 v1.5 has known "
                    "padding-oracle risks."
                ),
                path=path,
                line=number,
                evidence=original,
                confidence="firm",
                remediation=(
                    "Use AES-GCM or ChaCha20-Poly1305 with a random nonce and "
                    "a managed key; use RSA-OAEP where RSA is required."
                ),
            )
        )
    return findings


def _scan_random(path: str, lines: list[tuple[int, str, str]]) -> list[SourceFinding]:
    findings: list[SourceFinding] = []
    for index, (number, original, text) in enumerate(lines):
        if _SAFE_RANDOM.search(text):
            continue
        if not _WEAK_RANDOM.search(text):
            continue
        window = " ".join(
            item[2] for item in lines[max(0, index - 3) : index + 2]
        )
        if not _SECURITY_CONTEXT.search(window):
            continue
        findings.append(
            _finding(
                rule_id="random.weak_api",
                category="random",
                cwe="CWE-330",
                severity="medium",
                title="Weak randomness used for a security value",
                description=(
                    "The source uses a non-cryptographic random generator near "
                    "a token, session, cookie or password value. Predictable "
                    "values enable guessing and session hijacking."
                ),
                path=path,
                line=number,
                evidence=original,
                confidence="firm",
                remediation=(
                    "Use a CSPRNG: SecureRandom on the JVM, secrets/os.urandom "
                    "in Python, crypto.randomBytes in Node, or the platform's "
                    "cryptographic RNG."
                ),
            )
        )
    return findings


def _tainted_variables(lines: list[tuple[int, str, str]]) -> set[str]:
    """Propagate simple one-hop aliases from request sources.

    This is deliberately not a full dataflow engine. It catches the common
    ``param -> bar -> session`` shape and leaves a reviewable lead, while a
    constant assignment (``bar = "safe"``) does not become tainted.
    """
    tainted: set[str] = set()
    assignments: list[tuple[str, str]] = []
    for _, _, text in lines:
        for match in _ASSIGNMENT.finditer(text):
            assignments.append((match.group(1), match.group(2)))
    for _ in range(3):
        for name, expression in assignments:
            if _TAINT_SOURCE.search(expression):
                tainted.add(name)
                continue
            if any(
                re.search(rf"\b{re.escape(variable)}\b", expression)
                for variable in tainted
            ) and not re.match(r"\s*[\"']", expression):
                tainted.add(name)
    return tainted


def _is_tainted(expression: str, tainted: set[str]) -> bool:
    stripped = expression.strip()
    if not stripped or stripped.startswith(("'", '"')):
        return False
    if _TAINT_SOURCE.search(stripped):
        return True
    return any(
        re.search(rf"\b{re.escape(variable)}\b", stripped) for variable in tainted
    )


def _scan_trust(path: str, lines: list[tuple[int, str, str]]) -> list[SourceFinding]:
    findings: list[SourceFinding] = []
    tainted = _tainted_variables(lines)
    for number, original, text in lines:
        if not _SESSION_SINK.search(text):
            continue
        attribute = _SET_ATTRIBUTE.search(text)
        if attribute:
            name, value = attribute.group(1), attribute.group(2)
            if _is_tainted(name, tainted) or _is_tainted(value, tainted):
                findings.append(
                    _finding(
                        rule_id="trust.session_user_input",
                        category="trust",
                        cwe="CWE-501",
                        severity="high",
                        title="User input written into the session",
                        description=(
                            "A request value is stored directly in a session "
                            "attribute. Later code that trusts the session "
                            "crosses the client/server trust boundary."
                        ),
                        path=path,
                        line=number,
                        evidence=original,
                        confidence="firm",
                        remediation=(
                            "Store server-derived values in the session, or "
                            "validate and canonicalise the input against an "
                            "allow-list before use."
                        ),
                    )
                )
                continue
        direct = _DIRECT_SESSION_ASSIGNMENT.search(text)
        if direct and _is_tainted(direct.group(1), tainted):
            findings.append(
                _finding(
                    rule_id="trust.session_user_input",
                    category="trust",
                    cwe="CWE-501",
                    severity="high",
                    title="User input written into the session",
                    description=(
                        "A request value is assigned directly to a session "
                        "slot; later code may treat client data as trusted."
                    ),
                    path=path,
                    line=number,
                    evidence=original,
                    confidence="firm",
                    remediation=(
                        "Store server-derived values in the session, or "
                        "validate and canonicalise the input against an "
                        "allow-list before use."
                    ),
                )
            )
    return findings


def scan_source(
    source_file: SourceFile,
    *,
    categories: list[str] | None = None,
    properties: dict[str, str] | None = None,
) -> list[SourceFinding]:
    """Analyze one source file and return deduplicated findings."""
    language = source_file.language or detect_language(
        source_file.path, source_file.content
    )
    selected = _normalise_categories(categories)
    lines = _code_lines(source_file.content)
    resolved = _resolve_lines(lines, properties or {})
    findings: list[SourceFinding] = []
    if selected is None or "hash" in selected:
        findings.extend(_scan_hash(source_file.path, language, resolved))
    if selected is None or "crypto" in selected:
        findings.extend(_scan_crypto(source_file.path, resolved))
    if selected is None or "random" in selected:
        findings.extend(_scan_random(source_file.path, resolved))
    if selected is None or "trust" in selected:
        findings.extend(_scan_trust(source_file.path, resolved))

    deduped: list[SourceFinding] = []
    seen: set[tuple[str, str, int]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def scan_files(
    files: list[SourceFile],
    *,
    categories: list[str] | None = None,
    properties: dict[str, str] | None = None,
) -> SourceScanResult:
    """Analyze a bounded batch of caller-supplied source files."""
    findings: list[SourceFinding] = []
    skipped: list[str] = []
    total_bytes = 0
    scanned = 0
    for source_file in files[:MAX_FILES]:
        encoded = source_file.content.encode("utf-8", errors="replace")
        if len(encoded) > MAX_FILE_BYTES:
            skipped.append(f"{source_file.path}: file exceeds {MAX_FILE_BYTES} bytes")
            continue
        if total_bytes + len(encoded) > MAX_TOTAL_BYTES:
            skipped.append("batch exceeds the total source size limit")
            break
        total_bytes += len(encoded)
        scanned += 1
        findings.extend(
            scan_source(
                source_file, categories=categories, properties=properties
            )
        )
    return SourceScanResult(
        findings=findings,
        scanned_files=scanned,
        skipped_files=skipped,
        total=len(findings),
    )
