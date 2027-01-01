import pytest

from modules.scanner.source_scan import SourceFile, scan_files, scan_source


def _scan(content: str, path: str = "Example.java", **kwargs):
    return scan_source(SourceFile(path=path, content=content), **kwargs)


class TestWeakHash:
    def test_md5_is_reported(self):
        findings = _scan(
            'MessageDigest md = MessageDigest.getInstance("MD5");'
        )
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-328"
        assert findings[0].category == "hash"

    def test_sha1_is_reported(self):
        findings = _scan('hashlib.sha1(data)', path="app.py")
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-328"

    def test_sha256_is_not_reported(self):
        findings = _scan(
            'MessageDigest md = MessageDigest.getInstance("SHA-256");'
        )
        assert findings == []

    def test_commented_md5_is_not_reported(self):
        findings = _scan('// MessageDigest.getInstance("MD5");')
        assert findings == []

    def test_property_resolution_finds_md5(self):
        source = """
        Properties props = new Properties();
        String algorithm = props.getProperty("hashAlg1", "SHA512");
        MessageDigest md = MessageDigest.getInstance(algorithm);
        """
        findings = _scan(source, properties={"hashAlg1": "MD5"})
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-328"

    def test_property_resolution_accepts_sha256(self):
        source = """
        String algorithm = props.getProperty("hashAlg1", "SHA512");
        MessageDigest md = MessageDigest.getInstance(algorithm);
        """
        findings = _scan(source, properties={"hashAlg1": "SHA-256"})
        assert findings == []


class TestWeakCrypto:
    def test_des_is_reported(self):
        findings = _scan(
            'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");'
        )
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-327"

    def test_ecb_is_reported(self):
        findings = _scan('Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");')
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-327"

    def test_aes_gcm_is_not_reported(self):
        findings = _scan('Cipher c = Cipher.getInstance("AES/GCM/NoPadding");')
        assert findings == []

    def test_rsa_oaep_is_not_reported(self):
        findings = _scan(
            'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-512AndMGF1Padding");'
        )
        assert findings == []

    def test_property_resolution_finds_des(self):
        source = """
        String algorithm = props.getProperty("cryptoAlg1", "AES/GCM/NoPadding");
        Cipher c = Cipher.getInstance(algorithm);
        """
        findings = _scan(source, properties={"cryptoAlg1": "DES/ECB/PKCS5Padding"})
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-327"


class TestWeakRandom:
    def test_java_random_near_a_token_is_reported(self):
        source = """
        float rand = new java.util.Random().nextFloat();
        String rememberMeKey = Float.toString(rand);
        """
        findings = _scan(source)
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-330"

    def test_securerandom_is_not_reported(self):
        source = """
        byte[] randomBytes = new byte[40];
        SecureRandom secureRandomGenerator = SecureRandom.getInstance("SHA1PRNG");
        secureRandomGenerator.nextBytes(randomBytes);
        String rememberMeKey = Base64.encode(randomBytes);
        """
        findings = _scan(source)
        assert findings == []

    def test_random_without_security_context_is_not_reported(self):
        findings = _scan("double value = Math.random();")
        assert findings == []


class TestTrustBoundary:
    def test_user_input_written_to_session_is_reported(self):
        source = """
        String param = request.getParameter("x");
        String bar = param;
        request.getSession().putValue("userid", bar);
        """
        findings = _scan(source)
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-501"

    def test_fixed_value_written_to_session_is_not_reported(self):
        source = """
        String bar = "safe!";
        request.getSession().putValue("userid", bar);
        """
        findings = _scan(source)
        assert findings == []

    def test_user_controlled_attribute_name_is_reported(self):
        source = """
        String param = request.getParameter("x");
        request.getSession().setAttribute(param, "10340");
        """
        findings = _scan(source)
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-501"


class TestSourceScanRoute:
    @pytest.mark.asyncio
    async def test_route_returns_a_finding_and_counts(self):
        from api.routes.source_scan import (
            SourceFileModel,
            SourceScanRequest,
            run_source_scan,
        )

        body = SourceScanRequest(
            files=[
                SourceFileModel(
                    path="A.java",
                    content='MessageDigest.getInstance("MD5");',
                )
            ]
        )
        result = await run_source_scan(body)
        assert result["total"] == 1
        assert result["scanned_files"] == 1
        assert result["findings"][0]["cwe"] == "CWE-328"


class TestBatchAndDedupe:
    def test_batch_counts_files_and_findings(self):
        result = scan_files(
            [
                SourceFile("A.java", 'MessageDigest.getInstance("MD5");'),
                SourceFile("B.java", 'Cipher.getInstance("DES/ECB/PKCS5Padding");'),
                SourceFile("C.java", "class C {}"),
            ]
        )
        assert result.scanned_files == 3
        assert result.total == 2
        assert {finding.cwe for finding in result.findings} == {
            "CWE-328",
            "CWE-327",
        }

    def test_same_rule_on_same_line_is_deduped(self):
        result = scan_files(
            [
                SourceFile(
                    "A.java",
                    'MessageDigest.getInstance("MD5"); MessageDigest.getInstance("MD5");',
                )
            ]
        )
        assert result.total == 1

    def test_oversized_file_is_skipped(self, monkeypatch):
        import modules.scanner.source_scan as source_scan

        monkeypatch.setattr(source_scan, "MAX_FILE_BYTES", 10)
        result = scan_files([SourceFile("A.java", "x" * 20)])
        assert result.scanned_files == 0
        assert result.skipped_files
