import re
from modules.scanner.base_check import BaseCheck, CheckResult


class MiscMassAssignmentCheck(BaseCheck):
    name = "misc_mass_assignment"

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        results = []
        # Never fall back to the response body: a page that mentions "role" is
        # not a request that mass-assigns it.
        body = event.get("request_body", "") or ""
        content_type = ""
        for key, value in (event.get("request_headers") or {}).items():
            if str(key).lower() == "content-type":
                content_type = str(value).lower()
                break
        if not body or not any(kind in content_type for kind in ("json", "form-urlencoded")):
            return results
        sensitive_params = ["role", "admin", "is_admin", "is_verified", "is_active", "is_superuser", "account_type", "permissions", "group", "user_type", "access_level", "privilege", "is_premium", "is_verified", "is_staff"]
        body_lower = body.lower()
        found_params = [p for p in sensitive_params if f'"{p}"' in body_lower or f'{p}=' in body_lower or f'{p}:' in body_lower]
        if found_params:
            results.append(CheckResult(
                triggered=True,
                severity="high",
                title="Mass assignment vulnerabilities",
                description=f"Sensitive parameters '{', '.join(found_params)}' found in request body. These can be used for mass assignment attacks if not protected.",
                evidence=f"Parameters found: {found_params}\nBody: {body[:500]}",
                remediation="Use DTOs (Data Transfer Objects) or whitelist allowed parameters. Never directly bind request body to model objects.",
                cwe="CWE-915",
            ))
        return results
