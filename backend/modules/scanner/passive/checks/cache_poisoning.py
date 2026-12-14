from modules.scanner.base_check import BaseCheck, CheckResult


class CachePoisoningCheck(BaseCheck):
    name = "cache_poisoning"

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        results = []
        headers = event.get("headers", {}) or {}
        headers_lower = {k.lower(): str(v) for k, v in headers.items()}

        x_cache = headers_lower.get("x-cache", "")
        if x_cache and x_cache.lower() in ("hit", "miss", "hit from cloudfront", "hit from cloudflare"):
            results.append(CheckResult(
                triggered=True,
                severity="medium",
                title="Caching header present: X-Cache",
                description="Response includes X-Cache header indicating content is being cached, which could be leveraged for cache poisoning.",
                evidence=f"X-Cache: {x_cache}",
                remediation="Review caching configuration. Ensure cache keys include all relevant request attributes. Implement proper cache partitioning.",
                cwe="CWE-444",
            ))

        age = headers_lower.get("age", "")
        if age and age.isdigit() and int(age) > 0:
            results.append(CheckResult(
                triggered=True,
                severity="low",
                title="Cached response via Age header",
                description=f"Response has Age: {age}s, indicating it was served from cache.",
                evidence=f"Age: {age}",
                remediation="Ensure cache invalidation is properly configured for dynamic content.",
                cwe="CWE-444",
            ))

        cdn_headers = ["x-cf-cache-status", "cf-cache-status", "x-served-by",
                       "x-cache-hits", "x-amz-cf-pop", "x-akamai-stored"]
        for cdn_hdr in cdn_headers:
            val = headers_lower.get(cdn_hdr, "")
            if val:
                results.append(CheckResult(
                    triggered=True,
                    severity="low",
                    title=f"CDN caching header: {cdn_hdr}",
                    description=f"Response contains CDN cache header '{cdn_hdr}: {val}', indicating content delivery network caching.",
                    evidence=f"{cdn_hdr}: {val}",
                    remediation="Review CDN cache configuration to prevent cache poisoning attacks.",
                    cwe="CWE-444",
                ))

        content_type = headers_lower.get("content-type", "")
        is_dynamic = any(
            t in content_type for t in ["text/html", "application/json", "application/xml"]
        ) if content_type else True

        cache_control = headers_lower.get("cache-control", "").lower()
        # An absent Cache-Control is not evidence of cache poisoning; it is the
        # normal shape of many dynamic pages. Report only an explicit shared
        # cache directive that makes a dynamic response cacheable.
        if (
            is_dynamic
            and "no-store" not in cache_control
            and "no-cache" not in cache_control
            and "private" not in cache_control
            and ("public" in cache_control or "s-maxage" in cache_control)
        ):
            results.append(CheckResult(
                triggered=True,
                severity="low",
                title="Dynamic response marked as publicly cacheable",
                description="A dynamic response has an explicit shared-cache directive; verify the cache key includes the session and all request inputs.",
                evidence=f"Cache-Control: {cache_control}",
                remediation="Use 'Cache-Control: private, no-store' for authenticated/dynamic responses unless a reviewed shared cache is intended.",
                cwe="CWE-524",
            ))

        return results
