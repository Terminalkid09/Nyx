import httpx
from urllib.parse import urlparse

from modules.scanner.base_check import BaseCheck, CheckResult

_ALIAS_COUNT = 150
_DEPTH = 6


class ActiveGraphqlDepthCheck(BaseCheck):
    """Detect missing query depth/complexity limits (alias and depth bombing)."""

    name = "active_graphql_depth"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        parsed = urlparse(base_request.get("url", ""))
        if not parsed.scheme or not parsed.netloc:
            return results

        paths = ["/graphql", "/gql", "/api/graphql", "/v1/graphql"]
        if "graphql" in parsed.path.lower() and parsed.path not in paths:
            paths.insert(0, parsed.path)

        alias_query = (
            "{ " + " ".join(f"a{i}: __typename" for i in range(_ALIAS_COUNT)) + " }"
        )
        deep = "query { __schema { types { fields { type {"
        for _ in range(_DEPTH):
            deep += " fields { type {"
        deep += " name "
        deep += "} }" * _DEPTH
        deep += " } } } } }"

        headers = dict(base_request.get("headers") or {})
        headers["Content-Type"] = "application/json"
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        reported: set[str] = set()

        async with httpx.AsyncClient(verify=False, timeout=12) as client:
            for path in dict.fromkeys(paths):
                for query, title, cwe, kind in (
                    (
                        alias_query,
                        "GraphQL Alias Bombing Accepted",
                        "CWE-400",
                        "alias",
                    ),
                    (
                        deep,
                        "GraphQL Deep Query Accepted",
                        "CWE-770",
                        "depth",
                    ),
                ):
                    try:
                        resp = await client.post(
                            f"{base_url}{path}",
                            json={"query": query},
                            headers=headers,
                        )
                        body = resp.text
                        if (
                            resp.status_code == 200
                            and '"data"' in body
                            and '"errors"' not in body
                            and title not in reported
                        ):
                            reported.add(title)
                            results.append(
                                CheckResult(
                                    triggered=True,
                                    severity="medium",
                                    title=title,
                                    description=(
                                        f"The GraphQL endpoint at '{path}' accepted a "
                                        f"{kind}-bombing query without an error. "
                                        "Missing complexity limits allow CPU/memory exhaustion."
                                    ),
                                    evidence=(
                                        f"Path: {path}\nKind: {kind}\n"
                                        f"Response snippet: {body[:300]}"
                                    ),
                                    remediation=(
                                        "Enforce query depth/complexity limits, a maximum "
                                        "alias count and per-client cost budgets."
                                    ),
                                    cwe=cwe,
                                )
                            )
                    except Exception:
                        continue
                if len(reported) == 2:
                    break
        return results
