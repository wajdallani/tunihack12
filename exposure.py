"""Documented-inventory adaptation of Ninja's weighted graph ranker."""
from collections import defaultdict, deque

from analysis_pipeline import BENIGN


def observed_indicators(report):
    cves = {e["value"].upper() for e in report["entities"] if e["entity_type"] == "cve"}
    software = {e["value"].casefold() for e in report["entities"] if e["entity_type"] == "software"}
    return cves, software


def eligible_assets(report, assets):
    if report["category"] in BENIGN or report["duplicate_of"]:
        return []
    cves, software = observed_indicators(report)
    return [asset["id"] for asset in assets
            if software & {name.casefold() for name in asset["technologies"]}
            or cves & {cve.upper() for cve in asset["cves"]}]


def rank(report, source, assets):
    if source["id"] not in eligible_assets(report, [source]):
        raise ValueError("This report has no actionable software or CVE match for the selected asset.")
    observed_cves, observed_tech = observed_indicators(report)
    source_stack = {t.casefold() for t in source["technologies"]}
    targeted = source_stack & observed_tech
    source_cves = observed_cves & {c.upper() for c in source["cves"]}
    graph = defaultdict(set)
    for asset in assets:
        for dependency in asset["dependencies"]:
            left, right = ("asset", asset["id"]), ("service", dependency)
            graph[left].add(right)
            graph[right].add(left)
    start = ("asset", source["id"])
    distances = {start: 0}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for other in graph[node]:
            if other not in distances:
                distances[other] = distances[node] + 1
                queue.append(other)

    rows = []
    for asset in assets:
        if asset["id"] == source["id"]:
            continue
        technologies = {t.casefold(): t for t in asset["technologies"]}
        shared = targeted & technologies.keys()
        cves = source_cves & {c.upper() for c in asset["cves"]}
        hops = distances.get(("asset", asset["id"]))
        if not (shared or cves or hops):
            continue
        overlap = max(len(shared) / max(len(targeted), 1), len(cves) / max(len(source_cves), 1))
        jaccard = len(source_stack & technologies.keys()) / max(len(source_stack | technologies.keys()), 1)
        proximity = 1 / hops if hops else 0
        sector = 1 if asset["sector"] == source["sector"] else 0.2
        score = round(100 * (0.45 * (0.7 * overlap + 0.3 * jaccard)
                             + 0.25 * proximity + 0.15 * sector + 0.15 * asset["criticality"]), 1)
        tier = next(label for floor, label in [(75, "Critical"), (55, "High"),
                    (35, "Medium"), (0, "Low")] if score >= floor)
        rows.append(dict(asset=asset["name"], score=score, tier=tier,
                         shared_components=sorted(technologies[t] for t in shared),
                         documented_cves=sorted(cves), dependency_hops=hops,
                         shared_dependencies=sorted(set(asset["dependencies"]) & set(source["dependencies"]))))
    return sorted(rows, key=lambda row: (-row["score"], row["dependency_hops"] or float("inf"), row["asset"]))
