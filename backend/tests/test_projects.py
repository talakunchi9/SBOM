"""Projects dashboard aggregates scans into KPI + table rows."""

from __future__ import annotations

from app.applications.dashboard import list_applications as list_projects
from app.vulnerabilities.provider import VulnProvider


class _FakeScans:
    def __init__(self, rows: list[dict]) -> None:
        self.rows = rows

    def list_scans(
        self, org_id: str, limit: int = 100, include_decommissioned: bool = False
    ) -> list[dict]:
        out = []
        for row in self.rows:
            if row.get("organization_id") != org_id:
                continue
            if (
                not include_decommissioned
                and (row.get("lifecycle_status") or "Active").lower() == "decommissioned"
            ):
                continue
            out.append(row)
        return out[:limit]


class _FakeBoms:
    def __init__(self, snaps: dict[str, dict]) -> None:
        self.snaps = snaps

    def get_snapshot(self, snapshot_id: str) -> dict | None:
        return self.snaps.get(snapshot_id)


def test_projects_dashboard_groups_scans_and_summary():
    scans = _FakeScans(
        [
            {
                "id": "s1",
                "organization_id": "default",
                "project_id": "Payments",
                "application_id": "pay-api",
                "application_name": "pay-api",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-1",
                "created_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T01:00:00Z",
            },
            {
                "id": "s2",
                "organization_id": "default",
                "project_id": "Payments",
                "application_id": "pay-api",
                "application_name": "pay-api",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-2",
                "created_at": "2026-01-02T00:00:00Z",
                "completed_at": "2026-01-02T01:00:00Z",
            },
            {
                "id": "s3",
                "organization_id": "default",
                "project_id": "Auth",
                "application_id": "auth-svc",
                "application_name": "auth-svc",
                "source_type": "GITHUB",
                "status": "COMPLETED",
                "snapshot_id": "snap-3",
                "created_at": "2026-01-03T00:00:00Z",
                "completed_at": "2026-01-03T01:00:00Z",
            },
            {
                "id": "s4",
                "organization_id": "other",
                "project_id": "OtherOrg",
                "application_id": "x",
                "application_name": "x",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-x",
                "created_at": "2026-01-04T00:00:00Z",
                "completed_at": "2026-01-04T01:00:00Z",
            },
        ]
    )
    boms = _FakeBoms(
        {
            "snap-2": {
                "raw_metadata": {
                    "vulnerability_matches": [
                        {"vulnerability_id": "CVE-1", "severity": "CRITICAL"},
                        {"vulnerability_id": "CVE-2", "severity": "HIGH"},
                    ]
                },
                "components": [
                    {"id": "c1", "raw": {"compliance_pass": True}},
                    {"id": "c2", "raw": {"compliance_pass": False}},
                ],
            },
            "snap-3": {
                "raw_metadata": {"vulnerability_matches": []},
                "components": [
                    {"id": "c3", "raw": {"compliance_pass": True}},
                    {"id": "c4", "raw": {"compliance_pass": True}},
                ],
            },
        }
    )

    data = list_projects(scans, boms, "default")
    assert data["summary"]["project_count"] == 2
    assert data["summary"]["total_scans"] == 3
    assert data["summary"]["sbom_files"] == 3
    assert data["summary"]["compliant_count"] == 1

    by_name = {row["name"]: row for row in data["projects"]}
    assert by_name["Payments"]["scans"] == 2
    assert by_name["Payments"]["vulns"] == 2
    assert by_name["Payments"]["risk"] == "High Risk"
    assert by_name["Payments"]["compliance"] == "50.0%"
    assert by_name["Payments"]["classifier"] == "Service / Microservice"
    assert "Local" in by_name["Payments"]["tags"]

    assert by_name["Auth"]["risk"] == "Healthy"
    assert by_name["Auth"]["compliance"] == "100.0%"
    assert by_name["Auth"]["classifier"] == "Web Application"
    assert "GitHub" in by_name["Auth"]["tags"]


def test_projects_status_and_search_filters():
    scans = _FakeScans(
        [
            {
                "id": "s1",
                "organization_id": "default",
                "project_id": "Alpha",
                "application_id": "a",
                "application_name": "a",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-a",
                "created_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T01:00:00Z",
            },
            {
                "id": "s2",
                "organization_id": "default",
                "project_id": "Beta Service",
                "application_id": "b",
                "application_name": "b",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-b",
                "created_at": "2026-01-02T00:00:00Z",
                "completed_at": "2026-01-02T01:00:00Z",
            },
        ]
    )
    boms = _FakeBoms(
        {
            "snap-a": {
                "raw_metadata": {"vulnerability_matches": [{"vulnerability_id": "CVE-9", "severity": "CRITICAL"}]},
                "components": [{"id": "1", "raw": {"compliance_pass": True}}],
            },
            "snap-b": {
                "raw_metadata": {"vulnerability_matches": []},
                "components": [{"id": "2", "raw": {"compliance_pass": True}}],
            },
        }
    )
    high = list_projects(scans, boms, "default", status="High Risk")
    assert [row["name"] for row in high["projects"]] == ["Alpha"]
    assert high["summary"]["project_count"] == 1
    assert high["summary"]["total_scans"] == 1

    search = list_projects(scans, boms, "default", q="beta")
    assert [row["name"] for row in search["projects"]] == ["Beta Service"]
    assert search["summary"]["project_count"] == 1


def test_mitre_targets_still_cover_project_components():
    """Sanity: vuln provider still maps ecosystems used by scanned projects."""
    provider = VulnProvider("mitre", 5, "https://cveawg.mitre.org/api")
    snap = {
        "components": [
            {"id": "1", "name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
            {"id": "2", "name": "flask", "version": "2.0.1", "ecosystem": "pypi"},
        ]
    }
    targets = provider._targets(snap)
    assert len(targets) == 2


def test_projects_dashboard_uses_batch_stats():
    """Verify list_projects leverages get_snapshots_stats_batch when available."""
    scans = _FakeScans(
        [
            {
                "id": "s1",
                "organization_id": "default",
                "project_id": "Gamma",
                "status": "COMPLETED",
                "snapshot_id": "snap-g",
                "created_at": "2026-01-01T00:00:00Z",
            }
        ]
    )

    class _BatchBoms:
        def __init__(self):
            self.batch_called = False
            self.single_called = False

        def get_snapshot(self, snapshot_id: str):
            self.single_called = True
            return None

        def get_snapshots_stats_batch(self, snapshot_ids: list[str]):
            self.batch_called = True
            return {
                "snap-g": {
                    "vuln_count": 1,
                    "vuln_critical": 1,
                    "vuln_high": 0,
                    "vuln_medium": 0,
                    "vuln_low": 0,
                    "compliant_components": 5,
                    "component_count": 5,
                    "compliance_pct": 100.0,
                }
            }

    boms = _BatchBoms()
    res = list_projects(scans, boms, "default")
    assert boms.batch_called is True
    assert boms.single_called is False
    assert res["summary"]["project_count"] == 1
    assert res["projects"][0]["name"] == "Gamma"
    assert res["projects"][0]["vuln_critical"] == 1
    assert res["projects"][0]["compliance_pct"] == 100.0


def test_projects_dashboard_include_decommissioned_parameter():
    """list_projects passes include_decommissioned to scans.list_scans and respects False/True."""
    scans = _FakeScans(
        [
            {
                "id": "s-active",
                "organization_id": "default",
                "project_id": "ActiveApp",
                "application_id": "svc-1",
                "application_name": "svc-1",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-a",
                "lifecycle_status": "Active",
                "created_at": "2026-01-01T00:00:00Z",
            },
            {
                "id": "s-decom",
                "organization_id": "default",
                "project_id": "OldApp",
                "application_id": "svc-2",
                "application_name": "svc-2",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "snapshot_id": "snap-d",
                "lifecycle_status": "Decommissioned",
                "created_at": "2026-01-02T00:00:00Z",
            },
        ]
    )
    boms = _FakeBoms(
        {
            "snap-a": {"raw_metadata": {"vulnerability_matches": []}, "components": []},
            "snap-d": {"raw_metadata": {"vulnerability_matches": [{"vulnerability_id": "CVE-9", "severity": "HIGH"}]}, "components": []},
        }
    )

    excluded = list_projects(scans, boms, "default", include_decommissioned=False)
    assert excluded["summary"]["project_count"] == 1
    assert excluded["summary"]["total_scans"] == 1
    assert [p["name"] for p in excluded["projects"]] == ["ActiveApp"]

    included = list_projects(scans, boms, "default", include_decommissioned=True)
    assert included["summary"]["project_count"] == 2
    assert included["summary"]["total_scans"] == 2
    assert {p["name"] for p in included["projects"]} == {"ActiveApp", "OldApp"}

