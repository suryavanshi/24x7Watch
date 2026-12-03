"""Synthetic Hub-shaped records for defensive detection, not incident reproductions."""

from dataclasses import dataclass
from datetime import datetime, timezone

START = 1796119200  # Arbitrary UTC ten-minute bucket boundary.


@dataclass(frozen=True)
class Scenario:
    name: str
    label: str
    records: tuple[dict, ...]
    evidence_seconds: tuple[int, ...] = ()


def audit(second, kind="repo.create", **data):
    return {
        "id": f"event-{second}",
        "time": datetime.fromtimestamp(START + second, timezone.utc).isoformat(),
        "type": kind,
        "author": {"user": "fixture-user"},
        "data": data,
    }


def request(second, repo, *, status=200, outcome="allowed", private=True):
    row = audit(second, "repo_request", outcome=outcome, statusCode=status, method="GET",
                path="fixture-file", repo={"id": f"fixture-{repo}", "name": f"fixture-org/{repo}",
                                          "type": "model", "private": private})
    row["token"] = {"id": "fixture-token-id"}
    return row


def bulk(*, status=200, outcome="allowed", private=True, same_repo=False):
    return tuple(request(i, "model-1" if same_repo else f"model-{i}",
                         status=status, outcome=outcome, private=private) for i in range(1, 7))


PUBLIC = audit(30, "repo.update_settings", private=False)
CONTROL = audit(40, "org.settings.security.2fa.disable")
SCENARIOS = (
    # These pairs deliberately have identical telemetry. Authorization context is absent.
    Scenario("unexpected_public_setting", "suspicious", (PUBLIC,), (30,)),
    Scenario("approved_public_release", "benign", (PUBLIC,)),
    Scenario("unexpected_private_repo_read_burst", "suspicious", bulk(), (1, 2, 3, 4, 5, 6)),
    Scenario("approved_batch_read", "benign", bulk()),
    Scenario("unexpected_control_change", "suspicious", (CONTROL,), (40,)),
    Scenario("mixed_access_and_control_signals", "suspicious", bulk() + (CONTROL,),
             (1, 2, 3, 4, 5, 6, 40)),
    Scenario("authorized_but_failed_reads", "benign", bulk(status=503)),
    Scenario("repeated_reads_one_repo", "benign", bulk(same_repo=True)),
    Scenario("public_repo_reads", "benign", bulk(private=False)),
    Scenario("duplicated_events", "benign", tuple(request(i, f"model-{i}") for i in (1, 2, 3)) * 3),
    Scenario("unchanged_private_visibility", "benign", (audit(30, "repo.update_settings", private=True),)),
    Scenario("denied_burst_unknown_intent", "uncertain", bulk(status=403, outcome="denied")),
    Scenario("missing_status_unknown_result", "uncertain", bulk(status=None)),
    # Infrastructure-only incident: only unrelated tenant audit activity is visible.
    Scenario("platform_activity_outside_tenant_logs", "suspicious", (audit(15),)),
)
