"""Agent 4: Recovery Planning.

Builds candidate strategies for the diagnosed cause from playbooks, validates every candidate
against the remediation registry and the service's limits, and selects the narrowest valid one.
Operator feedback from a "request changes" decision can steer the choice (for example towards a
rollback). The output is a :class:`RecoveryPlan` that must still be approved by a human.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace

from app.core.enums import ActionType, IncidentCategory, RiskLevel
from app.schemas.diagnosis import Diagnosis
from app.schemas.evidence import FLAG_PREFIX, DeploymentEvent
from app.schemas.recovery import AlternativeStrategy, RecoveryAction, RecoveryPlan
from app.tools.remediation_tools import RemediationRegistry, ServicePolicy

_DURATION = {
    ActionType.RESTART_SERVICE: 180,
    ActionType.SCALE_SERVICE: 120,
    ActionType.ROLLBACK_DEPLOYMENT: 300,
    ActionType.CLEAR_CACHE: 30,
    ActionType.RECONNECT_DATABASE: 30,
    ActionType.DISABLE_FEATURE_FLAG: 30,
    ActionType.APPLY_CONFIG_CHANGE: 30,
}
_RISK_ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]


class PlanningError(RuntimeError):
    """No safe, valid strategy exists. The workflow escalates to a human."""


@dataclass(frozen=True)
class _Step:
    action_type: ActionType
    parameters: dict[str, str | int | float | bool]
    description: str
    expected_outcome: str
    verification: str


@dataclass
class _Strategy:
    key: str
    summary: str
    rationale: str
    steps: list[_Step] = field(default_factory=list)


class RecoveryPlannerAgent:
    name = "recovery_planner"

    def __init__(self, registry: RemediationRegistry) -> None:
        self._registry = registry

    def run(
        self,
        *,
        incident_id: uuid.UUID,
        diagnosis: Diagnosis,
        deployments: list[DeploymentEvent],
        policy: ServicePolicy,
        version: int,
        operator_feedback: str | None = None,
    ) -> RecoveryPlan:
        """The preferred valid plan (rule-based choice)."""
        return self.candidates(
            incident_id=incident_id,
            diagnosis=diagnosis,
            deployments=deployments,
            policy=policy,
            version=version,
            operator_feedback=operator_feedback,
        )[0]

    def candidates(
        self,
        *,
        incident_id: uuid.UUID,
        diagnosis: Diagnosis,
        deployments: list[DeploymentEvent],
        policy: ServicePolicy,
        version: int,
        operator_feedback: str | None = None,
    ) -> list[RecoveryPlan]:
        """Every plan that passed registry validation, in rule-based preference order.

        Each plan lists the other candidates (and any that failed validation) as alternatives.
        An LLM may choose among these plans; it can never add one.
        """
        primary = diagnosis.primary_hypothesis
        # Only a change the diagnosis cites as evidence may be reverted. The latest deployment is
        # not good enough: an unrelated release can ship while the incident is already running.
        cited = [d for d in deployments if d.evidence_id in primary.supporting_evidence]
        strategies = self._strategies(primary.category, cited, policy)
        if not strategies:
            raise PlanningError(f"no playbook covers category {primary.category}")

        if (
            operator_feedback
            and "roll" in operator_feedback.lower()
            and "back" in operator_feedback.lower()
        ):
            strategies.sort(key=lambda s: s.key != "rollback")

        rejected: list[AlternativeStrategy] = []
        valid: list[tuple[_Strategy, RecoveryPlan]] = []
        for strategy in strategies:
            plan = self._build(
                incident_id, version, strategy, primary.hypothesis_id, policy, operator_feedback
            )
            errors = self._registry.validate_plan(plan, policy)
            if errors:
                rejected.append(
                    AlternativeStrategy(
                        summary=strategy.summary,
                        reason_not_selected=f"failed validation: {errors[0]}"[:300],
                    )
                )
            else:
                valid.append((strategy, plan))
        if not valid:
            raise PlanningError(
                "every candidate strategy failed validation: "
                + "; ".join(r.reason_not_selected for r in rejected)
            )
        return [
            plan.model_copy(
                update={"alternatives_considered": (rejected + self._others(strategy, valid))[:5]}
            )
            for strategy, plan in valid
        ]

    @staticmethod
    def _others(
        chosen: _Strategy, valid: list[tuple[_Strategy, RecoveryPlan]]
    ) -> list[AlternativeStrategy]:
        return [
            AlternativeStrategy(
                summary=s.summary,
                reason_not_selected="broader change than the selected strategy"
                if s.key == "rollback"
                else "not preferred for this diagnosis",
            )
            for s, _ in valid
            if s is not chosen
        ]

    # --- playbooks ---------------------------------------------------------------------------

    def _strategies(
        self, category: IncidentCategory, deployments: list[DeploymentEvent], policy: ServicePolicy
    ) -> list[_Strategy]:
        """Strategies for a cause, narrowest first. ``deployments`` are those cited as evidence."""
        latest = max(deployments, key=lambda d: d.deployed_at, default=None)
        restart = _Step(
            ActionType.RESTART_SERVICE,
            {"strategy": "rolling"},
            f"Rolling restart of {policy.name}",
            "Instances restart and pick up the corrected configuration",
            "All instances healthy; HTTP 5xx ratio below 1%",
        )
        strategies: list[_Strategy] = []

        flag = self._enabled_flag(latest)
        if flag is not None:
            strategies.append(
                _Strategy(
                    key="disable_flag",
                    summary=f"Turn off feature flag {flag} for {policy.name}",
                    rationale=(
                        f"The failure began after {flag} was switched on; turning it off removes "
                        "the diagnosed cause without a deployment."
                    ),
                    steps=[
                        _Step(
                            ActionType.DISABLE_FEATURE_FLAG,
                            {"flag": flag},
                            f"Disable feature flag {flag}",
                            f"{flag} is off for all traffic",
                            f"Flag service reports {flag} = off; HTTP 5xx ratio below 1%",
                        )
                    ],
                )
            )
        change = self._revertible_change(latest, policy)
        if change is not None and latest is not None:
            key, old = change
            strategies.append(
                _Strategy(
                    key="config_revert",
                    summary=f"Restore {key} to {old} and restart {policy.name}",
                    rationale=(
                        f"Release {latest.version} changed {key}; restoring the previous value "
                        "removes the diagnosed cause with the smallest possible change."
                    ),
                    steps=[
                        _Step(
                            ActionType.APPLY_CONFIG_CHANGE,
                            {"key": key, "value": old},
                            f"Set {key} back to {old}",
                            f"{key} = {old} in the running configuration",
                            f"Configuration reports {key} = {old}",
                        ),
                        restart,
                    ],
                )
            )
        if category is IncidentCategory.API_LATENCY:
            strategies.append(
                _Strategy(
                    key="clear_cache",
                    summary=f"Clear the application cache of {policy.name}",
                    rationale=(
                        "The cache holds entries that cannot be used; an empty cache refills with "
                        "good ones. Expect slower responses for a few minutes while it warms up."
                    ),
                    steps=[
                        _Step(
                            ActionType.CLEAR_CACHE,
                            {},
                            f"Clear the cache of {policy.name}",
                            "Cache refills; hit ratio returns to its normal level",
                            "Cache hit ratio and p99 latency back to baseline",
                        )
                    ],
                )
            )
        if category is IncidentCategory.DATABASE_CONNECTIVITY and change is None:
            if latest is None or not latest.config_changes:
                # Recycling connections only helps when no release changed the configuration;
                # a release that did is undone by the rollback strategy below.
                strategies.append(
                    _Strategy(
                        key="reconnect",
                        summary=f"Re-establish database connections of {policy.name}",
                        rationale="Recycle the connection pool to clear stuck connections.",
                        steps=[
                            _Step(
                                ActionType.RECONNECT_DATABASE,
                                {},
                                "Drop and re-create database connections",
                                "Fresh connections; pool wait time returns to baseline",
                                "Pool wait p99 back to baseline",
                            ),
                            restart,
                        ],
                    )
                )
        if category is IncidentCategory.HIGH_CPU and policy.max_replicas > policy.min_replicas:
            strategies.append(
                _Strategy(
                    key="scale_out",
                    summary=f"Scale {policy.name} out to {policy.max_replicas} replicas",
                    rationale="Add capacity to absorb CPU-bound load.",
                    steps=[
                        _Step(
                            ActionType.SCALE_SERVICE,
                            {"replicas": policy.max_replicas},
                            f"Scale to {policy.max_replicas} replicas",
                            "CPU utilisation per instance drops below 70%",
                            "CPU utilisation below 70% for 5 minutes",
                        )
                    ],
                )
            )
        if (
            latest is not None
            and latest.previous_version
            and category
            in (
                IncidentCategory.DATABASE_CONNECTIVITY,
                IncidentCategory.DEPLOYMENT_FAILURE,
                IncidentCategory.APPLICATION_FAILURE,
                IncidentCategory.HIGH_MEMORY,
                IncidentCategory.HTTP_5XX,
            )
        ):
            strategies.append(
                _Strategy(
                    key="rollback",
                    summary=f"Roll back {policy.name} to {latest.previous_version}",
                    rationale=(
                        f"Return to the last release before {latest.version}, undoing all of its "
                        "code and configuration changes."
                    ),
                    steps=[
                        _Step(
                            ActionType.ROLLBACK_DEPLOYMENT,
                            {"to_version": latest.previous_version},
                            f"Redeploy {latest.previous_version}",
                            f"{policy.name} runs {latest.previous_version}",
                            f"Running version is {latest.previous_version}; 5xx ratio below 1%",
                        )
                    ],
                )
            )
        if category in (IncidentCategory.HIGH_MEMORY, IncidentCategory.APPLICATION_FAILURE):
            # Last: a restart replaces broken instances, but a cause in the release or its
            # configuration is still there afterwards.
            strategies.append(
                _Strategy(
                    key="restart",
                    summary=f"Rolling restart of {policy.name}",
                    rationale="Replace unhealthy instances.",
                    steps=[replace(restart, expected_outcome="Unhealthy instances are replaced")],
                )
            )
        return strategies

    @staticmethod
    def _enabled_flag(deploy: DeploymentEvent | None) -> str | None:
        """The feature flag that the cited change switched on, if it is one."""
        if deploy is None:
            return None
        return next(
            (
                key.removeprefix(FLAG_PREFIX)
                for key, (_old, new) in deploy.config_changes.items()
                if key.startswith(FLAG_PREFIX) and new == "on"
            ),
            None,
        )

    @staticmethod
    def _revertible_change(
        deploy: DeploymentEvent | None, policy: ServicePolicy
    ) -> tuple[str, int | str] | None:
        if deploy is None:
            return None
        for key, (old, _new) in deploy.config_changes.items():
            rule = policy.allowed_config.get(key)
            if rule is None:
                continue
            if rule.get("type") == "int":
                try:
                    return key, int(old)
                except ValueError:
                    continue
            return key, old
        return None

    # --- plan assembly -----------------------------------------------------------------------

    def _build(
        self,
        incident_id: uuid.UUID,
        version: int,
        strategy: _Strategy,
        hypothesis_id: str,
        policy: ServicePolicy,
        feedback: str | None,
    ) -> RecoveryPlan:
        actions = []
        for index, step in enumerate(strategy.steps, 1):
            spec = self._registry.spec(step.action_type)
            actions.append(
                RecoveryAction(
                    action_id=f"A{index}",
                    action_type=step.action_type,
                    description=step.description,
                    target_service=policy.name,
                    parameters=step.parameters,
                    expected_outcome=step.expected_outcome,
                    risk_level=spec.default_risk,
                    preconditions=[
                        "Incident is still active (alert firing)",
                        f"{policy.name} is reachable by the remediation backend",
                    ],
                    estimated_duration_seconds=_DURATION[step.action_type],
                    verification_procedure=step.verification,
                    rollback_procedure=spec.rollback_description,
                    required_permissions=[spec.permission],
                    side_effects=["In-flight requests may be retried during the restart"]
                    if step.action_type is ActionType.RESTART_SERVICE
                    else [],
                )
            )
        overall = max((a.risk_level for a in actions), key=_RISK_ORDER.index)
        return RecoveryPlan(
            incident_id=incident_id,
            version=version,
            summary=strategy.summary,
            rationale=strategy.rationale,
            addresses_hypothesis_id=hypothesis_id,
            actions=actions,
            overall_risk=overall,
            operator_feedback_addressed=feedback,
        )
