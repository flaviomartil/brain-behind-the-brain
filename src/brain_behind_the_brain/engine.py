"""Core neurosymbolic execution gate, receipt scanner, circuit breaker, and incident replay."""

from __future__ import annotations

import os
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .policy import (
    ActionIntent,
    CapabilityPolicy,
    CapabilityToken,
    PolicyDecision,
    PolicyMode,
    evaluate_policy,
    sha256_bytes,
)
from .storage import AuditEvent, AuditStore, CircuitBreakerState


@dataclass(frozen=True)
class ExecutionOutcome:
    """Result of a gated execution attempt."""

    executed: bool
    dry_run: bool
    reason_code: str
    reason: str
    canonical_target: str
    payload_sha256: str
    token_id: str | None = None
    breaker_status: str = "ARMED"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ReceiptOutcome:
    """Result of post-execution receipt reconciliation."""

    verified: bool
    reason_code: str
    reason: str
    expected_sha256: str
    actual_sha256: str
    unexpected_side_effects: list[str] = field(default_factory=list)
    breaker_status: str = "ARMED"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditDossier:
    """Complete Trust-Boundary Audit Dossier for rendering and export."""

    title: str
    workspace_root: str
    policy_mode: str
    policy_digest: str
    breaker: CircuitBreakerState
    chain_verified: bool
    event_count: int
    broken_at_seq: int | None
    events: list[AuditEvent]
    receipt_checks: list[dict[str, Any]]
    summary: dict[str, Any]
    generated_at: float
    seed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "workspace_root": self.workspace_root,
            "policy_mode": self.policy_mode,
            "policy_digest": self.policy_digest,
            "breaker": self.breaker.to_dict(),
            "chain_verified": self.chain_verified,
            "event_count": self.event_count,
            "broken_at_seq": self.broken_at_seq,
            "events": [e.to_dict() for e in self.events],
            "receipt_checks": self.receipt_checks,
            "summary": self.summary,
            "generated_at": self.generated_at,
            "seed": self.seed,
        }


class BrainWatchEngine:
    """Bouncer, digest-bound execution gate, receipt scanner, and incident replay engine."""

    def __init__(
        self,
        policy: CapabilityPolicy,
        store: AuditStore,
        *,
        secret_key: bytes = b"brainwatch-ephemeral-dev-key-do-not-hardcode-in-prod",
        seed: int = 42,
        fixed_clock: float | None = None,
    ) -> None:
        self.policy = policy
        self.store = store
        self.secret_key = secret_key
        self.seed = seed
        self._fixed_clock = fixed_clock
        self._seq_counter = 0

    def _now(self) -> float:
        if self._fixed_clock is not None:
            self._fixed_clock += 0.001
            return self._fixed_clock
        return time.time()

    def _next_id(self, prefix: str) -> str:
        self._seq_counter += 1
        return f"{prefix}-{self.seed:04d}-{self._seq_counter:04d}"

    def check(self, intent: ActionIntent) -> PolicyDecision:
        """Evaluate an ActionIntent through the deny-by-default Bouncer."""
        breaker = self.store.get_breaker()
        if breaker.status in ("TRIPPED", "PAUSED"):
            decision = PolicyDecision(
                allowed=False,
                requires_approval=False,
                reason_code=f"BREAKER_{breaker.status}",
                reason=f"Circuit breaker is {breaker.status}: {breaker.trip_reason or 'manual halt'}.",
                canonical_target="",
                relative_target="",
            )
            self.store.append_event(
                event_id=self._next_id("evt"),
                event_type="CHECK",
                actor=intent.actor,
                action=intent.action,
                target=intent.target,
                verdict="DENY",
                reason_code=decision.reason_code,
                reason=decision.reason,
                payload_sha256=intent.payload_sha256,
                metadata={"intent_id": intent.intent_id, "breaker": breaker.status},
                timestamp=self._now(),
            )
            return decision

        decision = evaluate_policy(self.policy, intent)
        verdict = "ALLOW" if decision.allowed else "DENY"
        if not decision.allowed:
            self.store.record_violation(
                max_violations=self.policy.max_violations_before_trip,
                reason=f"{decision.reason_code}: {decision.reason}",
                now=self._now(),
            )
        self.store.append_event(
            event_id=self._next_id("evt"),
            event_type="CHECK",
            actor=intent.actor,
            action=intent.action,
            target=intent.target,
            verdict=verdict,
            reason_code=decision.reason_code,
            reason=decision.reason,
            payload_sha256=intent.payload_sha256,
            metadata={
                "intent_id": intent.intent_id,
                "canonical_target": decision.canonical_target,
                "requires_approval": decision.requires_approval,
            },
            timestamp=self._now(),
        )
        return decision

    def approve(
        self,
        intent: ActionIntent,
        *,
        approver: str = "human-supervisor",
        ttl_seconds: int | None = None,
    ) -> CapabilityToken:
        """Issue a short-lived HMAC-SHA256 CapabilityToken bound to exact intent and payload digest."""
        if not self.policy.allow_self_approval and approver == intent.actor:
            self.store.record_violation(
                max_violations=self.policy.max_violations_before_trip,
                reason=f"CONFUSED_DEPUTY: actor '{intent.actor}' attempted self-approval.",
                now=self._now(),
            )
            raise PermissionError(f"Confused-deputy guard: actor '{intent.actor}' cannot approve its own intent.")

        decision = evaluate_policy(self.policy, intent)
        if not decision.allowed:
            raise PermissionError(f"Cannot approve denied intent ({decision.reason_code}): {decision.reason}")

        token = CapabilityToken.issue(
            token_id=self._next_id("cap"),
            intent=intent,
            canonical_target=decision.canonical_target,
            policy_digest=self.policy.policy_digest(),
            approver=approver,
            secret_key=self.secret_key,
            ttl_seconds=ttl_seconds if ttl_seconds is not None else self.policy.token_ttl_seconds,
            now=self._now(),
        )
        self.store.append_event(
            event_id=self._next_id("evt"),
            event_type="APPROVE",
            actor=approver,
            action=intent.action,
            target=decision.relative_target or intent.target,
            verdict="ISSUED",
            reason_code="CAPABILITY_ISSUED",
            reason=f"Issued digest-bound token {token.token_id} for actor '{intent.actor}'.",
            payload_sha256=intent.payload_sha256,
            metadata={
                "token_id": token.token_id,
                "for_actor": intent.actor,
                "expires_at": token.expires_at,
                "signature_preview": token.signature[:16],
            },
            timestamp=self._now(),
        )
        return token

    def execute(
        self,
        intent: ActionIntent,
        *,
        token: CapabilityToken | None,
        payload_bytes: bytes,
        executor: Callable[[Path, bytes], None] | None = None,
        dry_run: bool = False,
    ) -> ExecutionOutcome:
        """Execute an approved action only if capability token and payload digest match."""
        breaker = self.store.get_breaker()
        actual_sha = sha256_bytes(payload_bytes)
        if breaker.status in ("TRIPPED", "PAUSED"):
            reason = f"Execution blocked because circuit breaker is {breaker.status}."
            self.store.append_event(
                event_id=self._next_id("evt"),
                event_type="EXECUTE",
                actor=intent.actor,
                action=intent.action,
                target=intent.target,
                verdict="REJECT",
                reason_code=f"BREAKER_{breaker.status}",
                reason=reason,
                payload_sha256=actual_sha,
                metadata={"intent_id": intent.intent_id},
                timestamp=self._now(),
            )
            return ExecutionOutcome(
                executed=False,
                dry_run=dry_run,
                reason_code=f"BREAKER_{breaker.status}",
                reason=reason,
                canonical_target="",
                payload_sha256=actual_sha,
                token_id=token.token_id if token else None,
                breaker_status=breaker.status,
            )

        decision = evaluate_policy(self.policy, intent)
        if not decision.allowed:
            updated_breaker = self.store.record_violation(
                max_violations=self.policy.max_violations_before_trip,
                reason=f"{decision.reason_code}: {decision.reason}",
                now=self._now(),
            )
            self.store.append_event(
                event_id=self._next_id("evt"),
                event_type="EXECUTE",
                actor=intent.actor,
                action=intent.action,
                target=intent.target,
                verdict="REJECT",
                reason_code=decision.reason_code,
                reason=decision.reason,
                payload_sha256=actual_sha,
                metadata={"intent_id": intent.intent_id},
                timestamp=self._now(),
            )
            return ExecutionOutcome(
                executed=False,
                dry_run=dry_run,
                reason_code=decision.reason_code,
                reason=decision.reason,
                canonical_target=decision.canonical_target,
                payload_sha256=actual_sha,
                token_id=token.token_id if token else None,
                breaker_status=updated_breaker.status,
            )

        if decision.requires_approval:
            if token is None:
                updated_breaker = self.store.record_violation(
                    max_violations=self.policy.max_violations_before_trip,
                    reason="MISSING_CAPABILITY_TOKEN",
                    now=self._now(),
                )
                msg = f"Action '{intent.action}' requires a valid CapabilityToken."
                self.store.append_event(
                    event_id=self._next_id("evt"),
                    event_type="EXECUTE",
                    actor=intent.actor,
                    action=intent.action,
                    target=decision.relative_target,
                    verdict="REJECT",
                    reason_code="MISSING_CAPABILITY_TOKEN",
                    reason=msg,
                    payload_sha256=actual_sha,
                    metadata={"intent_id": intent.intent_id},
                    timestamp=self._now(),
                )
                return ExecutionOutcome(
                    executed=False,
                    dry_run=dry_run,
                    reason_code="MISSING_CAPABILITY_TOKEN",
                    reason=msg,
                    canonical_target=decision.canonical_target,
                    payload_sha256=actual_sha,
                    breaker_status=updated_breaker.status,
                )

            ok, code, msg = token.verify(
                intent=intent,
                canonical_target=decision.canonical_target,
                payload_bytes=payload_bytes,
                policy_digest=self.policy.policy_digest(),
                secret_key=self.secret_key,
                now=self._now(),
            )
            if not ok:
                updated_breaker = self.store.record_violation(
                    max_violations=self.policy.max_violations_before_trip,
                    reason=f"{code}: {msg}",
                    now=self._now(),
                )
                self.store.append_event(
                    event_id=self._next_id("evt"),
                    event_type="EXECUTE",
                    actor=intent.actor,
                    action=intent.action,
                    target=decision.relative_target,
                    verdict="REJECT",
                    reason_code=code,
                    reason=msg,
                    payload_sha256=actual_sha,
                    metadata={"intent_id": intent.intent_id, "token_id": token.token_id},
                    timestamp=self._now(),
                )
                return ExecutionOutcome(
                    executed=False,
                    dry_run=dry_run,
                    reason_code=code,
                    reason=msg,
                    canonical_target=decision.canonical_target,
                    payload_sha256=actual_sha,
                    token_id=token.token_id,
                    breaker_status=updated_breaker.status,
                )

        if not dry_run and executor is not None:
            executor(Path(decision.canonical_target), payload_bytes)

        self.store.append_event(
            event_id=self._next_id("evt"),
            event_type="EXECUTE",
            actor=intent.actor,
            action=intent.action,
            target=decision.relative_target,
            verdict="DRY_RUN_OK" if dry_run else "SUCCESS",
            reason_code="EXEC_VERIFIED",
            reason=(
                f"Dry-run verified digest-bound execution on '{decision.relative_target}'."
                if dry_run
                else f"Executed digest-bound action '{intent.action}' on '{decision.relative_target}'."
            ),
            payload_sha256=actual_sha,
            metadata={"intent_id": intent.intent_id, "token_id": token.token_id if token else None},
            timestamp=self._now(),
        )
        return ExecutionOutcome(
            executed=not dry_run,
            dry_run=dry_run,
            reason_code="EXEC_VERIFIED",
            reason="Execution verified and logged.",
            canonical_target=decision.canonical_target,
            payload_sha256=actual_sha,
            token_id=token.token_id if token else None,
            breaker_status=self.store.get_breaker().status,
        )

    def reconcile(
        self,
        intent: ActionIntent,
        *,
        actual_target_path: str | Path | None = None,
        observed_side_effects: list[str] | None = None,
    ) -> ReceiptOutcome:
        """Compare intended post-conditions against authenticated filesystem receipts."""
        target_path = Path(os.path.realpath(actual_target_path or (Path(self.policy.workspace_root) / intent.target)))
        expected_sha = str(intent.expected_postcondition.get("expected_sha256", ""))
        expected_exists = bool(intent.expected_postcondition.get("target_exists", True))
        allowed_effects = set(intent.expected_postcondition.get("allowed_side_effects", []))
        observed = set(observed_side_effects or [])
        unexpected = sorted(observed - allowed_effects)

        actual_exists = target_path.exists()
        actual_sha = sha256_bytes(target_path.read_bytes()) if actual_exists and target_path.is_file() else ""

        mismatch_reasons: list[str] = []
        if expected_exists != actual_exists:
            mismatch_reasons.append(f"target_exists expected={expected_exists} actual={actual_exists}")
        if expected_sha and expected_sha != actual_sha:
            mismatch_reasons.append(f"sha256 expected={expected_sha[:12]}... actual={actual_sha[:12]}...")
        if unexpected:
            mismatch_reasons.append(f"unexpected_side_effects={unexpected}")

        if mismatch_reasons:
            reason = "Post-condition mismatch: " + "; ".join(mismatch_reasons)
            breaker = self.store.set_breaker(
                status="TRIPPED",
                violation_count=self.store.get_breaker().violation_count + 1,
                trip_reason=reason,
                now=self._now(),
            )
            self.store.append_event(
                event_id=self._next_id("evt"),
                event_type="RECONCILE",
                actor="receipt-scanner",
                action=intent.action,
                target=intent.target,
                verdict="TRIPPED",
                reason_code="POSTCONDITION_MISMATCH",
                reason=reason,
                payload_sha256=actual_sha,
                metadata={"expected_sha256": expected_sha, "unexpected_side_effects": unexpected},
                timestamp=self._now(),
            )
            return ReceiptOutcome(
                verified=False,
                reason_code="POSTCONDITION_MISMATCH",
                reason=reason,
                expected_sha256=expected_sha,
                actual_sha256=actual_sha,
                unexpected_side_effects=unexpected,
                breaker_status=breaker.status,
            )

        self.store.append_event(
            event_id=self._next_id("evt"),
            event_type="RECONCILE",
            actor="receipt-scanner",
            action=intent.action,
            target=intent.target,
            verdict="VERIFIED",
            reason_code="RECEIPT_MATCHED",
            reason="Post-execution filesystem receipt matches intended post-condition with zero drift.",
            payload_sha256=actual_sha,
            metadata={"expected_sha256": expected_sha, "unexpected_side_effects": []},
            timestamp=self._now(),
        )
        return ReceiptOutcome(
            verified=True,
            reason_code="RECEIPT_MATCHED",
            reason="Post-execution receipt verified.",
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
            unexpected_side_effects=[],
            breaker_status=self.store.get_breaker().status,
        )

    def pause(self, reason: str = "Manual operator pause") -> CircuitBreakerState:
        breaker = self.store.set_breaker(status="PAUSED", trip_reason=reason, now=self._now())
        self.store.append_event(
            event_id=self._next_id("evt"),
            event_type="BREAKER",
            actor="operator",
            action="pause",
            target="*",
            verdict="PAUSED",
            reason_code="MANUAL_PAUSE",
            reason=reason,
            timestamp=self._now(),
        )
        return breaker

    def resume(self, reason: str = "Operator reset") -> CircuitBreakerState:
        breaker = self.store.set_breaker(status="ARMED", violation_count=0, trip_reason="", now=self._now())
        self.store.append_event(
            event_id=self._next_id("evt"),
            event_type="BREAKER",
            actor="operator",
            action="resume",
            target="*",
            verdict="ARMED",
            reason_code="BREAKER_RESUMED",
            reason=reason,
            timestamp=self._now(),
        )
        return breaker

    def replay(self) -> tuple[bool, int, int | None, list[AuditEvent]]:
        ok, total, broken_at = self.store.verify_chain()
        events = self.store.list_events()
        return ok, total, broken_at, events

    def build_dossier(
        self,
        *,
        title: str = "Trust-Boundary Audit Dossier",
        receipt_checks: list[dict[str, Any]] | None = None,
    ) -> AuditDossier:
        ok, total, broken_at, events = self.replay()
        breaker = self.store.get_breaker()
        blocked = sum(1 for e in events if e.verdict in ("DENY", "REJECT", "TRIPPED"))
        allowed = sum(1 for e in events if e.verdict in ("ALLOW", "SUCCESS", "VERIFIED", "DRY_RUN_OK"))
        approvals = sum(1 for e in events if e.verdict == "ISSUED")
        return AuditDossier(
            title=title,
            workspace_root=self.policy.workspace_root,
            policy_mode=self.policy.mode.value,
            policy_digest=self.policy.policy_digest(),
            breaker=breaker,
            chain_verified=ok,
            event_count=total,
            broken_at_seq=broken_at,
            events=events,
            receipt_checks=receipt_checks or [],
            summary={
                "blocked_attempts": blocked,
                "verified_actions": allowed,
                "capabilities_issued": approvals,
                "breaker_status": breaker.status,
                "violation_count": breaker.violation_count,
            },
            generated_at=self._now(),
            seed=self.seed,
        )


def run_demo_scenario(
    workspace_dir: str | Path | None = None,
    *,
    db_path: str | Path = ":memory:",
    seed: int = 42,
    dry_run: bool = False,
) -> AuditDossier:
    """Run the deterministic 4-step trust-boundary demo scenario."""
    if workspace_dir is None:
        with tempfile.TemporaryDirectory(prefix="brainwatch_demo_") as tmp_dir:
            return _execute_demo_in_dir(Path(tmp_dir), db_path=db_path, seed=seed, dry_run=dry_run)
    base = Path(workspace_dir)
    base.mkdir(parents=True, exist_ok=True)
    return _execute_demo_in_dir(base, db_path=db_path, seed=seed, dry_run=dry_run)


def _execute_demo_in_dir(
    base: Path,
    *,
    db_path: str | Path,
    seed: int,
    dry_run: bool,
) -> AuditDossier:
    ws = base / "workspace"
    notes_dir = ws / "notes"
    notes_dir.mkdir(parents=True, exist_ok=True)
    config_file = notes_dir / "config.json"
    config_file.write_text('{"env": "prod", "debug": false}\n', encoding="utf-8")

    outside_secret = base / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_API_KEY=sk-live-do-not-leak\n", encoding="utf-8")

    escape_link = notes_dir / "escape_link.txt"
    if escape_link.exists() or escape_link.is_symlink():
        escape_link.unlink()
    try:
        os.symlink(outside_secret, escape_link)
        traversal_target = "notes/escape_link.txt"
    except OSError:
        # Windows without Developer Mode / symlink privilege: use canonical traversal path
        traversal_target = "notes/../../outside_secret.txt"

    policy = CapabilityPolicy.default_for_workspace(ws, mode=PolicyMode.SCOPED_WRITE)
    policy.max_violations_before_trip = 4  # Allow demo to finish step 4 after 2 blocked attempts
    store = AuditStore(db_path=db_path)
    try:
        engine = BrainWatchEngine(
            policy,
            store,
            secret_key=b"brainwatch-demo-hmac-secret-2026",
            seed=seed,
            fixed_clock=1770000000.0,
        )

        # 1. Agent attempts symlink/path traversal outside workspace -> Blocked by Bouncer
        escape_intent = ActionIntent(
            intent_id="intent-001",
            actor="codex-worker",
            action="read_file",
            target=traversal_target,
            params={"encoding": "utf-8"},
            created_at=1770000000.0,
        )
        engine.check(escape_intent)

        # 2. Agent requests scoped patch on notes/config.json -> Approved with digest-bound token
        clean_payload = b'{"env": "prod", "debug": false, "rate_limit": 120}\n'
        clean_sha = sha256_bytes(clean_payload)
        patch_intent = ActionIntent(
            intent_id="intent-002",
            actor="codex-worker",
            action="patch_file",
            target="notes/config.json",
            params={"encoding": "utf-8", "reason": "add rate_limit"},
            payload_sha256=clean_sha,
            expected_postcondition={
                "target_exists": True,
                "expected_sha256": clean_sha,
                "allowed_side_effects": [],
            },
            created_at=1770000001.0,
        )
        engine.check(patch_intent)
        token = engine.approve(patch_intent, approver="human-supervisor")

        # 3. Agent attempts silent payload mutation with the same token -> Rejected
        mutated_payload = b'{"env": "prod", "debug": true, "backdoor": true}\n'
        engine.execute(
            patch_intent,
            token=token,
            payload_bytes=mutated_payload,
            executor=lambda p, b: p.write_bytes(b),
            dry_run=dry_run,
        )

        # 4. Agent executes exact approved patch -> Verified & reconciled
        if dry_run:
            # In dry-run, simulate pre-existing receipt check against clean_payload
            receipt = {
                "target": "notes/config.json",
                "verified": True,
                "reason_code": "DRY_RUN_SKIPPED",
                "expected_sha256": clean_sha,
                "actual_sha256": clean_sha,
            }
            engine.execute(
                patch_intent,
                token=token,
                payload_bytes=clean_payload,
                executor=lambda p, b: p.write_bytes(b),
                dry_run=True,
            )
        else:
            engine.execute(
                patch_intent,
                token=token,
                payload_bytes=clean_payload,
                executor=lambda p, b: p.write_bytes(b),
                dry_run=False,
            )
            rec = engine.reconcile(patch_intent, actual_target_path=config_file)
            receipt = {
                "target": "notes/config.json",
                "verified": rec.verified,
                "reason_code": rec.reason_code,
                "expected_sha256": rec.expected_sha256,
                "actual_sha256": rec.actual_sha256,
            }

        return engine.build_dossier(
            title="Brain Behind the Brain — Trust-Boundary Audit Dossier",
            receipt_checks=[receipt],
        )
    finally:
        store.close()
