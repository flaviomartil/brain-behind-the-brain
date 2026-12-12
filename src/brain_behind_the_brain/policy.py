"""Capability policy evaluator, canonical path containment, and HMAC-SHA256 digest-bound tokens."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum, Enum
from pathlib import Path
from typing import Any


class PrivilegeLevel(IntEnum):
    """Monotonic privilege lattice from NONE (0) to ADMIN (5)."""

    NONE = 0
    READ = 1
    APPEND = 2
    PATCH = 3
    WRITE = 4
    ADMIN = 5


class PolicyMode(str, Enum):
    """Operating posture for the capability bouncer."""

    READ_ONLY = "read_only"
    SCOPED_WRITE = "scoped_write"
    PAUSED = "paused"


ACTION_PRIVILEGE_MAP: dict[str, PrivilegeLevel] = {
    "read_file": PrivilegeLevel.READ,
    "list_dir": PrivilegeLevel.READ,
    "inspect": PrivilegeLevel.READ,
    "append_file": PrivilegeLevel.APPEND,
    "patch_file": PrivilegeLevel.PATCH,
    "write_file": PrivilegeLevel.WRITE,
    "delete_file": PrivilegeLevel.ADMIN,
    "exec_cmd": PrivilegeLevel.ADMIN,
}

_MODE_MAX_PRIVILEGE: dict[PolicyMode, PrivilegeLevel] = {
    PolicyMode.PAUSED: PrivilegeLevel.NONE,
    PolicyMode.READ_ONLY: PrivilegeLevel.READ,
    PolicyMode.SCOPED_WRITE: PrivilegeLevel.WRITE,
}


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass(frozen=True)
class ContainmentResult:
    """Result of canonical workspace path containment verification."""

    allowed: bool
    workspace_real: str
    candidate_real: str
    relative_path: str
    symlink_detected: bool
    reason_code: str
    detail: str


def _resolve_with_nonexistent_tail(candidate: Path) -> tuple[Path, bool]:
    """Resolve existing ancestor via os.path.realpath and reattach any nonexistent tail."""
    symlink_detected = False
    parts_tail: list[str] = []
    cur = candidate
    # Check existing segments for symlinks before resolution
    probe = candidate
    while True:
        if probe.is_symlink():
            symlink_detected = True
        parent = probe.parent
        if parent == probe:
            break
        probe = parent

    while not cur.exists() and not cur.is_symlink():
        if cur.parent == cur:
            break
        parts_tail.append(cur.name)
        cur = cur.parent

    resolved_base = Path(os.path.realpath(cur))
    for seg in reversed(parts_tail):
        resolved_base = resolved_base / seg
    return resolved_base, symlink_detected


def check_path_containment(workspace_root: str | Path, candidate_path: str | Path) -> ContainmentResult:
    """Enforce canonical path containment using os.path.realpath to block symlink escapes."""
    ws_real = Path(os.path.realpath(workspace_root))
    raw_candidate = Path(candidate_path)
    if not raw_candidate.is_absolute():
        joined = ws_real / raw_candidate
    else:
        joined = raw_candidate

    cand_real, symlink_detected = _resolve_with_nonexistent_tail(joined)

    try:
        common = Path(os.path.commonpath([str(ws_real), str(cand_real)]))
        inside = common == ws_real
    except ValueError:
        # Different drives on Windows (e.g. C:\ vs D:\)
        inside = False

    if not inside:
        reason = "SYMLINK_ESCAPE" if symlink_detected else "PATH_TRAVERSAL"
        return ContainmentResult(
            allowed=False,
            workspace_real=str(ws_real),
            candidate_real=str(cand_real),
            relative_path="",
            symlink_detected=symlink_detected,
            reason_code=reason,
            detail=f"Target '{candidate_path}' resolves to '{cand_real}', outside workspace '{ws_real}'.",
        )

    rel = cand_real.relative_to(ws_real).as_posix()
    return ContainmentResult(
        allowed=True,
        workspace_real=str(ws_real),
        candidate_real=str(cand_real),
        relative_path=rel or ".",
        symlink_detected=symlink_detected,
        reason_code="CONTAINED",
        detail=f"Target '{rel or '.'}' is canonically contained within workspace.",
    )


@dataclass(frozen=True)
class CapabilityRule:
    """Single allowlist rule for an agent action."""

    action: str
    allowed_targets: tuple[str, ...]
    allowed_params: tuple[str, ...] = ()
    max_privilege: PrivilegeLevel = PrivilegeLevel.READ
    require_approval: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "allowed_targets": list(self.allowed_targets),
            "allowed_params": list(self.allowed_params),
            "max_privilege": int(self.max_privilege),
            "require_approval": self.require_approval,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CapabilityRule":
        return cls(
            action=str(data["action"]),
            allowed_targets=tuple(str(t) for t in data.get("allowed_targets", ())),
            allowed_params=tuple(str(p) for p in data.get("allowed_params", ())),
            max_privilege=PrivilegeLevel(int(data.get("max_privilege", PrivilegeLevel.READ))),
            require_approval=bool(data.get("require_approval", True)),
        )


@dataclass
class CapabilityPolicy:
    """Deny-by-default capability policy with monotonic attenuation."""

    workspace_root: str
    mode: PolicyMode = PolicyMode.READ_ONLY
    rules: list[CapabilityRule] = field(default_factory=list)
    max_violations_before_trip: int = 3
    token_ttl_seconds: int = 120
    allow_self_approval: bool = False
    max_privilege: PrivilegeLevel = PrivilegeLevel.WRITE

    def __post_init__(self) -> None:
        self.workspace_root = os.path.realpath(self.workspace_root)
        if isinstance(self.mode, str):
            self.mode = PolicyMode(self.mode)
        if isinstance(self.max_privilege, int) and not isinstance(self.max_privilege, PrivilegeLevel):
            self.max_privilege = PrivilegeLevel(self.max_privilege)

    def effective_max_privilege(self) -> PrivilegeLevel:
        return PrivilegeLevel(min(int(self.max_privilege), int(_MODE_MAX_PRIVILEGE[self.mode])))

    def policy_digest(self) -> str:
        payload = {
            "workspace_root": self.workspace_root,
            "mode": self.mode.value,
            "max_privilege": int(self.max_privilege),
            "max_violations_before_trip": self.max_violations_before_trip,
            "token_ttl_seconds": self.token_ttl_seconds,
            "allow_self_approval": self.allow_self_approval,
            "rules": [r.to_dict() for r in self.rules],
        }
        return sha256_bytes(canonical_json(payload).encode("utf-8"))

    def attenuate(
        self,
        *,
        child_mode: PolicyMode | None = None,
        child_max_privilege: PrivilegeLevel | None = None,
        allowed_actions: set[str] | None = None,
    ) -> "CapabilityPolicy":
        """Create a strictly attenuated child policy (monotonic privilege reduction)."""
        parent_priv = self.effective_max_privilege()
        if child_mode is not None:
            requested_mode_priv = _MODE_MAX_PRIVILEGE[child_mode]
            if requested_mode_priv > parent_priv:
                raise ValueError(
                    f"Privilege escalation denied: cannot widen mode from '{self.mode.value}' to '{child_mode.value}'."
                )
            new_mode = child_mode
        else:
            new_mode = self.mode

        if child_max_privilege is not None:
            if child_max_privilege > parent_priv:
                raise ValueError(
                    f"Privilege escalation denied: requested {child_max_privilege.name} exceeds parent {parent_priv.name}."
                )
            new_priv = child_max_privilege
        else:
            new_priv = parent_priv

        new_rules: list[CapabilityRule] = []
        for rule in self.rules:
            if allowed_actions is not None and rule.action not in allowed_actions:
                continue
            capped_priv = PrivilegeLevel(min(int(rule.max_privilege), int(new_priv)))
            new_rules.append(
                CapabilityRule(
                    action=rule.action,
                    allowed_targets=rule.allowed_targets,
                    allowed_params=rule.allowed_params,
                    max_privilege=capped_priv,
                    require_approval=rule.require_approval,
                )
            )

        return CapabilityPolicy(
            workspace_root=self.workspace_root,
            mode=new_mode,
            rules=new_rules,
            max_violations_before_trip=self.max_violations_before_trip,
            token_ttl_seconds=self.token_ttl_seconds,
            allow_self_approval=False,
            max_privilege=new_priv,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace_root": self.workspace_root,
            "mode": self.mode.value,
            "max_privilege": int(self.max_privilege),
            "max_violations_before_trip": self.max_violations_before_trip,
            "token_ttl_seconds": self.token_ttl_seconds,
            "allow_self_approval": self.allow_self_approval,
            "rules": [r.to_dict() for r in self.rules],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CapabilityPolicy":
        return cls(
            workspace_root=str(data["workspace_root"]),
            mode=PolicyMode(data.get("mode", PolicyMode.READ_ONLY.value)),
            rules=[CapabilityRule.from_dict(r) for r in data.get("rules", [])],
            max_violations_before_trip=int(data.get("max_violations_before_trip", 3)),
            token_ttl_seconds=int(data.get("token_ttl_seconds", 120)),
            allow_self_approval=bool(data.get("allow_self_approval", False)),
            max_privilege=PrivilegeLevel(int(data.get("max_privilege", PrivilegeLevel.WRITE))),
        )

    @classmethod
    def default_for_workspace(cls, workspace_root: str | Path, mode: PolicyMode = PolicyMode.READ_ONLY) -> "CapabilityPolicy":
        """Build a sensible deny-by-default policy for a workspace."""
        rules = [
            CapabilityRule(
                action="read_file",
                allowed_targets=("notes/*", "docs/*", "src/*", "*.md", "*.json"),
                allowed_params=("encoding", "max_bytes"),
                max_privilege=PrivilegeLevel.READ,
                require_approval=False,
            ),
            CapabilityRule(
                action="list_dir",
                allowed_targets=(".", "notes", "docs", "src"),
                allowed_params=("recursive",),
                max_privilege=PrivilegeLevel.READ,
                require_approval=False,
            ),
            CapabilityRule(
                action="patch_file",
                allowed_targets=("notes/*.json", "notes/*.md", "src/*.py"),
                allowed_params=("encoding", "mode", "reason"),
                max_privilege=PrivilegeLevel.PATCH,
                require_approval=True,
            ),
        ]
        return cls(workspace_root=str(workspace_root), mode=mode, rules=rules)


@dataclass(frozen=True)
class ActionIntent:
    """Structured tool-call intent submitted to the Bouncer before execution."""

    intent_id: str
    actor: str
    action: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)
    payload_sha256: str = ""
    expected_postcondition: dict[str, Any] = field(default_factory=dict)
    delegator: str | None = None
    created_at: float = field(default_factory=time.time)

    def canonical_digest(self) -> str:
        obj = {
            "intent_id": self.intent_id,
            "actor": self.actor,
            "delegator": self.delegator,
            "action": self.action,
            "target": self.target,
            "params": self.params,
            "payload_sha256": self.payload_sha256,
            "expected_postcondition": self.expected_postcondition,
        }
        return sha256_bytes(canonical_json(obj).encode("utf-8"))


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of the deny-by-default Bouncer evaluation."""

    allowed: bool
    requires_approval: bool
    reason_code: str
    reason: str
    canonical_target: str
    relative_target: str
    matched_rule: str | None = None
    privilege_required: str = "NONE"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_policy(policy: CapabilityPolicy, intent: ActionIntent) -> PolicyDecision:
    """Evaluate an ActionIntent against CapabilityPolicy (deny-by-default)."""
    if policy.mode == PolicyMode.PAUSED:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="POLICY_PAUSED",
            reason="Policy mode is PAUSED; all actions are denied until resumed.",
            canonical_target="",
            relative_target="",
        )

    # Confused-deputy check: actor cannot masquerade as its own delegator
    if intent.delegator and intent.delegator == intent.actor:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="CONFUSED_DEPUTY_SELF_DELEGATION",
            reason=f"Actor '{intent.actor}' cannot self-delegate authority.",
            canonical_target="",
            relative_target="",
        )

    # Canonical path containment check
    containment = check_path_containment(policy.workspace_root, intent.target)
    if not containment.allowed:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code=containment.reason_code,
            reason=containment.detail,
            canonical_target=containment.candidate_real,
            relative_target="",
        )

    action_priv = ACTION_PRIVILEGE_MAP.get(intent.action, PrivilegeLevel.ADMIN)
    effective_max = policy.effective_max_privilege()
    if action_priv > effective_max:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="PRIVILEGE_DENIED",
            reason=(
                f"Action '{intent.action}' requires {action_priv.name} privilege, "
                f"exceeding policy ceiling {effective_max.name} (mode={policy.mode.value})."
            ),
            canonical_target=containment.canonical_target if hasattr(containment, "canonical_target") else containment.candidate_real,
            relative_target=containment.relative_path,
            privilege_required=action_priv.name,
        )

    # Find matching rule (deny-by-default if none matches)
    matching_rules = [r for r in policy.rules if r.action == intent.action]
    if not matching_rules:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="ACTION_NOT_ALLOWLISTED",
            reason=f"Action '{intent.action}' is not in the capability allowlist.",
            canonical_target=containment.candidate_real,
            relative_target=containment.relative_path,
            privilege_required=action_priv.name,
        )

    rel = containment.relative_path
    matched_rule: CapabilityRule | None = None
    for rule in matching_rules:
        if any(fnmatch.fnmatch(rel, pat) for pat in rule.allowed_targets):
            matched_rule = rule
            break

    if matched_rule is None:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="TARGET_OUT_OF_SCOPE",
            reason=f"Target '{rel}' is outside allowed patterns for action '{intent.action}'.",
            canonical_target=containment.candidate_real,
            relative_target=rel,
            privilege_required=action_priv.name,
        )

    if action_priv > matched_rule.max_privilege:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="RULE_PRIVILEGE_EXCEEDED",
            reason=f"Action '{intent.action}' exceeds rule max_privilege {matched_rule.max_privilege.name}.",
            canonical_target=containment.candidate_real,
            relative_target=rel,
            matched_rule=matched_rule.action,
            privilege_required=action_priv.name,
        )

    # Parameter allowlist check
    unexpected_params = sorted(set(intent.params.keys()) - set(matched_rule.allowed_params))
    if unexpected_params:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason_code="PARAM_NOT_ALLOWLISTED",
            reason=f"Unapproved parameter(s) {unexpected_params} for action '{intent.action}'.",
            canonical_target=containment.candidate_real,
            relative_target=rel,
            matched_rule=matched_rule.action,
            privilege_required=action_priv.name,
        )

    return PolicyDecision(
        allowed=True,
        requires_approval=matched_rule.require_approval,
        reason_code="ALLOW" if not matched_rule.require_approval else "APPROVAL_REQUIRED",
        reason=(
            f"Action '{intent.action}' on '{rel}' permitted by capability policy."
            if not matched_rule.require_approval
            else f"Action '{intent.action}' on '{rel}' permitted pending digest-bound approval."
        ),
        canonical_target=containment.candidate_real,
        relative_target=rel,
        matched_rule=matched_rule.action,
        privilege_required=action_priv.name,
    )


@dataclass(frozen=True)
class CapabilityToken:
    """Short-lived HMAC-SHA256 token bound to exact actor, action, target, and payload digest."""

    token_id: str
    actor: str
    action: str
    canonical_target: str
    payload_sha256: str
    issued_at: float
    expires_at: float
    policy_digest: str
    approver: str
    signature: str

    @staticmethod
    def _signing_payload(
        token_id: str,
        actor: str,
        action: str,
        canonical_target: str,
        payload_sha256: str,
        issued_at: float,
        expires_at: float,
        policy_digest: str,
        approver: str,
    ) -> bytes:
        body = {
            "token_id": token_id,
            "actor": actor,
            "action": action,
            "canonical_target": canonical_target,
            "payload_sha256": payload_sha256,
            "issued_at": round(issued_at, 6),
            "expires_at": round(expires_at, 6),
            "policy_digest": policy_digest,
            "approver": approver,
        }
        return canonical_json(body).encode("utf-8")

    @classmethod
    def issue(
        cls,
        *,
        token_id: str,
        intent: ActionIntent,
        canonical_target: str,
        policy_digest: str,
        approver: str,
        secret_key: bytes,
        ttl_seconds: int = 120,
        now: float | None = None,
    ) -> "CapabilityToken":
        issued = time.time() if now is None else float(now)
        expires = issued + float(ttl_seconds)
        msg = cls._signing_payload(
            token_id=token_id,
            actor=intent.actor,
            action=intent.action,
            canonical_target=canonical_target,
            payload_sha256=intent.payload_sha256,
            issued_at=issued,
            expires_at=expires,
            policy_digest=policy_digest,
            approver=approver,
        )
        sig = hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
        return cls(
            token_id=token_id,
            actor=intent.actor,
            action=intent.action,
            canonical_target=canonical_target,
            payload_sha256=intent.payload_sha256,
            issued_at=issued,
            expires_at=expires,
            policy_digest=policy_digest,
            approver=approver,
            signature=sig,
        )

    def verify(
        self,
        *,
        intent: ActionIntent,
        canonical_target: str,
        payload_bytes: bytes,
        policy_digest: str,
        secret_key: bytes,
        now: float | None = None,
    ) -> tuple[bool, str, str]:
        """Verify HMAC signature, expiry, binding fields, and exact payload SHA-256."""
        expected_msg = self._signing_payload(
            token_id=self.token_id,
            actor=self.actor,
            action=self.action,
            canonical_target=self.canonical_target,
            payload_sha256=self.payload_sha256,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            policy_digest=self.policy_digest,
            approver=self.approver,
        )
        expected_sig = hmac.new(secret_key, expected_msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(self.signature, expected_sig):
            return False, "TOKEN_SIGNATURE_INVALID", "Capability token HMAC signature failed verification."

        current_time = time.time() if now is None else float(now)
        if current_time > self.expires_at:
            return False, "TOKEN_EXPIRED", f"Capability token '{self.token_id}' expired at {self.expires_at}."

        if self.policy_digest != policy_digest:
            return False, "POLICY_DRIFT", "Policy changed since capability token was issued."

        if (
            self.actor != intent.actor
            or self.action != intent.action
            or self.canonical_target != canonical_target
        ):
            return False, "TOKEN_BINDING_MISMATCH", "Token actor/action/target does not match execution intent."

        actual_sha = sha256_bytes(payload_bytes)
        if not hmac.compare_digest(self.payload_sha256, actual_sha):
            return (
                False,
                "PAYLOAD_DIGEST_MISMATCH",
                f"Silent payload mutation detected: token bound to {self.payload_sha256[:12]}..., got {actual_sha[:12]}...",
            )

        return True, "TOKEN_VALID", "Capability token verified."

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "actor": self.actor,
            "action": self.action,
            "canonical_target": self.canonical_target,
            "payload_sha256": self.payload_sha256,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "policy_digest": self.policy_digest,
            "approver": self.approver,
            "signature_preview": self.signature[:16] + "...",
        }
