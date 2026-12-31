"""Command and operation policy gateway for runtime safety controls."""

from __future__ import annotations

import hmac
import logging
import re
from contextvars import ContextVar
from dataclasses import dataclass
from typing import AbstractSet, Any, Callable, Iterable, Mapping, Pattern

from proxmox_mcp.config.models import CommandPolicyConfig

LOGGER = logging.getLogger("proxmox-mcp.command_policy")
PROTECTED_VMID_DENIED = "PROTECTED_VMID_DENIED"
_ASCII_DIGITS_RE = re.compile(r"[0-9]+")
_HOST_CMD_PREFIX = r"(?:^|[\s;&|(`\"'])\\?(?:/(?:usr/)?s?bin/)?['\"]?"
_HOST_CMD_END = r"(?=\s|$|[;&|)`\"'])"
# Anchored to Proxmox volume formats so dates or timestamps cannot trigger false positives.
_VOLID_VMID_PATTERNS = (
    re.compile(r"vzdump-(?:qemu|lxc)-0*([1-9][0-9]*)(?!\d)", flags=re.IGNORECASE),
    re.compile(r"(?:^|[:/])(?:vm|subvol|base)-0*([1-9][0-9]*)-(?:disk|state|cloudinit)(?!\d)", flags=re.IGNORECASE),
    re.compile(r"(?:^|[:/])(?:vm|ct|qemu|lxc)[/:]0*([1-9][0-9]*)(?!\d)", flags=re.IGNORECASE),
)
_VMID_ARG_KEYS = ("vmid", "ctid", "source_vmid", "target_vmid", "newid", "vmids")
_NAME_ARG_KEYS = ("name", "hostname")
_VOLID_ARG_KEYS = ("volid", "volume", "source_volume", "backup_volid")
_JOB_NESTED_KEYS = ("request", "vm_config", "ct_config", "clone_payload")


class ProtectedGuestError(PermissionError):
    """Raised when an operation or command would affect a protected guest."""

    def __init__(self, message: str):
        self.code = PROTECTED_VMID_DENIED
        super().__init__(f"{PROTECTED_VMID_DENIED}: {message}")


def _log_safe(value: object, max_length: int = 200) -> str:
    sanitized = re.sub(r"[\r\n\t]+", " ", str(value))
    if len(sanitized) > max_length:
        return sanitized[:max_length] + "..."
    return sanitized


def canonicalize_vmid(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if _ASCII_DIGITS_RE.fullmatch(stripped) is None:
            return None
        parsed = int(stripped)
        return parsed if parsed > 0 else None
    return None


def extract_vmids_from_volid(volid: object) -> list[int]:
    if not isinstance(volid, str) or not volid.strip():
        return []
    found: list[int] = []
    seen: set[int] = set()
    for pattern in _VOLID_VMID_PATTERNS:
        for match in pattern.finditer(volid):
            vmid = int(match.group(1))
            if vmid not in seen:
                found.append(vmid)
                seen.add(vmid)
    return found


def effective_command_policy(
    base: CommandPolicyConfig,
    override: CommandPolicyConfig | None,
) -> CommandPolicyConfig:
    if override is None:
        return base
    merged_vmids = list(dict.fromkeys([*base.protected_vmids, *override.protected_vmids]))
    merged_names = list(dict.fromkeys([*base.protected_names, *override.protected_names]))
    return override.model_copy(
        update={"protected_vmids": merged_vmids, "protected_names": merged_names}
    )


def _build_protected_host_command_patterns(vmids: Iterable[int]) -> list[str]:
    patterns: list[str] = []
    for vmid in vmids:
        v = rf"0*{vmid}(?!\d)"
        vb = rf"(?<!\d){v}"
        target_or_all = rf"(?:--vmid(?:\s+|=)(?:[^\s;&|]*,)?{vb}|--all\b)"
        mode_stop = r"--mode(?:\s+|=)(?:stop|suspend)"
        patterns.extend(
            [
                # Fail closed: allow only read-only qm/pct subcommands on protected guests.
                rf"{_HOST_CMD_PREFIX}(?:qm|pct)['\"]?\s+(?!(?:status|config|listsnapshot|pending|showcmd|df){_HOST_CMD_END})[^\r\n;&|]*{vb}",
                rf"{_HOST_CMD_PREFIX}qmrestore['\"]?\s+[^\r\n;&|]*{vb}",
                rf"{_HOST_CMD_PREFIX}pvesm['\"]?\s+free\s+[^\r\n;&|]*(?:vm|subvol|base)-{v}-(?:disk|state|cloudinit)(?!\d)",
                rf"{_HOST_CMD_PREFIX}ha-manager['\"]?\s+(?:remove|set|migrate|relocate|crm-command)\s+[^\r\n;&|]*\b(?:vm|ct):{v}",
                rf"{_HOST_CMD_PREFIX}pvesh['\"]?\s+(?:delete|create|set)\s+[^\r\n;&|]*(?:/(?:qemu|lxc)/{v}|/cluster/ha/resources/(?:vm|ct):{v})",
                # Separate flag-order alternatives keep scanning linear per segment.
                rf"{_HOST_CMD_PREFIX}pvesh['\"]?\s+create\s+[^\r\n;&|]*?/vzdump\b[^\r\n;&|]*{target_or_all}[^\r\n;&|]*{mode_stop}{_HOST_CMD_END}",
                rf"{_HOST_CMD_PREFIX}pvesh['\"]?\s+create\s+[^\r\n;&|]*?/vzdump\b[^\r\n;&|]*{mode_stop}{_HOST_CMD_END}[^\r\n;&|]*{target_or_all}",
                rf"{_HOST_CMD_PREFIX}vzdump['\"]?\s+[^\r\n;&|]*(?:{vb}|--all\b)[^\r\n;&|]*{mode_stop}{_HOST_CMD_END}",
                rf"{_HOST_CMD_PREFIX}vzdump['\"]?\s+[^\r\n;&|]*{mode_stop}{_HOST_CMD_END}[^\r\n;&|]*(?:{vb}|--all\b)",
                rf"{_HOST_CMD_PREFIX}(?:rm|mv|unlink|truncate)['\"]?\s+[^\r\n;&|]*/etc/pve/(?:(?:qemu-server|lxc)|nodes/[^/\s;&|]+/(?:qemu-server|lxc))/{v}\.conf{_HOST_CMD_END}",
            ]
        )
    return patterns


def _collect_target_candidates(
    *,
    vmids: Iterable[object] = (),
    names: Iterable[object] = (),
    volids: Iterable[object] = (),
    selector: str | None = None,
) -> tuple[list[int], list[str]]:
    cand_vmids: list[int] = []
    cand_names: list[str] = []
    for raw in vmids:
        items = raw if isinstance(raw, (list, tuple, set)) else (raw,)
        for item in items:
            pieces = item.split(",") if isinstance(item, str) else (item,)
            for piece in pieces:
                parsed = canonicalize_vmid(piece)
                if parsed is not None:
                    cand_vmids.append(parsed)
    for raw in volids:
        cand_vmids.extend(extract_vmids_from_volid(raw))
    for raw in names:
        if isinstance(raw, str) and raw.strip():
            cand_names.append(raw.strip().casefold())
    if isinstance(selector, str) and selector.strip():
        for token in selector.split(","):
            part = token.strip()
            if not part:
                continue
            if ":" in part:
                rhs = part.split(":", 1)[1].strip()
            elif "/" in part:
                rhs = part.split("/", 1)[1].strip()
            else:
                rhs = part
            parsed = canonicalize_vmid(rhs)
            if parsed is not None:
                cand_vmids.append(parsed)
            if rhs:
                cand_names.append(rhs.casefold())
    return cand_vmids, cand_names


def _tokens_match(provided: str | None, expected: str | None) -> bool:
    """Constant-time comparison guarded against None/non-str inputs."""
    if not isinstance(provided, str) or not isinstance(expected, str) or not provided or not expected:
        return False
    try:
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeEncodeError:
        return False


_SHELL_CHAIN_RE = re.compile(r"(;|&|\||`|\$\(|\$\{|\{|\}|>|<|\r|\n|\$IFS)")
_SHELL_CHAIN_NO_NL_RE = re.compile(r"(;|&|\||`|\$\(|\$\{|\{|\}|>|<|\r|\$IFS)")
_DOCKER_CMD_RE = re.compile(r"^\s*docker\s+", flags=re.IGNORECASE)
_DOCKER_QUOTED_FORMAT_RE = re.compile(
    r"""(\s--format(?:=|\s+))(?:"([^"`$\\;\r\n|&<>]*)"|'([^'`$\\;\r\n|&<>]*)')""",
    flags=re.IGNORECASE,
)
_SAFE_GO_TEMPLATE_TOKEN_RE = re.compile(r"\{\{[ \t]*\.[A-Za-z0-9_.]+[ \t]*\}\}")


def _strip_safe_docker_go_templates(command: str) -> str:
    """Strip validated Go-template placeholders inside quoted docker --format args."""
    if not _DOCKER_CMD_RE.match(command):
        return command

    def _replace(match: re.Match[str]) -> str:
        prefix = match.group(1)
        if match.group(2) is not None:
            quote, body = '"', match.group(2)
        else:
            quote, body = "'", match.group(3)
        cleaned = _SAFE_GO_TEMPLATE_TOKEN_RE.sub("", body)
        return f"{prefix}{quote}{cleaned}{quote}"

    return _DOCKER_QUOTED_FORMAT_RE.sub(_replace, command)


OP_POLICY_APPROVAL_QUEUED = "OP_POLICY_APPROVAL_QUEUED"
KEY_MANAGEMENT_OPERATION = "update_container_ssh_keys"
# Set only during the execution of a claimed, re-checked human approval.
approved_operation: ContextVar[tuple[str, str] | None] = ContextVar("approved_operation", default=None)


@dataclass(frozen=True)
class CommandPolicyDecision:
    allowed: bool
    code: str
    message: str


class CommandPolicyGate:
    """Evaluate command and high-risk operation requests against configured policy."""

    def __init__(self, config: CommandPolicyConfig):
        self.config = config
        self.allow_patterns = self._compile_patterns(config.allow_patterns)
        deny_patterns = config.deny_patterns if config.deny_patterns else []
        self.deny_patterns = self._compile_patterns(deny_patterns)
        self.protected_vmids = frozenset(config.protected_vmids)
        self.protected_names = frozenset(config.protected_names)
        # Always compile protected host guards even when deny_patterns is explicitly empty.
        self._protected_host_patterns = self._compile_patterns(
            _build_protected_host_command_patterns(config.protected_vmids)
        )

    @property
    def has_protected_guests(self) -> bool:
        return bool(self.protected_vmids or self.protected_names)

    def _log_decision(self, decision: CommandPolicyDecision, command: str) -> CommandPolicyDecision:
        log = LOGGER.info if decision.allowed else LOGGER.warning
        log(
            "command_policy decision=%s mode=%s cmd=%s",
            decision.code,
            self.config.mode,
            _log_safe(command),
        )
        return decision

    def evaluate_protected_host_command(self, command: str) -> CommandPolicyDecision:
        if self._protected_host_patterns and self._matches_any(command, self._protected_host_patterns):
            return CommandPolicyDecision(
                False,
                PROTECTED_VMID_DENIED,
                "Command targets a protected guest VMID",
            )
        return CommandPolicyDecision(True, "CMD_POLICY_ALLOW", "Allowed by protected guest policy")

    def evaluate_protected_target(
        self,
        *,
        vmids: Iterable[object] = (),
        names: Iterable[object] = (),
        volids: Iterable[object] = (),
        selector: str | None = None,
    ) -> CommandPolicyDecision:
        cand_vmids, cand_names = _collect_target_candidates(
            vmids=vmids,
            names=names,
            volids=volids,
            selector=selector,
        )
        for vmid in cand_vmids:
            if vmid in self.protected_vmids:
                return CommandPolicyDecision(
                    False,
                    PROTECTED_VMID_DENIED,
                    f"Operation targets protected guest VMID {vmid}",
                )
        for name in cand_names:
            if name in self.protected_names:
                return CommandPolicyDecision(
                    False,
                    PROTECTED_VMID_DENIED,
                    f"Operation targets protected guest '{name}'",
                )
        return CommandPolicyDecision(True, "CMD_POLICY_ALLOW", "Allowed by protected guest policy")

    @staticmethod
    def _compile_patterns(patterns: Iterable[str]) -> list[Pattern[str]]:
        compiled: list[Pattern[str]] = []
        for pattern in patterns:
            compiled.append(re.compile(pattern, flags=re.IGNORECASE))
        return compiled

    @staticmethod
    def _matches_any(
        command: str, patterns: list[Pattern[str]], *, full_match: bool = False
    ) -> bool:
        if full_match:
            return any(pattern.fullmatch(command) for pattern in patterns)
        return any(pattern.search(command) for pattern in patterns)

    def evaluate(
        self,
        command: str,
        approval_token: str | None = None,
        *,
        full_match_allow_patterns: bool = True,
    ) -> CommandPolicyDecision:
        if not command or not command.strip():
            return self._log_decision(
                CommandPolicyDecision(False, "CMD_POLICY_EMPTY", "Command cannot be empty"),
                command,
            )

        protected_decision = self.evaluate_protected_host_command(command)
        if not protected_decision.allowed:
            return self._log_decision(protected_decision, command)

        if self._matches_any(command, self.deny_patterns):
            return self._log_decision(
                CommandPolicyDecision(
                    False,
                    "CMD_POLICY_DENY_PATTERN",
                    "Command blocked by deny policy pattern",
                ),
                command,
            )

        mode = self.config.mode
        if mode == "deny_all":
            return self._log_decision(
                CommandPolicyDecision(
                    False,
                    "CMD_POLICY_NOT_ALLOWLISTED",
                    "Command blocked by deny_all policy",
                ),
                command,
            )
        if mode == "allowlist" and not self._matches_any(
            command,
            self.allow_patterns,
            # Never allow a partial allowlist match, even for legacy callers.
            full_match=True,
        ):
            return self._log_decision(
                CommandPolicyDecision(
                    False,
                    "CMD_POLICY_NOT_ALLOWLISTED",
                    "Command not allowlisted by policy",
                ),
                command,
            )
        chain_re = (
            _SHELL_CHAIN_NO_NL_RE
            if command in self.config.allow_patterns
            else _SHELL_CHAIN_RE
        )
        if mode == "allowlist" and chain_re.search(
            _strip_safe_docker_go_templates(command)
        ):
            return self._log_decision(
                CommandPolicyDecision(
                    False,
                    "CMD_POLICY_SHELL_METACHAR",
                    "Shell chaining, subshells, and redirections are blocked by policy",
                ),
                command,
            )

        if self.config.require_approval_token:
            if not self.config.approval_token:
                return self._log_decision(
                    CommandPolicyDecision(
                        False,
                        "CMD_POLICY_APPROVAL_NOT_CONFIGURED",
                        "Approval token required but not configured on server",
                    ),
                    command,
                )
            if not _tokens_match(approval_token, self.config.approval_token):
                return self._log_decision(
                    CommandPolicyDecision(
                        False,
                        "CMD_POLICY_APPROVAL_REQUIRED",
                        "Approval token required for command execution",
                    ),
                    command,
                )

        if mode == "audit_only":
            return self._log_decision(
                CommandPolicyDecision(True, "CMD_POLICY_AUDIT_ALLOW", "Allowed (audit-only mode)"),
                command,
            )

        return self._log_decision(
            CommandPolicyDecision(True, "CMD_POLICY_ALLOW", "Allowed by policy"),
            command,
        )

    def evaluate_operation(
        self,
        operation_name: str,
        *,
        approval_token: str | None = None,
    ) -> CommandPolicyDecision:
        if not operation_name:
            return CommandPolicyDecision(False, "OP_POLICY_EMPTY", "Operation name cannot be empty")

        key_management = operation_name == KEY_MANAGEMENT_OPERATION
        if not key_management and operation_name not in set(self.config.high_risk_operations):
            return CommandPolicyDecision(True, "OP_POLICY_ALLOW", "Operation is not classified as high risk")

        mode = self.config.high_risk_mode
        if key_management and mode != "approval" and (
            mode != "enforce" or not self.config.high_risk_require_approval_token
        ):
            return CommandPolicyDecision(
                False, "OP_POLICY_KEY_MANAGEMENT_APPROVAL_REQUIRED",
                "SSH key management requires human approval or enforced high-risk approval tokens",
            )
        if mode == "disabled":
            return CommandPolicyDecision(True, "OP_POLICY_DISABLED", "High-risk policy is disabled")
        if mode == "approval":
            return CommandPolicyDecision(
                False,
                OP_POLICY_APPROVAL_QUEUED,
                f"High-risk operation '{operation_name}' requires out-of-band human approval",
            )

        expected_token = self.config.high_risk_approval_token or self.config.approval_token
        requires_token = self.config.high_risk_require_approval_token
        if requires_token:
            if not expected_token:
                return CommandPolicyDecision(
                    False,
                    "OP_POLICY_APPROVAL_NOT_CONFIGURED",
                    "High-risk approval token required but not configured on server",
                )
            if not _tokens_match(approval_token, expected_token):
                return CommandPolicyDecision(
                    False,
                    "OP_POLICY_APPROVAL_REQUIRED",
                    f"High-risk operation '{operation_name}' requires an approval token",
                )

        if mode == "audit_only":
            return CommandPolicyDecision(
                True,
                "OP_POLICY_AUDIT_ALLOW",
                f"High-risk operation '{operation_name}' allowed in audit-only mode",
            )

        return CommandPolicyDecision(
            True,
            "OP_POLICY_ALLOW",
            f"High-risk operation '{operation_name}' allowed by policy",
        )


def _job_sources(job: Mapping[str, Any]) -> tuple[str, list[Mapping[str, Any]]]:
    tool_name = str(job.get("tool_name") or "").strip()
    sources: list[Mapping[str, Any]] = []
    metadata = job.get("metadata")
    if isinstance(metadata, Mapping):
        sources.append(metadata)
    retry_spec = job.get("retry_spec")
    if retry_spec is not None:
        if not isinstance(retry_spec, dict):
            raise ProtectedGuestError(f"Job '{tool_name}' has non-dict retry_spec")
        params = retry_spec.get("params")
        if params is not None:
            if not isinstance(params, dict):
                raise ProtectedGuestError(f"Job '{tool_name}' has non-dict retry_spec.params")
            sources.append(params)
            for nested_key in _JOB_NESTED_KEYS:
                nested = params.get(nested_key)
                if isinstance(nested, Mapping):
                    sources.append(nested)
    return tool_name, sources


def extract_job_targets(
    job: Mapping[str, Any],
) -> tuple[str, list[object], list[object], list[object], str | None, bool]:
    tool_name, sources = _job_sources(job)
    vmids: list[object] = []
    names: list[object] = []
    volids: list[object] = []
    selector: str | None = None
    mode_value = "snapshot"
    all_flag = False
    for src in sources:
        for key in _VMID_ARG_KEYS:
            value = src.get(key)
            if value is None:
                continue
            if isinstance(value, (list, tuple, set)):
                vmids.extend(value)
            else:
                vmids.append(value)
        for key in _NAME_ARG_KEYS:
            value = src.get(key)
            if value is not None:
                names.append(value)
        for key in _VOLID_ARG_KEYS:
            value = src.get(key)
            if value is not None:
                volids.append(value)
        raw_selector = src.get("selector")
        if isinstance(raw_selector, str) and selector is None:
            selector = raw_selector
        if "mode" in src and src["mode"] is not None:
            mode_value = str(src["mode"]).strip().casefold()
        if src.get("all"):
            all_flag = True
    is_safe_snapshot_backup = (
        tool_name == "create_backup" and mode_value == "snapshot" and not all_flag
    )
    return tool_name, vmids, names, volids, selector, is_safe_snapshot_backup


def _load_cluster_vm_resources(proxmox_api: Any) -> list[dict[str, Any]]:
    try:
        resources = proxmox_api.cluster.resources.get(type="vm")
    except Exception as exc:
        raise ProtectedGuestError(f"Failed to verify protected guests via cluster resources: {exc}") from exc
    if not isinstance(resources, list):
        raise ProtectedGuestError("Cluster resources response was not a list; failing closed")
    return resources


def _selector_matches_resource(token: str, entry: Mapping[str, Any]) -> bool:
    entry_node = str(entry.get("node") or "").strip().casefold()
    entry_vmid = canonicalize_vmid(entry.get("vmid"))
    entry_name = str(entry.get("name") or "").strip().casefold()
    if ":" in token:
        node_part, vmid_part = token.split(":", 1)
        return entry_node == node_part.strip().casefold() and entry_vmid == canonicalize_vmid(vmid_part)
    if "/" in token:
        node_part, name_part = token.split("/", 1)
        return entry_node == node_part.strip().casefold() and entry_name == name_part.strip().casefold()
    parsed = canonicalize_vmid(token)
    if parsed is not None and entry_vmid == parsed:
        return True
    return bool(entry_name) and entry_name == token.casefold()


def _check_dynamic_protected_guests(
    policy: CommandPolicyGate,
    tool_name: str,
    *,
    target_service: str,
    proxmox_api: Any,
    candidate_vmids: Iterable[int],
    selector: str | None,
    node: str | None,
    storage: str | None,
    volid: str | None,
    resolve_container_targets: Callable[[str], list[tuple[str, int, str]]] | None = None,
) -> None:
    if target_service != "PVE" or proxmox_api is None:
        return
    vmid_set = set(candidate_vmids)
    resources: list[dict[str, Any]] | None = None

    def get_resources() -> list[dict[str, Any]]:
        nonlocal resources
        if resources is None:
            resources = _load_cluster_vm_resources(proxmox_api)
        return resources

    if isinstance(selector, str) and selector.strip():
        # Resolve selectors against cluster.resources first so QEMU names never slip past as LXC-only misses.
        tokens = [part.strip() for part in selector.split(",") if part.strip()]
        for entry in get_resources():
            if any(_selector_matches_resource(token, entry) for token in tokens):
                res_vmid = canonicalize_vmid(entry.get("vmid"))
                res_name = str(entry.get("name") or "").strip().casefold()
                if res_vmid in policy.protected_vmids or (res_name and res_name in policy.protected_names):
                    raise ProtectedGuestError(f"Selector '{selector}' matches protected guest {res_vmid}")
                if res_vmid is not None:
                    vmid_set.add(res_vmid)
        if resolve_container_targets is not None:
            for _node, resolved_vmid, label in resolve_container_targets(selector):
                canon = canonicalize_vmid(resolved_vmid)
                norm_label = str(label or "").strip().casefold()
                if canon in policy.protected_vmids or (norm_label and norm_label in policy.protected_names):
                    raise ProtectedGuestError(f"Selector '{selector}' resolves to protected guest {canon}")
                if canon is not None:
                    vmid_set.add(canon)

    if tool_name == "delete_backup" and node and storage and volid:
        try:
            items = proxmox_api.nodes(node).storage(storage).content.get()
        except Exception as exc:
            raise ProtectedGuestError(f"Failed to verify backup volume metadata: {exc}") from exc
        if not isinstance(items, list):
            raise ProtectedGuestError("Storage content response was not a list; failing closed")
        for item in items:
            if str(item.get("volid") or "") == str(volid):
                item_vmid = canonicalize_vmid(item.get("vmid"))
                if item_vmid in policy.protected_vmids:
                    raise ProtectedGuestError(f"Backup volume '{volid}' belongs to protected guest {item_vmid}")
                if item_vmid is not None:
                    vmid_set.add(item_vmid)

    if policy.protected_names and vmid_set:
        for entry in get_resources():
            res_vmid = canonicalize_vmid(entry.get("vmid"))
            res_name = str(entry.get("name") or "").strip().casefold()
            if res_vmid in vmid_set and res_name in policy.protected_names:
                raise ProtectedGuestError(f"Guest VMID {res_vmid} has protected name '{res_name}'")


def enforce_protected_guest_policy(
    policy: CommandPolicyGate,
    tool_name: str,
    bound_args: Mapping[str, Any],
    *,
    read_only_tools: AbstractSet[str],
    target_service: str,
    proxmox_api: Any = None,
    resolve_container_targets: Callable[[str], list[tuple[str, int, str]]] | None = None,
) -> None:
    if not policy.has_protected_guests or tool_name in read_only_tools:
        return
    if tool_name == "create_backup":
        mode = str(bound_args.get("mode", "snapshot")).strip().casefold()
        all_flag = bool(bound_args.get("all", False))
        if mode == "snapshot" and not all_flag:
            return
        if all_flag:
            raise ProtectedGuestError("Backup with all=True would affect protected guests")
    if tool_name == "execute_node_command":
        decision = policy.evaluate_protected_host_command(str(bound_args.get("command") or ""))
        if not decision.allowed:
            raise ProtectedGuestError(decision.message)

    vmids = [bound_args[k] for k in _VMID_ARG_KEYS if k in bound_args and bound_args[k] is not None]
    names = [bound_args[k] for k in _NAME_ARG_KEYS if k in bound_args and bound_args[k] is not None]
    volids = [bound_args[k] for k in _VOLID_ARG_KEYS if k in bound_args and bound_args[k] is not None]
    raw_selector = bound_args.get("selector")
    selector = raw_selector if isinstance(raw_selector, str) else None
    decision = policy.evaluate_protected_target(
        vmids=vmids,
        names=names,
        volids=volids,
        selector=selector,
    )
    if not decision.allowed:
        raise ProtectedGuestError(decision.message)

    cand_vmids, _ = _collect_target_candidates(vmids=vmids, volids=volids, selector=selector)
    _check_dynamic_protected_guests(
        policy,
        tool_name,
        target_service=target_service,
        proxmox_api=proxmox_api,
        candidate_vmids=cand_vmids,
        selector=selector,
        node=bound_args.get("node"),
        storage=bound_args.get("storage"),
        volid=bound_args.get("volid"),
        resolve_container_targets=resolve_container_targets,
    )


def enforce_protected_job_policy(
    policy: CommandPolicyGate,
    job: Mapping[str, Any],
    *,
    read_only_tools: AbstractSet[str],
    target_service: str,
    proxmox_api: Any = None,
) -> None:
    tool_name = str(job.get("tool_name") or "").strip()
    if not policy.has_protected_guests or tool_name in read_only_tools:
        return
    tool_name, vmids, names, volids, selector, is_safe_snapshot_backup = extract_job_targets(job)
    if is_safe_snapshot_backup:
        return
    _, sources = _job_sources(job)
    if tool_name == "create_backup" and any(bool(src.get("all")) for src in sources):
        raise ProtectedGuestError("Backup with all=True would affect protected guests")
    decision = policy.evaluate_protected_target(
        vmids=vmids,
        names=names,
        volids=volids,
        selector=selector,
    )
    if not decision.allowed:
        raise ProtectedGuestError(decision.message)

    node = next((src["node"] for src in reversed(sources) if src.get("node")), None)
    storage = next((src["storage"] for src in reversed(sources) if src.get("storage")), None)
    volid = next((src["volid"] for src in reversed(sources) if src.get("volid")), None)
    cand_vmids, _ = _collect_target_candidates(vmids=vmids, volids=volids, selector=selector)
    _check_dynamic_protected_guests(
        policy,
        tool_name,
        target_service=target_service,
        proxmox_api=proxmox_api,
        candidate_vmids=cand_vmids,
        selector=selector,
        node=node,
        storage=storage,
        volid=volid,
    )
