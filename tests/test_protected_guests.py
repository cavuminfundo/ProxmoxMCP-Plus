"""End-to-end enforcement tests for protected guests across all execution surfaces."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

import pytest
from fastapi.testclient import TestClient
from mcp.types import CallToolRequest

from proxmox_mcp.config.models import CommandPolicyConfig
from proxmox_mcp.openapi_proxy import create_app
from proxmox_mcp.security.command_policy import (
    PROTECTED_VMID_DENIED,
    CommandPolicyGate,
    ProtectedGuestError,
    enforce_protected_guest_policy,
)
from proxmox_mcp.server import ProxmoxMCPServer
from proxmox_mcp.services.approvals import hash_password
from proxmox_mcp.services.tool_wrappers import _READ_ONLY_TOOLS

PASSWORD_HASH = hash_password("correct horse battery", salt=bytes(16))
TEST_SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYEuTS//cAd7tqRTKws3bt4SKwkTEVcbrT/WEUaQYdu"

DEFAULT_RESOURCES = [
    {"type": "qemu", "node": "pve1", "vmid": 110, "name": "romm", "status": "running"},
    {"type": "lxc", "node": "pve1", "vmid": 101, "name": "web", "status": "running"},
    {"type": "lxc", "node": "pve1", "vmid": 137, "name": "bullseye", "status": "running"},
    {"type": "qemu", "node": "pve1", "vmid": 138, "name": "lab-vm", "status": "running"},
]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_fake_api(
    resources: list[dict[str, Any]] | Exception | Any = None,
    backup_content: list[dict[str, Any]] | Exception | Any = None,
) -> Any:
    api = Mock()
    if isinstance(resources, Exception):
        api.cluster.resources.get.side_effect = resources
    else:
        api.cluster.resources.get.return_value = (
            DEFAULT_RESOURCES if resources is None else resources
        )
    api.cluster.nextid.get.return_value = "250"
    api.nodes.get.return_value = [{"node": "pve1", "status": "online"}]

    def _node(node_name: str) -> Any:
        node = Mock()
        node.name = node_name
        node.storage.get.return_value = [{"storage": "local", "content": "backup,iso,vztmpl,images,rootdir", "active": 1}]
        if isinstance(backup_content, Exception):
            node.storage.return_value.content.get.side_effect = backup_content
        else:
            node.storage.return_value.content.get.return_value = (
                [] if backup_content is None else backup_content
            )
        node.vzdump.post.return_value = "UPID:pve1:0001:0001:0001:vzdump:137:root@pam:"
        node.tasks.return_value.status.get.return_value = {"status": "running"}
        node.qemu.get.return_value = [
            {"vmid": 110, "name": "romm", "status": "running"},
            {"vmid": 138, "name": "lab-vm", "status": "running"},
        ]
        node.lxc.get.return_value = [
            {"vmid": 101, "name": "web", "status": "running"},
            {"vmid": 137, "name": "bullseye", "status": "running"},
        ]
        node.qemu.return_value.config.get.return_value = {"name": "lab-vm", "cores": 2, "memory": 2048}
        node.qemu.return_value.status.current.get.return_value = {"status": "running", "vmid": 138}
        node.qemu.return_value.snapshot.get.return_value = [{"name": "current"}]
        node.qemu.return_value.agent.return_value.get.return_value = {"result": []}
        node.lxc.return_value.config.get.return_value = {"hostname": "bullseye", "cores": 1, "memory": 512}
        node.lxc.return_value.status.current.get.return_value = {"status": "running", "vmid": 137}
        node.lxc.return_value.snapshot.get.return_value = [{"name": "current"}]
        node.storage.return_value.content.return_value.delete.return_value = "UPID:del"
        node.qemu.return_value.status.stop.post.return_value = "UPID:stop"
        node.qemu.return_value.status.start.post.return_value = "UPID:start"
        node.qemu.return_value.status.shutdown.post.return_value = "UPID:shutdown"
        node.qemu.return_value.status.reset.post.return_value = "UPID:reset"
        node.qemu.return_value.delete.return_value = "UPID:delete"
        node.lxc.return_value.status.stop.post.return_value = "UPID:ctstop"
        node.lxc.return_value.status.start.post.return_value = "UPID:ctstart"
        node.lxc.return_value.status.shutdown.post.return_value = "UPID:ctshutdown"
        node.lxc.return_value.status.reboot.post.return_value = "UPID:ctreboot"
        node.lxc.return_value.delete.return_value = "UPID:ctdelete"
        return node

    node_cache: dict[str, Any] = {}

    def _get_node(node_name: str) -> Any:
        if node_name not in node_cache:
            node_cache[node_name] = _node(node_name)
        return node_cache[node_name]

    api.nodes.side_effect = _get_node
    api._node_cache = node_cache
    return api


def _create_server(
    tmp_path: Path,
    *,
    api: Any | None = None,
    command_policy: dict[str, Any] | None = None,
    targets: dict[str, Any] | None = None,
    approval: dict[str, Any] | None = None,
    ssh: dict[str, Any] | None = None,
    code_mode: bool = False,
) -> tuple[ProxmoxMCPServer, Any]:
    fake_api = _make_fake_api() if api is None else api
    config: dict[str, Any] = {
        "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")},
        "command_policy": (
            {
                "mode": "denylist",
                "protected_vmids": [110],
                "protected_names": ["romm"],
                "high_risk_mode": "disabled",
            }
            if command_policy is None
            else command_policy
        ),
        "mcp": {"code_mode": code_mode},
    }
    if targets is not None:
        config["targets"] = targets
    else:
        config["proxmox"] = {"host": "pve.local"}
        config["auth"] = {"user": "test@pve", "token_name": "t", "token_value": "secret"}
        config["ssh"] = (
            {
                "user": "root",
                "allow_node_commands": True,
                "allow_container_key_management": True,
            }
            if ssh is None
            else ssh
        )
    if approval is not None:
        config["approval"] = approval
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    with patch("proxmox_mcp.core.proxmox.ProxmoxAPI", return_value=fake_api):
        server = ProxmoxMCPServer(str(cfg_path))
    if server.target_registry.is_legacy:
        server.vm_tools.console_manager.execute_command = AsyncMock(
            return_value={"success": True, "output": "vm-ok", "error": None}
        )
        if server.container_tools.console_manager is not None:
            server.container_tools.console_manager.execute_command = Mock(
                return_value={"success": True, "output": "ct-ok", "error": None, "exit_code": 0}
            )
            server.container_tools.console_manager.execute_node_command = Mock(
                return_value={"success": True, "output": "node-ok", "error": None, "exit_code": 0}
            )
    return server, fake_api


async def _call(server: ProxmoxMCPServer, name: str, arguments: dict[str, Any]) -> Any:
    handler = server.mcp._mcp_server.request_handlers[CallToolRequest]
    return (
        await handler(CallToolRequest(method="tools/call", params={"name": name, "arguments": arguments}))
    ).root


def _assert_denied(result: Any, server: ProxmoxMCPServer, tool_name: str, *, target: str = "default") -> None:
    assert result.isError, f"Expected error for {tool_name}, got: {result.content}"
    assert PROTECTED_VMID_DENIED in result.content[0].text
    snap = server.metrics.snapshot()
    assert snap[tool_name]["denied"][target]["calls"] >= 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("stop_vm", {"node": "pve1", "vmid": "110"}),
        ("delete_vm", {"node": "pve1", "vmid": "110"}),
        ("reset_vm", {"node": "pve1", "vmid": "110"}),
        ("shutdown_vm", {"node": "pve1", "vmid": "110"}),
        ("start_vm", {"node": "pve1", "vmid": "110"}),
        ("migrate_vm", {"node": "pve1", "vmid": "110", "destination": "pve2", "confirm_migration": True}),
        ("update_vm_config", {"node": "pve1", "vmid": "110", "memory": 4096}),
        ("update_vm_resources", {"node": "pve1", "vmid": "110", "cores": 4}),
        ("resize_vm_disk", {"node": "pve1", "vmid": "110", "disk": "scsi0", "size": "+10G"}),
        ("clone_vm", {"node": "pve1", "source_vmid": "110", "target_vmid": "220"}),
        ("clone_vm", {"node": "pve1", "source_vmid": "138", "target_vmid": "110"}),
        ("create_vm", {"node": "pve1", "vmid": "110", "name": "other", "cpus": 2, "memory": 1024, "disk_size": 10}),
        ("create_vm", {"node": "pve1", "vmid": "220", "name": "ROMM", "cpus": 2, "memory": 1024, "disk_size": 10}),
        ("execute_vm_command", {"node": "pve1", "vmid": "0110", "command": "hostname"}),
    ],
)
async def test_mutating_vm_tools_deny_protected_guest_and_record_metric(
    tmp_path: Path, tool_name: str, args: dict[str, Any]
) -> None:
    server, api = _create_server(tmp_path)
    try:
        result = await _call(server, tool_name, args)
        _assert_denied(result, server, tool_name)
        assert api._node_cache == {}
        server.vm_tools.console_manager.execute_command.assert_not_called()
    finally:
        server.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("start_container", {"selector": "110"}),
        ("stop_container", {"selector": "101,110"}),
        ("restart_container", {"selector": "pve1:110"}),
        ("delete_container", {"selector": "romm"}),
        ("update_container_resources", {"selector": "pve1/ROMM", "cores": 2}),
        ("resize_container_disk", {"node": "pve1", "vmid": "110", "size": "+5G"}),
        ("update_container_network", {"node": "pve1", "vmid": "110", "network_bridge": "vmbr0"}),
        ("migrate_container", {"node": "pve1", "vmid": "110", "destination": "pve2"}),
        ("update_container_ssh_keys", {"node": "pve1", "vmid": "110", "public_keys": TEST_SSH_KEY}),
        ("execute_container_command", {"selector": "pve1:110", "command": "hostname"}),
        ("execute_container_command", {"selector": "pve1/ROMM", "command": "hostname"}),
        ("execute_container_command", {"selector": "romm", "command": "hostname"}),
    ],
)
async def test_mutating_ct_tools_deny_protected_guest_atomically(
    tmp_path: Path, tool_name: str, args: dict[str, Any]
) -> None:
    server, api = _create_server(
        tmp_path,
        command_policy={
            "mode": "denylist",
            "protected_vmids": [110],
            "protected_names": [],
            "high_risk_mode": "disabled",
        },
    )
    try:
        result = await _call(server, tool_name, args)
        _assert_denied(result, server, tool_name)
        assert "Container not found" not in result.content[0].text
        assert api._node_cache == {}
        server.container_tools.console_manager.execute_command.assert_not_called()
    finally:
        server.close()


@pytest.mark.asyncio
async def test_snapshots_and_backups_policy_on_protected_guest(tmp_path: Path) -> None:
    backup_items = [
        {"volid": "local:backup/custom-archive.tar.zst", "vmid": 110},
        {"volid": "local:backup/vzdump-qemu-110-2026_01_01.vma.zst", "vmid": 110},
    ]
    api = _make_fake_api(backup_content=backup_items)
    server, _ = _create_server(tmp_path, api=api)
    try:
        for tool_name, args in [
            ("create_snapshot", {"node": "pve1", "vmid": "110", "snapname": "snap1"}),
            ("rollback_snapshot", {"node": "pve1", "vmid": "110", "snapname": "snap1"}),
            ("delete_snapshot", {"node": "pve1", "vmid": "110", "snapname": "snap1"}),
            ("create_backup", {"node": "pve1", "vmid": "110", "storage": "local", "mode": "stop"}),
            ("create_backup", {"node": "pve1", "vmid": "110", "storage": "local", "mode": "suspend"}),
            ("restore_backup", {"node": "pve1", "archive": "local:backup/x.vma.zst", "vmid": "110"}),
            ("delete_backup", {"node": "pve1", "storage": "local", "volid": "local:backup/vzdump-qemu-110-2026_01_01.vma.zst"}),
            ("delete_backup", {"node": "pve1", "storage": "local", "volid": "local:backup/custom-archive.tar.zst"}),
        ]:
            result = await _call(server, tool_name, args)
            _assert_denied(result, server, tool_name)

        # all=True is enforced directly at the policy gate even though the MCP schema takes a single vmid.
        policy = server.target_command_policies["default"]
        with pytest.raises(ProtectedGuestError, match=PROTECTED_VMID_DENIED):
            enforce_protected_guest_policy(
                policy,
                "create_backup",
                {"node": "pve1", "storage": "local", "mode": "stop", "all": True},
                read_only_tools=_READ_ONLY_TOOLS,
                target_service="PVE",
                proxmox_api=api,
            )

        # Snapshot backups (explicit and default mode) are allowed.
        snap_explicit = await _call(
            server, "create_backup", {"node": "pve1", "vmid": "110", "storage": "local", "mode": "snapshot"}
        )
        assert not snap_explicit.isError, snap_explicit.content[0].text
        snap_default = await _call(
            server, "create_backup", {"node": "pve1", "vmid": "110", "storage": "local"}
        )
        assert not snap_default.isError, snap_default.content[0].text
        assert api._node_cache["pve1"].vzdump.post.call_count == 2
        api._node_cache["pve1"].storage.return_value.content.return_value.delete.assert_not_called()
    finally:
        server.close()


@pytest.mark.asyncio
async def test_read_only_carve_outs_and_unprotected_guest_allowed(tmp_path: Path) -> None:
    server, _ = _create_server(tmp_path)
    try:
        for tool_name, args in [
            ("get_vms", {}),
            ("get_vm_config", {"node": "pve1", "vmid": "110"}),
            ("get_vm_ip_addresses", {"node": "pve1", "vmid": "110"}),
            ("list_snapshots", {"node": "pve1", "vmid": "110"}),
            ("list_backups", {"node": "pve1", "vmid": "110"}),
        ]:
            result = await _call(server, tool_name, args)
            assert not result.isError, f"{tool_name} failed: {result.content}"

        exec_ok = await _call(
            server,
            "execute_container_command",
            {"selector": "137", "command": "hostname && curl -sSI http://example.local"},
        )
        assert not exec_ok.isError, exec_ok.content[0].text
        server.container_tools.console_manager.execute_command.assert_called_once_with(
            "pve1", "137", "hostname && curl -sSI http://example.local"
        )
        exec_by_name = await _call(
            server, "execute_container_command", {"selector": "bullseye", "command": "id"}
        )
        assert not exec_by_name.isError, exec_by_name.content[0].text
    finally:
        server.close()


@pytest.mark.asyncio
async def test_approval_rejects_immediately_and_recheck_blocks_stale_records(tmp_path: Path) -> None:
    server, api = _create_server(
        tmp_path,
        command_policy={
            "mode": "denylist",
            "protected_vmids": [110],
            "protected_names": ["romm"],
            "high_risk_mode": "approval",
        },
        approval={"enabled": True, "port": _free_port(), "password_hash": PASSWORD_HASH},
    )
    try:
        # Protected delete is rejected immediately, never queued.
        result = await _call(server, "delete_vm", {"node": "pve1", "vmid": "110"})
        _assert_denied(result, server, "delete_vm")
        assert server.approvals.store.list_requests() == []
        assert api._node_cache == {}

        # Pre-existing queued records are still rejected in _recheck().
        def _submit_and_claim(tool_name: str, handler_path: str, kwargs: dict[str, Any]) -> Any:
            rec = server.approvals.store.submit(
                target="default",
                tool_name=tool_name,
                arguments={"handler": handler_path, "args": [], "kwargs": kwargs, "principal": "_local"},
                display_summary=f"stale {tool_name}",
                ttl_seconds=60,
            )
            return server.approvals.store.claim(rec.operation_id, rec.nonce, approve=True)

        vm_rec = _submit_and_claim("delete_vm", "vm_tools.delete_vm", {"node": "pve1", "vmid": "110"})
        server.approvals.execute(vm_rec)
        assert PROTECTED_VMID_DENIED in server.approvals.store.get(vm_rec.operation_id).error

        node_rec = _submit_and_claim(
            "execute_node_command",
            "container_tools.execute_node_command",
            {"node": "pve1", "command": "qm stop 110"},
        )
        server.approvals.execute(node_rec)
        assert PROTECTED_VMID_DENIED in server.approvals.store.get(node_rec.operation_id).error

        # Unprotected node command passes _recheck protected policy.
        ok_node = _submit_and_claim(
            "execute_node_command",
            "container_tools.execute_node_command",
            {"node": "pve1", "command": "qm status 138"},
        )
        server.approvals.execute(ok_node)
        assert server.approvals.store.get(ok_node.operation_id).error in (None, "")
        server.container_tools.console_manager.execute_node_command.assert_called_once_with(
            "pve1", "qm status 138"
        )

        # Pre-existing queued JOB_TOOLS records are rejected via enforce_protected_job_policy.
        server.job_store.get_job = Mock(
            return_value={
                "job_id": "job-110",
                "tool_name": "stop_vm",
                "metadata": {"vmid": "110"},
            }
        )
        for job_tool in ("retry_job", "reconcile_job", "cancel_job"):
            jrec = _submit_and_claim(job_tool, f"jobs_tools.{job_tool}", {"job_id": "job-110"})
            server.approvals.execute(jrec)
            assert PROTECTED_VMID_DENIED in server.approvals.store.get(jrec.operation_id).error
    finally:
        server.close()


@pytest.mark.asyncio
async def test_job_wrappers_block_protected_jobs_and_allow_unprotected(tmp_path: Path) -> None:
    server, _ = _create_server(tmp_path)
    try:
        jobs = {
            "job-110": {"job_id": "job-110", "tool_name": "stop_vm", "metadata": {"vmid": "110"}, "status": "failed"},
            "job-138": {"job_id": "job-138", "tool_name": "stop_vm", "metadata": {"vmid": "138"}, "status": "failed"},
        }
        server.job_store.get_job = Mock(side_effect=lambda jid: jobs[jid])
        server.job_store.retry_job = Mock(return_value={"job_id": "job-138", "status": "running"})
        server.job_store.reconcile_job = Mock(return_value={"job_id": "job-138", "status": "cancelled"})
        server.job_store.cancel_job = Mock(return_value={"job_id": "job-138", "status": "cancel_requested"})

        for tool_name, args in [
            ("retry_job", {"job_id": "job-110", "approval_token": "tok"}),
            ("reconcile_job", {"job_id": "job-110", "approval_token": "tok"}),
            ("cancel_job", {"job_id": "job-110"}),
        ]:
            result = await _call(server, tool_name, args)
            _assert_denied(result, server, tool_name)

        server.job_store.retry_job.assert_not_called()
        server.job_store.reconcile_job.assert_not_called()
        server.job_store.cancel_job.assert_not_called()

        for tool_name, args in [
            ("retry_job", {"job_id": "job-138"}),
            ("reconcile_job", {"job_id": "job-138"}),
            ("cancel_job", {"job_id": "job-138"}),
        ]:
            result = await _call(server, tool_name, args)
            assert not result.isError, f"{tool_name} failed: {result.content}"
    finally:
        server.close()


def test_openapi_proxy_enforces_protected_jobs_and_fail_closed_policy() -> None:
    api = _make_fake_api()
    job_data = {
        "job-110": {"job_id": "job-110", "tool_name": "stop_vm", "metadata": {"vmid": "110"}},
        "job-138": {"job_id": "job-138", "tool_name": "stop_vm", "metadata": {"vmid": "138"}},
    }
    store = Mock(proxmox=api)
    store.get_job.side_effect = lambda jid: job_data[jid]
    store.retry_job.return_value = {"job_id": "job-138", "status": "running"}
    store.cancel_job.return_value = {"job_id": "job-138", "status": "cancel_requested"}

    protected_gate = CommandPolicyGate(
        CommandPolicyConfig(protected_vmids=[110], protected_names=["romm"], high_risk_mode="approval")
    )
    unprotected_gate = CommandPolicyGate(CommandPolicyConfig(high_risk_mode="disabled"))
    app = create_app(
        server_command=["python", "-c", "print('ok')"],
        api_key=None,
        strict_auth=False,
        cors_allow_origins=["*"],
        job_stores={"primary": store, "plain": store},
        command_policies={"primary": protected_gate, "plain": unprotected_gate},
        target_services={"primary": "PVE", "plain": "PVE"},
        approval_store=Mock(),
    )
    client = TestClient(app)

    for path in ("/jobs/job-110/retry", "/jobs/job-110/cancel"):
        resp = client.post(path, params={"target": "primary"})
        assert resp.status_code == 403
        assert resp.json() == {
            "status": "forbidden",
            "code": PROTECTED_VMID_DENIED,
            "message": "Operation targets a protected guest",
        }
    store.retry_job.assert_not_called()
    store.cancel_job.assert_not_called()

    assert client.post("/jobs/job-138/retry", params={"target": "plain"}).status_code == 202
    assert client.post("/jobs/job-138/cancel", params={"target": "plain"}).status_code == 202

    # Missing target in non-None command_policies fails closed with 403 when require_target_policies=True.
    missing_app = create_app(
        server_command=["python", "-c", "print('ok')"],
        api_key=None,
        strict_auth=False,
        cors_allow_origins=["*"],
        job_stores={"primary": store, "unmapped": store},
        command_policies={"primary": protected_gate},
        target_services={"primary": "PVE", "unmapped": "PVE"},
        require_target_policies=True,
    )
    missing_resp = TestClient(missing_app).post("/jobs/job-138/retry", params={"target": "unmapped"})
    assert missing_resp.status_code == 403
    assert missing_resp.json()["code"] == PROTECTED_VMID_DENIED

    # Default require_target_policies=False preserves legacy partial-policy callers.
    partial_app = create_app(
        server_command=["python", "-c", "print('ok')"],
        api_key=None,
        strict_auth=False,
        cors_allow_origins=["*"],
        job_stores={"primary": store, "unmapped": store},
        command_policies={"primary": protected_gate},
        target_services={"primary": "PVE", "unmapped": "PVE"},
    )
    assert TestClient(partial_app).post("/jobs/job-138/retry", params={"target": "unmapped"}).status_code == 202

    # require_target_policies=True fails closed even when both command_policies and command_policy are None.
    no_policy_app = create_app(
        server_command=["python", "-c", "print('ok')"],
        api_key=None,
        strict_auth=False,
        cors_allow_origins=["*"],
        job_stores={"pve1": store},
        require_target_policies=True,
    )
    assert TestClient(no_policy_app).post("/jobs/job-138/retry", params={"target": "pve1"}).status_code == 403

    # create_backup job with all=True and mode=stop is denied by enforce_protected_job_policy.
    all_backup_job = {
        "job_id": "job-all",
        "tool_name": "create_backup",
        "retry_spec": {"kind": "backup.create", "params": {"node": "pve1", "request": {"all": True, "mode": "stop"}}},
    }
    job_data["job-all"] = all_backup_job
    assert TestClient(app).post("/jobs/job-all/retry", params={"target": "primary"}).status_code == 403

    # command_policies=None preserves legacy behavior.
    legacy_app = create_app(
        server_command=["python", "-c", "print('ok')"],
        api_key=None,
        strict_auth=False,
        cors_allow_origins=["*"],
        job_store=store,
        command_policies=None,
    )
    assert TestClient(legacy_app).post("/jobs/job-110/cancel").status_code == 202


@pytest.mark.asyncio
async def test_code_mode_blocks_protected_guest_tool_call(tmp_path: Path) -> None:
    server, api = _create_server(tmp_path, code_mode=True)
    try:
        assert server.code_mode is not None
        res = await server.code_mode.execute('await call_tool("stop_vm", {"node": "pve1", "vmid": "110"})')
        assert res["success"] is False
        assert api._node_cache == {}
        assert server.metrics.snapshot()["stop_vm"]["denied"]["default"]["calls"] == 1
    finally:
        server.close()


def test_multi_target_inherits_global_protected_guests_and_pbs_skips_cluster_resources(tmp_path: Path) -> None:
    pve_api = _make_fake_api()
    pbs_api = _make_fake_api(resources=RuntimeError("PBS has no cluster resources"))
    apis = iter([pbs_api, pve_api])

    targets = {
        "pve": {
            "host": "pve.local",
            "service": "PVE",
            "auth": {"user": "u@pve", "token_name": "t", "token_value": "v"},
            "command_policy": {"mode": "denylist"},
        },
        "pbs": {
            "host": "pbs.local",
            "service": "PBS",
            "auth": {"user": "u@pbs", "token_name": "t", "token_value": "v"},
        },
    }
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "targets": targets,
                "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")},
                "command_policy": {"mode": "allowlist", "protected_vmids": [110], "protected_names": ["romm"]},
            }
        ),
        encoding="utf-8",
    )
    with patch("proxmox_mcp.core.proxmox.ProxmoxAPI", side_effect=lambda *a, **kw: next(apis)):
        server = ProxmoxMCPServer(str(cfg_path))
    try:
        pve_policy = server.target_command_policies["pve"]
        assert pve_policy.config.mode == "denylist"
        assert 110 in pve_policy.protected_vmids
        assert "romm" in pve_policy.protected_names

        # PBS target skips cluster.resources.get(type="vm") without failing.
        enforce_protected_guest_policy(
            server.target_command_policies["pbs"],
            "pbs_verify_datastore",
            {"store": "backups"},
            read_only_tools=_READ_ONLY_TOOLS,
            target_service="PBS",
            proxmox_api=pbs_api,
        )
        pbs_api.cluster.resources.get.assert_not_called()
    finally:
        server.close()


@pytest.mark.asyncio
async def test_direct_container_and_vm_execute_command_defense_in_depth(tmp_path: Path) -> None:
    api = _make_fake_api()
    server, _ = _create_server(tmp_path, api=api)
    try:
        ct_denied = server.container_tools.execute_command("pve1:110", "id")
        ct_payload = json.loads(ct_denied[0].text)
        assert ct_payload["success"] is False and ct_payload["code"] == PROTECTED_VMID_DENIED
        server.container_tools.console_manager.execute_command.assert_not_called()

        # Post-_resolve_targets check catches alias resolving to a protected VMID even if static & cluster checks pass.
        server.container_tools._resolve_targets = Mock(return_value=[("pve1", 110, "alias")])
        ct_post_denied = server.container_tools.execute_command("alias", "id")
        assert json.loads(ct_post_denied[0].text)["code"] == PROTECTED_VMID_DENIED

        # Unprotected direct container command succeeds.
        server.container_tools._resolve_targets = Mock(return_value=[("pve1", 137, "bullseye")])
        ct_ok = server.container_tools.execute_command("137", "id")
        assert json.loads(ct_ok[0].text)["success"] is True

        # Direct ContainerTools without command_policy still runs without checking protected policy.
        server.container_tools.command_policy = None
        ct_no_policy = server.container_tools.execute_command("137", "id")
        assert json.loads(ct_no_policy[0].text)["success"] is True

        vm_denied = await server.vm_tools.execute_command("pve1", "0110", "id")
        vm_payload = json.loads(vm_denied[0].text)
        assert vm_payload["success"] is False and vm_payload["code"] == PROTECTED_VMID_DENIED
        server.vm_tools.console_manager.execute_command.assert_not_called()

        vm_ok = await server.vm_tools.execute_command("pve1", "138", "id")
        assert json.loads(vm_ok[1].text)["success"] is True
    finally:
        server.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("resources", "backup_content", "tool_name", "args"),
    [
        (RuntimeError("api down"), [], "execute_container_command", {"selector": "bullseye", "command": "id"}),
        ({"data": "not-a-list"}, [], "execute_container_command", {"selector": "bullseye", "command": "id"}),
        (DEFAULT_RESOURCES, RuntimeError("storage down"), "delete_backup", {"node": "pve1", "storage": "local", "volid": "local:backup/custom.vma.zst"}),
        (DEFAULT_RESOURCES, {"bad": True}, "delete_backup", {"node": "pve1", "storage": "local", "volid": "local:backup/custom.vma.zst"}),
    ],
)
async def test_fail_closed_on_inventory_or_storage_api_failures(
    tmp_path: Path,
    resources: Any,
    backup_content: Any,
    tool_name: str,
    args: dict[str, Any],
) -> None:
    api = _make_fake_api(resources=resources, backup_content=backup_content)
    server, _ = _create_server(tmp_path, api=api)
    try:
        result = await _call(server, tool_name, args)
        _assert_denied(result, server, tool_name)
    finally:
        server.close()
