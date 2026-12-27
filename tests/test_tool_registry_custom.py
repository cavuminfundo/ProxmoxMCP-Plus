from __future__ import annotations

import inspect
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from mcp.types import CallToolRequest

from proxmox_mcp.config.models import AuthConfig, Config, TargetConfig
from proxmox_mcp.core.targets import TargetRegistry
from proxmox_mcp.server import ProxmoxMCPServer
from proxmox_mcp.services.approvals import hash_password
from proxmox_mcp.services.builtin_tool_plugins import (
    ContainerToolsPlugin,
    CoreToolsPlugin,
    JobsToolsPlugin,
    PBSToolsPlugin,
    VMToolsPlugin,
)
from proxmox_mcp.services.tool_catalog import BUILTIN_TOOL_ANNOTATIONS, BUILTIN_TOOL_NAMES
from proxmox_mcp.services.tool_wrappers import _READ_ONLY_TOOLS
from proxmox_mcp.tools.pbs import PBSTools

CUSTOM_HOST_TOOLS = [
    "get_apt_updates",
    "refresh_apt_repositories",
    "upgrade_apt_packages",
    "get_node_disks",
    "get_smart_status",
    "get_node_journal",
    "get_node_services",
    "restart_node_service",
    "get_node_network",
    "get_node_tasks",
]

CUSTOM_PBS_TOOLS = [
    "pbs_get_datastores",
    "pbs_get_tasks",
    "pbs_get_task_log",
    "pbs_get_disks",
    "pbs_get_zfs",
    "pbs_verify_datastore",
    "pbs_scrub_zfs",
]

CUSTOM_DISK_TOOLS = [
    "resize_vm_disk",
    "resize_container_disk",
]

ALL_CUSTOM_TOOLS = CUSTOM_HOST_TOOLS + CUSTOM_DISK_TOOLS + CUSTOM_PBS_TOOLS

READ_ONLY_CUSTOM_TOOLS = [
    "get_apt_updates",
    "get_node_disks",
    "get_smart_status",
    "get_node_journal",
    "get_node_services",
    "get_node_network",
    "get_node_tasks",
    "pbs_get_datastores",
    "pbs_get_tasks",
    "pbs_get_task_log",
    "pbs_get_disks",
    "pbs_get_zfs",
]

MUTATING_CUSTOM_TOOLS = [
    "refresh_apt_repositories",
    "upgrade_apt_packages",
    "restart_node_service",
    "resize_vm_disk",
    "resize_container_disk",
    "pbs_verify_datastore",
    "pbs_scrub_zfs",
]


class _DummyRegistry:
    def __init__(self) -> None:
        self.tools: dict[str, object] = {}

    def tool(self, description: str | None = None):
        def decorator(fn):
            self.tools[fn.__name__] = fn
            return fn

        return decorator


def _multi_target_config(tmp_path: Path, *, approval_enabled: bool = False) -> dict:
    pbs_policy = {"high_risk_mode": "approval"} if approval_enabled else {"high_risk_mode": "audit_only"}
    cfg: dict = {
        "targets": {
            "pve1": {
                "host": "pve1.example.local",
                "port": 8006,
                "verify_ssl": True,
                "service": "PVE",
                "kind": "standalone",
                "auth": {"user": "root@pam", "token_name": "tok", "token_value": "sec"},
            },
            "pbs1": {
                "host": "pbs1.example.local",
                "port": 8007,
                "verify_ssl": True,
                "service": "PBS",
                "kind": "pbs",
                "command_policy": pbs_policy,
                "auth": {"user": "root@pam", "token_name": "tok", "token_value": "sec"},
            },
        },
        "logging": {"level": "INFO"},
        "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")},
    }
    if approval_enabled:
        cfg["approval"] = {
            "enabled": True,
            "port": 18819,
            "password_hash": hash_password("correct horse battery"),
        }
    return cfg


def _create_server(tmp_path: Path, cfg: dict) -> ProxmoxMCPServer:
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    with patch("proxmox_mcp.core.proxmox.ProxmoxAPI"):
        return ProxmoxMCPServer(str(path))


def test_custom_tools_in_builtin_tool_names_and_annotations():
    assert len(BUILTIN_TOOL_NAMES) == 90
    for tool_name in ALL_CUSTOM_TOOLS:
        assert tool_name in BUILTIN_TOOL_NAMES, f"{tool_name} missing from BUILTIN_TOOL_NAMES"
        assert tool_name in BUILTIN_TOOL_ANNOTATIONS, f"{tool_name} missing from BUILTIN_TOOL_ANNOTATIONS"


def test_custom_tools_read_only_and_mutating_classification():
    for tool_name in READ_ONLY_CUSTOM_TOOLS:
        assert tool_name in _READ_ONLY_TOOLS, f"{tool_name} missing from _READ_ONLY_TOOLS"
        assert BUILTIN_TOOL_ANNOTATIONS[tool_name].readOnlyHint is True
    for tool_name in MUTATING_CUSTOM_TOOLS:
        assert tool_name not in _READ_ONLY_TOOLS, f"{tool_name} should not be in _READ_ONLY_TOOLS"
        assert BUILTIN_TOOL_ANNOTATIONS[tool_name].readOnlyHint is False
    assert BUILTIN_TOOL_ANNOTATIONS["refresh_apt_repositories"].destructiveHint is False
    assert BUILTIN_TOOL_ANNOTATIONS["refresh_apt_repositories"].idempotentHint is True
    for tool_name in (
        "upgrade_apt_packages",
        "restart_node_service",
        "resize_vm_disk",
        "resize_container_disk",
        "pbs_verify_datastore",
        "pbs_scrub_zfs",
    ):
        assert BUILTIN_TOOL_ANNOTATIONS[tool_name].destructiveHint is True
        assert BUILTIN_TOOL_ANNOTATIONS[tool_name].idempotentHint is False


def test_core_tools_plugin_registers_and_invokes_custom_tools_with_target():
    registry = _DummyRegistry()
    server = MagicMock()
    server.proxmox_managers = {}
    server.tool_registry = registry

    invoked = {}

    def fake_wrap_sync(server_arg, tool_name, handler_factory, **kwargs):
        def wrapped(*args, **kw):
            mock_ts = MagicMock()
            handler = handler_factory(mock_ts)
            res = handler(*args, **kw)
            invoked[tool_name] = (kwargs, kw, res)
            return res

        return wrapped

    plugin = CoreToolsPlugin()
    plugin._wrap_sync = fake_wrap_sync
    plugin.register(server)

    sample_calls = {
        "get_apt_updates": {"node": "pve1", "target": "lab"},
        "refresh_apt_repositories": {"node": "pve1", "target": "lab"},
        "upgrade_apt_packages": {"node": "pve1", "approval_token": "tok-1", "target": "lab"},
        "get_node_disks": {"node": "pve1", "target": "lab"},
        "get_smart_status": {"node": "pve1", "disk": "/dev/sda", "target": "lab"},
        "get_node_journal": {"node": "pve1", "last_lines": 50, "target": "lab"},
        "get_node_services": {"node": "pve1", "target": "lab"},
        "restart_node_service": {"node": "pve1", "service": "pveproxy", "approval_token": "tok-2", "target": "lab"},
        "get_node_network": {"node": "pve1", "target": "lab"},
        "get_node_tasks": {"node": "pve1", "limit": 20, "target": "lab"},
    }

    for tool_name in CUSTOM_HOST_TOOLS:
        assert tool_name in registry.tools
        fn = registry.tools[tool_name]
        sig = inspect.signature(fn)
        assert "target" in sig.parameters
        fn(**sample_calls[tool_name])
        wrap_kwargs, call_kwargs, res = invoked[tool_name]
        assert res is not None
        if tool_name in {"upgrade_apt_packages", "restart_node_service"}:
            assert wrap_kwargs.get("high_risk") is True
            assert "approval_token" in sig.parameters
            assert call_kwargs["approval_token"] == sample_calls[tool_name]["approval_token"]
        else:
            assert wrap_kwargs.get("high_risk") is None


def test_vm_and_container_custom_tools_registration_and_high_risk():
    vm_registry = _DummyRegistry()
    ct_registry = _DummyRegistry()
    captured: dict[str, tuple[dict, dict]] = {}

    def fake_wrap_sync(server_arg, tool_name, handler_factory, **wrap_kwargs):
        def wrapped(*args, **call_kwargs):
            handler_factory(MagicMock())(*args, **call_kwargs)
            captured[tool_name] = (wrap_kwargs, call_kwargs)
            return "ok"

        return wrapped

    server = MagicMock()
    server.config.ssh = None
    server.target_registry = None

    server.tool_registry = vm_registry
    vm_plugin = VMToolsPlugin()
    vm_plugin._wrap_sync = fake_wrap_sync
    vm_plugin.register(server)

    update_sig = inspect.signature(vm_registry.tools["update_vm_config"])
    for param in ("balloon", "bios", "efi_disk", "secure_boot", "tpm", "storage"):
        assert param in update_sig.parameters
    vm_registry.tools["update_vm_config"](
        node="pve1",
        vmid="100",
        memory=4096,
        balloon=2048,
        bios="ovmf",
        efi_disk=True,
        storage="local-lvm",
        target="pve1",
    )
    assert captured["update_vm_config"][0]["high_risk"] is True
    assert captured["update_vm_config"][1]["balloon"] == 2048
    assert captured["update_vm_config"][1]["bios"] == "ovmf"
    assert captured["update_vm_config"][1]["efi_disk"] is True

    assert "resize_vm_disk" in vm_registry.tools
    assert "approval_token" in inspect.signature(vm_registry.tools["resize_vm_disk"]).parameters
    vm_registry.tools["resize_vm_disk"](
        node="pve1",
        vmid="100",
        disk="scsi0",
        size="+5G",
        digest="abc",
        approval_token="tok-vm",
        target="pve1",
    )
    assert captured["resize_vm_disk"][0]["high_risk"] is True
    assert captured["resize_vm_disk"][1]["approval_token"] == "tok-vm"
    assert captured["resize_vm_disk"][1]["digest"] == "abc"

    server.tool_registry = ct_registry
    ct_plugin = ContainerToolsPlugin()
    ct_plugin._wrap_sync = fake_wrap_sync
    ct_plugin.register(server)

    assert "resize_container_disk" in ct_registry.tools
    assert "approval_token" in inspect.signature(ct_registry.tools["resize_container_disk"]).parameters
    ct_registry.tools["resize_container_disk"](
        node="pve1",
        vmid="101",
        size="+4G",
        disk="rootfs",
        digest="def",
        approval_token="tok-ct",
        target="pve1",
    )
    assert captured["resize_container_disk"][0]["high_risk"] is True
    assert captured["resize_container_disk"][1]["approval_token"] == "tok-ct"
    assert captured["resize_container_disk"][1]["digest"] == "def"


def test_list_targets_discover_pbs_and_pve_invalid_inventory():
    config = Config(
        targets={
            "pve1": TargetConfig(
                host="pve1.local",
                service="PVE",
                auth=AuthConfig(user="u", token_name="t", token_value="s"),
            ),
            "pbs1": TargetConfig(
                host="pbs1.local",
                service="PBS",
                kind="pbs",
                auth=AuthConfig(user="u", token_name="t", token_value="s"),
            ),
        }
    )
    pve_api = MagicMock()
    pve_api.nodes.get.side_effect = [{"bad": "shape"}, [{"node": "pve1"}]]
    pbs_api = MagicMock()
    pbs_api.admin.datastore.get.return_value = [{"store": "backups"}]

    registry = _DummyRegistry()
    server = SimpleNamespace(
        proxmox_managers={
            "pve1": SimpleNamespace(get_api=lambda: pve_api),
            "pbs1": SimpleNamespace(get_api=lambda: pbs_api),
        },
        target_registry=TargetRegistry(config),
        config=SimpleNamespace(mcp=SimpleNamespace(client_permissions=None, transport="STDIO")),
        tool_registry=registry,
        metrics=MagicMock(),
    )
    CoreToolsPlugin().register(server)

    first = {item["name"]: item for item in registry.tools["list_targets"]()}
    assert first["pbs1"]["reachable"] is True
    assert first["pbs1"]["nodes"] == ["localhost"]
    assert first["pve1"]["reachable"] is False
    assert first["pve1"]["nodes"] == []

    second = {item["name"]: item for item in registry.tools["list_targets"]()}
    assert second["pve1"]["reachable"] is True
    assert second["pve1"]["nodes"] == ["pve1"]
    assert pve_api.nodes.get.call_count == 2
    assert pbs_api.admin.datastore.get.call_count == 1


@pytest.mark.asyncio
async def test_expected_service_dispatch_pve_pbs_and_jobs(tmp_path):
    server = _create_server(tmp_path, _multi_target_config(tmp_path))
    try:
        pve_api = server.proxmox_managers["pve1"].get_api()
        pbs_api = server.proxmox_managers["pbs1"].get_api()
        pve_api.nodes.get.return_value = [{"node": "pve1", "status": "online", "uptime": 1, "maxcpu": 2, "mem": 1, "maxmem": 2}]
        pbs_api.admin.datastore.get.return_value = [{"store": "bak"}]
        pbs_api.admin.datastore.return_value.status.get.return_value = {"avail": 100}

        call_tool = server.mcp._mcp_server.request_handlers[CallToolRequest]

        pbs_ok = (await call_tool(CallToolRequest(method="tools/call", params={"name": "pbs_get_datastores", "arguments": {"target": "pbs1"}}))).root
        assert not pbs_ok.isError
        assert json.loads(pbs_ok.content[0].text)[0]["store"] == "bak"

        pbs_wrong = (await call_tool(CallToolRequest(method="tools/call", params={"name": "pbs_get_datastores", "arguments": {"target": "pve1"}}))).root
        assert pbs_wrong.isError
        assert "not PBS" in pbs_wrong.content[0].text

        pve_ok = (await call_tool(CallToolRequest(method="tools/call", params={"name": "get_nodes", "arguments": {"target": "pve1"}}))).root
        assert not pve_ok.isError

        pve_wrong = (await call_tool(CallToolRequest(method="tools/call", params={"name": "get_nodes", "arguments": {"target": "pbs1"}}))).root
        assert pve_wrong.isError
        assert "not PVE" in pve_wrong.content[0].text

        for target_name in ("pve1", "pbs1"):
            jobs_ok = (await call_tool(CallToolRequest(method="tools/call", params={"name": "list_jobs", "arguments": {"target": target_name}}))).root
            assert not jobs_ok.isError

        # Confirm _wrap_async enforces expected_service directly without fallback.
        plugin = PBSToolsPlugin()
        async def _ok_async() -> dict:
            return {"success": True}

        with pytest.raises(ValueError, match="not PVE"):
            await plugin._wrap_async(server, "execute_vm_command", lambda ts: _ok_async)(target="pbs1")
        assert await plugin._wrap_async(
            server, "execute_vm_command", lambda ts: _ok_async, expected_service=None
        )(target="pbs1") == {"success": True}
    finally:
        server.close()


def test_jobs_plugin_passes_expected_service_none_for_all_six_tools():
    registry = _DummyRegistry()
    recorded: dict[str, dict] = {}

    def fake_wrap_sync(server_arg, tool_name, handler_factory, **kwargs):
        recorded[tool_name] = kwargs
        return lambda *a, **kw: "ok"

    server = MagicMock()
    server.tool_registry = registry
    plugin = JobsToolsPlugin()
    plugin._wrap_sync = fake_wrap_sync
    plugin.register(server)

    expected = {"reconcile_job", "list_jobs", "get_job", "poll_job", "cancel_job", "retry_job"}
    assert set(registry.tools) == expected
    registry.tools["reconcile_job"](job_id="j1", confirmed_not_submitted=True, target="pbs1")
    registry.tools["list_jobs"](target="pbs1")
    registry.tools["get_job"](job_id="j1", target="pbs1")
    registry.tools["poll_job"](job_id="j1", target="pbs1")
    registry.tools["cancel_job"](job_id="j1", target="pbs1")
    registry.tools["retry_job"](job_id="j1", target="pbs1")
    for tool_name in expected:
        assert "expected_service" in recorded[tool_name]
        assert recorded[tool_name]["expected_service"] is None


def test_legacy_single_target_exposes_pbs_tools_and_multi_target_blocks_it(tmp_path):
    legacy_cfg = {
        "proxmox": {"host": "pbs.local", "port": 8007, "verify_ssl": True, "service": "PBS"},
        "auth": {"user": "root@pam", "token_name": "tok", "token_value": "sec"},
        "logging": {"level": "INFO"},
        "jobs": {"sqlite_path": str(tmp_path / "legacy.sqlite3")},
    }
    (tmp_path / "legacy").mkdir()
    legacy_server = _create_server(tmp_path / "legacy", legacy_cfg)
    try:
        assert isinstance(legacy_server.pbs_tools, PBSTools)
        assert legacy_server.pbs_tools is legacy_server.target_toolsets["default"].pbs_tools
    finally:
        legacy_server.close()

    (tmp_path / "multi").mkdir()
    multi_server = _create_server(tmp_path / "multi", _multi_target_config(tmp_path / "multi"))
    try:
        with pytest.raises(AttributeError, match="multi-target mode"):
            _ = multi_server.pbs_tools
        assert isinstance(multi_server.target_tools("pbs1").pbs_tools, PBSTools)
    finally:
        multi_server.close()


@pytest.mark.asyncio
async def test_pbs_verify_datastore_end_to_end_approval_flow(tmp_path):
    server = _create_server(tmp_path, _multi_target_config(tmp_path, approval_enabled=True))
    try:
        pbs_api = server.proxmox_managers["pbs1"].get_api()
        pbs_api.admin.datastore.return_value.verify.post.return_value = {"data": "UPID:pbs:verify:1"}

        call_tool = server.mcp._mcp_server.request_handlers[CallToolRequest]
        queued = (await call_tool(CallToolRequest(
            method="tools/call",
            params={"name": "pbs_verify_datastore", "arguments": {"store": "bak", "target": "pbs1"}},
        ))).root
        assert not queued.isError
        queued_payload = json.loads(queued.content[0].text)
        assert queued_payload["code"] == "OP_POLICY_APPROVAL_QUEUED"
        operation_id = queued_payload["data"]["operation_id"]
        pbs_api.admin.datastore.return_value.verify.post.assert_not_called()

        pending = (await call_tool(CallToolRequest(
            method="tools/call",
            params={"name": "list_pending_approvals", "arguments": {}},
        ))).root
        assert not pending.isError
        pending_ids = [item["operation_id"] for item in json.loads(pending.content[0].text)["pending"]]
        assert operation_id in pending_ids

        record = server.approvals.store.get(operation_id)
        assert record is not None
        claimed = server.approvals.store.claim(operation_id, record.nonce, approve=True)
        server.approvals.execute(claimed)

        status = (await call_tool(CallToolRequest(
            method="tools/call",
            params={"name": "get_approval_status", "arguments": {"operation_id": operation_id}},
        ))).root
        assert not status.isError
        status_payload = json.loads(status.content[0].text)
        assert status_payload["state"] == "executed"
        assert status_payload["target"] == "pbs1"
        assert status_payload["tool_name"] == "pbs_verify_datastore"
        pbs_api.admin.datastore.return_value.verify.post.assert_called_once_with(**{"ignore-verified": True})
    finally:
        server.close()
