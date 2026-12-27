"""Deterministic two-phase concurrency and shared-storage deduplication tests."""

import json
import threading
from unittest.mock import Mock

from proxmox_mcp.tools.backup import BackupTools
from proxmox_mcp.tools.iso import ISOTools
from proxmox_mcp.tools.vm import VMTools


class _FakeContent:
    def __init__(self, api, node, storage):
        self._api = api
        self._node = node
        self._storage = storage

    def get(self, **params):
        with self._api._lock:
            self._api.content_calls.append((self._node, self._storage))
        hook = self._api.on_content
        if hook is not None:
            hook(self._node, self._storage)
        if (self._node, self._storage) in self._api.failing:
            raise ConnectionError(f"{self._node} failed on {self._storage}")
        wanted = params.get("content")
        return [
            dict(v)
            for v in self._api.volumes.get((self._node, self._storage), [])
            if not wanted or v["volid"].split(":", 1)[1].startswith(wanted + "/")
        ]


class _FakeStorage:
    def __init__(self, api, node):
        self._api = api
        self._node = node

    def get(self):
        return [dict(s) for s in self._api.storages[self._node]]

    def __call__(self, name):
        return type("_S", (), {"content": _FakeContent(self._api, self._node, name)})()


class _FakeNode:
    def __init__(self, api, node):
        self.storage = _FakeStorage(api, node)


class _FakeCluster:
    def __init__(self, node_names, storages, volumes, failing=(), on_content=None):
        self._lock = threading.Lock()
        self.node_names = list(node_names)
        self.storages = storages
        self.volumes = volumes
        self.failing = set(failing)
        self.on_content = on_content
        self.content_calls = []

    @property
    def nodes(self):
        cluster = self

        class _Nodes:
            def get(self):
                return [{"node": n, "status": "online"} for n in cluster.node_names]

            def __call__(self, name):
                return _FakeNode(cluster, name)

        return _Nodes()


def _mixed_cluster(node_count=3, failing=(), on_content=None):
    names = [f"pve{i}" for i in range(1, node_count + 1)]
    storages = {
        name: [
            {"storage": "nfs", "content": "backup,iso", "shared": 1},
            {"storage": "local", "content": "backup,iso", "shared": 0},
        ]
        for name in names
    }
    volumes = {}
    for idx, name in enumerate(names, start=1):
        volumes[(name, "nfs")] = [
            {"volid": "nfs:backup/shared.vma.zst", "vmid": 100, "ctime": 100, "size": 10},
            {"volid": "nfs:iso/shared.iso", "size": 10},
        ]
        volumes[(name, "local")] = [
            {"volid": f"local:backup/{name}.tar.zst", "vmid": 100 + idx, "ctime": idx, "size": 5},
            {"volid": f"local:iso/{name}.iso", "size": 5},
        ]
    return _FakeCluster(names, storages, volumes, failing=failing, on_content=on_content)


def test_list_backups_mixed_shared_read_once_and_local_per_node():
    api = _mixed_cluster(node_count=3)
    output = BackupTools(api).list_backups()
    text = output[0].text

    assert len(output) == 1
    assert text.count("nfs:backup/shared.vma.zst") == 1
    for node_name in ("pve1", "pve2", "pve3"):
        assert f"local:backup/{node_name}.tar.zst" in text
    assert [c for c in api.content_calls if c[1] == "nfs"] == [("pve1", "nfs")]
    assert sorted(c for c in api.content_calls if c[1] == "local") == [
        ("pve1", "local"),
        ("pve2", "local"),
        ("pve3", "local"),
    ]


def test_list_isos_mixed_shared_read_once_and_deterministic_order():
    pve2_done = threading.Event()

    def on_content(node_name, storage_name):
        if node_name == "pve1" and storage_name == "local":
            # Force pve1 local to finish after pve2 local; output order must stay deterministic.
            assert pve2_done.wait(timeout=2.0)
        elif node_name == "pve2" and storage_name == "local":
            pve2_done.set()

    api = _mixed_cluster(node_count=2, on_content=on_content)
    isos = ISOTools(api)._get_storage_content("iso")

    assert isos.warnings == []
    assert [i["volid"] for i in isos] == [
        "local:iso/pve1.iso",
        "local:iso/pve2.iso",
        "nfs:iso/shared.iso",
    ]
    assert [c for c in api.content_calls if c[1] == "nfs"] == [("pve1", "nfs")]


def test_three_node_shared_failover_clears_earlier_errors():
    failing = {("pve1", "nfs"), ("pve2", "nfs")}

    backup_api = _mixed_cluster(node_count=3, failing=failing)
    backup_out = BackupTools(backup_api).list_backups()
    assert len(backup_out) == 1
    assert "partial" not in backup_out[0].text.lower()
    assert backup_out[0].text.count("nfs:backup/shared.vma.zst") == 1
    assert [c for c in backup_api.content_calls if c[1] == "nfs"] == [
        ("pve1", "nfs"),
        ("pve2", "nfs"),
        ("pve3", "nfs"),
    ]

    iso_api = _mixed_cluster(node_count=3, failing=failing)
    iso_out = ISOTools(iso_api).list_isos()
    assert len(iso_out) == 1
    assert iso_out[0].text.count("nfs:iso/shared.iso") == 1
    assert [c for c in iso_api.content_calls if c[1] == "nfs"] == [
        ("pve1", "nfs"),
        ("pve2", "nfs"),
        ("pve3", "nfs"),
    ]


def test_all_nodes_fail_on_shared_storage_preserves_deterministic_warnings():
    failing = {("pve1", "nfs"), ("pve2", "nfs"), ("pve3", "nfs")}

    backup_api = _mixed_cluster(node_count=3, failing=failing)
    backup_out = BackupTools(backup_api).list_backups()
    backup_meta = json.loads(backup_out[1].text)
    assert backup_meta["warnings"] == [
        "Unable to query backups in nfs on node pve1",
        "Unable to query backups in nfs on node pve2",
        "Unable to query backups in nfs on node pve3",
    ]

    iso_api = _mixed_cluster(node_count=3, failing=failing)
    iso_out = ISOTools(iso_api).list_isos()
    iso_meta = json.loads(iso_out[1].text)
    assert iso_meta["warnings"] == [
        "nfs: pve1 failed on nfs",
        "nfs: pve2 failed on nfs",
        "nfs: pve3 failed on nfs",
    ]


def test_empty_target_nodes_and_empty_phase2_tasks():
    empty_nodes_api = _FakeCluster([], {}, {})
    assert BackupTools(empty_nodes_api).list_backups()[0].text == "No backups found"
    assert ISOTools(empty_nodes_api).list_isos()[0].text == "No ISO images found"

    no_match_storages = {
        "pve1": [{"storage": "disks", "content": "images", "shared": 0}],
    }
    empty_phase2_api = _FakeCluster(["pve1"], no_match_storages, {})
    assert BackupTools(empty_phase2_api).list_backups()[0].text == "No backups found"
    assert ISOTools(empty_phase2_api).list_isos()[0].text == "No ISO images found"
    assert empty_phase2_api.content_calls == []


def test_get_vms_concurrent_partial_failure_and_empty_nodes():
    pve3_done = threading.Event()
    api = Mock()
    api.cluster.resources.get.side_effect = RuntimeError("cluster endpoint unavailable")
    api.nodes.get.return_value = [{"node": "pve1"}, {"node": "pve2"}, {"node": "pve3"}]

    def nodes_side_effect(node_name):
        node_mock = Mock()
        if node_name == "pve1":
            def fail_pve1():
                assert pve3_done.wait(timeout=2.0)
                raise RuntimeError("timeout")

            node_mock.qemu.get.side_effect = fail_pve1
        elif node_name == "pve2":
            node_mock.qemu.get.return_value = []
        else:
            def return_pve3():
                pve3_done.set()
                return [{"vmid": 300, "name": "vm3", "status": "running", "mem": 1, "maxmem": 2}]

            node_mock.qemu.get.side_effect = return_pve3
            node_mock.qemu.return_value.config.get.return_value = {"cores": 4}
        return node_mock

    api.nodes.side_effect = nodes_side_effect
    output = VMTools(api).get_vms()
    assert "vm3" in output[0].text
    meta = json.loads(output[1].text)
    assert meta["code"] == "INCOMPLETE_INVENTORY"
    assert meta["warnings"] == ["pve1: timeout"]

    # Empty nodes_to_query guard.
    empty_api = Mock()
    empty_api.cluster.resources.get.side_effect = RuntimeError("unavailable")
    empty_api.nodes.get.return_value = []
    empty_out = VMTools(empty_api).get_vms()
    assert len(empty_out) == 1
