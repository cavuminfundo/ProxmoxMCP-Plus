"""Backup and restore tools for Proxmox MCP."""
from typing import List, Dict, Optional, Any
from concurrent.futures import ThreadPoolExecutor
import json
from datetime import datetime
from mcp.types import TextContent as Content
from proxmox_mcp.tools.base import ProxmoxTool, completeness_content, is_shared_storage


def _as_list(maybe: Any) -> List:
    """Return list; unwrap {'data': list}; else []."""
    if isinstance(maybe, list):
        return maybe
    if isinstance(maybe, dict):
        data = maybe.get("data")
        if isinstance(data, list):
            return data
    return []


def _get(d: Any, key: str, default: Any = None) -> Any:
    """dict.get with None guard."""
    if isinstance(d, dict):
        return d.get(key, default)
    return default


def _b2h(n: Any) -> str:
    """bytes -> human readable."""
    try:
        n = float(n)
    except Exception:
        return "0 B"
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    i = 0
    while n >= 1024.0 and i < len(units) - 1:
        n /= 1024.0
        i += 1
    return f"{n:.2f} {units[i]}"


class BackupTools(ProxmoxTool):
    """Backup and restore tools for VMs and containers."""

    def _json_fmt(self, data: Any) -> List[Content]:
        """Return raw JSON string."""
        return [Content(type="text", text=json.dumps(data, indent=2, sort_keys=True))]

    def _err(self, action: str, e: Exception) -> List[Content]:
        self._handle_error(action, e)

    def list_backups(
        self,
        node: Optional[str] = None,
        storage: Optional[str] = None,
        vmid: Optional[str] = None,
    ) -> List[Content]:
        """List available backups across the cluster.

        Parameters:
            node: Filter by node (optional)
            storage: Filter by storage pool (optional)
            vmid: Filter by VM/container ID (optional)

        Returns:
            List[Content] with backup information
        """
        try:
            results = []
            failures: list[str] = []
            offline_warnings: list[str] = []
            try:
                nodes = _as_list(self.proxmox.nodes.get())
            except Exception as e:
                self._handle_error("list nodes", e)

            online_nodes: List[str] = []
            for n in nodes:
                node_name = _get(n, "node")
                if not node_name:
                    continue
                if node and node_name != node:
                    continue
                if _get(n, "status") == "offline":
                    offline_warnings.append(f"Unable to list storage on node {node_name} (offline)")
                    continue
                online_nodes.append(node_name)

            def list_node_storages(node_name: str) -> tuple[str, List[Any], Optional[str]]:
                try:
                    return node_name, _as_list(self.proxmox.nodes(node_name).storage.get()), None
                except Exception:
                    return node_name, [], f"Unable to list storage on node {node_name}"

            node_storages: List[tuple[str, List[Any]]] = []
            if online_nodes:
                with ThreadPoolExecutor(max_workers=min(10, len(online_nodes))) as executor:
                    p1_futures = [executor.submit(list_node_storages, n_name) for n_name in online_nodes]
                    for node_name, storages, failure in [f.result() for f in p1_futures]:
                        if failure:
                            failures.append(failure)
                        else:
                            node_storages.append((node_name, storages))

            local_jobs: List[tuple[str, str]] = []
            shared_candidates: Dict[str, List[str]] = {}
            for node_name, storages in node_storages:
                for s in storages:
                    storage_name = _get(s, "storage")
                    if not storage_name:
                        continue
                    if storage and storage_name != storage:
                        continue
                    if "backup" not in _get(s, "content", ""):
                        continue
                    if is_shared_storage(s):
                        shared_candidates.setdefault(storage_name, []).append(node_name)
                    else:
                        local_jobs.append((node_name, storage_name))

            def read_storage(node_name: str, storage_name: str) -> tuple[List[Dict[str, Any]], List[str]]:
                try:
                    params: Dict[str, Any] = {"content": "backup"}
                    if vmid:
                        params["vmid"] = int(vmid)
                    content = _as_list(
                        self.proxmox.nodes(node_name).storage(storage_name).content.get(**params)
                    )
                    return [
                        {**item, "_node": node_name, "_storage": storage_name}
                        for item in content
                    ], []
                except Exception:
                    return [], [f"Unable to query backups in {storage_name} on node {node_name}"]

            def read_shared_storage(storage_name: str, candidate_nodes: List[str]) -> tuple[List[Dict[str, Any]], List[str]]:
                storage_failures: List[str] = []
                for node_name in candidate_nodes:
                    items, errs = read_storage(node_name, storage_name)
                    if not errs:
                        return items, []
                    storage_failures.extend(errs)
                return [], storage_failures

            phase2_tasks = [
                (read_storage, (node_name, storage_name))
                for node_name, storage_name in local_jobs
            ] + [
                (read_shared_storage, (storage_name, candidate_nodes))
                for storage_name, candidate_nodes in shared_candidates.items()
            ]
            if phase2_tasks:
                with ThreadPoolExecutor(max_workers=min(10, len(phase2_tasks))) as executor:
                    p2_futures = [executor.submit(fn, *args) for fn, args in phase2_tasks]
                    for items, errs in [f.result() for f in p2_futures]:
                        results.extend(items)
                        failures.extend(errs)

            if not results:
                if failures:
                    raise RuntimeError("Backup listing incomplete: " + "; ".join(failures))
                if offline_warnings:
                    msg = "Backup inventory incomplete; offline nodes were not inspected"
                    return [Content(type="text", text=msg)] + completeness_content(offline_warnings)
                msg = "No backups found"
                if node:
                    msg += f" on node {node}"
                if storage:
                    msg += f" in storage {storage}"
                if vmid:
                    msg += f" for VM/CT {vmid}"
                return [Content(type="text", text=msg)]

            # Sort by creation time (newest first)
            results.sort(key=lambda x: _get(x, "ctime", 0), reverse=True)

            lines = ["Available Backups", ""]
            if failures or offline_warnings:
                lines.extend(["Warning: partial results; " + "; ".join(failures + offline_warnings), ""])

            for backup in results:
                volid = _get(backup, "volid", "unknown")
                size = _get(backup, "size", 0)
                ctime = _get(backup, "ctime")
                backup_vmid = _get(backup, "vmid", "?")
                notes = _get(backup, "notes", "")
                protected = _get(backup, "protected", False)
                node_name = _get(backup, "_node", "?")
                storage_name = _get(backup, "_storage", "?")
                fmt = _get(backup, "format", "")

                # Parse timestamp
                time_str = "Unknown"
                if ctime:
                    try:
                        dt = datetime.fromtimestamp(ctime)
                        time_str = dt.strftime("%Y-%m-%d %H:%M:%S")
                    except Exception:
                        time_str = str(ctime)

                lines.append(f"VM/CT {backup_vmid} - {time_str}")
                lines.append(f"     Size: {_b2h(size)}")
                lines.append(f"     Format: {fmt}")
                lines.append(f"     Storage: {storage_name} @ {node_name}")
                lines.append(f"     Volume ID: {volid}")
                if notes:
                    lines.append(f"     Notes: {notes}")
                if protected:
                    lines.append("      Protected")
                lines.append("")

            lines.append("Use the Volume ID with restore_backup to restore.")

            return [Content(type="text", text="\n".join(lines).rstrip())] + completeness_content(failures + offline_warnings)

        except Exception as e:
            return self._err("list backups", e)

    def create_backup(
        self,
        node: str,
        vmid: str,
        storage: str,
        compress: str = "zstd",
        mode: str = "snapshot",
        notes: Optional[str] = None,
    ) -> List[Content]:
        """Create a backup of a VM or container.

        Parameters:
            node: Node where VM/container runs
            vmid: VM or container ID to backup
            storage: Target backup storage
            compress: Compression (0, gzip, lz4, zstd)
            mode: Backup mode (snapshot, suspend, stop)
            notes: Optional notes/description

        Returns:
            List[Content] with backup result
        """
        try:
            params: Dict[str, Any] = {
                "vmid": vmid,
                "storage": storage,
                "compress": compress,
                "mode": mode,
            }

            if notes:
                params["notes-template"] = notes

            result = self.proxmox.nodes(node).vzdump.post(**params)
            job = self._register_background_job(
                tool_name="create_backup",
                summary=f"Create backup for {vmid} on {node}",
                node=node,
                upid=result,
                metadata={"vmid": vmid, "storage": storage},
                retry_spec={"kind": "backup.create", "params": {"node": node, "request": params}},
                retry_factory=lambda: self.proxmox.nodes(node).vzdump.post(**params),
                cancel_factory=lambda upid: self.proxmox.nodes(node).tasks(upid).delete(),
            )

            lines = [
                "Backup Started",
                "",
                f"  - VM/CT ID: {vmid}",
                f"  - Node: {node}",
                f"  - Storage: {storage}",
                f"  - Compression: {compress}",
                f"  - Mode: {mode}",
            ]

            if notes:
                lines.append(f"  - Notes: {notes}")

            lines.extend([
                "",
                f"Task ID: {result}",
                f"Job ID: {job['job_id'] if job else 'n/a'}",
                "",
                "The backup is running in the background.",
                "Use list_backups to verify when complete.",
            ])

            return [Content(type="text", text="\n".join(lines))] + self._submission_content(job, result)

        except Exception as e:
            return self._err(f"create backup for {vmid}", e)

    def restore_backup(
        self,
        node: str,
        archive: str,
        vmid: str,
        storage: Optional[str] = None,
        unique: bool = True,
        approval_token: Optional[str] = None,
    ) -> List[Content]:
        """Restore a VM or container from a backup.

        Parameters:
            node: Target node for restore
            archive: Backup volume ID (from list_backups)
            vmid: New VM/container ID for the restored machine
            storage: Target storage for disks (optional)
            unique: Generate unique MAC addresses (default: true)

        Returns:
            List[Content] with restore result
        """
        _ = approval_token
        try:
            # Determine if this is a VM or container backup
            is_lxc = "/ct/" in archive.lower() or "vzdump-lxc" in archive.lower()

            params: Dict[str, Any] = {
                "vmid": int(vmid),
            }
            if is_lxc:
                params.update(ostemplate=archive, restore=1)
            else:
                params["archive"] = archive

            if storage:
                params["storage"] = storage

            if unique:
                params["unique"] = 1

            if is_lxc:
                result = self.proxmox.nodes(node).lxc.post(**params)
                vm_type = "Container"
            else:
                result = self.proxmox.nodes(node).qemu.post(**params)
                vm_type = "VM"
            job = self._register_background_job(
                tool_name="restore_backup",
                summary=f"Restore {vm_type.lower()} backup to {vmid} on {node}",
                node=node,
                upid=result,
                metadata={"archive": archive, "vmid": vmid, "storage": storage},
                retry_spec={"kind": "backup.restore", "params": {"node": node, "request": params, "is_lxc": is_lxc}},
                retry_factory=(
                    (lambda: self.proxmox.nodes(node).lxc.post(**params))
                    if is_lxc
                    else (lambda: self.proxmox.nodes(node).qemu.post(**params))
                ),
                cancel_factory=lambda upid: self.proxmox.nodes(node).tasks(upid).delete(),
            )

            lines = [
                f"{vm_type} Restore Started",
                "",
                f"  - New ID: {vmid}",
                f"  - From: {archive}",
                f"  - Target Node: {node}",
            ]

            if storage:
                lines.append(f"  - Target Storage: {storage}")

            lines.append(f"  - Unique MACs: {'Yes' if unique else 'No'}")

            lines.extend([
                "",
                f"Task ID: {result}",
                f"Job ID: {job['job_id'] if job else 'n/a'}",
                "",
                "The restore is running in the background.",
                f"The {vm_type.lower()} will be available once the task completes.",
            ])

            return [Content(type="text", text="\n".join(lines))] + self._submission_content(job, result)

        except Exception as e:
            return self._err(f"restore backup to {vmid}", e)

    def delete_backup(
        self,
        node: str,
        storage: str,
        volid: str,
        approval_token: Optional[str] = None,
    ) -> List[Content]:
        """Delete a backup file from storage.

        Parameters:
            node: Node name
            storage: Storage pool name
            volid: Backup volume ID to delete

        Returns:
            List[Content] with deletion result
        """
        _ = approval_token
        try:
            from proxmox_mcp.security.resources import delete_volume, resolve_volume
            volid = resolve_volume(self.proxmox, node, storage, volid, {"backup"})

            result = self.proxmox.nodes(node).storage(storage).content(volid).delete()
            job = self._register_background_job(
                tool_name="delete_backup",
                summary=f"Delete backup {volid} from {storage}@{node}",
                node=node,
                upid=result,
                metadata={"storage": storage, "volid": volid},
                retry_spec={"kind": "backup.delete", "params": {"node": node, "storage": storage, "volid": volid}},
                retry_factory=lambda: delete_volume(self.proxmox, node, storage, volid, {"backup"}),
                cancel_factory=lambda upid: self.proxmox.nodes(node).tasks(upid).delete(),
            )

            lines = [
                "Backup Deleted",
                "",
                f"  - Volume: {volid}",
                f"  - Storage: {storage}",
                f"  - Node: {node}",
            ]

            if result:
                lines.extend(["", f"Task ID: {result}", f"Job ID: {job['job_id'] if job else 'n/a'}"])

            return [Content(type="text", text="\n".join(lines))] + self._submission_content(job, result)

        except Exception as e:
            return self._err(f"delete backup '{volid}'", e)
