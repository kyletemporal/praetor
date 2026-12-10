"""Ephemeral, hardened container runner for tool binaries.

Each invocation is a fresh `docker run --rm` with: read-only rootfs, small tmpfs, all
capabilities dropped, no-new-privileges, nobody user, pid/memory/cpu limits, and a network
that reaches ONLY the engagement's target network. Optionally a hardened runtime
(gVisor `runsc`) via SANDBOX_RUNTIME. Firecracker microVMs are the planned intrusive tier.

Arguments are passed as an argv list (never a shell string), and are built by the tool
module from validated params, never by the model.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.:/=,@+\-\[\]]{1,2048}$")
# Named Docker volumes only (no "/" => never a host path), mounted at absolute paths.
_VOLUME_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
_MOUNT_PATH = re.compile(r"^/[a-z0-9_/.-]{0,255}$")
_TMPFS_SIZE = re.compile(r"^[0-9]{1,4}m$")


@dataclass(frozen=True, slots=True)
class Mount:
    volume: str  # a named Docker volume, never a host path
    path: str
    read_only: bool = True


class SandboxError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SandboxResult:
    exit_code: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True, slots=True)
class DockerSandbox:
    network: str
    runtime: str | None = None
    memory: str = "256m"
    cpus: str = "0.5"
    pids_limit: int = 64
    timeout_s: float = 120.0
    docker_bin: str = "docker"

    def argv(
        self,
        image: str,
        args: list[str],
        *,
        network: str | None = None,
        mounts: tuple[Mount, ...] = (),
        tmpfs_size: str = "64m",
    ) -> list[str]:
        for a in [image, *args]:
            if not _SAFE_ARG.match(a):
                raise SandboxError(f"refusing unsafe sandbox argument {a!r}")
        net = network or self.network
        if not _VOLUME_NAME.match(net):
            raise SandboxError(f"refusing network {net!r}")
        if not _TMPFS_SIZE.match(tmpfs_size):
            raise SandboxError(f"refusing tmpfs size {tmpfs_size!r}")
        vol_args: list[str] = []
        for m in mounts:
            if not _VOLUME_NAME.match(m.volume) or not _MOUNT_PATH.match(m.path) or ".." in m.path:
                raise SandboxError(f"refusing mount {m!r}: named volumes only")
            vol_args += ["--volume", f"{m.volume}:{m.path}:{'ro' if m.read_only else 'rw'}"]
        cmd = [
            self.docker_bin,
            "run",
            "--rm",
            "--network",
            net,
            "--read-only",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,size={tmpfs_size}",  # noqa: S108 - container-local tmpfs
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            "65534:65534",
            "--env",
            "HOME=/tmp",
            "--pids-limit",
            str(self.pids_limit),
            "--memory",
            self.memory,
            "--cpus",
            self.cpus,
            "--label",
            "praetor.sandbox=1",
        ]
        if self.runtime:
            cmd += ["--runtime", self.runtime]
        return [*cmd, *vol_args, image, *args]

    async def run(
        self,
        image: str,
        args: list[str],
        *,
        network: str | None = None,
        mounts: tuple[Mount, ...] = (),
        tmpfs_size: str = "64m",
    ) -> SandboxResult:
        proc = await asyncio.create_subprocess_exec(
            *self.argv(image, args, network=network, mounts=mounts, tmpfs_size=tmpfs_size),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=self.timeout_s)
        except TimeoutError as e:
            proc.kill()
            await proc.wait()
            raise SandboxError(f"sandbox timed out after {self.timeout_s}s") from e
        return SandboxResult(proc.returncode or 0, out, err)
