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

    def argv(self, image: str, args: list[str]) -> list[str]:
        for a in [image, *args]:
            if not _SAFE_ARG.match(a):
                raise SandboxError(f"refusing unsafe sandbox argument {a!r}")
        cmd = [
            self.docker_bin,
            "run",
            "--rm",
            "--network",
            self.network,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108 - container-local tmpfs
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
        return [*cmd, image, *args]

    async def run(self, image: str, args: list[str]) -> SandboxResult:
        proc = await asyncio.create_subprocess_exec(
            *self.argv(image, args),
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
