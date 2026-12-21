"""Zero-compile-step Python routine harness (`zerolang.load`) for pytest and unittest.

Delegates to `packages/zerolang-test/bridge.ts` over one JSON stdin/stdout protocol so
Python and TypeScript tests share identical `.hex` label resolution, contract binding,
guard-page execution (`guest-exec` on Linux x86-64, built-in guard-page emulator on
Linux aarch64), and memory access tracking.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Optional, Union

_BRIDGE_PATH = Path(__file__).resolve().parent / "bridge.ts"


@dataclass
class RoutineCallResult:
    ok: bool
    error: str
    detail: str
    verified: bool
    outcome: str
    result: str
    steps: int
    fault: Optional[Dict[str, Any]]
    regs: Dict[str, str]
    returns: Dict[str, str]
    mapped_bounds: List[Dict[str, Any]]
    changed_bytes: List[Dict[str, Any]]
    observed_reads: List[Dict[str, Any]]
    observed_writes: List[Dict[str, Any]]


class LoadedRoutine:
    def __init__(self, hex_path: str, options: Dict[str, Any]) -> None:
        self.hex_path = str(Path(hex_path).resolve())
        self.options = options

    def __call__(
        self,
        data: Union[bytes, bytearray, str, None] = None,
        *,
        buf: Union[bytes, bytearray, str, None] = None,
        track_accesses: Optional[bool] = None,
        max_steps: Optional[int] = None,
        timeout_ms: Optional[int] = None,
    ) -> RoutineCallResult:
        raw_in = buf if buf is not None else data
        if raw_in is None:
            in_bytes = b""
        elif isinstance(raw_in, str):
            in_bytes = raw_in.encode("utf-8")
        else:
            in_bytes = bytes(raw_in)

        payload: Dict[str, Any] = {
            "hexPath": self.hex_path,
            "options": self.options,
            "inputHex": in_bytes.hex(),
        }
        if track_accesses is not None:
            payload["trackAccesses"] = track_accesses
        if max_steps is not None:
            payload["maxSteps"] = max_steps
        if timeout_ms is not None:
            payload["timeoutMs"] = timeout_ms

        node_bin = os.environ.get("ZEROLANG_NODE", "node")
        proc = subprocess.run(
            [node_bin, str(_BRIDGE_PATH)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"zerolang bridge failed ({proc.returncode}): {proc.stderr.strip()}")
        out = json.loads(proc.stdout)
        return RoutineCallResult(
            ok=bool(out["ok"]),
            error=str(out["error"]),
            detail=str(out["detail"]),
            verified=bool(out["verified"]),
            outcome=str(out["outcome"]),
            result=str(out["result"]),
            steps=int(out["steps"]),
            fault=out["fault"],
            regs=dict(out["regs"]),
            returns=dict(out["returns"]),
            mapped_bounds=list(out["mappedBounds"]),
            changed_bytes=list(out["changedBytes"]),
            observed_reads=list(out["observedReads"]),
            observed_writes=list(out["observedWrites"]),
        )


def load(
    hex_path: Union[str, Path],
    routine_label: Optional[str] = None,
    *,
    offset: Optional[int] = None,
    length: Optional[int] = None,
    arch: Optional[str] = None,
    contract: Optional[Union[str, Path]] = None,
    track_accesses: bool = False,
    unverified: bool = False,
    require_namespaces: bool = False,
    timeout_ms: Optional[int] = None,
    max_steps: Optional[int] = None,
) -> LoadedRoutine:
    opts: Dict[str, Any] = {
        "trackAccesses": track_accesses,
        "unverified": unverified,
        "requireNamespaces": require_namespaces,
    }
    if routine_label is not None:
        opts["label"] = routine_label
    if offset is not None:
        opts["offset"] = offset
    if length is not None:
        opts["length"] = length
    if arch is not None:
        opts["arch"] = arch
    if contract is not None:
        opts["contract"] = str(Path(contract).resolve())
    if timeout_ms is not None:
        opts["timeoutMs"] = timeout_ms
    if max_steps is not None:
        opts["maxSteps"] = max_steps
    return LoadedRoutine(str(hex_path), opts)
