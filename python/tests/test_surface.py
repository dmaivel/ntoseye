"""The SDK surface that needs no target: exceptions, argument validation,
the REPL-only helpers, and the checked-in stub matching the built module."""

from __future__ import annotations

import ast
import inspect
import sys
from pathlib import Path

import pytest

import ntoseye
import ntoseye.repl
from ntoseye import _ntoseye as native


def test_native_errors_raise_the_package_classes() -> None:
    # Port 1 refuses at once; the error comes from Rust and must be the class
    # defined in `ntoseye/__init__.py`, not a private native copy.
    with pytest.raises(ntoseye.NtoseyeError):
        ntoseye.attach("gdb", "127.0.0.1:1")


@pytest.mark.parametrize(
    "kwargs", [{"backend": "windbg"}, {"backend": "dmp"}, {"backend": "kdnet"}]
)
def test_attach_rejects_bad_arguments_before_connecting(kwargs: dict[str, str]) -> None:
    # A spelling outside the Literal, a dump without its path, and kdnet
    # without its key.
    with pytest.raises(ValueError):
        ntoseye.attach(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("seconds", [0, 2**64 - 1])
def test_attach_rejects_invalid_kd_handshake_timeout(seconds: int) -> None:
    with pytest.raises(ValueError):
        ntoseye.attach("kd", kd_handshake_timeout=seconds)


@pytest.mark.parametrize("seconds", [-1, 2**64])
def test_attach_rejects_kd_handshake_timeout_outside_u64(seconds: int) -> None:
    with pytest.raises(OverflowError):
        ntoseye.attach("kd", kd_handshake_timeout=seconds)


@pytest.mark.parametrize("seconds", [1.5, True, False])
def test_attach_rejects_non_integer_kd_handshake_timeout(seconds: object) -> None:
    with pytest.raises(TypeError):
        ntoseye.attach("kd", kd_handshake_timeout=seconds)  # type: ignore[arg-type]


@pytest.mark.parametrize("backend", ["gdb", "memory"])
def test_attach_rejects_kd_handshake_timeout_for_other_backends(backend: str) -> None:
    with pytest.raises(ValueError):
        ntoseye.attach(backend, kd_handshake_timeout=1)  # type: ignore[arg-type]


def test_attach_rejects_kd_handshake_timeout_for_dump(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="kd_handshake_timeout"):
        ntoseye.attach("dmp", str(tmp_path / "missing.dmp"), kd_handshake_timeout=1)


def test_attach_positive_kd_handshake_timeout_reaches_connection(tmp_path: Path) -> None:
    # macOS refuses the long temporary path before looking for the socket,
    # so match only that the attach got as far as connecting. On Windows the
    # endpoint is a named pipe, which a bare name selects.
    if sys.platform == "win32":
        endpoint, kind = f"ntoseye-missing-{tmp_path.name}", "KD serial pipe"
    else:
        endpoint, kind = str(tmp_path / "missing.sock"), "KD serial socket"
    with pytest.raises(ntoseye.NtoseyeError, match=kind):
        ntoseye.attach("kd", endpoint, None, "auto", kd_handshake_timeout=1)


def test_decode_error_needs_no_target() -> None:
    record = ntoseye.decode_error(0xC0000005)
    assert record.name == "STATUS_ACCESS_VIOLATION"
    assert record.kind == "ntstatus"


def test_repl_commands_raise_outside_the_repl() -> None:
    with pytest.raises(RuntimeError):

        @ntoseye.repl.command("y", "help", pid=ntoseye.repl.Process)
        def y(dbg: ntoseye.Debugger, pid: str) -> None: ...


def _public(names: object) -> set[str]:
    return {name for name in names if not name.startswith("_")}  # type: ignore[attr-defined]


def _stub_members(node: ast.ClassDef | ast.Module) -> dict[str, ast.AST]:
    members: dict[str, ast.AST] = {}
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.ClassDef)):
            members[child.name] = child
        elif isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name):
            members[child.target.id] = child
    return members


def _compare(runtime: object, stub: ast.ClassDef | ast.Module, path: str) -> list[str]:
    stub_members = _stub_members(stub)
    runtime_names = _public(vars(runtime))
    problems = [f"{path}.{name}: not in the stub" for name in runtime_names - stub_members.keys()]
    problems += [
        f"{path}.{name}: in the stub only" for name in _public(stub_members) - runtime_names
    ]
    for name in runtime_names & stub_members.keys():
        member = getattr(runtime, name)
        node = stub_members[name]
        if inspect.isclass(member) and isinstance(node, ast.ClassDef):
            problems += _compare(member, node, f"{path}.{name}")
    return problems


def test_checked_in_stub_matches_the_built_module() -> None:
    # The wheel ships `_ntoseye.pyi` as checked in. Regenerate it with
    # `maturin develop --generate-stubs` after changing the Rust surface.
    stub = Path(native.__file__).with_name("_ntoseye.pyi")
    tree = ast.parse(stub.read_text(), filename=str(stub))
    assert _compare(native, tree, "_ntoseye") == []
