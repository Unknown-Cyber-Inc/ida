"""Tests for what the exporter writes; runs outside IDA on the same stubs as the UI smoke test."""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "stubs"))
sys.path.insert(0, str(ROOT / "plugins"))

# The stubs don't cover what sark needs at import time.
with mock.patch.dict(sys.modules, {"sark": None}):
    from unknowncyber.exporter import prolog  # noqa: E402

from unknowncyber import idb  # noqa: E402
from unknowncyber.exporter import disassembly  # noqa: E402


@pytest.mark.parametrize(
    "name, expected",
    [
        ("main", "main"),
        ("ns::f(int)", "ns::f"),
        ("ns::f(int)::g(char)", "ns::f::g"),
        ("f(void (*)(int))", "f"),
        ("Functor::operator()(int)", "Functor::operator()"),
        ("(anonymous namespace)::f(int)", "(anonymous namespace)::f"),
        ("f((anonymous namespace)::T, int)", "f"),
        ("broken(int", "broken(int"),
        ("", ""),
    ],
)
def test_strip_arguments(name, expected):
    assert prolog.strip_arguments(name) == expected


@pytest.mark.parametrize("flags, library, thunk", [(0, False, False), (0x4, True, False), (0x80, False, True), (0x84, True, True)])
def test_function_flags_are_booleans(flags, library, thunk):
    func = SimpleNamespace(flags=flags, func_t=None, start_ea=0x1000, end_ea=0x1010)
    fake_prolog = SimpleNamespace(
        remove_register_renamings=lambda func_t: None,
        function_name=lambda ea: "f",
        api_calls=lambda func, imports: [],
    )
    fake_modules = {
        "idc": SimpleNamespace(get_segm_name=lambda ea: ".text"),
        "sark": SimpleNamespace(FlowChart=lambda ea: []),
    }
    with mock.patch.dict(sys.modules, fake_modules):
        proc = disassembly._export_function(func, {}, fake_prolog)
    assert proc["is_library"] is library
    assert proc["is_thunk"] is thunk


@pytest.mark.parametrize(
    "idb_path, expected",
    [("/x/sample.idb", ".idb"), ("C:\\x\\SAMPLE.IDB", ".idb"), ("/x/sample.i64", ".i64"), ("", ".i64")],
)
def test_idb_extension_follows_open_database(idb_path, expected):
    loaded = dataclasses.replace(idb.loaded_file(), idb_path=idb_path)
    assert loaded.idb_extension == expected
