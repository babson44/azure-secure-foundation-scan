"""Read-only guard. Fails the build if sfscan.py could write to Azure.

Three layers:
1. Static: every az argument list in the source is inspected (AST). Write
   verbs are rejected, ``--method`` must be ``get`` or ``post``, and ``post``
   is only allowed together with the Resource Graph URL constant.
2. Static: process launching (subprocess / os.system) is confined to an
   explicit allowlist of functions, and only ``_exec_az`` may launch az.
3. Runtime: validate_az_args / run_az reject write commands.
"""
import ast
import re
from pathlib import Path

import pytest

import sfscan

SRC_PATH = Path(sfscan.__file__)
SRC = SRC_PATH.read_text(encoding="utf-8")
TREE = ast.parse(SRC)

FORBIDDEN = {"create", "delete", "update", "set", "assign", "put", "patch", "register"}
PROCESS_ALLOWED_FUNCS = {"_exec_az", "_cloudshell_download"}


def _parents(tree):
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    return parent


PARENT = _parents(TREE)


def _enclosing_func(node):
    while node in PARENT:
        node = PARENT[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node.name
    return None


def _call_name(call):
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        base = f.value.id if isinstance(f.value, ast.Name) else ""
        return f"{base}.{f.attr}"
    return ""


def _az_arg_lists():
    """Yield (lineno, [elements]) for the first arg of every run_az(...) call."""
    for node in ast.walk(TREE):
        if isinstance(node, ast.Call) and _call_name(node) in ("run_az", "AZ_EXECUTOR", "_exec_az"):
            if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                yield node.lineno, node.args[0].elts
            elif node.args and _enclosing_func(node) not in ("run_az",):
                pytest.fail(f"line {node.lineno}: run_az must be called with a literal list of args")


def test_run_az_calls_exist():
    assert list(_az_arg_lists()), "expected at least one run_az call"


def test_no_write_verbs_in_az_calls():
    for lineno, elts in _az_arg_lists():
        consts = [e.value.lower() for e in elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        names = [e.id for e in elts if isinstance(e, ast.Name)]
        for c in consts:
            assert c not in FORBIDDEN, f"line {lineno}: write verb '{c}' in az call"
        if "--method" in consts:
            method = consts[consts.index("--method") + 1]
            assert method in ("get", "post"), f"line {lineno}: --method {method} is not read-only"
            if method == "post":
                assert "ARG_URL" in names, f"line {lineno}: --method post only allowed to ARG_URL"
        assert consts and consts[0] in ("account", "rest"), f"line {lineno}: unexpected az command {consts[:2]}"


def test_no_az_write_strings_anywhere():
    """Any string literal that looks like an az command must not contain a write verb."""
    rx = re.compile(r"\baz\s+[a-z-]+(?:\s+[a-z-]+)*", re.I)
    for node in ast.walk(TREE):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for m in rx.finditer(node.value):
                tokens = m.group(0).lower().split()[1:]
                bad = FORBIDDEN.intersection(tokens)
                assert not bad, f"line {node.lineno}: az command string with write verb {bad}: {m.group(0)!r}"


def test_no_forbidden_http_methods():
    assert not re.search(r"--method[\"',\s=]+(put|patch|delete)\b", SRC, re.I)
    assert not re.search(r"\bmethod\s*=\s*[\"'](PUT|PATCH|DELETE|POST)[\"']", SRC)


def test_no_other_network_clients():
    for mod in ("urllib.request", "http.client", "requests", "socket", "ftplib", "smtplib"):
        assert not re.search(rf"^\s*(import|from)\s+{re.escape(mod)}\b", SRC, re.M), f"{mod} must not be imported"


def test_process_launch_confined():
    for node in ast.walk(TREE):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name.startswith("subprocess.") or name in ("os.system", "os.popen", "os.execv", "os.spawnv"):
                func = _enclosing_func(node)
                assert func in PROCESS_ALLOWED_FUNCS, f"line {node.lineno}: process launch in {func}"


def test_only_exec_az_resolves_az():
    for node in ast.walk(TREE):
        if isinstance(node, ast.Call) and _call_name(node) == "shutil.which":
            arg = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else ""
            if str(arg).startswith("az"):
                assert _enclosing_func(node) == "_az_executable"


@pytest.mark.parametrize("args", [
    ["group", "create", "-n", "x"],
    ["vm", "delete", "--ids", "x"],
    ["policy", "assignment", "create"],
    ["role", "assignment", "create"],
    ["provider", "register", "-n", "Microsoft.Security"],
    ["security", "pricing", "create"],
    ["account", "set", "-s", "x"],
    ["extension", "add", "-n", "resource-graph"],
    ["graph", "query", "-q", "resources"],
    ["rest", "--method", "put", "--url", "https://management.azure.com/x"],
    ["rest", "--method", "patch", "--url", "https://management.azure.com/x"],
    ["rest", "--method", "delete", "--url", "https://management.azure.com/x"],
    ["rest", "--method", "post", "--url", "https://management.azure.com/subscriptions/x/providers/Microsoft.Compute/virtualMachines/vm/start?api-version=1"],
    ["rest", "--method", "get", "--url", "https://evil.example.com/"],
    ["rest", "--url", "https://management.azure.com/x"],
    ["rest", "--method", "get", "--method", "put", "--url", "https://management.azure.com/x"],
    ["rest", "-m", "post", "--url", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources/../x"],
    [],
])
def test_validate_rejects_writes(args):
    with pytest.raises(sfscan.ReadOnlyViolation):
        sfscan.validate_az_args(args)


@pytest.mark.parametrize("args", [
    ["account", "show"],
    ["rest", "--method", "get", "--url", "https://management.azure.com/subscriptions?api-version=2022-12-01"],
    ["rest", "--method", "post", "--url", sfscan.ARG_URL, "--body", "@x.json"],
])
def test_validate_accepts_reads(args):
    sfscan.validate_az_args(args)


def test_run_az_never_executes_write(monkeypatch):
    calls = []
    monkeypatch.setattr(sfscan, "AZ_EXECUTOR", lambda a, t: calls.append(a) or (0, "{}", ""))
    with pytest.raises(sfscan.ReadOnlyViolation):
        sfscan.run_az(["group", "delete", "-n", "rg"])
    assert calls == []
