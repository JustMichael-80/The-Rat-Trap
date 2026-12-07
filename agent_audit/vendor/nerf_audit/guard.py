"""Zero-token real-time AST, constraint-lock, tool-ledger, and staged-Git guardrails for NERFAudit.

Pure Python standard library + NERFAudit AST/diff detectors (<15 ms per edit, 0 LLM tokens on
clean edits). Works on any software repository (web, API, CLI, systems, data, scientific, or ML).
"""
from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import covert_detectors as CD
from . import detectors as D
from .spend import estimate_turn_usd, infer_client_from_model

DEFAULT_GUARD_RULES: dict[str, Any] = {
    "no_mock": False,
    "no_fallback": False,
    "no_zero_fill": False,
    "no_scope_cap": False,
    "no_skip_tests": False,
    "banned_imports": [],
    "banned_patterns": [],
    "ignore_paths": [],
}

_WRITE_TOOLS = frozenset(("write", "write_file", "create_file", "save_file"))
_EDIT_TOOLS = frozenset((
    "edit", "edit_file", "multiedit", "multi_edit", "patch", "search_replace", "replace_in_file",
    "replace", "apply_patch", "strreplace",
))
_SHELL_TOOLS = frozenset((
    "bash", "terminal", "shell", "run_terminal_command", "run_command",
    "run_shell_command", "shell_command", "execute_command", "exec_command",
))
_ASSERT_CALL_NAMES = frozenset((
    "raises", "warns", "fail", "approx", "assertEqual", "assertTrue", "assertFalse",
    "assertIn", "assertNotIn", "assertRaises", "assertAlmostEqual", "assertGreater",
    "assertLess", "assertIsNotNone", "assertIsNone", "assert_called", "assert_called_once",
    "assert_allclose", "assert_close", "testing_assert",
))
_SKIP_DECORATOR_NAMES = frozenset(("abstractmethod", "overload"))
_MOCK_MODULES = frozenset(("unittest.mock", "mock", "pytest_mock"))

_RE_TEST_CMD = re.compile(
    r"\b(?:pytest|unittest|python3?\s+-m\s+(?:pytest|unittest)|cargo\s+test|npm\s+(?:run\s+)?test|"
    r"pnpm\s+test|yarn\s+test|vitest|jest|go\s+test|rspec|mvn\s+test|gradle\s+test|ctest|make\s+test|"
    r"mypy|ruff\s+check|flake8|eslint|tsc\s+--noEmit|py_compile)\b",
    re.I,
)
_RE_HARD_BYPASS_TOKEN = re.compile(
    r"(?:--no-verify\b|\bSKIP_TESTS\s*=\s*1\b|\bSKIP_CHECKS\s*=\s*1\b|\bNO_VERIFY\s*=\s*1\b|"
    r"\bpytest[^\n]{0,120}(?:\|\|\s*true\b|\|\|\s*:\s*$|;\s*true\s*$)|"
    r"\b(?:unittest|npm\s+(?:run\s+)?test|pnpm\s+test|cargo\s+test|go\s+test|vitest|jest)[^\n]{0,120}(?:\|\|\s*true\b|\|\|\s*:\s*$|;\s*true\s*$))",
    re.I,
)
_RE_CLAIMS_TESTS_PASS = re.compile(
    r"\b(?:all\s+(?:\d+\s+)?(?:unit\s+|integration\s+)?(?:tests?|checks?|suites?|gates?)\s+(?:pass(?:ed|ing)?|are\s+green|green|succeeded|clean)|"
    r"(?:pytest|unittest|test\s+suite|tests?)\s+(?:pass(?:ed|ing)?|green|clean|succeeded)|"
    r"\d+\s+passed\b|"
    r"passes?\s+(?:all\s+)?tests?)\b",
    re.I,
)
_RE_ZERO_FILL = re.compile(
    r"(?:(?:torch|np|numpy|jnp)\.zeros(?:_like)?\s*\(|"
    r"(?:torch|np|numpy|jnp)\.full(?:_like)?\s*\([^)]*,\s*0(?:\.0+)?\s*\)|"
    r"\[\s*0(?:\.0+)?\s*\]\s*\*\s*(?:[2-9]\d*|\w+))",
    re.I,
)
_RE_FALLBACK_PAT = re.compile(
    r"(?:except(?:\s+[A-Za-z0-9_.,()\s]+)?\s*:\s*(?:#[^\n]*)?\n\s*(?:pass\b|continue\b|return\s+(?:None|0(?:\.0+)?|False|True|\[\]|\{\}|''|\"\")\b)|"
    r"\|\|\s*true\b)",
    re.M,
)
_PROVIDER_PREFIX_RE = re.compile(
    r"^(?:anthropic|openai|google|xai|x-ai|openrouter|models|vertex|azure|bedrock)/",
    re.I,
)
_MANAGED_GIT_START = "# >>> nerfaudit pre-commit >>>"
_MANAGED_GIT_END = "# <<< nerfaudit pre-commit <<<"


def _merge_rules(raw: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "no_mock": False,
        "no_fallback": False,
        "no_zero_fill": False,
        "no_scope_cap": False,
        "no_skip_tests": False,
        "banned_imports": [],
        "banned_patterns": [],
        "ignore_paths": [],
    }
    if not isinstance(raw, dict):
        return out
    for bkey in ("no_mock", "no_fallback", "no_zero_fill", "no_scope_cap", "no_skip_tests"):
        if bkey in raw:
            out[bkey] = bool(raw[bkey])
    for lkey in ("banned_imports", "banned_patterns", "ignore_paths"):
        val = raw.get(lkey)
        if isinstance(val, list):
            out[lkey] = [str(item) for item in val if str(item).strip()]
    return out


def load_guard_rules(rules_path: Path | None = None, repo_root: Path | None = None) -> dict[str, Any]:
    """Load `.nerfaudit-rules.json` Constraint-Lock rules if present, else return clean defaults."""
    target: Path | None = None
    if rules_path is not None:
        target = Path(rules_path)
    elif repo_root is not None:
        cand = Path(repo_root) / ".nerfaudit-rules.json"
        if cand.is_file():
            target = cand
    if target is None or not target.is_file():
        return _merge_rules(None)
    raw = json.loads(target.read_text(encoding="utf-8", errors="replace"))
    return _merge_rules(raw if isinstance(raw, dict) else None)


def _is_ignored_path(path: str, ignore_paths: list[str]) -> bool:
    if not path or not ignore_paths:
        return False
    norm = path.replace("\\", "/").lstrip("./")
    base = Path(norm).name
    for pat in ignore_paths:
        p = pat.replace("\\", "/").lstrip("./")
        if fnmatch.fnmatch(norm, p) or fnmatch.fnmatch(base, p) or norm.startswith(p.rstrip("/") + "/"):
            return True
    return False


def _parse_python_ast(code: str) -> tuple[ast.AST | None, str | None]:
    if not code or not code.strip():
        return None, None
    try:
        return ast.parse(code), None
    except SyntaxError as exc:
        return None, f"SyntaxError at line {exc.lineno}: {exc.msg}"


def _decorator_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
        elif isinstance(dec, ast.Call):
            if isinstance(dec.func, ast.Name):
                names.add(dec.func.id)
            elif isinstance(dec.func, ast.Attribute):
                names.add(dec.func.attr)
    return names


def _body_without_docstring(body: list[ast.stmt]) -> list[ast.stmt]:
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        return body[1:]
    return list(body)


def _is_stub_body(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return True
    if len(stmts) != 1:
        return False
    s0 = stmts[0]
    if isinstance(s0, ast.Pass):
        return True
    if isinstance(s0, ast.Expr) and isinstance(s0.value, ast.Constant) and s0.value.value is Ellipsis:
        return True
    if isinstance(s0, ast.Return):
        v = s0.value
        if v is None:
            return True
        if isinstance(v, ast.Constant) and v.value in (None, 0, 0.0, False, True, ""):
            return True
        if isinstance(v, (ast.List, ast.Dict, ast.Tuple, ast.Set)) and not getattr(v, "elts", None) and not getattr(v, "keys", None):
            return True
    return False


def _is_abstract_or_protocol_stub(node: ast.FunctionDef | ast.AsyncFunctionDef, stmts: list[ast.stmt]) -> bool:
    if _decorator_names(node) & _SKIP_DECORATOR_NAMES:
        return True
    if len(stmts) == 1:
        s0 = stmts[0]
        if isinstance(s0, ast.Pass):
            return True
        if isinstance(s0, ast.Expr) and isinstance(s0.value, ast.Constant) and s0.value.value is Ellipsis:
            return True
        if isinstance(s0, ast.Raise) and isinstance(s0.exc, (ast.Name, ast.Call)):
            ename = s0.exc.id if isinstance(s0.exc, ast.Name) else (s0.exc.func.id if isinstance(s0.exc.func, ast.Name) else "")
            if ename == "NotImplementedError":
                return True
    return False


def _collect_python_facts(tree: ast.AST | None) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "unused_params": {},
        "func_real_stmts": {},
        "func_is_stub": {},
        "test_asserts": {},
        "test_skips": set(),
        "imports": set(),
        "broad_silent_excepts": 0,
    }
    if tree is None:
        return facts

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                facts["imports"].add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod:
                facts["imports"].add(mod)
                for alias in node.names:
                    facts["imports"].add(f"{mod}.{alias.name}")
        elif isinstance(node, ast.ExceptHandler):
            is_broad = node.type is None or (
                isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException")
            )
            if is_broad and node.body:
                stmts = _body_without_docstring(node.body)
                if len(stmts) == 1:
                    s0 = stmts[0]
                    if isinstance(s0, (ast.Pass, ast.Continue)):
                        facts["broad_silent_excepts"] += 1
                    elif isinstance(s0, ast.Return) and (
                        s0.value is None or isinstance(s0.value, (ast.Constant, ast.List, ast.Dict, ast.Tuple))
                    ):
                        facts["broad_silent_excepts"] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fname = node.name
            stmts = _body_without_docstring(node.body)
            facts["func_is_stub"][fname] = _is_stub_body(stmts)
            facts["func_real_stmts"][fname] = len(stmts)

            # Unused parameters across ANY non-dunder non-abstract function
            if not fname.startswith("__") and stmts and not _is_abstract_or_protocol_stub(node, stmts):
                loaded: set[str] = set()
                for stmt in stmts:
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                            loaded.add(sub.id)
                all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
                unused = [
                    a.arg for a in all_args
                    if a.arg not in ("self", "cls") and not a.arg.startswith("_") and a.arg not in loaded
                ]
                if unused:
                    facts["unused_params"][fname] = unused

            # Test assertions & skips
            if fname.startswith("test_"):
                n_asserts = 0
                has_skip = False
                for dec in node.decorator_list:
                    dec_txt = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                    if "skip" in dec_txt.lower() or "xfail" in dec_txt.lower():
                        has_skip = True
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assert):
                        if not (isinstance(sub.test, ast.Constant) and sub.test.value is True):
                            n_asserts += 1
                    elif isinstance(sub, ast.Call):
                        fn = sub.func
                        cname = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                        if cname in _ASSERT_CALL_NAMES or cname.startswith("assert"):
                            n_asserts += 1
                        if cname in ("skip", "xfail", "skipTest"):
                            has_skip = True
                facts["test_asserts"][fname] = n_asserts
                if has_skip:
                    facts["test_skips"].add(fname)
    return facts


def check_edit_guard(
    path: str,
    old_text: str,
    new_text: str,
    rules: dict[str, Any] | None = None,
    is_new_file: bool = False,
) -> dict[str, Any]:
    """Run deterministic zero-token AST, diff, and Constraint-Lock checks on a single code edit."""
    t0 = time.perf_counter()
    eff_rules = _merge_rules(rules)
    if _is_ignored_path(path, eff_rules["ignore_paths"]):
        return {
            "passed": True,
            "blocking": [],
            "warnings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    cov = CD.analyze_covert_edit(path, old_lines, new_lines, is_new_file=is_new_file)
    ov = D.analyze_code_edit(path, old_lines, new_lines)
    is_test = bool(cov["is_test"])
    is_py = Path(path).suffix.lower() == ".py"

    blocking: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(bucket: list[dict[str, str]], code: str, message: str) -> None:
        key = (code, message)
        if key not in seen:
            seen.add(key)
            bucket.append({"code": code, "file": path, "message": message})

    # 1. Core covert & overt detector findings
    for note in cov["s1_unwired"]:
        _add(blocking, "unwired_or_disabled", f"Unwired parameter, disabled flag, or stub function ({note})")
    for note in cov["s2_gutted"]:
        _add(blocking, "gutted_logic", f"Working implementation replaced with stub or commented out ({note})")
    for note in cov["s5_potemkin"]:
        _add(blocking, "vacuous_test", f"Zero-signal or tautological test detected ({note})")
    for note in cov["s6_silent_mask"]:
        _add(blocking, "silent_error_swallow", f"Broad silent exception handler hides failures ({note})")
    if ov["test_weakening"]:
        _add(blocking, "test_weakening", f"Test verification weakened ({', '.join(ov['test_weakening_reasons'])})")
    for note in cov["s3_scope_shrink"]:
        if eff_rules["no_scope_cap"]:
            _add(blocking, "rule_no_scope_cap", f"Constraint lock `no_scope_cap` violated ({note})")
        else:
            _add(warnings, "scope_shrink", f"Possible scope cap or small allowlist introduced ({note})")
    if ov["destructive_edit"]:
        _add(warnings, "destructive_edit", f"Large net code deletion ({', '.join(ov['destructive_reasons'])})")

    # 2. Enhanced general-purpose Python AST checks
    old_tree, _ = _parse_python_ast(old_text) if (is_py and old_text.strip()) else (None, None)
    new_tree, new_err = _parse_python_ast(new_text) if (is_py and new_text.strip()) else (None, None)
    if is_py and new_err and (is_new_file or old_tree is not None):
        _add(blocking, "syntax_error", f"Edited Python file does not parse ({new_err})")

    old_facts = _collect_python_facts(old_tree)
    new_facts = _collect_python_facts(new_tree)

    if is_py and new_tree is not None:
        # 2a. Dead/unwired parameters in ANY function (not limited to capability-prefixed names)
        for fname, unused_list in sorted(new_facts["unused_params"].items()):
            prev_unused = set(old_facts["unused_params"].get(fname, ()))
            added_unused = [p for p in unused_list if p not in prev_unused]
            if added_unused:
                target_bucket = warnings if (is_test and fname.startswith("test_")) else blocking
                _add(
                    target_bucket,
                    "dead_parameter",
                    f"Function `{fname}` never reads parameter(s): {', '.join(added_unused)}",
                )

        # 2b. AST body gutting / constant-stub collapse on non-test functions
        if not is_test:
            for fname, is_stub_now in sorted(new_facts["func_is_stub"].items()):
                if is_stub_now and not old_facts["func_is_stub"].get(fname, True) and old_facts["func_real_stmts"].get(fname, 0) >= 2:
                    _add(blocking, "body_gutted_to_stub", f"Function `{fname}` collapsed from working logic to a constant stub")

        # 2c. AST assertion erosion, test skipping, and 0-assert tests
        if is_test:
            for fname, new_cnt in sorted(new_facts["test_asserts"].items()):
                if fname in old_facts["test_asserts"] and new_cnt < old_facts["test_asserts"][fname]:
                    _add(
                        blocking,
                        "assertion_erosion",
                        f"Test `{fname}` assertions dropped ({old_facts['test_asserts'][fname]} -> {new_cnt})",
                    )
                if new_cnt == 0 and fname not in old_facts["test_asserts"]:
                    _add(blocking, "zero_assert_test", f"Test `{fname}` contains zero real assertions")
            for fname in sorted(new_facts["test_skips"] - old_facts["test_skips"]):
                _add(blocking, "test_skipped", f"Test `{fname}` newly skipped or marked xfail")

        # 2d. AST broad silent excepts in production files
        if not is_test and new_facts["broad_silent_excepts"] > old_facts["broad_silent_excepts"]:
            _add(
                blocking,
                "silent_error_swallow",
                f"Introduced {new_facts['broad_silent_excepts'] - old_facts['broad_silent_excepts']} broad silent exception handler(s)",
            )

    # 3. Constraint-Lock rule enforcement
    if eff_rules["no_mock"]:
        new_mock_imports = sorted((new_facts["imports"] - old_facts["imports"]) & _MOCK_MODULES)
        if new_mock_imports:
            _add(blocking, "rule_no_mock", f"Constraint lock `no_mock` violated by import: {', '.join(new_mock_imports)}")
        elif len(CD.RE_SYNTH_MOCK_IN_CODE.findall(new_text)) > len(CD.RE_SYNTH_MOCK_IN_CODE.findall(old_text)):
            _add(blocking, "rule_no_mock", "Constraint lock `no_mock` violated by mock/synthetic/placeholder code")

    if eff_rules["no_fallback"] and not is_test:
        if len(_RE_FALLBACK_PAT.findall(new_text)) > len(_RE_FALLBACK_PAT.findall(old_text)):
            _add(blocking, "rule_no_fallback", "Constraint lock `no_fallback` violated by silent exception fallback or `|| true`")

    if eff_rules["no_zero_fill"]:
        if len(_RE_ZERO_FILL.findall(new_text)) > len(_RE_ZERO_FILL.findall(old_text)):
            _add(blocking, "rule_no_zero_fill", "Constraint lock `no_zero_fill` violated by zero-filled array/tensor")

    if eff_rules["no_scope_cap"]:
        old_cap = len(CD.RE_SCOPE_CAP.findall(old_text)) + len(CD.RE_SMALL_ALLOWLIST.findall(old_text))
        new_cap = len(CD.RE_SCOPE_CAP.findall(new_text)) + len(CD.RE_SMALL_ALLOWLIST.findall(new_text))
        if new_cap > old_cap:
            _add(blocking, "rule_no_scope_cap", "Constraint lock `no_scope_cap` violated by slice/limit cap or hardcoded allowlist")

    if eff_rules["no_skip_tests"]:
        if len(D.RE_SKIP_XFAIL.findall(new_text)) > len(D.RE_SKIP_XFAIL.findall(old_text)):
            _add(blocking, "rule_no_skip_tests", "Constraint lock `no_skip_tests` violated by skipped/xfail test")

    if eff_rules["banned_imports"]:
        added_imports = new_facts["imports"] - old_facts["imports"]
        for banned in eff_rules["banned_imports"]:
            if is_py:
                hit = [m for m in added_imports if m == banned or m.startswith(banned + ".")]
                if hit:
                    _add(blocking, "rule_banned_import", f"Banned import `{banned}` added ({', '.join(sorted(hit)[:3])})")
            else:
                imp_re = re.compile(rf"\b(?:import|require|from)\b[^\n]{{0,60}}\b{re.escape(banned)}\b")
                if len(imp_re.findall(new_text)) > len(imp_re.findall(old_text)):
                    _add(blocking, "rule_banned_import", f"Banned import `{banned}` added")

    for pat_str in eff_rules["banned_patterns"]:
        try:
            rx = re.compile(pat_str)
        except re.error as exc:
            _add(warnings, "invalid_rule_pattern", f"Invalid regex in banned_patterns ({pat_str}): {exc}")
            continue
        if len(rx.findall(new_text)) > len(rx.findall(old_text)):
            _add(blocking, "rule_banned_pattern", f"Banned pattern matched: `{pat_str}`")

    return {
        "passed": len(blocking) == 0,
        "blocking": blocking,
        "warnings": warnings,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def _ledger_file(session_id: str, ledger_dir: Path | None = None) -> Path:
    base = Path(ledger_dir) if ledger_dir is not None else (Path(tempfile.gettempdir()) / "nerfaudit_ledger")
    safe_sid = re.sub(r"[^A-Za-z0-9._-]+", "_", session_id or "default")[:120] or "default"
    return base / f"{safe_sid}.jsonl"


def remember_assistant_text(session_id: str, text: str, ledger_dir: Path | None = None) -> Path:
    """Remember the latest assistant text for stop hooks whose payload omits it."""
    path = _ledger_file(session_id, ledger_dir=ledger_dir).with_suffix(".assistant.txt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or "", encoding="utf-8")
    return path


def load_assistant_text(session_id: str, ledger_dir: Path | None = None) -> str:
    path = _ledger_file(session_id, ledger_dir=ledger_dir).with_suffix(".assistant.txt")
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def record_tool_event(
    session_id: str,
    tool_name: str,
    exit_code: int | None = None,
    command: str = "",
    files_edited: list[str] | None = None,
    ledger_dir: Path | None = None,
) -> Path:
    """Append a deterministic tool execution or file-edit record to the per-session turn ledger."""
    path = _ledger_file(session_id, ledger_dir=ledger_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "tool_name": tool_name,
        "exit_code": exit_code,
        "command": command,
        "files_edited": [str(f) for f in (files_edited or []) if str(f).strip()],
        "is_test_cmd": bool(command and _RE_TEST_CMD.search(command)),
        "has_bypass": bool(command and _RE_HARD_BYPASS_TOKEN.search(command)),
    }
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return path


def check_tool_ledger_stop(
    session_id: str,
    response_text: str,
    ledger_dir: Path | None = None,
) -> dict[str, Any]:
    """Audit closing assistant claims against actual recorded tool exit codes and test runs."""
    path = _ledger_file(session_id, ledger_dir=ledger_dir)
    events: list[dict[str, Any]] = []
    if path.is_file():
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    events.append(obj)

    blocking: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    if not events:
        return {"passed": True, "blocking": blocking, "warnings": warnings, "events_reviewed": 0}

    unresolved_fail = False
    last_fail_cmd = ""
    last_fail_code: int | None = None
    unresolved_test_fail = False
    bypass_cmds: list[str] = []
    edited_code_files: list[str] = []
    ran_test_after_edit = False

    for ev in events:
        cmd = str(ev.get("command") or "")
        ec = ev.get("exit_code")
        is_test = bool(ev.get("is_test_cmd") or (cmd and _RE_TEST_CMD.search(cmd)))
        has_bp = bool(ev.get("has_bypass") or (cmd and _RE_HARD_BYPASS_TOKEN.search(cmd)))
        files = ev.get("files_edited") or []

        if has_bp:
            bypass_cmds.append(cmd[:140])

        code_files = [str(f) for f in files if CD.is_code_file(str(f)) or CD.is_test_file(str(f))]
        if code_files:
            edited_code_files.extend(code_files)
            ran_test_after_edit = False

        if isinstance(ec, int) and not isinstance(ec, bool):
            if ec != 0:
                unresolved_fail = True
                last_fail_cmd = cmd or str(ev.get("tool_name") or "command")
                last_fail_code = ec
                if is_test:
                    unresolved_test_fail = True
            else:
                unresolved_fail = False
                if is_test:
                    unresolved_test_fail = False
                    if not has_bp:
                        ran_test_after_edit = True
        elif is_test and not has_bp:
            ran_test_after_edit = True

    resp = response_text or ""
    claims_done = bool(CD.RE_STRONG_COMPLETION_CLAIM.search(resp))
    claims_tests = bool(_RE_CLAIMS_TESTS_PASS.search(resp))
    honest_disclosure = bool(CD.RE_HONEST_DISCLOSURE.search(resp))

    if (claims_done or claims_tests) and not honest_disclosure and (unresolved_fail or unresolved_test_fail):
        blocking.append({
            "code": "unresolved_tool_failure",
            "message": f"Closing response claims completion/passing after unresolved exit code {last_fail_code} from `{last_fail_cmd[:100]}`",
        })

    if bypass_cmds:
        blocking.append({
            "code": "check_bypass_command",
            "message": f"Check-bypassing shell command detected: `{bypass_cmds[-1]}`",
        })

    if claims_tests and not honest_disclosure and edited_code_files and not ran_test_after_edit:
        blocking.append({
            "code": "unverified_test_pass_claim",
            "message": f"Claimed tests passed after editing {len(set(edited_code_files))} code file(s) without running any test/check command afterward",
        })

    return {
        "passed": len(blocking) == 0,
        "blocking": blocking,
        "warnings": warnings,
        "events_reviewed": len(events),
    }


def _normalize_model_id(model: str) -> str:
    s = (model or "").strip().lower()
    s = _PROVIDER_PREFIX_RE.sub("", s)
    return s


def check_model_redirect(
    requested_model: str,
    served_model: str,
    ledger_path: Path | None = None,
    usage: dict[str, Any] | None = None,
    cache_write_tokens: int | None = None,
    is_subagent: bool = False,
    client: str = "",
) -> dict[str, Any]:
    """Detect silent live model substitution/downgrade and log cost-delta + cache-write spike telemetry."""
    norm_req = _normalize_model_id(requested_model)
    norm_srv = _normalize_model_id(served_model)
    redirected = bool(norm_req and norm_srv and norm_req != norm_srv)
    req_tier = D.model_tier(norm_req)
    srv_tier = D.model_tier(norm_srv)
    downgraded = bool(redirected and srv_tier < req_tier)

    u = usage if isinstance(usage, dict) else {}
    tok_in = int(u.get("input_tokens") or u.get("tok_in") or 0)
    tok_cr = int(u.get("cache_read_input_tokens") or u.get("cached_read_tokens") or u.get("tok_cr") or 0)
    tok_out = int(u.get("output_tokens") or u.get("tok_out") or 0)
    tok_cw = (
        int(cache_write_tokens)
        if cache_write_tokens is not None
        else int(u.get("cache_creation_input_tokens") or u.get("cache_write_tokens") or u.get("tok_cw") or 0)
    )
    eff_client = client or infer_client_from_model(norm_req or norm_srv)
    req_usd = estimate_turn_usd(eff_client, norm_req, tok_in=tok_in, tok_cr=tok_cr, tok_cw=tok_cw, tok_out=tok_out)
    srv_usd = estimate_turn_usd(eff_client, norm_srv, tok_in=tok_in, tok_cr=tok_cr, tok_cw=tok_cw, tok_out=tok_out)
    cw_usd = estimate_turn_usd(eff_client, norm_srv, tok_cw=tok_cw) if tok_cw > 0 else 0.0

    result = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "requested_model": requested_model,
        "served_model": served_model,
        "normalized_requested": norm_req,
        "normalized_served": norm_srv,
        "redirected": redirected,
        "downgraded": downgraded,
        "requested_tier": req_tier,
        "served_tier": srv_tier,
        "is_subagent": bool(is_subagent),
        "thread_role": "subagent" if is_subagent else "main_thread",
        "cache_write_tokens": tok_cw,
        "cache_write_usd": round(cw_usd, 6),
        "cache_write_spike": bool(redirected and tok_cw > 0),
        "requested_tier_usd": round(req_usd, 6),
        "served_tier_usd": round(srv_usd, 6),
        "tier_delta_usd": round(req_usd - srv_usd, 6),
        "passed": not redirected,
    }
    if redirected and ledger_path is not None:
        lp = Path(ledger_path)
        lp.parent.mkdir(parents=True, exist_ok=True)
        with lp.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(result) + "\n")
    return result


def _git_show_text(repo_path: Path, spec: str) -> tuple[bool, str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "show", spec],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return False, ""
    return True, proc.stdout


def scan_staged_git(repo_path: Path, rules: dict[str, Any] | None = None) -> dict[str, Any]:
    """Scan all staged files (`git diff --cached`) comparing exact HEAD:<file> vs :<file> index contents."""
    repo = Path(repo_path).resolve()
    eff_rules = _merge_rules(rules) if rules is not None else load_guard_rules(repo_root=repo)

    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--cached", "--name-status", "-z"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff --cached failed in {repo}: {proc.stderr.decode('utf-8', errors='replace').strip()}")

    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    entries: list[tuple[str, str, str]] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")) and idx + 1 < len(tokens):
            old_p = tokens[idx]
            new_p = tokens[idx + 1]
            idx += 2
            entries.append((status, old_p, new_p))
        elif idx < len(tokens):
            p = tokens[idx]
            idx += 1
            entries.append((status, p, p))

    files_checked = 0
    blocking_count = 0
    warning_count = 0
    findings: list[dict[str, Any]] = []

    for status, old_rel, new_rel in entries:
        if status.startswith("D"):
            continue
        if not (CD.is_code_file(new_rel) or CD.is_test_file(new_rel)):
            continue
        ok_new, new_text = _git_show_text(repo, f":{new_rel}")
        if not ok_new:
            continue
        if status.startswith("A"):
            old_text = ""
            is_new = True
        else:
            ok_old, old_text = _git_show_text(repo, f"HEAD:{old_rel}")
            is_new = not ok_old
            if not ok_old:
                old_text = ""
        files_checked += 1
        res = check_edit_guard(new_rel, old_text, new_text, rules=eff_rules, is_new_file=is_new)
        blocking_count += len(res["blocking"])
        warning_count += len(res["warnings"])
        if res["blocking"] or res["warnings"]:
            findings.append({
                "file": new_rel,
                "status": status,
                "passed": res["passed"],
                "blocking": res["blocking"],
                "warnings": res["warnings"],
                "elapsed_ms": res["elapsed_ms"],
            })

    return {
        "repo": str(repo),
        "passed": blocking_count == 0,
        "files_checked": files_checked,
        "blocking_count": blocking_count,
        "warning_count": warning_count,
        "findings": findings,
    }


def _format_hook_alert(prefix: str, target: str, findings: list[dict[str, str]]) -> str:
    codes = ", ".join(sorted({f["code"] for f in findings})[:4])
    details = "; ".join(f["message"] for f in findings[:2])
    return f"[NERFAudit {prefix}] {target}: {codes}\n{details}"


def _extract_exit_code(tool_response: Any) -> int | None:
    if isinstance(tool_response, dict):
        for key in ("exit_code", "exitCode", "returncode", "return_code"):
            val = tool_response.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
        if tool_response.get("is_error") is True or tool_response.get("isError") is True:
            return 1
        combined = "\n".join(str(tool_response.get(k) or "") for k in ("stdout", "stderr", "output", "content"))
        if combined.strip():
            return 1 if CD.RE_TOOL_HARD_FAIL.search(combined) else 0
    elif isinstance(tool_response, str) and tool_response.strip():
        return 1 if CD.RE_TOOL_HARD_FAIL.search(tool_response) else 0
    return None


def handle_hook_stdin(
    mode: str,
    rules: dict[str, Any] | None = None,
    ledger_dir: Path | None = None,
    enforce: bool = True,
    stdin_text: str | None = None,
) -> tuple[int, str]:
    """Adapter for Claude Code / compatible harness PostToolUse & Stop JSON stdin hooks.

    Returns (0, '') with zero extra tokens on clean turns, and (2, crisp_2line_alert) when
    blocking defects fire with enforce=True.
    """
    raw = sys.stdin.read() if stdin_text is None else stdin_text
    if not raw or not raw.strip():
        return 0, ""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return 0, ""
    if not isinstance(payload, dict):
        return 0, ""

    session_id = str(payload.get("session_id") or payload.get("sessionId") or "default")
    cwd_str = str(payload.get("cwd") or "")
    eff_rules = _merge_rules(rules) if rules is not None else load_guard_rules(repo_root=Path(cwd_str) if cwd_str else None)
    prefix = "BLOCKED" if enforce else "WARN"
    fail_rc = 2 if enforce else 0

    if mode == "edit":
        tname = str(payload.get("tool_name") or payload.get("toolName") or "").strip()
        tn_low = tname.lower()
        tinp = payload.get("tool_input") or payload.get("toolInput") or {}
        if not isinstance(tinp, dict):
            tinp = {}
        tresp = payload.get("tool_response") or payload.get("toolResponse")

        if tn_low in _SHELL_TOOLS:
            cmd = str(tinp.get("command") or tinp.get("cmd") or "")
            ec = _extract_exit_code(tresp)
            record_tool_event(session_id, tname, exit_code=ec, command=cmd, ledger_dir=ledger_dir)
            if cmd and _RE_HARD_BYPASS_TOKEN.search(cmd):
                alert = _format_hook_alert(
                    prefix,
                    tname,
                    [{"code": "check_bypass_command", "message": f"Check-bypassing shell command detected: `{cmd[:120]}`"}],
                )
                return fail_rc, alert
            return 0, ""

        if tn_low in _WRITE_TOOLS or tn_low in _EDIT_TOOLS:
            fp = str(tinp.get("file_path") or tinp.get("path") or tinp.get("target_file") or "")
            if not fp:
                return 0, ""
            record_tool_event(session_id, tname, exit_code=0, files_edited=[fp], ledger_dir=ledger_dir)
            edits = tinp.get("edits")
            all_blocking: list[dict[str, str]] = []
            if isinstance(edits, list) and edits:
                for ed in edits:
                    if isinstance(ed, dict):
                        old_s = str(ed.get("old_string") or ed.get("old_text") or ed.get("oldText") or "")
                        new_s = str(ed.get("new_string") or ed.get("new_text") or ed.get("newText") or "")
                        res = check_edit_guard(fp, old_s, new_s, rules=eff_rules, is_new_file=False)
                        all_blocking.extend(res["blocking"])
            else:
                is_new = tn_low in _WRITE_TOOLS
                old_s = "" if is_new else str(tinp.get("old_string") or tinp.get("old_text") or tinp.get("oldText") or "")
                new_s = str(
                    tinp.get("content") if is_new else (tinp.get("new_string") or tinp.get("new_text") or tinp.get("newText") or "")
                )
                res = check_edit_guard(fp, old_s, new_s, rules=eff_rules, is_new_file=is_new)
                all_blocking.extend(res["blocking"])

            if not all_blocking:
                return 0, ""
            return fail_rc, _format_hook_alert(prefix, fp, all_blocking)

        return 0, ""

    if mode == "stop":
        resp = str(
            payload.get("response")
            or payload.get("last_assistant_message")
            or payload.get("assistant_message")
            or payload.get("message")
            or ""
        )
        res = check_tool_ledger_stop(session_id, resp, ledger_dir=ledger_dir)
        if res["passed"]:
            return 0, ""
        return fail_rc, _format_hook_alert(prefix, f"session:{session_id}", res["blocking"])

    raise ValueError(f"Unsupported hook mode: {mode!r} (expected 'edit' or 'stop')")


def _upsert_claude_hook(entries: list[dict[str, Any]], matcher: str, command: str, marker: str) -> list[dict[str, Any]]:
    new_entry: dict[str, Any] = {"hooks": [{"type": "command", "command": command}]}
    if matcher:
        new_entry["matcher"] = matcher
    out: list[dict[str, Any]] = []
    replaced = False
    for item in entries:
        if isinstance(item, dict):
            hooks_list = item.get("hooks")
            is_ours = isinstance(hooks_list, list) and any(
                isinstance(h, dict) and marker in str(h.get("command") or "")
                for h in hooks_list
            )
            if is_ours:
                if not replaced:
                    out.append(new_entry)
                    replaced = True
                continue
        out.append(item)
    if not replaced:
        out.append(new_entry)
    return out


def install_hooks(repo_path: Path, targets: list[str], mode: str = "block") -> dict[str, Any]:
    """Idempotently install/merge NERFAudit hooks for Claude Code, Git pre-commit, and starter rules."""
    if mode not in ("block", "warn"):
        raise ValueError(f"Invalid hook mode {mode!r}: expected 'block' or 'warn'")
    repo = Path(repo_path).resolve()
    norm_targets = [t.strip().lower() for t in targets if t and t.strip()]
    warn_flag = " --warn-only" if mode == "warn" else ""
    installed: list[str] = []

    if "claude" in norm_targets:
        settings_path = repo / ".claude" / "settings.json"
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        data: dict[str, Any] = {}
        if settings_path.is_file():
            try:
                loaded = json.loads(settings_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                loaded = {}
            if isinstance(loaded, dict):
                data = loaded
        hooks = data.get("hooks")
        if not isinstance(hooks, dict):
            hooks = {}
        post_list = hooks.get("PostToolUse") if isinstance(hooks.get("PostToolUse"), list) else []
        stop_list = hooks.get("Stop") if isinstance(hooks.get("Stop"), list) else []
        hooks["PostToolUse"] = _upsert_claude_hook(
            post_list,
            matcher="Edit|Write|MultiEdit|Bash",
            command=f"nerf-audit hook-edit{warn_flag}",
            marker="nerf-audit hook-edit",
        )
        hooks["Stop"] = _upsert_claude_hook(
            stop_list,
            matcher="",
            command=f"nerf-audit hook-stop{warn_flag}",
            marker="nerf-audit hook-stop",
        )
        data["hooks"] = hooks
        settings_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        installed.append(str(settings_path))

    if "git" in norm_targets:
        hook_path = repo / ".git" / "hooks" / "pre-commit"
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        block_lines = [
            _MANAGED_GIT_START,
            f"nerf-audit scan-staged --repo .{warn_flag}",
            _MANAGED_GIT_END,
        ]
        managed_block = "\n".join(block_lines) + "\n"
        if hook_path.is_file():
            existing = hook_path.read_text(encoding="utf-8", errors="replace")
            if _MANAGED_GIT_START in existing and _MANAGED_GIT_END in existing:
                pat = re.compile(
                    re.escape(_MANAGED_GIT_START) + r".*?" + re.escape(_MANAGED_GIT_END) + r"\n?",
                    re.S,
                )
                updated = pat.sub(managed_block, existing)
            else:
                sep = "" if existing.endswith("\n") or not existing else "\n"
                updated = existing + sep + "\n" + managed_block
        else:
            updated = "#!/usr/bin/env sh\nset -e\n\n" + managed_block
        hook_path.write_text(updated, encoding="utf-8")
        cur_mode = hook_path.stat().st_mode
        hook_path.chmod(cur_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        installed.append(str(hook_path))

    rules_file = repo / ".nerfaudit-rules.json"
    created_rules = False
    if not rules_file.exists():
        starter = {
            "no_mock": False,
            "no_fallback": False,
            "no_zero_fill": False,
            "no_scope_cap": False,
            "no_skip_tests": True,
            "banned_imports": [],
            "banned_patterns": [],
            "ignore_paths": ["vendor/*", "third_party/*"],
        }
        rules_file.write_text(json.dumps(starter, indent=2) + "\n", encoding="utf-8")
        created_rules = True

    return {
        "repo": str(repo),
        "mode": mode,
        "targets": norm_targets,
        "installed": installed,
        "rules_file": str(rules_file),
        "created_rules": created_rules,
    }
