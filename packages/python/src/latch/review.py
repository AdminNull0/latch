"""An opt-in, bounded Python source review handler for TaskRuntime."""
import ast

from .task_runtime import TaskFailure


def review_python(connection, arguments):
    """Inspect source as data. Never import or execute the submitted code."""
    if (not isinstance(arguments, dict) or set(arguments) != {"source"}
            or not isinstance(arguments["source"], str)):
        raise TaskFailure("invalid_arguments")
    try:
        if not 1 <= len(arguments["source"].encode("utf-8")) <= 2048:
            raise TaskFailure("invalid_arguments")
        tree = ast.parse(arguments["source"])
    except (SyntaxError, ValueError, RecursionError, UnicodeError):
        raise TaskFailure("invalid_arguments") from None
    findings = []
    for index, node in enumerate(ast.walk(tree)):
        if index >= 512:
            raise TaskFailure("invalid_arguments")
        rule = None
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            rule = "bare_except"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = node.args.defaults + [v for v in node.args.kw_defaults if v is not None]
            if any(isinstance(v, (ast.List, ast.Dict, ast.Set)) for v in defaults):
                rule = "mutable_default"
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
              and node.func.id in ("eval", "exec")):
            rule = "dynamic_execution"
        if rule and len(findings) < 30:
            findings.append({"rule": rule, "line": node.lineno})
    return {"findings": sorted(findings, key=lambda f: (f["line"], f["rule"]))}
