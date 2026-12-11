"""Check the source layout and prepare readable sections for Bash."""
import ast
import importlib.util
import sys
from pathlib import Path

SOURCE = Path("src/zerossh")
MANIFEST = Path("scripts/build_manifest.txt")


def inventory():
    order = MANIFEST.read_text(encoding="utf-8").splitlines()
    expected = {path.name for path in SOURCE.glob("*.py")} - {"__main__.py"}
    if len(set(order)) != len(order) or set(order) != expected:
        raise ValueError("manifest must list every runtime module exactly once")
    if order[-1] != "__init__.py":
        raise ValueError("place public exports last")
    return order


def check_imports(tree, previous):
    remove = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in {"__import__", "__file__", "__name__", "__package__"}:
            raise ValueError("dynamic imports and module identity are unsupported")
        if isinstance(node, ast.Attribute) and node.attr in {"__import__", "import_module"}:
            raise ValueError("dynamic imports are unsupported")
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if node not in tree.body:
            raise ValueError("only top-level imports are allowed")
        if any(item.name == "*" for item in node.names):
            raise ValueError("wildcard import")
        if isinstance(node, ast.ImportFrom) and node.level:
            if node.level != 1 or node.module not in previous:
                raise ValueError("missing, cyclic or out-of-order internal import")
            for item in node.names:
                if item.asname or item.name not in previous[node.module]:
                    raise ValueError("invalid internal symbol or alias")
            remove.append(node)
            continue
        modules = [node.module] if isinstance(node, ast.ImportFrom) else [a.name for a in node.names]
        for module in modules:
            root = module.split(".")[0]
            if root in {"zerossh", "importlib", "builtins"}:
                raise ValueError("use named relative imports and static dependencies")
            if hasattr(sys, "stdlib_module_names") and root not in sys.stdlib_module_names:
                raise ValueError("non-standard library dependency: " + root)
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if [(item.name, item.asname) for item in node.names] != [("annotations", None)]:
                raise ValueError("only future annotations are supported")
            remove.append(node)
    return remove


def bindings(node):
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        for item in node.names:
            name = item.asname or item.name
            if isinstance(node, ast.Import):
                if "." in item.name and not item.asname:
                    raise ValueError("use an explicit name for dotted imports")
                yield name, ("import", item.name)
            else:
                yield name, ("from", node.module, item.name)
    elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
        yield node.name, None
    elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        yield node.targets[0].id, None
    else:
        raise ValueError("unsupported top-level statement at line %d" % node.lineno)


def prepare(work):
    order = inventory()
    previous = {}
    namespace = {}
    for filename in order:
        path = SOURCE / filename
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, str(path), feature_version=(3, 8))
        compile(source, str(path), "exec")
        remove = check_imports(tree, previous)
        doc = ast.get_docstring(tree)
        if doc is not None:
            remove.append(tree.body[0])
        lines = source.splitlines(keepends=True)
        names = set()
        for node in tree.body:
            if node in remove:
                if lines[node.lineno - 1][:node.col_offset].strip() or (
                    lines[node.end_lineno - 1][node.end_col_offset:].strip().lstrip().startswith(";")
                ):
                    raise ValueError("keep removable statements on separate lines")
                for index in range(node.lineno - 1, node.end_lineno):
                    lines[index] = ""
                continue
            for name, origin in bindings(node):
                if name in namespace and (origin is None or namespace[name] != origin):
                    raise ValueError("conflicting global: " + name)
                namespace[name] = origin
                names.add(name)
        previous[path.stem] = names
        body = "".join(lines).strip("\n")
        section = "\n\n# --- " + path.as_posix() + " ---\n" + body + "\n"
        (work / filename).write_bytes(section.encode("utf-8"))
    if not doc or "__version__" not in namespace or "__all__" not in previous["__init__"]:
        raise ValueError("provide a package docstring, version and exports")
    header = '# Generated by scripts/build.sh. Edit src/zerossh instead.\n'
    header += '"""' + doc + '"""\nfrom __future__ import annotations\n'
    (work / "header").write_bytes(header.encode("utf-8"))
    (work / "order").write_bytes(("\n".join(order) + "\n").encode("utf-8"))


def verify(path):
    spec = importlib.util.spec_from_file_location("zerossh", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["zerossh"] = module
    spec.loader.exec_module(module)
    for name in module.__all__:
        getattr(module, name)
    if not callable(module.main):
        raise ValueError("missing CLI entry point")


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    if sys.argv[2:] == ["--verify"]:
        verify(directory / "zerossh.py")
    else:
        prepare(directory)
