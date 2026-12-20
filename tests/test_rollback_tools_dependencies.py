"""The rollback tools must run from the published panel image, as their README says.

The image is built with ``uv sync --frozen --no-dev``, so a dependency that sits in the dev group is not
there. pymysql was, and the documented rollback command died with ModuleNotFoundError on the client's server.
"""

import ast
import sys
import tomllib
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parents[1]


def _main_dependencies() -> set[str]:
    pyproject = tomllib.loads((PROJECT / "pyproject.toml").read_text())
    return {
        requirement.split("[")[0].split(">")[0].split("=")[0].strip().lower()
        for requirement in pyproject["project"]["dependencies"]
    }


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    return {
        alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names
    } | {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}


def test_pymysql_is_a_main_dependency_so_the_image_has_it():
    assert "pymysql" in _main_dependencies()


@pytest.mark.parametrize("tool", ["rollback_schema.py", "before_old_image.py"], ids=lambda name: name)
def test_rollback_tools_import_only_what_the_image_has(tool):
    """Every third-party import must be a main dependency: the image is built with --no-dev."""
    imported = _imports(PROJECT / "tools/rollback" / tool) - set(sys.stdlib_module_names)
    imported -= {path.stem for path in (PROJECT / "tools/rollback").glob("*.py")}  # the sibling dump_hosts

    assert imported, "the test should have found imports"
    assert imported <= _main_dependencies(), sorted(imported - _main_dependencies())
