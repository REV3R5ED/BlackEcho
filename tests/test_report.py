"""BlackEcho tests — report HTML escaping (XSS safety).

`report.py` reads pipeline artifacts at import time, so importing it
needs a full pipeline run. These tests therefore extract the pure
`_inline_md` function from the file with `ast` and execute only that
function — the escaping logic under test is the exact code from the
real file, without the module-level side effects.
"""

from __future__ import annotations

import ast
import html as _html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_inline_md():
    tree = ast.parse((ROOT / "report.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_inline_md":
            code = compile(ast.Module(body=[node], type_ignores=[]), "report.py", "exec")
            namespace: dict = {"_html": _html, "re": re}
            # The executed code is a compiled AST node taken from the
            # repo's own report.py, never user input.
            exec(code, namespace)  # noqa: S102
            return namespace["_inline_md"]
    raise AssertionError("_inline_md not found in report.py")


INLINE_MD = _load_inline_md()


def test_script_tag_is_escaped():
    out = INLINE_MD("<script>alert(1)</script>")
    assert "<script>" not in out
    assert "&lt;script&gt;" in out


def test_bold_and_code_render_after_escaping():
    assert INLINE_MD("**bold**") == "<strong>bold</strong>"
    assert INLINE_MD("`code`") == "<code>code</code>"


def test_ampersand_is_escaped():
    assert INLINE_MD("a & b") == "a &amp; b"


def test_markup_inside_bold_is_escaped():
    out = INLINE_MD("**<img src=x onerror=alert(1)>**")
    assert "<img" not in out
    assert "<strong>" in out
