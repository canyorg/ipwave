import ast
from collections import Counter
from pathlib import Path

from sysnet import i18n


def test_no_text_is_written_twice():
    """The second one would silently replace the first."""
    tree = ast.parse(Path(i18n.__file__).read_text(encoding="utf-8"))
    table = max((n for n in ast.walk(tree) if isinstance(n, ast.Dict)), key=lambda n: len(n.keys))
    assert [k for k, n in Counter(k.value for k in table.keys).items() if n > 1] == []


def test_tables_have_the_same_columns_in_every_language():
    for key, texts in i18n.TEXTS.items():
        assert len(texts) == 4, key
        if key.endswith("_cols") or key.endswith("_tabs"):
            assert len({t.count("|") for t in texts}) == 1, key
