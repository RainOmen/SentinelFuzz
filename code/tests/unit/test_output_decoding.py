"""Child stdio decoding: UTF-8 first, system code page fallback."""

import locale

import pytest

from sentinelfuzz.runner import decode_output


def test_utf8_output_decodes_exactly():
    assert decode_output("Traceback 课程/a.py".encode("utf-8")) == "Traceback 课程/a.py"


def test_truncated_utf8_tail_is_not_misread_as_codepage():
    raw = "路径课程".encode("utf-8")[:-1]
    assert decode_output(raw).startswith("路径课")


@pytest.mark.skipif(locale.getpreferredencoding(False).lower() not in ("cp936", "gbk"), reason="needs a GBK code page")
def test_codepage_output_falls_back_to_locale():
    assert decode_output('File "C:\课程\a.py"'.encode("gbk")) == 'File "C:\课程\a.py"'
