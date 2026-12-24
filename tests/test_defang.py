import pytest

from ioc_toolkit import defang, defang_text, refang


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("evil[.]com", "evil.com"),
        ("evil(.)com", "evil.com"),
        ("evil{.}com", "evil.com"),
        ("evil[dot]com", "evil.com"),
        ("evil(DOT)com", "evil.com"),
        ("evil[.com", "evil.com"),
        ("evil.]com", "evil.com"),
        (r"evil\.com", "evil.com"),
        ("hxxp://evil[.]com", "http://evil.com"),
        ("hXXps[:]//evil[.]com", "https://evil.com"),
        ("hxxps[://]evil[.]com", "https://evil.com"),
        ("fxp://evil[.]com", "ftp://evil.com"),
        ("http://[2001:db8::1]/a", "http://[2001:db8::1]/a"),
        ("2001[:]db8[:][:]1", "2001:db8::1"),
        ("user[@]evil[.]com", "user@evil.com"),
        ("user[at]evil[dot]com", "user@evil.com"),
    ],
)
def test_refang(value: str, expected: str) -> None:
    assert refang(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://evil.com:443/a.b", "hxxps[:]//evil[.]com[:]443/a[.]b"),
        ("ftp://evil.com/x", "fxp[:]//evil[.]com/x"),
        ("1.2.3.4", "1[.]2[.]3[.]4"),
        ("2001:db8::1", "2001[:]db8[:][:]1"),
        ("a@evil.com", "a[@]evil[.]com"),
        ("d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427e"),
    ],
)
def test_defang_is_idempotent_and_reversible(value: str, expected: str) -> None:
    assert defang(value) == expected
    assert defang(expected) == expected
    assert refang(expected) == value


def test_defang_text_leaves_nothing_clickable() -> None:
    text = "see https://evil.com/x, mail a@evil.com, HTTP://1.2.3.4 and hxxp://bad[.]org."
    safe = defang_text(text)
    assert "://" not in safe
    assert "evil.com" not in safe
    assert "1.2.3.4" not in safe
    assert defang_text(safe) == safe
