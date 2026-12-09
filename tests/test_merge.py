from diffcage import merge

CONFLICTED = """\
head
<<<<<<< diffcage/1
pr line
||||||| abc123
old line
=======
base line
>>>>>>> diffcage/1-base
middle
<<<<<<< diffcage/1
pr two
=======
base two
>>>>>>> diffcage/1-base
tail
"""


def test_split_conflicts():
    contexts, blocks = merge.split_conflicts(CONFLICTED)
    assert contexts == ["head\n", "middle\n", "tail\n"]
    assert [(b["line"], b["pr"], b["ancestor"], b["base"]) for b in blocks] == [
        (2, "pr line\n", "old line\n", "base line\n"),
        (10, "pr two\n", "", "base two\n"),
    ]


def test_split_unterminated_block_is_context():
    contexts, blocks = merge.split_conflicts("a\n<<<<<<< x\nb\n")
    assert blocks == [] and contexts == ["a\n", "<<<<<<< x\nb\n"]


def test_locate_resolutions():
    contexts, _ = merge.split_conflicts(CONFLICTED)
    resolved = "head\npr line\nbase line\nmiddle\nbase two\ntail\n"
    assert merge.locate_resolutions(contexts, resolved) == ["pr line\nbase line\n", "base two\n"]
    # Text outside the conflict blocks was changed.
    assert merge.locate_resolutions(contexts, resolved.replace("middle", "MIDDLE")) is None
    assert merge.locate_resolutions(contexts, "evil\n" + resolved) is None


def test_leftover_markers():
    assert merge.leftover_markers(CONFLICTED, 0) == [2, 4, 6, 8, 10, 12, 14]
    rst = "Title\n=======\ntext\n"
    assert merge.leftover_markers(rst, 1) == []
    assert merge.leftover_markers(rst + "=======\n", 1) == [4]


def test_parse_event_with_shell_noise():
    assert merge.parse_event('\x1b]11;#000\x07{"type": "system", "subtype": "init"}') == {
        "type": "system", "subtype": "init"}
    assert merge.parse_event("direnv: loading .envrc") is None
    assert merge.parse_event('{"no_type": 1}') is None
    assert merge.parse_event('{"type": "x"} trailing') is None
