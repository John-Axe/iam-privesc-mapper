import os

from graphviz.backend.execute import ExecutableNotFound

from iam_privesc import cli


def test_emit_findings_still_writes_when_dot_binary_is_missing(tmp_path, monkeypatch, capsys):
    def _raise(*args, **kwargs):
        raise ExecutableNotFound(["dot"])

    monkeypatch.setattr(cli, "render_png", _raise)

    findings_path = tmp_path / "findings.jsonl"
    exit_code = cli.main(
        ["--out-dir", str(tmp_path), "--emit-findings", str(findings_path)]
    )

    assert exit_code == 0
    assert findings_path.exists()
    assert len(findings_path.read_text().strip().splitlines()) == 16
    assert "Skipped PNG render" in capsys.readouterr().err


def test_wrote_line_omits_png_path_when_render_is_skipped(tmp_path, monkeypatch, capsys):
    def _raise(*args, **kwargs):
        raise ExecutableNotFound(["dot"])

    monkeypatch.setattr(cli, "render_png", _raise)

    cli.main(["--out-dir", str(tmp_path)])

    out = capsys.readouterr().out
    wrote_line = next(line for line in out.splitlines() if line.startswith("Wrote"))
    assert "graph.png" not in wrote_line
    assert os.path.join(str(tmp_path), "findings.json") in wrote_line
