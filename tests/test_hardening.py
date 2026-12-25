"""Limits on hostile input, secrets kept out of outputs and safe report files."""

import json
import os
import re
import threading
import time
from base64 import b64encode
from hashlib import sha256

import pytest
from typer.testing import CliRunner

from obsidray import pipeline
from obsidray.cli import app
from obsidray.pipeline import BuildOptions, build_report
from obsidray.redact import safe_text
from obsidray.report.exports import _safe_cell, write_exports
from obsidray.report.html import write_html
from obsidray.resources import MAX_YAML_BYTES, InputError, load_weights

ROW = {"platform": "aws", "check_id": "root-mfa", "title": "Root MFA", "status": "fail"}
# Built here so that secret scanners do not flag this file.
KEY_ID = "AKIA" + "ABCDEFGHIJKLMNOP"


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def build(*inputs):
    return build_report(BuildOptions(inputs=inputs))


def scoutsuite(**findings):
    return {"provider_code": "aws", "services": {"iam": {"findings": findings}}}


def rule(**changes):
    base = {"description": "Rule", "level": "danger", "items": [], "flagged_items": 0}
    return base | {"checked_items": 1} | changes


def test_scoutsuite_negative_flagged_items_is_skipped(tmp_path):
    scan = scoutsuite(good=rule(), bad=rule(flagged_items=-(10**12)))
    report = build(write(tmp_path / "scan.json", scan))
    assert report.totals.findings == 1
    assert "flagged_items is negative" in report.warnings[0]


def test_scoutsuite_checked_items_are_limited_across_rules(tmp_path, monkeypatch):
    monkeypatch.setattr("obsidray.adapters.scoutsuite.MAX_CHECKED", 10)
    scan = scoutsuite(**{name: rule(checked_items=6) for name in ("a", "b")})
    report = build(write(tmp_path / "scan.json", scan))
    assert report.totals.findings == 6
    assert "more than 10 checked items" in report.warnings[0]


@pytest.mark.parametrize(
    "limit", ["pipeline.MAX_INPUT_FILES", "pipeline.MAX_TOTAL_BYTES", "adapters.base.MAX_FINDINGS"]
)
def test_too_much_input_is_refused(tmp_path, monkeypatch, limit):
    write(tmp_path / "1.json", [ROW])
    write(tmp_path / "2.json", [ROW | {"check_id": "key-age"}])
    monkeypatch.setattr(f"obsidray.{limit}", 1)
    with pytest.raises(InputError, match="Too much input"):
        build(tmp_path)


def test_one_security_hub_record_cannot_make_endless_findings(tmp_path, monkeypatch):
    monkeypatch.setattr("obsidray.adapters.base.MAX_FINDINGS", 10)
    record = {
        "SchemaVersion": "2018-10-08",
        "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
        "Id": "1",
        "GeneratorId": "g",
        "Title": "Check",
        "Types": ["Software and Configuration Checks"],
        "Compliance": {"Status": "FAILED"},
        "Severity": {"Label": "HIGH"},
        "AwsAccountId": "111122223333",
        "Resources": [{"Type": "AwsS3Bucket", "Id": f"b{n}"} for n in range(11)],
    }
    scan = write(tmp_path / "hub.json", {"Findings": [record]})
    with pytest.raises(InputError, match="Too much input"):
        build(scan)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_pipe_cannot_get_around_the_file_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_INPUT_BYTES", 5)
    pipe = tmp_path / "scan.json"
    os.mkfifo(pipe)
    threading.Thread(target=pipe.write_bytes, args=(b"[1, 2, 3]",), daemon=True).start()
    with pytest.raises(InputError, match="larger than"):
        build(pipe)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("a: &x [1]\nb: *x\n", "alias"),
        ("#" * (MAX_YAML_BYTES + 1), "larger than"),
        ("[" * 100_000, "nested more than"),
        ("- " * 100_000, "nested more than"),
        ("a: 2020-13-45", "not valid YAML"),
        ("a: " + "9" * 10_000, "not valid YAML"),
    ],
    ids=["alias", "large", "deep", "deep-list", "date", "number"],
)
def test_hostile_yaml_is_refused(tmp_path, content, message):
    path = tmp_path / "weights.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        load_weights(path)


@pytest.mark.parametrize("secret", [KEY_ID, "ghp_" + "a1" * 20, "password=" + "hunter2hunter2"])
def test_secrets_reach_no_report(tmp_path, secret):
    row = ROW | {"description": f"Found {secret} in user data"}
    report = build(write(tmp_path / "scan.json", [row]))
    write_html(report, tmp_path)
    hidden = secret.removeprefix("password=")
    assert hidden not in report.model_dump_json()
    assert hidden not in (tmp_path / "report.html").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "text",
    [
        "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbC123",
        "Secrets Manager secret: rotation-lambda-1",
        "sk-prod-cluster-nodepool-01",
        "Set password length to 14 or more",
        "arn:aws:ssm:eu-west-1:123456789012:parameter/db/password:prod-db-1",
        "Ensure 'password: required' is set, and basic authentication is off",
        "https://docs.example.com:8443/guide",
        "https://host:8443/a?x=b@c",
        "password=true",
        "First line\n\tSecond line, à la carte, हिन्दी",
    ],
)
def test_resource_names_are_not_redacted(text):
    assert safe_text(text) == text


@pytest.mark.parametrize("text", ["a;=1+1", "a\t@x", "\n-1", "\uff1d1+1", "  +1"])
def test_formula_is_quoted_wherever_a_cell_can_start(text):
    assert not re.search(r"(^|[;\t\r\n])[ \n]*[=+\-@\uff1d\uff0b\uff0d\uff20]", _safe_cell(text))


def test_html_allows_only_its_own_script(tmp_path):
    write_html(build(write(tmp_path / "scan.json", [ROW])), tmp_path)
    page = (tmp_path / "report.html").read_text(encoding="utf-8")
    [_, rest] = page.split("<script>")
    script = rest.partition("</script>")[0]
    digest = b64encode(sha256(script.encode()).digest()).decode()
    [policy] = re.findall(r"script-src ([^;]*);", page)
    assert policy == f"'sha256-{digest}'"


@pytest.mark.parametrize(
    ("before", "value"),
    [
        ("password=", "correcthorsebattery"),
        ("password=", "ab,cd12345"),
        ("pwd=", "correcthorsebattery"),
        ("MasterUserPassword=", "hunter2hunter2"),
        ("password=", "ab1"),
        ("password == ", "ab1"),
        ("secret => ", "ab1"),
        ("token := ", "ab1"),
        ("passphrase: ", "hunter2hunter2"),
        ("--password ", "hunter2hunter2"),
        ("net use /password:", "hunter2hunter2"),
        ("postgres://", "admin:letmeinplease"),
        ("AccountKey=", "abcdefghijklmnop+/=="),
        ("https://x.blob.example/a?sv=1&sig=", "abcdefgh%2Bijkl"),
        ("Authorization: Bearer ", "abc123def456ghi"),
        ("Authorization: Basic ", "dXNlcjpwYXNzd29yZDE="),
        ("", "sk_live_" + "a1" * 12),
        ("", "sk-proj-" + "a1" * 12),
        ("", "AKIA\x00" + "ABCDEFGHIJKLMNOP"),
    ],
)
def test_secret_shapes_are_redacted(before, value):
    after = "@db.example/x" if before == "postgres://" else " in user data"
    assert safe_text(before + value + after) == f"{before}[redacted]{after}"


@pytest.mark.parametrize(
    ("before", "value", "after"),
    [
        ('"clientSecret": "', "hunter2hunter2", '", "id": 1'),
        ('"accessToken": "', "ab1", '" in user data'),
        ('password="', "two words; and 'more'", '" in user data'),
        ("password: '", 'say "hi" now', "' in user data"),
        ('password="', 'a\\"b c', '" in user data'),
        ('{\\"password\\": \\"', "two words", '\\", \\"id\\": 1}'),
        ('{"name": "DB_PASSWORD", "value": "', "ab1", '"}'),
        ("postgres://", "admin:let/me@in", "@db.example/x"),
    ],
)
def test_quoted_and_address_passwords_are_redacted_whole(before, value, after):
    clean = safe_text(before + value + after)
    assert clean == f"{before}[redacted]{after}"
    assert safe_text(clean) == clean


def test_organisation_and_file_names_are_redacted(tmp_path):
    scan = write(tmp_path / "password=hunter2.json", [ROW])
    report = build_report(BuildOptions(inputs=(scan,), org="Shop token=ab1"))
    assert "hunter2" not in report.model_dump_json()
    assert report.org == "Shop token=[redacted]"


@pytest.fixture
def scans(tmp_path):
    folder = tmp_path / "scans"
    folder.mkdir()
    write(folder / "aws.json", [ROW])
    write(folder / "k8s.json", [ROW | {"platform": "kubernetes"}])
    return folder


def checked(folder, listed):
    return build_report(BuildOptions(inputs=(folder,), checksums=listed))


def digests(folder):
    return [sha256(path.read_bytes()).hexdigest() for path in sorted(folder.iterdir())]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_matching_checksums_are_accepted_and_reported(scans, encoding):
    listed = scans.parent / "SHA256SUMS"
    lines = [f"{digest.upper()}  scan.json\n" for digest in digests(scans)]
    listed.write_text("".join(lines), encoding=encoding)
    report = checked(scans, listed)
    assert [source.sha256 for source in report.inputs] == digests(scans)
    write_html(report, scans.parent)
    page = (scans.parent / "report.html").read_text(encoding="utf-8")
    assert all(digest in page for digest in digests(scans))


def test_a_changed_added_or_removed_scan_stops_the_report(scans):
    listed = scans.parent / "SHA256SUMS"
    listed.write_text("\n".join(digests(scans)), encoding="utf-8")
    added = write(scans / "zzz.json", [ROW | {"status": "pass"}])
    with pytest.raises(InputError, match=r"^zzz\.json: its checksum is not in"):
        checked(scans, listed)
    added.unlink()
    original = (scans / "aws.json").read_bytes()
    write(scans / "aws.json", [ROW | {"status": "pass"}])
    with pytest.raises(InputError, match=r"^aws\.json: its checksum is not in"):
        checked(scans, listed)
    (scans / "aws.json").unlink()
    with pytest.raises(InputError, match=f"{sha256(original).hexdigest()}.*missing"):
        checked(scans, listed)


def test_a_checksum_list_without_checksums_stops_the_command(scans):
    listed = scans.parent / "SHA256SUMS"
    listed.write_text("a" * 65, encoding="utf-8")
    out = scans.parent / "out"
    command = ["build", str(scans), "--checksums", str(listed), "--out", str(out)]
    result = CliRunner().invoke(app, command)
    assert result.exit_code == 1
    assert "no SHA-256 checksums" in result.output
    assert not out.exists()


def test_a_pgp_private_key_is_redacted():
    kind = "PGP PRIVATE KEY BLOCK-----"
    assert safe_text(f"a -----BEGIN {kind}\nabc\n-----END {kind} b") == "a [redacted] b"


@pytest.mark.parametrize("clean", [safe_text, _safe_cell])
@pytest.mark.parametrize(
    "part",
    ["eyJ-", "\n", ' "', "password ", "://a:", "-----BEGIN "]
    + ['password="', 'password\\"', "\\", "password: a", '"name", "value"', "://a:b@"],
)
def test_repeated_text_does_not_hang(clean, part):
    started = time.perf_counter()
    clean(part * 100_000)
    assert time.perf_counter() - started < 5


def test_hidden_characters_reach_no_output():
    assert safe_text("a\x00\x1b[31m\x07\x9b\u202eb") == "a[31mb"


def test_reports_replace_a_planted_link(tmp_path):
    target = tmp_path / "keep.txt"
    target.write_text("keep", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    names = ("report.html", "roadmap.json", "actions.csv")
    for name in names:
        out.joinpath(name).symlink_to(target)
    report = build(write(tmp_path / "scan.json", [ROW]))
    write_exports(report, out)
    write_html(report, out)
    assert target.read_text(encoding="utf-8") == "keep"
    assert not any(out.joinpath(name).is_symlink() for name in names)


def test_init_answers_refuses_a_dangling_link(tmp_path):
    link = tmp_path / "answers.yaml"
    link.symlink_to(tmp_path / "elsewhere.yaml")
    assert CliRunner().invoke(app, ["init-answers", "-o", str(link)]).exit_code == 1
    assert not (tmp_path / "elsewhere.yaml").exists()
