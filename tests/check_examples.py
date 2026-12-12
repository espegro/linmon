"""Check the documented records and the contents of a binary release."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib


def records():
    for path in map(Path, ["README.md", "MONITORING.md"]):
        text = path.read_text()
        for match in re.finditer(r"^```json\n(.*?)\n```", text, re.M | re.S):
            location = f"{path}:{text.count(chr(10), 0, match.start()) + 1}"
            try:
                yield location, json.loads(match[1])
            except ValueError as error:
                raise ValueError(f"{location}: {error}") from error


def check_examples():
    logger = Path("src/logger.c").read_text()
    types = set(re.findall(r'event_type = "(\w+)"', logger))
    types.update(["security_persistence", "daemon_shutdown", "daemon_start", "daemon_reload"])
    fields = {}
    for name, body in re.findall(r'int logger_log_(\w+)_event\(.*?\n\{(.*?)\n\}', logger, re.S):
        fields[name] = set(re.findall(r'\\"(\w+)\\":', body))
    exits = set()
    count = 0
    for count, (where, row) in enumerate(records(), 1):
        kind = row["type"]
        assert kind in types, (where, kind)
        group = kind.split("_")[0]
        group = {"priv": "privilege", "net": "network", "fd": "file"}.get(group, group)
        if kind == "security_persistence":
            group = "persistence"
        if group != "daemon":
            unknown = row.keys() - fields[group] - {"container"}
            assert not unknown, (where, unknown)
        if kind == "process_exit":
            outcome = row.keys() & {"signal", "exit_code"}
            assert len(outcome) == 1 and type(row[next(iter(outcome))]) is int, where
            exits.update(outcome)
        if kind == "priv_sudo":
            assert Path(row["target"]).name in {"sudo", "su", "pkexec"}, where
    assert count > 0
    assert exits == {"exit_code", "signal"}
    print(f"Checked {count} example records against logger fields")


def check_integrations():
    config = tomllib.loads(Path("extras/vector/vector.toml").read_text())
    assert '== "fd_write"' in config["transforms"]["parse_json"]["source"]
    assert config["sinks"]["clickhouse"]["inputs"] == ["clickhouse_fields"]
    schema = Path("extras/clickhouse/schema.sql").read_text()
    migration = Path("extras/clickhouse/upgrade-1.11.sql").read_text()
    columns = dict(re.findall(r"^    (\w+) (Nullable\(\w+\))", schema, re.M))
    changes = dict(re.findall(r"ADD COLUMN IF NOT EXISTS (\w+) (Nullable\(\w+\))", migration))
    assert changes.items() <= columns.items()
    assert {"signal", "requested_bytes", "bytes_written", "result", "outcome",
            "operation_phase", "bytes_received", "peer_known"} <= changes.keys()


def check_archive(binary):
    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / "release.tar.gz"
        subprocess.run(["bash", "scripts/package-release.sh", archive, binary], check=True)
        with tarfile.open(archive) as tar:
            for path in ["linmond", "install.sh", "log-rotation-install.sh",
                         "linmon.conf", "linmon.conf.example", "linmond.service",
                         "linmond.logrotate", "README.md", "INSTALL.md", "MONITORING.md",
                         "extras/vector/vector.toml", "extras/clickhouse/schema.sql",
                         "extras/clickhouse/upgrade-1.11.sql",
                         *Path("examples/configs").glob("*.conf")]:
                expected = Path(binary if path == "linmond" else path)
                assert tar.extractfile(str(path)).read() == expected.read_bytes(), path
            for name in ["install.sh", "linmond"]:
                assert tar.getmember(name).mode & 0o111, name
    print("Verified the flat release archive and installer inputs")


if __name__ == "__main__":
    check_examples()
    check_integrations()
    check_archive(sys.argv[1])
