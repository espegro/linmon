"""Run the example transforms and ingest their output with ClickHouse Local."""
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import tempfile

from check_examples import records


def run(directory):
    config = Path("extras/vector/vector.toml").read_text()
    transforms = config[config.index("[transforms.parse_json]"):config.index("[sinks.clickhouse]")]
    pipeline = directory / "pipeline.toml"
    pipeline.write_text(f'''
data_dir = "{directory}"
[sources.linmon_logs]
type = "stdin"
{transforms}
[sinks.output]
type = "console"
inputs = ["clickhouse_fields"]
encoding.codec = "json"
''')
    examples = [row for _, row in records()]
    examples.append({"type": "auth_integrity_violation", "file_path": "/example",
                     "verdict": "baseline_changed", "modified": True})
    examples.append({"type": "process_exec", "container": {"runtime": "docker", "id": "demo"}})
    # Keep records within the retention window and populate fields omitted in excerpts.
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    data = "".join(json.dumps(dict(row, timestamp=now)) + "\n" for row in examples)
    result = subprocess.run(["vector", "--quiet", "--config", pipeline], input=data,
                            text=True, stdout=subprocess.PIPE, check=True, timeout=30)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == len(examples), len(rows)
    assert any(r.get("signal") == 15 for r in rows)
    assert any(r.get("signal_name") == "SIGTERM" for r in rows)
    assert any(r.get("target_comm") == "/usr/bin/sudo" for r in rows)
    assert any(r.get("auth_file_path") == "/example" for r in rows)
    assert any(r.get("container_id") == "demo" for r in rows)
    assert any(r["event_category"] == "file" and r.get("bytes_written") == 128 for r in rows)

    def query(sql, data=None):
        cmd = ["clickhouse", "local", "--path", directory / "db",
               "--date_time_input_format=best_effort", "--input_format_skip_unknown_fields=0",
               "--query", sql]
        return subprocess.check_output(cmd, text=True, input=data, timeout=60).strip()

    query(Path("extras/clickhouse/schema.sql").read_text())
    query("INSERT INTO linmon.events FORMAT JSONEachRow", result.stdout)
    migration = Path("extras/clickhouse/upgrade-1.11.sql").read_text()
    query(migration)
    # Exercise an older table with a historical row, then repeat the upgrade.
    query("CREATE TABLE linmon.legacy (exit_code Nullable(Int32)) "
          "ENGINE = MergeTree ORDER BY tuple()")
    query("INSERT INTO linmon.legacy VALUES (512)")
    for _ in range(2):
        query(migration.replace("linmon.events", "linmon.legacy"))
    assert query("SELECT exit_code, isNull(signal), isNull(result) FROM linmon.legacy") == "512\t1\t1"
    counts = query("SELECT count(), sum(bytes_received), sum(bytes_written), count(signal), "
                   "count(exit_code), count(vsock_dcid) FROM linmon.events")
    assert counts == f"{len(rows)}\t86\t128\t1\t1\t2", counts
    print(f"Verified {len(rows)} records through Vector and ClickHouse Local")


if __name__ == "__main__":
    subprocess.run(["vector", "validate", "--no-environment", "extras/vector/vector.toml"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
