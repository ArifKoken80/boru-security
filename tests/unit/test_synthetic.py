import ipaddress
import json
import re

import pytest

from boru.core.config import PROJECT_ROOT
from boru.demo.synthetic import generate_dataset, write_dataset
from boru.ingestion import get_source, ingest_file
from boru.models.ingestion import IssueKind

ALLOWED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    out = tmp_path_factory.mktemp("samples")
    return write_dataset(generate_dataset(), out)


def test_generation_is_deterministic(tmp_path, samples):
    other = write_dataset(generate_dataset(), tmp_path)
    for name, path in samples.items():
        assert path.read_bytes() == other[name].read_bytes(), name


def test_different_seed_differs():
    assert generate_dataset(seed=1).auth != generate_dataset(seed=2).auth


def test_committed_samples_are_up_to_date(samples):
    committed = PROJECT_ROOT / "data" / "samples"
    for path in samples.values():
        assert (committed / path.name).read_bytes() == path.read_bytes(), (
            f"{path.name} is stale: run `uv run boru generate-samples`"
        )


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("auth", "auth"),
        ("firewall", "firewall"),
        ("web", "web"),
        ("windows", "windows"),
        ("syslog", "syslog"),
    ],
)
def test_samples_ingest_cleanly(samples, name, source):
    result = ingest_file(samples[name], get_source(source))
    assert result.accepted > 50
    assert result.rejected == 0, result.issues[:3]


def test_invalid_sample_produces_expected_issues(samples):
    result = ingest_file(samples["auth_invalid"], get_source("auth"))
    assert result.accepted == 2
    assert result.skipped_blank == 1
    assert {i.kind for i in result.issues} == {
        IssueKind.PARSE_ERROR,
        IssueKind.NOT_AN_OBJECT,
        IssueKind.MISSING_FIELD,
        IssueKind.INVALID_TIMESTAMP,
        IssueKind.DUPLICATE,
    }


def test_all_ips_are_private_or_documentation_ranges():
    ds = generate_dataset()
    ips = {e["src_ip"] for e in ds.auth}
    ips |= {e[k] for e in ds.firewall for k in ("src_ip", "dst_ip")}
    ips |= {e["client_ip"] for e in ds.web}
    ips |= {e["EventData"]["IpAddress"] for e in ds.windows if "IpAddress" in e["EventData"]}
    ips |= {ip for e in ds.syslog for ip in re.findall(r"from (\d+\.\d+\.\d+\.\d+)", e["message"])}
    assert len(ips) > 50
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        assert any(addr in net for net in ALLOWED_NETWORKS), ip


def test_scenarios_have_ground_truth(samples):
    doc = json.loads(samples["scenarios"].read_text(encoding="utf-8"))
    ids = [s["id"] for s in doc["scenarios"]]
    assert ids == ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9"]
    for s in doc["scenarios"]:
        assert s["window_start"] <= s["window_end"]
        assert s["expected_signal"]


def test_ground_truth_not_leaked_into_logs(samples):
    for name in ("auth", "firewall", "web", "windows", "syslog"):
        text = samples[name].read_text(encoding="utf-8").lower()
        assert "scenario" not in text
        assert "expected_signal" not in text
