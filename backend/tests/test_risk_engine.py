import pytest
from app.services.risk_engine import calculate_risk_score, classify_risk_tier
from app.services.nmap_scanner import parse_nmap_xml, validate_scan_target


def test_risk_score_critical_internet_facing():
    score, tier, reason, breakdown = calculate_risk_score(
        severity="critical",
        cvss_score=9.8,
        exploitability_score=9.2,
        asset_criticality="critical",
        exposure_level="internet_facing",
    )
    assert score >= 90.0
    assert tier == "Critical"
    assert "CVSS 9.8" in reason
    assert "Critical asset criticality" in reason
    assert breakdown["criticality_points"] == 18.0
    assert breakdown["exposure_points"] == 12.0


def test_risk_score_low_isolated():
    score, tier, reason, _ = calculate_risk_score(
        severity="low",
        cvss_score=2.5,
        exploitability_score=2.0,
        asset_criticality="low",
        exposure_level="isolated",
    )
    assert score < 35.0
    assert tier == "Low"
    assert "Low" in reason


def test_tier_boundaries():
    assert classify_risk_tier(80.0) == "Critical"
    assert classify_risk_tier(79.9) == "High"
    assert classify_risk_tier(60.0) == "High"
    assert classify_risk_tier(59.9) == "Medium"
    assert classify_risk_tier(35.0) == "Medium"
    assert classify_risk_tier(34.9) == "Low"


def test_target_validation_blocks_injection_and_metadata():
    assert validate_scan_target("example.com") == "example.com"
    assert validate_scan_target("93.184.216.34") == "93.184.216.34"

    with pytest.raises(ValueError):
        validate_scan_target("example.com; rm -rf /")
    with pytest.raises(ValueError):
        validate_scan_target("169.254.169.254")
    with pytest.raises(ValueError):
        validate_scan_target("127.0.0.1", allow_private_networks=False)
    with pytest.raises(ValueError):
        validate_scan_target("10.0.0.5", allow_private_networks=False)


def test_parse_nmap_xml():
    sample_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
          <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port>
          <port protocol="tcp" portid="25"><state state="closed"/><service name="smtp"/></port>
        </ports>
      </host>
    </nmaprun>
    """
    parsed = parse_nmap_xml(sample_xml)
    assert len(parsed) == 2
    assert parsed[0]["port"] == 22
    assert parsed[0]["service"] == "ssh"
    assert parsed[0]["version"] == "OpenSSH 8.9p1"
    assert parsed[1]["port"] == 443
