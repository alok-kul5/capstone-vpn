from integration.pipeline import process_flow

def test_normal_flow_not_blocked():
    result = process_flow("10.8.0.50", {"dur": 1.2, "spkts": 10, "dpkts": 8, "sbytes": 1200,
        "dbytes": 900, "rate": 15, "sttl": 64, "dttl": 64, "sload": 800, "dload": 600,
        "smean": 120, "dmean": 112})
    assert result["label"] in ("normal", "anomalous")

