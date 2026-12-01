import sqlite3
from datetime import datetime
from ml.classifier import classify_flow
from security.firewall import block_ip

def process_flow(src_ip, features):
    """The one function every data source calls — dataset replay now, live capture later."""
    result = classify_flow(features)
    blocked = False
    if result["label"] == "anomalous":
        block_ip(src_ip)
        blocked = True
    _store(src_ip, features, result, blocked)
    return result

def _store(src_ip, features, result, blocked):
    conn = sqlite3.connect("dashboard.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS traffic_log
        (id INTEGER PRIMARY KEY, timestamp TEXT, src_ip TEXT, label TEXT, confidence REAL, blocked INTEGER)""")
    conn.execute("INSERT INTO traffic_log (timestamp, src_ip, label, confidence, blocked) VALUES (?,?,?,?,?)",
                 (datetime.now().isoformat(), src_ip, result["label"], result["confidence"], int(blocked)))
    conn.commit(); conn.close()




'''
python -m ml.preprocessing       
python -m ml.compare_models      
'''
'''
cat model_comparison_results.csv
column -s, -t < model_comparison_results.csv
'''
'''
python -c "from security.models import init_db; init_db()"
python
  from security.models import init_db
  init_db()
  exit()
python -m security.crypto_compare      
python -m security.models              
python -m security.secure_log         
python -m security.firewall 
python -m security.seed_demo_data 
ls -la
'''
'''
pytest tests/ -v
'''