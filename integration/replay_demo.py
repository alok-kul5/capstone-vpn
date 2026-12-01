import time, pandas as pd
from ml.preprocessing import LIVE_FRIENDLY_FEATURES
from integration.pipeline import process_flow

df = pd.read_csv("data/UNSW_NB15_testing-set.csv").sample(50, random_state=1)  #a demo slice

for i, row in df.iterrows():
    features = {col: row[col] for col in LIVE_FRIENDLY_FEATURES}
    fake_ip = f"10.8.0.{100 + (i % 50)}"
    result = process_flow(fake_ip, features)
    print(f"{fake_ip}: predicted={result['label']} (actual label={row['label']})")
    time.sleep(1)   # paced so it looks like a live feed during your demo






'''
while running from start:
source .venv/bin/activate
rm -f security.db dashboard.db log_encryption.key
(removal)

python -m security.seed_demo_data
python -m ml.preprocessing  
python -m ml.compare_models 

python -m security.crypto_compare       
   
python -m integration.replay_demo      
pytest tests/ -v 
'''