import pandas as pd

# sttl/dttl are left out on purpose. In UNSW-NB15 nearly every attack has TTL 254 and
# normal traffic ~62/29, so a model trained with them learns "TTL decides". On our
# tunnel Windows sends TTL 128 and Linux/Android 64, which that model flagged as
# attacks (p = 0.88 for an ordinary HTTPS flow). See INTEGRATE_ML_VPN.md, step 7.
LIVE_FRIENDLY_FEATURES = ["dur", "spkts", "dpkts", "sbytes", "dbytes",
                           "rate", "sload", "dload", "smean", "dmean"]

def load_split(path):
    df = pd.read_csv(path)
    X = df[LIVE_FRIENDLY_FEATURES].fillna(0)
    y = df["label"]
    return X, y

if __name__ == "__main__":
    X_train, y_train = load_split("data/UNSW_NB15_training-set.csv")
    X_test, y_test = load_split("data/UNSW_NB15_testing-set.csv")
    print(X_train.shape, y_train.value_counts().to_dict())

