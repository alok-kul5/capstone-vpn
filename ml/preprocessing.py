import pandas as pd

LIVE_FRIENDLY_FEATURES = ["dur", "spkts", "dpkts", "sbytes", "dbytes",
                           "rate", "sttl", "dttl", "sload", "dload", "smean", "dmean"]

def load_split(path):
    df = pd.read_csv(path)
    X = df[LIVE_FRIENDLY_FEATURES].fillna(0)
    y = df["label"]
    return X, y

if __name__ == "__main__":
    X_train, y_train = load_split("data/UNSW_NB15_training-set.csv")
    X_test, y_test = load_split("data/UNSW_NB15_testing-set.csv")
    print(X_train.shape, y_train.value_counts().to_dict())

