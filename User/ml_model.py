# Simple demo ML module using scikit-learn
# - IsolationForest for anomaly score
# - PCA reconstruction error as second signal
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

# Simple feature extractor (very basic: length, digit count, alpha count, dot count)
def extract_features(indicator: str):
    return np.array([
        len(indicator),
        sum(c.isdigit() for c in indicator),
        sum(c.isalpha() for c in indicator),
        indicator.count('.'),
    ], dtype=float).reshape(1, -1)

# Train demo models on random "normal" data at import time (for demo only)
rng = np.random.RandomState(42)
X_train = rng.normal(loc=5.0, scale=2.0, size=(300, 4))
scaler = StandardScaler().fit(X_train)
X_scaled = scaler.transform(X_train)

iso_forest = IsolationForest(contamination=0.05, random_state=42)
iso_forest.fit(X_scaled)

pca = PCA(n_components=2, random_state=42)
pca.fit(X_scaled)

def compute_risk(indicator: str):
    X = extract_features(indicator)
    Xs = scaler.transform(X)
    iso_score = -iso_forest.decision_function(Xs)[0]  # higher = more anomalous

    # PCA reconstruction error
    Xp = pca.inverse_transform(pca.transform(Xs))
    recon_error = float(((Xs - Xp) ** 2).mean())

    # Combine and normalize roughly into 0..1
    raw = iso_score + recon_error
    score = 1 / (1 + np.exp(-raw + 1))  # sigmoid-ish mapping
    return float(score)