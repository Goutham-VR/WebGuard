
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib
import sys

# Usage: python train_model.py sample_data.csv
#load data
csv_path = "ids_app/sample_data.csv"
try:
    df = pd.read_csv(csv_path)
except Exception as e:
    print("Error reading dataset:", e)
    sys.exit(1)

#split train data
X = df[["length","digits","dashes","dots","suspicious"]]
y = df["label"]

#model 
model = RandomForestClassifier(n_estimators=100, random_state=42)

#training
model.fit(X, y)

#saving model
joblib.dump(model, "WebGuard/ml_model.pkl")
print("Model trained and saved to ids_app/ml_model.pkl")