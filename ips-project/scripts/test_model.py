import joblib, pandas as pd, os

MODEL_DIR = "models"
DATA_PATH = os.path.join("data", "nsl_kdd_train.csv")

# Load first 10 rows for quick test
df = pd.read_csv(DATA_PATH).head(10)

# Load artifacts
feature_cols = joblib.load(os.path.join(MODEL_DIR, "feature_columns.pkl"))
scaler = joblib.load(os.path.join(MODEL_DIR, "scaler.pkl"))
clf = joblib.load(os.path.join(MODEL_DIR, "ips_model.pkl"))

# Apply LabelEncoders for categorical features (must be done BEFORE scaling)
categorical_cols = ['protocol_type', 'service', 'flag']
for col in categorical_cols:
    le_path = os.path.join(MODEL_DIR, f"le_{col}.pkl")
    if os.path.exists(le_path):
        le = joblib.load(le_path)
        df[col] = le.transform(df[col].astype(str))
    else:
        raise SystemExit(f"Missing encoder for {col} at {le_path}")

# Apply feature order and scaling
X = df[feature_cols]
X_scaled = scaler.transform(X)

# Predict
pred = clf.predict(X_scaled)
print("Predictions (0=normal, 1=attack):", pred)
