import os, joblib
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

DATA_PATH = os.path.join("data", "nsl_kdd_train.csv")
MODEL_DIR = "models"
os.makedirs(MODEL_DIR, exist_ok=True)

print("Loading dataset:", DATA_PATH)
df = pd.read_csv(DATA_PATH)

if 'label' not in df.columns:
    raise SystemExit("ERROR: 'label' column not found in CSV")

# Keep only feature columns (drop label + difficulty if present)
feature_cols = [c for c in df.columns if c not in ('label','difficulty')]
print("Number of features to use:", len(feature_cols))

# Save feature column order for runtime
joblib.dump(feature_cols, os.path.join(MODEL_DIR, "feature_columns.pkl"))
print("Saved feature column order to models/feature_columns.pkl")

# Encode categorical features and save the encoders
categorical_cols = [c for c in ['protocol_type','service','flag'] if c in df.columns]
for col in categorical_cols:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col].astype(str))
    joblib.dump(le, os.path.join(MODEL_DIR, f"le_{col}.pkl"))
    print(f"Saved encoder for {col} -> models/le_{col}.pkl")

# Prepare X, y
X = df[feature_cols]
y = df['label'].apply(lambda x: 0 if str(x).lower()=='normal' else 1)

# Scale features and save scaler
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
joblib.dump(scaler, os.path.join(MODEL_DIR, "scaler.pkl"))
print("Saved scaler -> models/scaler.pkl")

# Train/test split (stratify for balanced splits)
X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42, stratify=y)

# Train model
clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
print("Training RandomForest on", X_train.shape[0], "samples...")
clf.fit(X_train, y_train)

# Evaluate and print report
y_pred = clf.predict(X_test)
print("Evaluation on test set:")
print(classification_report(y_test, y_pred))

# Save model
joblib.dump(clf, os.path.join(MODEL_DIR, "ips_model.pkl"))
print("Saved model -> models/ips_model.pkl")
