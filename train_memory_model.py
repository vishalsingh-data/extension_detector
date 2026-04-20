import pandas as pd
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report

# Load dataset
df = pd.read_csv("Obfuscated-MalMem2022.csv")

# Features and label
feature_cols = [c for c in df.columns if c not in ("Category", "Class")]
X = df[feature_cols]
y = (df["Class"] == "Malware").astype(int)  # 1 = Malware, 0 = Benign

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train Random Forest
model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
model.fit(X_train, y_train)

# Evaluate
preds = model.predict(X_test)
print(f"Accuracy: {accuracy_score(y_test, preds) * 100:.2f}%")
print(classification_report(y_test, preds, target_names=["Benign", "Malware"]))

# Save model and columns
with open("memory_model.pkl", "wb") as f:
    pickle.dump(model, f)
with open("memory_model_columns.pkl", "wb") as f:
    pickle.dump(feature_cols, f)

print("Done! Saved: memory_model.pkl and memory_model_columns.pkl")