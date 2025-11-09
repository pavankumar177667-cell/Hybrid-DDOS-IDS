import joblib, pandas as pd, numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report

# Load
X = pd.read_csv('data/X_lrhr_prep.csv').values
y = pd.read_csv('data/y_lrhr_prep.csv').values.ravel()

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

# 1. Anomaly Detector (train on Benign only: y == 0)
benign_train = X_train[y_train == 0]
if len(benign_train) == 0:
    raise ValueError("No benign samples in training set!")
iso_forest = IsolationForest(contamination=0.1, random_state=42)
iso_forest.fit(benign_train)
joblib.dump(iso_forest, 'models/iso_forest_lrhr.pkl')
print("Isolation Forest saved")

# 2. Binary Classifier (Benign vs Attack)
rf_clf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')
rf_clf.fit(X_train, y_train)
joblib.dump(rf_clf, 'models/rf_clf_lrhr.pkl')
print("Random Forest saved")

# 3. Evaluate - BINARY ONLY
print("\nClassification Report:")
print(classification_report(y_test, rf_clf.predict(X_test), target_names=['Benign', 'Attack']))
