import pandas as pd, joblib, os
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer

df = pd.read_csv('data/LR-HR_DDoS_2024.csv')
print(f"Original: {df.shape}")

# 5% subset
subset = df.groupby('Label').apply(lambda x: x.sample(frac=0.05, random_state=42)).reset_index(drop=True)
subset.to_csv('data/lrhr_subset_5pct.csv', index=False)
print(f"Subset: {subset.shape}, Labels: {sorted(subset['Label'].unique())}")

# Only 6 features
num_features = ['flow_duration', 'packet_count', 'Flow Pkts/s', 'byte_count', 'SYN Flag Cnt']
cat_features = ['protocol']

preprocessor = ColumnTransformer([
    ('num', MinMaxScaler(), num_features),
    ('cat', OneHotEncoder(drop='first', sparse_output=False), cat_features)
])

X = subset[num_features + cat_features]
y = subset['Label'].values

X_prep = preprocessor.fit_transform(X)
pd.DataFrame(X_prep).to_csv('data/X_lrhr_prep.csv', index=False)
pd.Series(y).to_csv('data/y_lrhr_prep.csv', index=False)

os.makedirs('models', exist_ok=True)
joblib.dump(preprocessor, 'models/preprocessor_lrhr.pkl')
print("Preprocessor saved (6 features only)")
