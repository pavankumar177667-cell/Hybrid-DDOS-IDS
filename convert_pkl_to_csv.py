import pickle
import pandas as pd

# Load the pickle file
with open('/home/pavan-kumar/ids_project/ddos_model.pkl' ,'rb') as f:
    data = pickle.load(f)

# Assume the pickle contains a Pandas DataFrame (common for data/models).
# If it's a model, you might need to extract data like this:
# If it's a scikit-learn model with attributes (e.g., feature names), adjust accordingly.
# For example: data = data.feature_names_ or inspect with print(type(data))

# Convert to DataFrame if not already one
if not isinstance(data, pd.DataFrame):
    # If it's a list/dict/NumPy array, convert it
    if isinstance(data, (list, dict)):
        data = pd.DataFrame(data)
    else:
        # For NumPy array, add default column names
        data = pd.DataFrame(data)

# Save as CSV
data.to_csv('ddos_model.csv', index=False)

print("Conversion complete! Check 'ddos_model.csv'.")
