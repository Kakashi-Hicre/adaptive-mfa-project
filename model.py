import pandas as pd
from sklearn.ensemble import IsolationForest
import pickle

# Create sample normal behaviour data
data = {
    'login_hour': [9,10,14,15,10,11]*20,
    'typing_speed': [150,160,155,145,158,152]*20,
    'mouse_speed': [20,22,21,19,20,23]*20,
    'is_new_ip': [0]*120,
    'is_new_device': [0]*120
}

df = pd.DataFrame(data)

# Train the anomaly detection model
model = IsolationForest(
    contamination=0.1,
    random_state=42
)

model.fit(df)

# Save the trained model
with open('model.pkl', 'wb') as f:
    pickle.dump(model, f)

print("model.pkl created successfully!")