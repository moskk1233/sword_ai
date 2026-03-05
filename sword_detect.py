import time
from pathlib import Path
import json
import joblib
import pandas as pd

EVE_JSON_PATH = Path("./eve1.json")
DOS_RANDOM_FOREST_PATH = Path("./models/sword_dos_random_forest.pkl")
DOS_LABEL_ENCODER_PATH = Path("./models/sword_dos_label_encoder.pkl")
# DOS_RANDOM_FOREST_PATH = Path("./models/rf_model.pkl")
# DOS_LABEL_ENCODER_PATH = Path("./models/label_encoder.pkl")

print("Loaded model")
model = joblib.load(DOS_RANDOM_FOREST_PATH)
le = joblib.load(DOS_LABEL_ENCODER_PATH)

print()

def predict_event(data):
    try:
        if data.get("event_type") != "flow":
            return
        
        flow = data.get("flow", {})
        age = max(flow.get("age", 0), 0.001)

        features = {
            'dest_port': data.get('dest_port', 0),
            'duration': age * 1_000_000,
            'total_fwd_packets': flow.get('pkts_toserver', 0),
            'total_bwd_packets': flow.get('pkts_toclient', 0),
            'total_fwd_bytes': flow.get('bytes_toserver', 0),
            'total_bwd_bytes': flow.get('bytes_toclient', 0),
            'flow_bytes_per_sec': (flow.get('bytes_toserver', 0) + flow.get('bytes_toclient', 0)) / age,
            'flow_packets_per_sec': (flow.get('pkts_toserver', 0) + flow.get('pkts_toclient', 0)) / age,
            'down_up_ratio': flow.get('pkts_toclient', 0) / max(flow.get('pkts_toserver', 1), 1)
        }
        
        X_input = pd.DataFrame([features])
        
        prediction = model.predict_proba(X_input)[0]

        threshold = 0.25
        if prediction[1] > threshold:
            prediction_text = "DoS"
        else:
            prediction_text = "BENIGN"
        print(prediction_text)
        # prediction = model.predict(X_input)
        # decoded_predict = le.inverse_transform(prediction)
        # print(f"Predicted: {decoded_predict}")
    except Exception as e:
        print(e)

def tail_f(file_path):
    with open(file_path, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            yield line

if __name__ == "__main__":
    print("Monitoring Real-time")
    for line in tail_f(EVE_JSON_PATH):
        try:
            log_data = json.loads(line)
            predict_event(log_data)
        except json.JSONDecodeError:
            continue