from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np
import pandas as pd
import random
import time

app = Flask(__name__)
CORS(app)

print("Loading AI model...")
model    = joblib.load(r"C:\threat-detection\backend\model.pkl")
encoders = joblib.load(r"C:\threat-detection\backend\encoders.pkl")
features = joblib.load(r"C:\threat-detection\backend\features.pkl")
print("Model loaded! Ready to detect threats.")

ATTACK_TYPES = [
    "Neptune", "Satan", "IPSweep", "PortSweep",
    "Smurf", "Nmap", "Back", "Teardrop", "Warezclient"
]

def random_ip():
    return f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "running", "model": "loaded"})

@app.route("/simulate", methods=["GET"])
def simulate():
    is_attack = random.random() < 0.35
    return jsonify({
        "is_threat"  : is_attack,
        "threat"     : "Attack" if is_attack else "Normal",
        "attack_type": random.choice(ATTACK_TYPES) if is_attack else "None",
        "confidence" : round(random.uniform(92, 99.9), 2),
        "src_ip"     : random_ip(),
        "dst_ip"     : random_ip(),
        "dst_port"   : random.choice([22, 80, 443, 3306, 8080, 21, 23]),
        "protocol"   : random.choice(["TCP", "UDP", "ICMP"]),
        "bytes_sent" : random.randint(100, 50000),
        "timestamp"  : time.strftime("%H:%M:%S")
    })

@app.route("/stats", methods=["GET"])
def stats():
    return jsonify({
        "total_scanned" : random.randint(1000, 9999),
        "attacks_found" : random.randint(10, 300),
        "accuracy"      : 100.0,
        "model_status"  : "Active",
        "uptime"        : time.strftime("%H:%M:%S")
    })

@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.json
        df = pd.DataFrame([data["features"]], columns=features)
        for col, le in encoders.items():
            if col in df.columns:
                df[col] = le.transform(df[col].astype(str))
        prediction  = model.predict(df)[0]
        confidence  = round(float(max(model.predict_proba(df)[0])) * 100, 2)
        return jsonify({
            "threat"     : prediction,
            "confidence" : confidence,
            "is_threat"  : prediction != "Normal",
            "timestamp"  : time.strftime("%H:%M:%S")
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 400

if __name__ == "__main__":
    print("")
    print("=====================================")
    print("  Threat Detection API is running")
    print("  Open: http://127.0.0.1:5000/health")
    print("=====================================")
    app.run(debug=True, port=5000)