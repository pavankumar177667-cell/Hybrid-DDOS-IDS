import os, joblib, pandas as pd
from flask import Flask, request, jsonify
from flask_jwt_extended import JWTManager, jwt_required, create_access_token
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flasgger import Swagger
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET', 'change-me')
jwt = JWTManager(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day"])
swagger = Swagger(app)

# Load model
import os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

prep = joblib.load(os.path.join(BASE_DIR, 'models', 'preprocessor_lrhr.pkl'))
iso  = joblib.load(os.path.join(BASE_DIR, 'models', 'iso_forest_lrhr.pkl'))
rf   = joblib.load(os.path.join(BASE_DIR, 'models', 'rf_clf_lrhr.pkl'))
# === SDN-Tuned Signatures ===

def signature_check(d):
    pkt_rate = d.get('Flow Pkts/s', 0)
    byte_rate = d.get('byte_count', 0) / max(d.get('flow_duration', 1), 1)
    if pkt_rate > 1000: return "HR DDoS: High Packet Rate"
    if byte_rate > 1e6 and pkt_rate < 100: return "LR DDoS: Slow & Large"
    if d.get('SYN Flag Cnt', 0) > 20: return "SYN Flood"
    if d.get('Fwd PSH Flags', 0) > 10: return "PSH Flood"
    return "Normal"

# === Hybrid Detection ===
def hybrid_detect(df):
    X = prep.transform(df)
    sig = signature_check(df.iloc[0].to_dict())
    ano = iso.decision_function(X)[0]
    pred = rf.predict(X)[0]
    prob = rf.predict_proba(X)[0][pred]

    if sig != "Normal" or ano < 0 or pred == 1:
        attack_type = "Attack" if pred == 1 else "Benign"
        return {
            "result": f"ALERT: {attack_type} Detected",
            "signature": sig,
            "anomaly_score": round(ano, 3),
            "confidence": round(prob, 3),
            "predicted_class": int(pred)
        }
    return {
        "result": "Normal Traffic",
        "confidence": round(prob, 3)
    }

# === Login (Get API Key) ===
@app.route('/login', methods=['POST'])
def login():
    if request.json.get('user') == 'demo' and request.json.get('pwd') == 'demo123':
        token = create_access_token(identity='demo')
        return jsonify(token=token)
    return jsonify(msg="Bad login"), 401

# === Detect Endpoint ===
@app.route('/detect', methods=['POST'])
@jwt_required()
@limiter.limit("30/minute")
def detect():
    """
    Detect DDoS using Hybrid (Signature + ML) on LR-HR 2024 features
    ---
    parameters:
      - in: body
        name: features
        required: true
        schema:
          type: object
          properties:
            flow_duration: {type: number}
            packet_count: {type: integer}
            Flow Pkts/s: {type: number}
            byte_count: {type: integer}
            SYN Flag Cnt: {type: integer}
            protocol: {type: integer}
    responses:
      200: {description: Detection result}
    """
    data = request.get_json()
    if not data:
        return jsonify(error="No JSON data"), 400
    df = pd.DataFrame([data])
    return jsonify(hybrid_detect(df))

# === Health Check ===
@app.route('/health')
def health():
    return jsonify(status="UP", model="LR-HR DDoS 2024 Hybrid IDS")

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
