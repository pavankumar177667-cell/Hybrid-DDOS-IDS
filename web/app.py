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

# Load models
prep = joblib.load('../models/preprocessor.pkl')
iso  = joblib.load('../models/iso_forest.pkl')
rf   = joblib.load('../models/rf_clf.pkl')

def signature_check(d):
    if d.get('SYN Flag Cnt',0) > 50: return "SYN Flood"
    if d.get('Total Fwd Packets',0) > 1000: return "Packet Flood"
    return "Normal"

def hybrid_detect(df):
    X = prep.transform(df)
    sig = signature_check(df.iloc[0].to_dict())
    ano = iso.decision_function(X)[0]
    pred = rf.predict(X)[0]
    prob = rf.predict_proba(X)[0][pred]
    if sig!="Normal" or ano<0 or pred==1:
        return {"result":"ALERT: DoS Detected","sig":sig,"anomaly":ano,"conf":prob}
    return {"result":"Normal Traffic","conf":prob}

@app.route('/login', methods=['POST'])
def login():
    if request.json.get('user')=='demo' and request.json.get('pwd')=='demo123':
        token = create_access_token(identity='demo')
        return jsonify(token=token)
    return jsonify(msg="Bad login"), 401

@app.route('/detect', methods=['POST'])
@jwt_required()
@limiter.limit("20/minute")
def detect():
    """
    Detect DoS from feature JSON
    ---
    parameters:
      - in: body
        name: features
        schema:
          type: object
          properties:
            Flow Duration: {type: integer}
            Total Fwd Packets: {type: integer}
            SYN Flag Cnt: {type: integer}
    responses: {200: {description: result}}
    """
    data = request.get_json()
    if not data: return jsonify(error="no data"),400
    df = pd.DataFrame([data])
    return jsonify(hybrid_detect(df))

@app.route('/health')
def health(): return jsonify(status="UP")

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
