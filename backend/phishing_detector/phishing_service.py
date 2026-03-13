import joblib
import pandas as pd
import os
from datetime import datetime
from flask import Flask, request, jsonify
from .feature_extractor import extract
from dotenv import load_dotenv

# Loading environment variables
load_dotenv()

app = Flask(__name__)

# Load model with safety check
try:
    model_artifact = joblib.load("model.pkl")
    clf = model_artifact["model"]
    columns = model_artifact["columns"]
except Exception as e:
    print(f"Error loading model: {e}")
    clf = None
    columns = []

@app.route("/detect-phishing", methods=["POST"])
def detect_phishing():
    if clf is None:
        return jsonify({"error": "ML model not loaded"}), 500
        
    data = request.get_json() or {}
    url = data.get("url")
    if not url:
        return jsonify({"error": "URL is required"}), 400

    features = extract(url)
    X = pd.DataFrame([features])[columns]
    prob = clf.predict_proba(X)[0][1]
    label = int(prob >= 0.5)

    result = {
        "url": url,
        "is_phishing": bool(label),
        "confidence": round(float(prob * 100), 2),
        "features": features,
        "detected_at": datetime.now().isoformat()
    }
    
    # In local mode, persistence is handled by the main app calling this service
    return jsonify({"data": result}), 200

@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'healthy' if clf is not None else 'model_error',
        'service': 'CyberGuardian Phishing Detector',
        'timestamp': datetime.now().isoformat()
    })

if __name__ == "__main__":
    app.run(port=5003, debug=False)
