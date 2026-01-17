from flask import Flask, request, jsonify
import joblib
import pandas as pd
from feature_extractor import extract_features
import os
from dotenv import load_dotenv
import requests
import base64

# ----------------------------
# Load environment variables
# ----------------------------
load_dotenv("bitly.env")
BITLY_TOKEN = os.getenv("BITLY_TOKEN")
load_dotenv("virustotal.env")
VT_API_KEY = os.getenv("VT_API_KEY")

app = Flask(__name__)

# ----------------------------
# Load model and scaler
# ----------------------------
print("Loading model and scaler...")
model = joblib.load("new_model.pkl")
scaler = joblib.load("new_scaler.pkl")
FEATURE_NAMES = scaler.feature_names_in_
print("Model and scaler loaded successfully!")

# ----------------------------
# Bitly expansion function
# ----------------------------
def expand_bitly_url(url):
    import re
    # Only expand bit.ly / bitly.com URLs
    if not any(domain in url for domain in ["bit.ly", "bitly.com"]):
        return url
    try:
        # Remove https:// or http://
        bitlink_id = re.sub(r"^https?://", "", url)
        headers = {
            "Authorization": f"Bearer {BITLY_TOKEN}",
            "Content-Type": "application/json"
        }
        response = requests.post(
            "https://api-ssl.bitly.com/v4/expand",
            headers=headers,
            json={"bitlink_id": bitlink_id},
            timeout=5
        )
        if response.status_code == 200:
            return response.json().get("long_url", url)
        else:
            print("Bitly expand failed:", response.text)
    except Exception as e:
        print("Bitly expand exception:", e)
    return url


# ----------------------------
# VirusTotal helper functions
# ----------------------------
def vt_has_match(vt, threshold=3):
    """
    Returns True if URL has significant detections in VirusTotal.
    
    Args:
        vt: VirusTotal result dictionary
        threshold: Minimum number of malicious/suspicious detections (default: 3)
    """
    if not vt or not vt.get("vt_checked"):
        return False
    
    malicious = vt.get("malicious", 0)
    suspicious = vt.get("suspicious", 0)
    
    # Only flag if at least 'threshold' vendors detected it
    return (malicious + suspicious) >= threshold


def check_virustotal(url):
    if not VT_API_KEY:
        return {
            "vt_checked": False,
            "error": "VirusTotal API key missing"
        }

    try:
        # VT requires URL to be base64-url encoded (no padding)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

        headers = {
            "x-apikey": VT_API_KEY
        }

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10
        )

        if response.status_code == 200:
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            return {
                "vt_checked": True,
                "harmless": stats.get("harmless", 0),
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "undetected": stats.get("undetected", 0)
            }

        elif response.status_code == 404:
            return {
                "vt_checked": False,
                "error": "URL not found in VirusTotal"
            }

        else:
            return {
                "vt_checked": False,
                "error": response.text
            }

    except Exception as e:
        return {
            "vt_checked": False,
            "error": str(e)
        }


def get_risk_level(phishing_probability):
    """
    Categorize URL based on phishing probability percentage.
    """
    if phishing_probability >= 80:
        return "Very High Risk"
    elif phishing_probability >= 60:
        return "High Risk"
    elif phishing_probability >= 40:
        return "Medium Risk"
    elif phishing_probability >= 20:
        return "Low Risk"
    else:
        return "Very Low Risk"


# ----------------------------
# Routes
# ----------------------------
@app.route("/")
def home():
    print("Home route accessed")
    return "Phishing Detection API is running!"

@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.get_json(force=True)
        if "url" not in data or not data["url"]:
            return jsonify({"error": "Missing 'url' in request"}), 400

        original_url = url = data["url"]

        # VT check BEFORE expansion
        vt_original = check_virustotal(original_url)
        print(f"VT Original: {vt_original}") 
        
        # Expand Bitly URL
        expanded_url = expand_bitly_url(original_url)

        # VT check AFTER expansion (only if different)
        vt_expanded = None
        if expanded_url != original_url:
            vt_expanded = check_virustotal(expanded_url)

        vt_flag = False
        prob_benign = None
        prob_phishing = None
        confidence = None
        
        if vt_has_match(vt_original) or vt_has_match(vt_expanded):
            # VirusTotal detected it as malicious
            vt_flag = True
            prob_benign = 0.0
            prob_phishing = 100.0
            confidence = 100.0
        else:
            # ----------------------------
            # ML prediction with probabilities
            # ----------------------------
            features_dict = extract_features(expanded_url)
            ordered_features = [features_dict[f] for f in FEATURE_NAMES]
            df_features = pd.DataFrame([ordered_features], columns=FEATURE_NAMES)
            features_scaled = scaler.transform(df_features)

            # Get probability scores
            probabilities = model.predict_proba(features_scaled)[0]
            class_labels = model.classes_

            # Get probabilities for each class
            benign_index = list(class_labels).index("benign")
            phishing_index = list(class_labels).index("phishing")
            prob_benign = round(probabilities[benign_index] * 100, 2)
            prob_phishing = round(probabilities[phishing_index] * 100, 2)
            
            # Confidence is the highest probability
            confidence = round(max(probabilities) * 100, 2)

        # Determine risk level and verdict
        risk_level = get_risk_level(prob_phishing)
        
        # Verdict based on probability threshold (50% threshold)
        if prob_phishing >= 50:
            verdict = "Phishing"
        else:
            verdict = "Safe"

        return jsonify({
            "verdict": verdict,
            "phishing_probability": prob_phishing,
            "safe_probability": prob_benign,
            "confidence": confidence,
            "risk_level": risk_level,
            "vt_override": vt_flag,
            "original_url": original_url,
            "expanded_url": expanded_url if expanded_url != original_url else None,
            "virustotal": {
                "original": vt_original,
                "expanded": vt_expanded
            }
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    print("Starting Flask server...")
    app.run(host="0.0.0.0", port=5000, debug=True)