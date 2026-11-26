from flask import Flask, render_template, request, jsonify
import requests
import socket
import ssl
import os
import google.genai as genai
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Initialize Gemini Client (Safely gets key from environment)
api_key = os.environ.get("GEMINI_API_KEY")
client = genai.Client(api_key=api_key) if api_key else None

def check_domain(target):
    """Safely checks public facing data (DNS, Headers, SSL)"""
    results = {}
    try:
        ip = socket.gethostbyname(target)
        results['ip'] = ip
    except:
        results['ip'] = "Could not resolve IP"
    try:
        url = f"http://{target}"
        req = requests.get(url, timeout=5, headers={'User-Agent': 'SovSwift-Scanner/1.0'})
        results['headers'] = dict(req.headers)
        results['status_code'] = req.status_code
    except:
        results['headers'] = {"Error": "Could not fetch headers"}
        results['status_code'] = "Unknown"
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=target) as s:
            s.settimeout(5)
            s.connect((target, 443))
            cert = s.getpeercert()
            results['ssl_expiry'] = cert.get('notAfter', 'Unknown')
    except:
        results['ssl_expiry'] = "No SSL / Invalid"
    return results

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    target = request.json.get('target')
    if not target:
        return jsonify({"error": "No target provided"}), 400
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    intel = check_domain(target)
    
    ai_report = "Gemini API Key not configured."
    if client:
        prompt = f"""
        You are the SovSwift AI Analyst. I have scanned the public footprint of {target}.
        Here is the data:
        - IP: {intel['ip']}
        - Status: {intel['status_code']}
        - SSL Expiry: {intel['ssl_expiry']}
        - Headers: {intel['headers']}
        
        Write a professional, 3-paragraph executive summary for a diplomatic mission in Nairobi.
        Highlight:
        1. The current risk posture (based on the headers/SSL).
        2. The threat of 'Harvest Now, Decrypt Later' (Quantum risk) given the current SSL.
        3. Actionable recommendations for a diplomat.
        Keep the tone authoritative, clean, and urgent. Do not use markdown.
        """
        try:
            # Using the fast and free Gemini Flash model
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt
            )
            ai_report = response.text
        except Exception as e:
            ai_report = f"AI Error: {str(e)}"

    return jsonify({
        "target": target,
        "intel": intel,
        "ai_report": ai_report
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
