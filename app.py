from flask import Flask, render_template, request, jsonify
import requests
import socket
import ssl
import datetime
import os
import anthropic
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Initialize Claude API (Make sure to set ANTHROPIC_API_KEY in Render environment variables)
api_key = os.environ.get("ANTHROPIC_API_KEY")
client = anthropic.Anthropic(api_key=api_key) if api_key else None

def check_domain(target):
    """Safely checks public facing data (DNS, Headers, SSL)"""
    results = {}
    
    # 1. DNS Resolution
    try:
        ip = socket.gethostbyname(target)
        results['ip'] = ip
    except:
        results['ip'] = "Could not resolve IP"

    # 2. HTTP Headers
    try:
        url = f"http://{target}"
        req = requests.get(url, timeout=5, headers={'User-Agent': 'SovSwift-Scanner/1.0'})
        results['headers'] = dict(req.headers)
        results['status_code'] = req.status_code
    except:
        results['headers'] = {"Error": "Could not fetch headers"}
        results['status_code'] = "Unknown"

    # 3. SSL Check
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
    
    # Clean the target (remove http://, https://, www)
    target = target.replace("https://", "").replace("http://", "").split("/")[0]

    # Get public data
    intel = check_domain(target)

    # Generate AI Report
    ai_report = "Claude API Key not configured."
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
            response = client.messages.create(
                model="claude-3-haiku-20240307",
                max_tokens=500,
                messages=[{"role": "user", "content": prompt}]
            )
            ai_report = response.content[0].text
        except Exception as e:
            ai_report = f"AI Error: {str(e)}"

    return jsonify({
        "target": target,
        "intel": intel,
        "ai_report": ai_report
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
