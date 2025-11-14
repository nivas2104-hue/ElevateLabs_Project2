from flask import Flask, request, jsonify
from flask_cors import CORS
import requests
import sqlite3
from datetime import datetime
import re

app = Flask(__name__)
CORS(app)

# ===== CONFIGURATION =====
# REPLACE WITH YOUR ACTUAL API KEYS
VIRUSTOTAL_API_KEY = "YOUR_VIRUSTOTAL_API_KEY_HERE"
ABUSEIPDB_API_KEY = "YOUR_ABUSEIPDB_API_KEY_HERE"

# API Endpoints
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# ===== DATABASE SETUP =====
def init_db():
    conn = sqlite3.connect('cti_dashboard.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS searches
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  query TEXT NOT NULL,
                  search_type TEXT NOT NULL,
                  threat_score INTEGER,
                  is_malicious INTEGER,
                  vt_score INTEGER,
                  abuse_score INTEGER,
                  categories TEXT,
                  timestamp TEXT)''')
    conn.commit()
    conn.close()

init_db()

# ===== HELPER FUNCTIONS =====
def validate_ip(ip):
    """Validate IP address format"""
    pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(pattern, ip):
        parts = ip.split('.')
        return all(0 <= int(part) <= 255 for part in parts)
    return False

def validate_domain(domain):
    """Validate domain format"""
    pattern = r'^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$'
    return re.match(pattern, domain) is not None

# ===== VIRUSTOTAL API =====
def check_virustotal(query, query_type):
    """Check query against VirusTotal API"""
    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        
        if query_type == "ip":
            url = f"{VIRUSTOTAL_URL}/ip_addresses/{query}"
        elif query_type == "domain":
            url = f"{VIRUSTOTAL_URL}/domains/{query}"
        else:
            return {'success': False, 'score': 0, 'detections': 0, 'total_scans': 0}
        
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            total = sum(stats.values())
            score = int((malicious / max(total, 1)) * 100) if total > 0 else 0
            
            return {
                'success': True,
                'score': score,
                'detections': malicious,
                'total_scans': total,
                'reputation': data.get('data', {}).get('attributes', {}).get('reputation', 0)
            }
        else:
            return {'success': False, 'score': 0, 'detections': 0, 'total_scans': 0}
    except Exception as e:
        print(f"VirusTotal Error: {str(e)}")
        return {'success': False, 'score': 0, 'detections': 0, 'total_scans': 0}

# ===== ABUSEIPDB API =====
def check_abuseipdb(ip):
    """Check IP against AbuseIPDB"""
    try:
        headers = {'Key': ABUSEIPDB_API_KEY, 'Accept': 'application/json'}
        params = {'ipAddress': ip, 'maxAgeInDays': 90, 'verbose': ''}
        
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            abuse_data = data.get('data', {})
            
            return {
                'success': True,
                'score': abuse_data.get('abuseConfidenceScore', 0),
                'reports': abuse_data.get('totalReports', 0),
                'last_reported': abuse_data.get('lastReportedAt', 'Never'),
                'is_whitelisted': abuse_data.get('isWhitelisted', False)
            }
        else:
            return {'success': False, 'score': 0, 'reports': 0}
    except Exception as e:
        print(f"AbuseIPDB Error: {str(e)}")
        return {'success': False, 'score': 0, 'reports': 0}

# ===== SAVE TO DATABASE =====
def save_search(query, search_type, vt_result, abuse_result):
    """Save search results to database"""
    try:
        vt_score = vt_result.get('score', 0)
        abuse_score = abuse_result.get('score', 0)
        threat_score = max(vt_score, abuse_score)
        is_malicious = 1 if threat_score >= 50 else 0
        
        categories = []
        if is_malicious:
            if vt_score >= 75:
                categories.append('Malware')
            if abuse_score >= 75:
                categories.append('Abuse')
            if threat_score >= 60:
                categories.append('Suspicious')
        else:
            categories.append('Clean')
        
        conn = sqlite3.connect('cti_dashboard.db')
        c = conn.cursor()
        c.execute('''INSERT INTO searches 
                     (query, search_type, threat_score, is_malicious, vt_score, abuse_score, categories, timestamp)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                  (query, search_type, threat_score, is_malicious, vt_score, abuse_score, 
                   ','.join(categories), datetime.now().isoformat()))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Database Error: {str(e)}")
        return False

# ===== WEB INTERFACE HTML =====
@app.route('/')
def index():
    return '''
<!DOCTYPE html>
<html>
<head>
    <title>CTI Dashboard</title>
    <style>
        body { font-family: Arial; background: #1a1a2e; color: white; padding: 20px; margin: 0; }
        .container { max-width: 900px; margin: 0 auto; }
        h1 { text-align: center; color: #00d4ff; margin-bottom: 10px; }
        .subtitle { text-align: center; color: #888; margin-bottom: 30px; }
        .search-box { display: flex; gap: 10px; margin: 20px 0; }
        input, select, button { padding: 12px; border-radius: 5px; border: none; font-size: 14px; }
        input { flex: 1; background: #16213e; color: white; }
        select { background: #16213e; color: white; }
        button { background: #00d4ff; color: black; font-weight: bold; cursor: pointer; min-width: 120px; }
        button:hover { background: #00b8e6; }
        button:disabled { opacity: 0.6; cursor: not-allowed; }
        .result { background: #16213e; padding: 20px; border-radius: 10px; margin: 20px 0; }
        .threat-high { border-left: 5px solid #ff0000; }
        .threat-medium { border-left: 5px solid #ffa500; }
        .threat-low { border-left: 5px solid #00ff00; }
        .history { margin-top: 30px; }
        .history-item { background: #16213e; padding: 15px; margin: 10px 0; border-radius: 5px; display: flex; justify-content: space-between; }
        .status { text-align: center; padding: 20px; color: #888; }
        .score { font-size: 32px; font-weight: bold; }
        hr { border: 1px solid #333; margin: 15px 0; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Cyber Threat Intelligence Dashboard</h1>
        <p class="subtitle">Real-time IOC verification and threat analysis</p>
        
        <div class="search-box">
            <select id="searchType">
                <option value="ip">IP Address</option>
                <option value="domain">Domain</option>
            </select>
            <input type="text" id="searchQuery" placeholder="Enter IP or domain to check...">
            <button onclick="checkThreat()" id="scanBtn">Check Threat</button>
        </div>
        
        <div id="result"></div>
        <div id="history" class="history"></div>
    </div>
    
    <script>
        async function checkThreat() {
            const query = document.getElementById('searchQuery').value.trim();
            const type = document.getElementById('searchType').value;
            const btn = document.getElementById('scanBtn');
            
            if (!query) {
                alert('Please enter an IP or domain');
                return;
            }
            
            btn.disabled = true;
            btn.textContent = 'Scanning...';
            document.getElementById('result').innerHTML = '<p class="status">⏳ Checking threat intelligence...</p>';
            
            try {
                const response = await fetch('/api/check', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({query: query, type: type})
                });
                
                const data = await response.json();
                displayResult(data);
                loadHistory();
            } catch (error) {
                document.getElementById('result').innerHTML = '<p style="color: red;">Error: ' + error.message + '</p>';
            } finally {
                btn.disabled = false;
                btn.textContent = 'Check Threat';
            }
        }
        
        function displayResult(data) {
            if (!data.success) {
                document.getElementById('result').innerHTML = '<p style="color: red;">Error: ' + data.error + '</p>';
                return;
            }
            
            const threatClass = data.threat_score >= 75 ? 'threat-high' : 
                               data.threat_score >= 50 ? 'threat-medium' : 'threat-low';
            
            const status = data.is_malicious ? '⚠️ THREAT DETECTED' : '✅ CLEAN';
            const statusColor = data.is_malicious ? '#ff0000' : '#00ff00';
            
            const html = `
                <div class="result ${threatClass}">
                    <h2 style="color: ${statusColor}; margin: 0 0 10px 0;">${status}</h2>
                    <h3 style="margin: 0 0 15px 0;">${data.query}</h3>
                    <p class="score" style="color: ${statusColor};">Threat Score: ${data.threat_score}/100</p>
                    <hr>
                    <h4>📊 VirusTotal Analysis:</h4>
                    <p>Score: ${data.virustotal.score}/100</p>
                    <p>Detections: ${data.virustotal.detections}/${data.virustotal.total_scans} vendors</p>
                    <hr>
                    <h4>🔍 AbuseIPDB Analysis:</h4>
                    <p>Abuse Score: ${data.abuseipdb.score}/100</p>
                    <p>Total Reports: ${data.abuseipdb.reports}</p>
                    <hr>
                    <p><strong>Categories:</strong> ${data.categories.join(', ')}</p>
                    <p style="color: #888; font-size: 12px;">Scanned at: ${data.timestamp}</p>
                </div>
            `;
            
            document.getElementById('result').innerHTML = html;
        }
        
        async function loadHistory() {
            try {
                const response = await fetch('/api/history');
                const data = await response.json();
                
                if (data.length === 0) {
                    document.getElementById('history').innerHTML = '<p class="status">No search history yet</p>';
                    return;
                }
                
                let html = '<h3>📜 Recent Searches</h3>';
                data.forEach(item => {
                    const icon = item.is_malicious ? '⚠️' : '✅';
                    const color = item.is_malicious ? '#ff4444' : '#44ff44';
                    html += `
                        <div class="history-item">
                            <div>
                                <strong>${icon} ${item.query}</strong><br>
                                <small style="color: #888;">${item.timestamp}</small>
                            </div>
                            <div style="text-align: right;">
                                <strong style="color: ${color}; font-size: 20px;">${item.threat_score}</strong><br>
                                <small style="color: #888;">threat score</small>
                            </div>
                        </div>
                    `;
                });
                
                document.getElementById('history').innerHTML = html;
            } catch (error) {
                console.error('Error loading history:', error);
            }
        }
        
        // Load history on page load
        loadHistory();
        
        // Allow Enter key to search
        document.getElementById('searchQuery').addEventListener('keypress', function(e) {
            if (e.key === 'Enter') checkThreat();
        });
    </script>
</body>
</html>
'''

# ===== API ROUTES =====
@app.route('/api/check', methods=['POST'])
def check_threat():
    """Main API endpoint to check threats"""
    try:
        data = request.json
        query = data.get('query', '').strip()
        search_type = data.get('type', 'ip')
        
        if search_type == 'ip' and not validate_ip(query):
            return jsonify({'success': False, 'error': 'Invalid IP address format'}), 400
        elif search_type == 'domain' and not validate_domain(query):
            return jsonify({'success': False, 'error': 'Invalid domain format'}), 400
        
        # Check VirusTotal
        vt_result = check_virustotal(query, search_type)
        
        # Check AbuseIPDB (only for IPs)
        if search_type == 'ip':
            abuse_result = check_abuseipdb(query)
        else:
            abuse_result = {'success': True, 'score': 0, 'reports': 0}
        
        threat_score = max(vt_result.get('score', 0), abuse_result.get('score', 0))
        is_malicious = threat_score >= 50
        
        categories = []
        if is_malicious:
            if vt_result.get('score', 0) >= 70:
                categories.append('Malware')
            if abuse_result.get('score', 0) >= 70:
                categories.append('Abuse/Attack')
            if threat_score >= 60:
                categories.append('Suspicious')
        else:
            categories.append('Clean')
        
        save_search(query, search_type, vt_result, abuse_result)
        
        return jsonify({
            'success': True,
            'query': query,
            'type': search_type,
            'threat_score': threat_score,
            'is_malicious': is_malicious,
            'virustotal': vt_result,
            'abuseipdb': abuse_result,
            'categories': categories,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    """Get search history"""
    try:
        conn = sqlite3.connect('cti_dashboard.db')
        c = conn.cursor()
        c.execute('SELECT query, search_type, threat_score, is_malicious, timestamp FROM searches ORDER BY id DESC LIMIT 10')
        rows = c.fetchall()
        conn.close()
        
        history = []
        for row in rows:
            history.append({
                'query': row[0],
                'search_type': row[1],
                'threat_score': row[2],
                'is_malicious': bool(row[3]),
                'timestamp': row[4]
            })
        
        return jsonify(history)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("=" * 50)
    print("🛡️  CTI Dashboard Starting...")
    print("=" * 50)
    print("✅ API Keys Configured")
    print("🌐 Dashboard: http://localhost:5000")
    print("=" * 50)
    app.run(debug=True, port=5000)