import os
import time
import random
import threading
import sqlite3
from datetime import datetime
from collections import deque
from flask import Flask, jsonify, request, Response, send_from_directory

from model_manager import ModelManager

app = Flask(__name__, static_folder=None)

# Thread-safe queue or list to hold the latest traffic telemetry
MAX_TRAFFIC_HISTORY = 100
traffic_history = deque(maxlen=MAX_TRAFFIC_HISTORY)
history_lock = threading.Lock()

# DB Helper functions
DB_PATH = 'backend/nids.db'

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            service TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            confidence REAL NOT NULL,
            severity TEXT NOT NULL,
            status TEXT DEFAULT 'Active'
        )
    ''')
    conn.commit()
    conn.close()

def log_alert_to_db(src_ip, dst_ip, protocol, service, attack_type, confidence):
    severity = 'Low'
    if attack_type in ['DDoS', 'Brute Force']:
        severity = 'High'
    elif attack_type == 'Port Scan':
        severity = 'Medium'
        
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (timestamp, src_ip, dst_ip, protocol, service, attack_type, confidence, severity, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active')
    ''', (timestamp, src_ip, dst_ip, protocol, service, attack_type, confidence, severity))
    conn.commit()
    conn.close()

# Initialize Model Manager
model_manager = ModelManager()

# Network Simulator Settings
simulator_active = True
forced_attack = None
attack_lock = threading.Lock()

# Background noise configuration
sim_config = {
    'background_attacks_enabled': False,
    'background_attack_probability': 0.005 # 0.5% probability when enabled
}
config_lock = threading.Lock()

# Statistical counters (in-memory, initialized from DB if needed)
stats = {
    'total_scanned': 0,
    'total_normal': 0,
    'total_attacks': 0,
    'start_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
}
stats_lock = threading.Lock()

def generate_random_ip():
    # Generate local or external IPs
    if random.random() > 0.4:
        # Internal network IPs
        return f"192.168.1.{random.randint(2, 254)}"
    else:
        # External public IPs
        return f"{random.randint(1, 223)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 254)}"

def generate_packet_flow():
    """
    Generates a single packet with metadata and ML features.
    """
    global forced_attack
    
    # Check if there is a forced attack requested by the user
    with attack_lock:
        attack_type = forced_attack
        forced_attack = None # Reset
        
    if attack_type is None:
        # Check if background attacks are enabled
        with config_lock:
            bg_enabled = sim_config['background_attacks_enabled']
            bg_prob = sim_config['background_attack_probability']
            
        if bg_enabled and random.random() < bg_prob:
            attack_type = random.choice(['DDoS', 'Port Scan', 'Brute Force'])
        else:
            attack_type = 'Normal'
            
    timestamp = datetime.now().strftime('%H:%M:%S')
    src_ip = generate_random_ip()
    dst_ip = f"10.0.0.{random.choice([5, 10, 12, 15])}" # NIDS Server IPs
    
    # Default values
    protocol = 'tcp'
    service = 'http'
    flag = 'SF'
    duration = 0.0
    src_bytes = 0
    dst_bytes = 0
    wrong_fragment = 0
    urgent = 0
    hot = 0
    num_failed_logins = 0
    logged_in = 0
    count = 1
    serror_rate = 0.0
    rerror_rate = 0.0
    same_srv_rate = 1.0
    diff_srv_rate = 0.0
    src_port = random.randint(1024, 65535)
    dst_port = 80
    
    if attack_type == 'Normal':
        protocol = random.choice(['tcp', 'udp', 'icmp'])
        if protocol == 'tcp':
            service = random.choice(['http', 'smtp', 'ssh', 'ftp', 'other'])
            flag = random.choice(['SF', 'S0', 'REJ'])
            logged_in = 1 if service in ['http', 'smtp', 'ssh', 'ftp'] and random.random() > 0.1 else 0
            duration = float(random.expovariate(1.2))
            src_bytes = int(random.expovariate(1/1200) + 80)
            dst_bytes = int(random.expovariate(1/3500) + 150)
            dst_port = {'http': 80, 'smtp': 25, 'ssh': 22, 'ftp': 21, 'other': 8080}[service]
        elif protocol == 'udp':
            service = random.choice(['dns', 'other'])
            flag = 'SF'
            duration = float(random.uniform(0.0, 0.1))
            src_bytes = random.randint(50, 400)
            dst_bytes = random.randint(50, 800)
            dst_port = 53 if service == 'dns' else random.randint(10000, 20000)
        else: # icmp
            service = 'other'
            flag = 'SF'
            duration = 0.0
            src_bytes = random.randint(20, 80)
            dst_bytes = 0
            dst_port = 0
            
        num_failed_logins = random.choices([0, 1, 2], weights=[98.5, 1.2, 0.3])[0]
        if random.random() > 0.97:
            count = random.randint(30, 80)
        else:
            count = random.randint(1, 6)
            
        serror_rate = float(random.uniform(0.0, 0.15))
        rerror_rate = float(random.uniform(0.0, 0.15))
        same_srv_rate = float(random.uniform(0.70, 1.0))
        diff_srv_rate = float(random.uniform(0.0, 0.30))
        
    elif attack_type == 'DDoS':
        # SYN flood simulation
        protocol = random.choice(['tcp', 'udp'], p=[0.8, 0.2]) if 'p' in dir() else random.choices(['tcp', 'udp'], weights=[80, 20])[0]
        if protocol == 'tcp':
            service = random.choice(['http', 'other'])
            flag = random.choices(['S0', 'RSTO', 'SF'], weights=[80, 15, 5])[0]
            serror_rate = float(random.uniform(0.65, 1.0))
            rerror_rate = float(random.uniform(0.0, 0.20))
            dst_port = 80
        else: # udp flood
            service = 'other'
            flag = 'SF'
            serror_rate = 0.0
            rerror_rate = float(random.uniform(0.65, 1.0))
            dst_port = random.randint(10000, 20000)
            
        duration = float(random.uniform(0.0, 0.2))
        src_bytes = random.randint(20, 300)
        dst_bytes = random.choices([0, random.randint(40, 200)], weights=[90, 10])[0]
        logged_in = 0
        count = random.randint(60, 400)
        same_srv_rate = float(random.uniform(0.70, 1.0))
        diff_srv_rate = float(random.uniform(0.0, 0.30))
        
    elif attack_type == 'Port Scan':
        # Scan simulation
        protocol = 'tcp'
        service = random.choice(['http', 'ftp', 'smtp', 'ssh', 'dns', 'other'])
        flag = random.choices(['REJ', 'RSTOS0', 'SF'], weights=[75, 15, 10])[0]
        duration = float(random.uniform(0.0, 0.5))
        src_bytes = random.randint(0, 120)
        dst_bytes = random.randint(0, 80)
        logged_in = 0
        count = random.randint(20, 130)
        serror_rate = float(random.uniform(0.0, 0.30))
        rerror_rate = float(random.uniform(0.60, 1.0))
        same_srv_rate = float(random.uniform(0.0, 0.35))
        diff_srv_rate = float(random.uniform(0.65, 1.0))
        dst_port = {'http': 80, 'smtp': 25, 'ssh': 22, 'ftp': 21, 'dns': 53, 'other': random.randint(1, 1024)}[service]
        
    elif attack_type == 'Brute Force':
        # SSH/FTP brute force login
        protocol = 'tcp'
        service = random.choice(['ssh', 'ftp'])
        flag = random.choices(['SF', 'REJ'], weights=[90, 10])[0]
        duration = float(random.uniform(2.0, 20.0))
        src_bytes = random.randint(200, 2000)
        dst_bytes = random.randint(200, 2000)
        num_failed_logins = random.randint(2, 6)
        logged_in = random.choices([0, 1], weights=[85, 15])[0]
        hot = random.choices([0, 1, 2, 3], weights=[30, 40, 20, 10])[0]
        count = random.randint(1, 15)
        serror_rate = float(random.uniform(0.0, 0.15))
        rerror_rate = float(random.uniform(0.0, 0.25))
        same_srv_rate = float(random.uniform(0.80, 1.0))
        diff_srv_rate = float(random.uniform(0.0, 0.20))
        dst_port = 22 if service == 'ssh' else 21

    features = {
        'duration': duration,
        'protocol_type': protocol,
        'service': service,
        'flag': flag,
        'src_bytes': src_bytes,
        'dst_bytes': dst_bytes,
        'wrong_fragment': wrong_fragment,
        'urgent': urgent,
        'hot': hot,
        'num_failed_logins': num_failed_logins,
        'logged_in': logged_in,
        'count': count,
        'serror_rate': serror_rate,
        'rerror_rate': rerror_rate,
        'same_srv_rate': same_srv_rate,
        'diff_srv_rate': diff_srv_rate
    }
    
    # Run through loaded ML model
    pred_label, pred_conf = model_manager.predict(features)
    
    packet_meta = {
        'timestamp': timestamp,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'src_port': src_port,
        'dst_port': dst_port,
        'protocol': protocol,
        'service': service,
        'prediction': pred_label,
        'confidence': pred_conf,
        'actual_class': attack_type # track ground truth for testing/visual accuracy
    }
    
    # Update Stats
    global stats
    with stats_lock:
        stats['total_scanned'] += 1
        if pred_label == 'Normal':
            stats['total_normal'] += 1
        else:
            stats['total_attacks'] += 1
            # Trigger alert logging
            log_alert_to_db(src_ip, dst_ip, protocol, service, pred_label, pred_conf)
            
    return packet_meta

def traffic_simulator_loop():
    print("Traffic Simulator thread started...")
    while simulator_active:
        try:
            packet = generate_packet_flow()
            with history_lock:
                traffic_history.append(packet)
        except Exception as e:
            print(f"Error in traffic simulation flow: {e}")
        # Sleep for a random interval between 0.6 to 1.5 seconds
        time.sleep(random.uniform(0.6, 1.5))

# Flask Routes
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '../frontend'))

@app.route('/')
def serve_index():
    return send_from_directory(FRONTEND_DIR, 'index.html')

@app.route('/<path:path>')
def serve_static(path):
    return send_from_directory(FRONTEND_DIR, path)

@app.route('/api/status', methods=['GET'])
def get_status():
    with stats_lock:
        current_stats = stats.copy()
    
    # Calculate running time
    start_dt = datetime.strptime(current_stats['start_time'], '%Y-%m-%d %H:%M:%S')
    uptime_seconds = int((datetime.now() - start_dt).total_seconds())
    
    model_info = model_manager.get_active_model_info()
    
    return jsonify({
        'uptime_seconds': uptime_seconds,
        'stats': current_stats,
        'model_info': model_info
    })

@app.route('/api/traffic-history', methods=['GET'])
def get_traffic_history():
    with history_lock:
        history_list = list(traffic_history)
    return jsonify(history_list)

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT 100')
    rows = cursor.fetchall()
    conn.close()
    
    alerts_list = [dict(row) for row in rows]
    return jsonify(alerts_list)

@app.route('/api/alerts/dismiss', methods=['POST'])
def dismiss_alert():
    data = request.json
    alert_id = data.get('id')
    if not alert_id:
        return jsonify({'error': 'Alert ID required'}), 400
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    if alert_id == 'all':
        cursor.execute("UPDATE alerts SET status = 'Acknowledged' WHERE status = 'Active'")
    else:
        cursor.execute("UPDATE alerts SET status = 'Acknowledged' WHERE id = ?", (alert_id,))
    conn.commit()
    conn.close()
    return jsonify({'success': True})

@app.route('/api/model/switch', methods=['POST'])
def switch_model():
    data = request.json or {}
    model_name = data.get('model_name')
    if not model_name:
        return jsonify({'error': 'model_name required'}), 400
        
    success, msg = model_manager.switch_model(model_name)
    if success:
        return jsonify({'success': True, 'message': msg})
    else:
        return jsonify({'success': False, 'error': msg}), 400

@app.route('/api/model/metrics', methods=['GET'])
def get_model_metrics():
    return jsonify(model_manager.get_metrics_summary())

@app.route('/api/simulator/attack', methods=['POST'])
def force_attack_trigger():
    data = request.json or {}
    attack_type = data.get('attack_type')
    if attack_type not in ['DDoS', 'Port Scan', 'Brute Force']:
        return jsonify({'error': 'Invalid attack type'}), 400
        
    global forced_attack
    with attack_lock:
        forced_attack = attack_type
        
    return jsonify({'success': True, 'message': f"Injected {attack_type} attack signature into next packet stream."})

@app.route('/api/simulator/config', methods=['GET', 'POST'])
def handle_simulator_config():
    global sim_config
    if request.method == 'POST':
        data = request.json or {}
        bg_enabled = data.get('background_attacks_enabled')
        bg_prob = data.get('background_attack_probability')
        
        with config_lock:
            if bg_enabled is not None:
                sim_config['background_attacks_enabled'] = bool(bg_enabled)
            if bg_prob is not None:
                try:
                    sim_config['background_attack_probability'] = float(bg_prob)
                except ValueError:
                    pass
                    
        return jsonify({'success': True, 'config': sim_config})
    else:
        with config_lock:
            current_config = sim_config.copy()
        return jsonify(current_config)

@app.route('/api/alerts/clear', methods=['POST'])
def clear_all_alerts():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('DELETE FROM alerts')
        conn.commit()
        conn.close()
        
        global stats
        with stats_lock:
            stats['total_scanned'] = 0
            stats['total_normal'] = 0
            stats['total_attacks'] = 0
            stats['start_time'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
        with history_lock:
            traffic_history.clear()
            
        return jsonify({'success': True, 'message': 'Threat logs cleared, live telemetry stats reset.'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/analytics', methods=['GET'])
def get_analytics():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # 1. Alert counts by attack type
    cursor.execute('''
        SELECT attack_type, COUNT(*) as count 
        FROM alerts 
        GROUP BY attack_type
    ''')
    type_counts = {row['attack_type']: row['count'] for row in cursor.fetchall()}
    
    # 2. Alert counts by protocol
    cursor.execute('''
        SELECT protocol, COUNT(*) as count 
        FROM alerts 
        GROUP BY protocol
    ''')
    protocol_counts = {row['protocol']: row['count'] for row in cursor.fetchall()}
    
    # 3. Recent activity timeline (aggregate alerts per hour or minute)
    # Since we run simulation quickly, let's aggregate alerts by second/minute depending on volume
    # Let's get the count of last 10 alert timestamps
    cursor.execute('''
        SELECT timestamp, attack_type, severity 
        FROM alerts 
        ORDER BY id DESC LIMIT 50
    ''')
    recent_alerts = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return jsonify({
        'attack_distribution': type_counts,
        'protocol_distribution': protocol_counts,
        'recent_alerts': recent_alerts
    })

if __name__ == '__main__':
    # Initialize DB
    init_db()
    
    # Start traffic generator background thread
    sim_thread = threading.Thread(target=traffic_simulator_loop, daemon=True)
    sim_thread.start()
    
    print("NIDS Backend starting on http://localhost:5050")
    # Run Flask
    app.run(host='0.0.0.0', port=5050, debug=False)
