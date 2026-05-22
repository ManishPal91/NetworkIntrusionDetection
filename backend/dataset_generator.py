import pandas as pd
import numpy as np
import os

def generate_synthetic_nids_dataset(filepath, num_samples=10000, random_seed=42):
    np.random.seed(random_seed)
    
    # Class proportions:
    # 60% Normal, 15% DDoS, 15% Port Scan, 10% Brute Force
    labels = np.random.choice(
        ['Normal', 'DDoS', 'Port Scan', 'Brute Force'], 
        size=num_samples, 
        p=[0.60, 0.15, 0.15, 0.10]
    )
    
    data = []
    
    for label in labels:
        # Default features which we will modify based on label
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
        
        if label == 'Normal':
            protocol = np.random.choice(['tcp', 'udp', 'icmp'], p=[0.7, 0.25, 0.05])
            if protocol == 'tcp':
                service = np.random.choice(['http', 'smtp', 'ssh', 'ftp', 'other'], p=[0.6, 0.15, 0.05, 0.05, 0.15])
                flag = np.random.choice(['SF', 'S0', 'REJ'], p=[0.94, 0.04, 0.02])
                logged_in = 1 if service in ['http', 'smtp', 'ssh', 'ftp'] and np.random.rand() > 0.1 else 0
                duration = float(np.random.exponential(scale=1.5))
                src_bytes = int(np.random.exponential(scale=1200) + 100)
                dst_bytes = int(np.random.exponential(scale=3500) + 200)
            elif protocol == 'udp':
                service = np.random.choice(['dns', 'other'], p=[0.8, 0.2])
                flag = 'SF'
                duration = float(np.random.uniform(0.0, 0.2))
                src_bytes = int(np.random.randint(50, 500))
                dst_bytes = int(np.random.randint(50, 1000))
            else: # icmp
                service = 'other'
                flag = 'SF'
                duration = 0.0
                src_bytes = int(np.random.randint(20, 100))
                dst_bytes = 0
            
            # Typo simulation: normal users might occasionally have a few failed logins
            num_failed_logins = int(np.random.choice([0, 1, 2], p=[0.985, 0.012, 0.003]))
            
            # Browser burst simulation: count can occasionally spike (overlap with DDoS/Port Scan)
            if np.random.rand() > 0.97:
                count = int(np.random.randint(30, 80))
            else:
                count = int(np.random.poisson(lam=3) + 1)
                
            serror_rate = float(np.random.uniform(0.0, 0.15))
            rerror_rate = float(np.random.uniform(0.0, 0.15))
            same_srv_rate = float(np.random.uniform(0.70, 1.0))
            diff_srv_rate = float(np.random.uniform(0.0, 0.30))
            
        elif label == 'DDoS':
            # DDoS characteristics: high rate of connections to same host, SYN floods, low bytes
            protocol = np.random.choice(['tcp', 'udp'], p=[0.8, 0.2])
            if protocol == 'tcp':
                service = np.random.choice(['http', 'other'], p=[0.8, 0.2])
                flag = np.random.choice(['S0', 'RSTO', 'SF'], p=[0.80, 0.15, 0.05]) # Occasional normal flag
                serror_rate = float(np.random.uniform(0.65, 1.0)) # Overlaps with normal spikes
                rerror_rate = float(np.random.uniform(0.0, 0.20))
            else: # udp flood
                service = 'other'
                flag = 'SF'
                serror_rate = 0.0
                rerror_rate = float(np.random.uniform(0.65, 1.0))
                
            duration = float(np.random.uniform(0.0, 0.2)) # Slight overlap with Normal
            src_bytes = int(np.random.randint(20, 300)) # Increased upper range to overlap with Normal
            dst_bytes = int(np.random.choice([0, np.random.randint(40, 200)], p=[0.9, 0.1])) # Occasional response
            logged_in = 0
            count = int(np.random.randint(60, 400)) # Lowered boundary from 150 to 60 to overlap with normal spikes & scan
            same_srv_rate = float(np.random.uniform(0.70, 1.0)) # Overlap with Normal
            diff_srv_rate = float(np.random.uniform(0.0, 0.30)) # Overlap with Normal
            wrong_fragment = int(np.random.choice([0, 1, 3], p=[0.95, 0.03, 0.02]))
            
        elif label == 'Port Scan':
            # Port Scan characteristics: contacts many services on same host quickly
            protocol = 'tcp'
            service = np.random.choice(['http', 'ftp', 'smtp', 'ssh', 'dns', 'other'], p=[0.1, 0.1, 0.1, 0.1, 0.1, 0.5])
            flag = np.random.choice(['REJ', 'RSTOS0', 'SF'], p=[0.75, 0.15, 0.10])
            duration = float(np.random.uniform(0.0, 0.5)) # Overlaps with short Normal connections
            src_bytes = int(np.random.randint(0, 120))
            dst_bytes = int(np.random.randint(0, 80))
            logged_in = 0
            count = int(np.random.randint(20, 130)) # Overlaps with normal spikes and lower DDoS
            serror_rate = float(np.random.uniform(0.0, 0.30))
            rerror_rate = float(np.random.uniform(0.60, 1.0)) # rejected/reset connections
            same_srv_rate = float(np.random.uniform(0.0, 0.35)) # scanning different services
            diff_srv_rate = float(np.random.uniform(0.65, 1.0)) # high difference rate
            
        elif label == 'Brute Force':
            # Brute Force characteristics: high num of failed logins on interactive service
            protocol = 'tcp'
            service = np.random.choice(['ssh', 'ftp'], p=[0.7, 0.3])
            flag = np.random.choice(['SF', 'REJ'], p=[0.90, 0.10])
            duration = float(np.random.uniform(2.0, 20.0)) # overlaps with normal TCP sessions
            src_bytes = int(np.random.randint(200, 2000))
            dst_bytes = int(np.random.randint(200, 2000))
            num_failed_logins = int(np.random.randint(2, 6)) # overlaps with normal typing mistakes
            logged_in = np.random.choice([0, 1], p=[0.85, 0.15]) # mostly fails, sometimes succeeds
            hot = int(np.random.choice([0, 1, 2, 3], p=[0.3, 0.4, 0.2, 0.1])) # Hot can also be 0
            count = int(np.random.randint(1, 15))
            serror_rate = float(np.random.uniform(0.0, 0.15))
            rerror_rate = float(np.random.uniform(0.0, 0.25))
            same_srv_rate = float(np.random.uniform(0.80, 1.0))
            diff_srv_rate = float(np.random.uniform(0.0, 0.20))

        data.append({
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
            'diff_srv_rate': diff_srv_rate,
            'label': label
        })
        
    df = pd.DataFrame(data)
    
    # Introduce 6% random label noise to simulate real-world logging anomalies and labeling errors
    np.random.seed(random_seed)
    noise_mask = np.random.rand(len(df)) < 0.06
    possible_labels = ['Normal', 'DDoS', 'Port Scan', 'Brute Force']
    df.loc[noise_mask, 'label'] = np.random.choice(possible_labels, size=noise_mask.sum())
    
    # Save the dataframe
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    df.to_csv(filepath, index=False)
    print(f"Dataset generated at {filepath} with {num_samples} samples.")
    print("Class distribution:")
    print(df['label'].value_counts())

if __name__ == '__main__':
    generate_synthetic_nids_dataset('backend/network_traffic_dataset.csv')
