import os
import glob
import pandas as pd
import numpy as np
from scipy import stats

# Target files
NORMAL_FILES = ['Monday-WorkingHours.pcap_ISCX.csv']
ATTACK_FILES = [
    'Wednesday-workingHours.pcap_ISCX.csv',
    'Friday-WorkingHours-Morning.pcap_ISCX.csv',
    'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
    'master_CTU-1.csv',
    'master_CTU-10.csv',
    'master_CTU-13.csv'
]

SERVICE_MAP = {
    80: 'http', 443: 'ssl', 53: 'dns', 22: 'ssh', 21: 'ftp', 23: 'telnet',
    25: 'smtp', 110: 'pop3', 143: 'imap', 3389: 'rdp', 445: 'smb', 137: 'netbios',
    138: 'netbios', 139: 'netbios', 67: 'dhcp', 68: 'dhcp', 123: 'ntp'
}

# Protocol mapping: 6=TCP, 17=UDP, 1=ICMP
PROTOCOL_MAP = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}

def get_vectorized_conn_state(df):
    syn = df['syn'].fillna(0)
    ack = df['ack'].fillna(0)
    fin = df['fin'].fillna(0)
    rst = df['rst'].fillna(0)
    bwd_pkts = df['bwd_pkts'].fillna(0)
    conditions = [
        (syn > 0) & (ack > 0) & (fin > 0),
        (syn > 0) & (rst > 0) & (bwd_pkts > 0),
        (rst > 0) & (syn == 0),
        (syn > 0) & (bwd_pkts == 0),
        (syn > 0) & (ack > 0) & (fin == 0) & (rst == 0),
        (syn == 0) & (ack > 0)
    ]
    choices = ['SF', 'REJ', 'RSTO', 'S0', 'S1', 'OTH']
    return np.select(conditions, choices, default='OTH')

def get_vectorized_history(df):
    syn = df['syn'].fillna(0)
    ack = df['ack'].fillna(0)
    fin = df['fin'].fillna(0)
    rst = df['rst'].fillna(0)
    bwd_pkts = df['bwd_pkts'].fillna(0)
    fwd_bytes = df['fwd_bytes'].fillna(0)
    bwd_bytes = df['bwd_bytes'].fillna(0)
    h = pd.Series("", index=df.index)
    h = h + np.where(syn > 0, "S", "")
    h = h + np.where((bwd_pkts > 0) & (ack > 0), "hA", "")
    h = h + np.where(fwd_bytes > 0, "D", "")
    h = h + np.where(bwd_bytes > 0, "d", "")
    h = h + np.where(fin > 0, "F", "")
    h = h + np.where(rst > 0, "R", "")
    return h.replace("", "-")

def extract_standardized_row(df, source_type):
    standard_df = pd.DataFrame(index=df.index)
    if source_type == 'cic':
        standard_df['src_ip'] = df[' Source IP'] if ' Source IP' in df.columns else df.get('Source IP', pd.Series(dtype='str', index=df.index))
        standard_df['dst_ip'] = df[' Destination IP'] if ' Destination IP' in df.columns else df.get('Destination IP', pd.Series(dtype='str', index=df.index))
        standard_df['src_port'] = df[' Source Port'] if ' Source Port' in df.columns else df.get('Source Port', pd.Series(dtype='float', index=df.index))
        standard_df['dst_port'] = df[' Destination Port'] if ' Destination Port' in df.columns else df.get('Destination Port', pd.Series(dtype='float', index=df.index))
        standard_df['protocol_num'] = df[' Protocol'] if ' Protocol' in df.columns else df.get('Protocol', pd.Series(dtype='float', index=df.index))
        standard_df['syn'] = df[' SYN Flag Count'] if ' SYN Flag Count' in df.columns else df.get('SYN Flag Count', pd.Series(dtype='float', index=df.index))
        standard_df['ack'] = df[' ACK Flag Count'] if ' ACK Flag Count' in df.columns else df.get('ACK Flag Count', pd.Series(dtype='float', index=df.index))
        standard_df['fin'] = df[' FIN Flag Count'] if ' FIN Flag Count' in df.columns else df.get('FIN Flag Count', pd.Series(dtype='float', index=df.index))
        standard_df['rst'] = df[' RST Flag Count'] if ' RST Flag Count' in df.columns else df.get('RST Flag Count', pd.Series(dtype='float', index=df.index))
        standard_df['bwd_pkts'] = df[' Total Backward Packets'] if ' Total Backward Packets' in df.columns else df.get('Total Backward Packets', pd.Series(dtype='float', index=df.index))
        standard_df['fwd_pkts'] = df[' Total Fwd Packets'] if ' Total Fwd Packets' in df.columns else df.get('Total Fwd Packets', pd.Series(dtype='float', index=df.index))
        standard_df['fwd_bytes'] = df['Total Length of Fwd Packets'] if 'Total Length of Fwd Packets' in df.columns else df.get(' Total Length of Fwd Packets', pd.Series(dtype='float', index=df.index))
        standard_df['bwd_bytes'] = df[' Total Length of Bwd Packets'] if ' Total Length of Bwd Packets' in df.columns else df.get('Total Length of Bwd Packets', pd.Series(dtype='float', index=df.index))
        standard_df['flow_duration'] = df[' Flow Duration'] if ' Flow Duration' in df.columns else df.get('Flow Duration', pd.Series(dtype='float', index=df.index))
        standard_df['flow_iat_mean'] = df[' Flow IAT Mean'] if ' Flow IAT Mean' in df.columns else df.get('Flow IAT Mean', pd.Series(dtype='float', index=df.index))
    elif source_type == 'ctu':
        standard_df['src_ip'] = df.get('src_ip', pd.Series(dtype='str', index=df.index))
        standard_df['dst_ip'] = df.get('dst_ip', pd.Series(dtype='str', index=df.index))
        standard_df['src_port'] = df.get('src_port', pd.Series(dtype='float', index=df.index))
        standard_df['dst_port'] = df.get('dst_port', pd.Series(dtype='float', index=df.index))
        standard_df['protocol_num'] = df.get('protocol', pd.Series(dtype='float', index=df.index))
        standard_df['syn'] = df.get('syn_count', pd.Series(dtype='float', index=df.index))
        standard_df['ack'] = df.get('ack_count', pd.Series(dtype='float', index=df.index))
        standard_df['fin'] = df.get('fin_count', pd.Series(dtype='float', index=df.index))
        standard_df['rst'] = df.get('rst_count', pd.Series(dtype='float', index=df.index))
        standard_df['bwd_pkts'] = df.get('backward_packets', pd.Series(dtype='float', index=df.index))
        standard_df['fwd_pkts'] = df.get('forward_packets', pd.Series(dtype='float', index=df.index))
        standard_df['fwd_bytes'] = df.get('forward_payload_bytes', df.get('forward_bytes', pd.Series(dtype='float', index=df.index)))
        standard_df['bwd_bytes'] = df.get('backward_payload_bytes', df.get('backward_bytes', pd.Series(dtype='float', index=df.index)))
        standard_df['flow_duration'] = df.get('duration_seconds', pd.Series(dtype='float', index=df.index))
        standard_df['flow_iat_mean'] = df.get('avg_inter_arrival_ms', pd.Series(dtype='float', index=df.index))
    
    # Map protocol numbers to names
    standard_df['protocol'] = standard_df['protocol_num'].map(PROTOCOL_MAP).fillna('Other')
    return standard_df

def get_mode(x):
    if len(x) == 0: return "-"
    return stats.mode(x, keepdims=True).mode[0]

def process_host_based(data_dir):
    all_files = glob.glob(os.path.join(data_dir, "*.csv"))
    flow_acc = []
    zeek_acc = []

    for file_path in all_files:
        filename = os.path.basename(file_path)
        if filename not in NORMAL_FILES and filename not in ATTACK_FILES:
            continue
        print(f"Processing for: {filename}")
        label = 0 if filename in NORMAL_FILES else 1
        source_type = 'ctu' if 'CTU' in filename else 'cic'
        try:
            chunk_iter = pd.read_csv(file_path, chunksize=100000, low_memory=False, encoding='latin1', on_bad_lines='skip')
            for df in chunk_iter:
                std_df = extract_standardized_row(df, source_type)
                if std_df['src_ip'].isna().all(): continue
                std_df['label'] = label
                
                # Flow data
                flow_tmp = std_df[['src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'flow_duration', 'fwd_bytes', 'bwd_bytes', 'fwd_pkts', 'bwd_pkts', 'flow_iat_mean', 'label']].copy()
                flow_acc.append(flow_tmp)
                
                # Zeek data
                zeek_tmp = pd.DataFrame(index=std_df.index)
                zeek_tmp['src_ip'] = std_df['src_ip']
                zeek_tmp['conn_state'] = get_vectorized_conn_state(std_df)
                zeek_tmp['history'] = get_vectorized_history(std_df)
                zeek_tmp['service'] = std_df['dst_port'].map(SERVICE_MAP).fillna('-')
                zeek_tmp['orig_ip_bytes'] = std_df['fwd_bytes'].fillna(0)
                zeek_tmp['resp_ip_bytes'] = std_df['bwd_bytes'].fillna(0)
                zeek_tmp['missed_bytes'] = 0
                zeek_tmp['label'] = label
                zeek_acc.append(zeek_tmp)
        except Exception as e:
            print(f"Error processing {filename}: {e}")

    print("\nAggregating Flow data to Host-based...")
    if flow_acc:
        flow_full = pd.concat(flow_acc, ignore_index=True)
        host_flow = flow_full.groupby('src_ip').agg({
            'dst_ip': 'nunique',
            'src_port': 'nunique',
            'dst_port': 'nunique',
            'protocol': get_mode,
            'flow_duration': 'mean',
            'fwd_bytes': 'sum',
            'bwd_bytes': 'sum',
            'fwd_pkts': 'sum',
            'bwd_pkts': 'sum',
            'flow_iat_mean': 'mean',
            'label': 'max'
        }).reset_index()
        host_flow.to_csv(os.path.join(data_dir, 'Host_Based_Flow_Dataset.csv'), index=False)
        print(f"Saved Host_Based_Flow_Dataset.csv")

    print("Aggregating Zeek data to Host-based...")
    if zeek_acc:
        zeek_full = pd.concat(zeek_acc, ignore_index=True)
        host_zeek = zeek_full.groupby('src_ip').agg({
            'conn_state': get_mode,
            'history': get_mode,
            'service': get_mode,
            'orig_ip_bytes': 'sum',
            'resp_ip_bytes': 'sum',
            'missed_bytes': 'sum',
            'label': 'max'
        }).reset_index()
        host_zeek.to_csv(os.path.join(data_dir, 'Host_Based_Zeek_Dataset.csv'), index=False)
        print(f"Saved Host_Based_Zeek_Dataset.csv")

if __name__ == "__main__":
    process_host_based(r"d:\Network\datasets\data")
