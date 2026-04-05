#!/usr/bin/env python3
"""
CICFlowMeter-Compatible Network Traffic Feature Extractor
Extracts modified feature set with custom additions
Based on CIC-IDS2017 feature set

Author: Enhanced Implementation
Version: 2.3 - Fixed Flow Aggregation for DoS Detection
"""

import numpy as np
import pandas as pd
from scapy.all import rdpcap, IP, TCP, UDP, IPv6
from collections import defaultdict
import argparse
import sys
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')


class CICFlowMeterExtractor:
    """
    CICFlowMeter-compatible feature extractor
    Modified feature set with custom additions and removals
    ✅ v2.3: Added IP-level flow aggregation for DoS detection
    """

    FLOW_TIMEOUT  = 180.0
    ACTIVE_TIMEOUT = 60.0

    def __init__(self, flow_timeout=180.0, active_timeout=60.0):
        self.FLOW_TIMEOUT  = flow_timeout
        self.ACTIVE_TIMEOUT = active_timeout
        self.flows = defaultdict(lambda: {
            'fwd_packets': [],
            'bwd_packets': [],
            'fwd_timestamps': [],
            'bwd_timestamps': [],
            'all_timestamps': [],
            'fwd_lengths': [],
            'bwd_lengths': [],
            'fwd_header_lengths': [],
            'bwd_header_lengths': [],
            'fwd_payload_lengths': [],
            'bwd_payload_lengths': [],
            'flags': defaultdict(int),
            'fwd_psh_flags': 0,
            'bwd_psh_flags': 0,
            'fwd_urg_flags': 0,
            'bwd_urg_flags': 0,
            'fwd_win_bytes': None,
            'bwd_win_bytes': None,
            'protocol': None,
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'start_time': None,
            'end_time': None,
            'active_times': [],
            'idle_times': [],
            'last_packet_time': None,
            'flow_last_seen': None,
            'active_start': None,
            'fwd_bulk_state_count': 0,
            'fwd_bulk_packet_count': 0,
            'fwd_bulk_size_total': 0,
            'fwd_bulk_duration': 0,
            'fwd_bulk_packet_count_total': 0,
            'fwd_bulk_size_total_total': 0,
            'fwd_bulk_duration_total': 0,
            'bwd_bulk_state_count': 0,
            'bwd_bulk_packet_count': 0,
            'bwd_bulk_size_total': 0,
            'bwd_bulk_duration': 0,
            'bwd_bulk_packet_count_total': 0,
            'bwd_bulk_size_total_total': 0,
            'bwd_bulk_duration_total': 0,
            'fwd_subflow_packets': [],
            'fwd_subflow_bytes': [],
            'bwd_subflow_packets': [],
            'bwd_subflow_bytes': [],
            'last_subflow_timestamp': None,
        })

    # ================================================================
    # Flow ID
    # ================================================================
    def get_flow_id(self, packet):
        if IP in packet:
            src_ip   = packet[IP].src
            dst_ip   = packet[IP].dst
            protocol = packet[IP].proto
        elif IPv6 in packet:
            src_ip   = packet[IPv6].src
            dst_ip   = packet[IPv6].dst
            protocol = packet[IPv6].nh
        else:
            return None, None, None

        src_port = dst_port = 0
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        if (src_ip, src_port) < (dst_ip, dst_port):
            flow_id   = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
            direction = 'fwd'
        else:
            flow_id   = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
            direction = 'bwd'

        return flow_id, direction, (src_ip, src_port, dst_ip, dst_port, protocol)

    # ================================================================
    # Bulk transfer
    # ================================================================
    def update_bulk_transfer(self, flow, direction, payload_len, timestamp):
        prefix = direction
        flow[f'{prefix}_bulk_state_count'] += 1

        if flow[f'{prefix}_bulk_state_count'] == 4:
            flow[f'{prefix}_bulk_packet_count'] = 4
            flow[f'{prefix}_bulk_size_total']   = sum(flow[f'{prefix}_payload_lengths'][-4:])
            flow[f'{prefix}_bulk_start_time']   = flow[f'{prefix}_timestamps'][-4]
        elif flow[f'{prefix}_bulk_state_count'] > 4:
            flow[f'{prefix}_bulk_packet_count'] += 1
            flow[f'{prefix}_bulk_size_total']   += payload_len

    def finalize_bulk_transfer(self, flow, direction, timestamp):
        prefix = direction
        if flow[f'{prefix}_bulk_state_count'] >= 4:
            bulk_duration = timestamp - flow.get(f'{prefix}_bulk_start_time', timestamp)
            flow[f'{prefix}_bulk_packet_count_total'] += flow[f'{prefix}_bulk_packet_count']
            flow[f'{prefix}_bulk_size_total_total']   += flow[f'{prefix}_bulk_size_total']
            flow[f'{prefix}_bulk_duration_total']     += bulk_duration

        flow[f'{prefix}_bulk_state_count']  = 0
        flow[f'{prefix}_bulk_packet_count'] = 0
        flow[f'{prefix}_bulk_size_total']   = 0

    # ================================================================
    # Active / Idle
    # ================================================================
    def update_active_idle(self, flow, timestamp):
        if flow['last_packet_time'] is None:
            flow['active_start']      = timestamp
            flow['last_packet_time']  = timestamp
            return

        time_diff = timestamp - flow['last_packet_time']
        if time_diff > self.ACTIVE_TIMEOUT:
            if flow['active_start'] is not None:
                active_duration = flow['last_packet_time'] - flow['active_start']
                if active_duration > 0:
                    flow['active_times'].append(active_duration)
            flow['idle_times'].append(time_diff)
            flow['active_start'] = timestamp

        flow['last_packet_time'] = timestamp

    # ================================================================
    # Subflow
    # ================================================================
    def update_subflow(self, flow, direction, pkt_len, timestamp):
        for key in (f'{direction}_subflow_packets', f'{direction}_subflow_bytes'):
            if key not in flow or not isinstance(flow[key], list):
                flow[key] = []

        if flow['last_subflow_timestamp'] is None:
            flow['last_subflow_timestamp'] = timestamp
            flow[f'{direction}_subflow_packets'].append(1)
            flow[f'{direction}_subflow_bytes'].append(pkt_len)
        else:
            time_diff = timestamp - flow['last_subflow_timestamp']
            if time_diff > 1.0:
                flow['last_subflow_timestamp'] = timestamp
                flow[f'{direction}_subflow_packets'].append(1)
                flow[f'{direction}_subflow_bytes'].append(pkt_len)
            else:
                if flow[f'{direction}_subflow_packets']:
                    flow[f'{direction}_subflow_packets'][-1] += 1
                    flow[f'{direction}_subflow_bytes'][-1]   += pkt_len
                else:
                    flow[f'{direction}_subflow_packets'].append(1)
                    flow[f'{direction}_subflow_bytes'].append(pkt_len)

    # ================================================================
    # Packet processing
    # ================================================================
    def process_packet(self, packet, timestamp):
        flow_tuple = self.get_flow_id(packet)
        if flow_tuple[0] is None:
            return

        flow_id, direction, (src_ip, src_port, dst_ip, dst_port, protocol) = flow_tuple
        flow = self.flows[flow_id]

        if flow['start_time'] is None:
            flow['start_time'] = timestamp
            flow['protocol']   = protocol
            flow['src_ip']     = src_ip
            flow['src_port']   = src_port
            flow['dst_ip']     = dst_ip
            flow['dst_port']   = dst_port

        flow['end_time']       = timestamp
        flow['flow_last_seen'] = timestamp

        pkt_len    = len(packet)
        header_len = payload_len = 0

        if IP in packet:
            header_len = packet[IP].ihl * 4
            if TCP in packet:
                header_len += packet[TCP].dataofs * 4
                payload_len  = len(packet[TCP].payload)
            elif UDP in packet:
                header_len += 8
                payload_len  = len(packet[UDP].payload)
        elif IPv6 in packet:
            header_len = 40
            if TCP in packet:
                header_len += packet[TCP].dataofs * 4
                payload_len  = len(packet[TCP].payload)
            elif UDP in packet:
                header_len += 8
                payload_len  = len(packet[UDP].payload)

        flow['all_timestamps'].append(timestamp)
        flow[f'{direction}_packets'].append(packet)
        flow[f'{direction}_timestamps'].append(timestamp)
        flow[f'{direction}_lengths'].append(pkt_len)
        flow[f'{direction}_header_lengths'].append(header_len)
        flow[f'{direction}_payload_lengths'].append(payload_len)

        self.update_active_idle(flow, timestamp)
        self.update_subflow(flow, direction, pkt_len, timestamp)

        opposite_dir = 'bwd' if direction == 'fwd' else 'fwd'
        if payload_len > 0:
            self.update_bulk_transfer(flow, direction, payload_len, timestamp)
            self.finalize_bulk_transfer(flow, opposite_dir, timestamp)
        else:
            self.finalize_bulk_transfer(flow, 'fwd', timestamp)
            self.finalize_bulk_transfer(flow, 'bwd', timestamp)

        if flow[f'{direction}_win_bytes'] is None and TCP in packet:
            flow[f'{direction}_win_bytes'] = packet[TCP].window

        if TCP in packet:
            flags = packet[TCP].flags
            if flags.F: flow['flags']['FIN'] += 1
            if flags.S: flow['flags']['SYN'] += 1
            if flags.R: flow['flags']['RST'] += 1
            if flags.P:
                flow['flags']['PSH'] += 1
                flow[f'{direction}_psh_flags'] += 1
            if flags.A: flow['flags']['ACK'] += 1
            if flags.U:
                flow['flags']['URG'] += 1
                flow[f'{direction}_urg_flags'] += 1
            if flags.C: flow['flags']['CWE'] += 1
            if flags.E: flow['flags']['ECE'] += 1

    # ================================================================
    # IAT / Active-Idle helpers
    # ================================================================
    def calculate_iat_stats(self, timestamps):
        if len(timestamps) < 2:
            return {'total': 0, 'mean': 0, 'std': 0, 'max': 0, 'min': 0}

        iats = [(timestamps[i+1] - timestamps[i]) * 1_000_000
                for i in range(len(timestamps) - 1)]
        return {
            'total': sum(iats),
            'mean':  np.mean(iats),
            'std':   np.std(iats),
            'max':   max(iats),
            'min':   min(iats),
        }

    def calculate_active_idle_stats(self, times):
        if not times:
            return {'mean': 0, 'std': 0, 'max': 0, 'min': 0}
        times_ms = [t * 1_000_000 for t in times]
        return {
            'mean': np.mean(times_ms),
            'std':  np.std(times_ms),
            'max':  max(times_ms),
            'min':  min(times_ms),
        }

    # ================================================================
    # Feature extraction (per-connection level)
    # ================================================================
    def extract_features(self):
        features_list = []

        for flow_id, flow in self.flows.items():
            if flow['active_start'] is not None and flow['last_packet_time'] is not None:
                active_duration = flow['last_packet_time'] - flow['active_start']
                if active_duration > 0:
                    flow['active_times'].append(active_duration)

            self.finalize_bulk_transfer(flow, 'fwd', flow['end_time'])
            self.finalize_bulk_transfer(flow, 'bwd', flow['end_time'])

            features = {}

            # Metadata
            features['_Src_IP']   = flow['src_ip']   or 'N/A'
            features['_Dst_IP']   = flow['dst_ip']   or 'N/A'
            features['_Src_Port'] = flow['src_port'] or 0

            # Port & Protocol
            features['Dst Port']  = flow['dst_port']  or 0
            features['Protocol']  = flow['protocol']  or 0

            # Duration
            if flow['end_time'] and flow['start_time']:
                features['Flow Duration'] = (flow['end_time'] - flow['start_time']) * 1_000_000
            else:
                features['Flow Duration'] = 0

            # Packet counts
            tot_fwd_pkts = len(flow['fwd_packets'])
            tot_bwd_pkts = len(flow['bwd_packets'])
            features['Tot Fwd Pkts'] = tot_fwd_pkts
            features['Tot Bwd Pkts'] = tot_bwd_pkts

            # Packet lengths
            fwd_lengths = flow['fwd_lengths']
            bwd_lengths = flow['bwd_lengths']
            all_lengths = fwd_lengths + bwd_lengths

            features['TotLen Fwd Pkts'] = sum(fwd_lengths)
            features['TotLen Bwd Pkts'] = sum(bwd_lengths)

            if fwd_lengths:
                features['Fwd Pkt Len Max']  = max(fwd_lengths)
                features['Fwd Pkt Len Min']  = min(fwd_lengths)
                features['Fwd Pkt Len Mean'] = np.mean(fwd_lengths)
                features['Fwd Pkt Len Std']  = np.std(fwd_lengths)
            else:
                features['Fwd Pkt Len Max']  = 0
                features['Fwd Pkt Len Min']  = 0
                features['Fwd Pkt Len Mean'] = 0
                features['Fwd Pkt Len Std']  = 0

            if bwd_lengths:
                features['Bwd Pkt Len Max']  = max(bwd_lengths)
                features['Bwd Pkt Len Min']  = min(bwd_lengths)
                features['Bwd Pkt Len Mean'] = np.mean(bwd_lengths)
                features['Bwd Pkt Len Std']  = np.std(bwd_lengths)
            else:
                features['Bwd Pkt Len Max']  = 0
                features['Bwd Pkt Len Min']  = 0
                features['Bwd Pkt Len Mean'] = 0
                features['Bwd Pkt Len Std']  = 0

            # IAT stats
            flow_iat = self.calculate_iat_stats(flow['all_timestamps'])
            features['Flow IAT Mean'] = flow_iat['mean']
            features['Flow IAT Std']  = flow_iat['std']
            features['Flow IAT Max']  = flow_iat['max']
            features['Flow IAT Min']  = flow_iat['min']

            fwd_iat = self.calculate_iat_stats(flow['fwd_timestamps'])
            features['Fwd IAT Tot']  = fwd_iat['total']
            features['Fwd IAT Mean'] = fwd_iat['mean']
            features['Fwd IAT Std']  = fwd_iat['std']
            features['Fwd IAT Max']  = fwd_iat['max']
            features['Fwd IAT Min']  = fwd_iat['min']

            bwd_iat = self.calculate_iat_stats(flow['bwd_timestamps'])
            features['Bwd IAT Tot']  = bwd_iat['total']
            features['Bwd IAT Mean'] = bwd_iat['mean']
            features['Bwd IAT Std']  = bwd_iat['std']
            features['Bwd IAT Max']  = bwd_iat['max']
            features['Bwd IAT Min']  = bwd_iat['min']

            # TCP Flags (directional)
            features['Fwd PSH Flags'] = flow['fwd_psh_flags']
            features['Bwd PSH Flags'] = flow['bwd_psh_flags']
            features['Fwd URG Flags'] = flow['fwd_urg_flags']
            features['Bwd URG Flags'] = flow['bwd_urg_flags']

            # Header lengths
            features['Fwd Header Len'] = sum(flow['fwd_header_lengths'])
            features['Bwd Header Len'] = sum(flow['bwd_header_lengths'])

            # Packets/s
            dur_sec = features['Flow Duration'] / 1_000_000
            if dur_sec > 0:
                features['Fwd Pkts/s'] = tot_fwd_pkts / dur_sec
                features['Bwd Pkts/s'] = tot_bwd_pkts / dur_sec
            else:
                features['Fwd Pkts/s'] = 0
                features['Bwd Pkts/s'] = 0

            # All-packet length stats
            if all_lengths:
                features['Pkt Len Min']  = min(all_lengths)
                features['Pkt Len Max']  = max(all_lengths)
                features['Pkt Len Mean'] = np.mean(all_lengths)
                features['Pkt Len Std']  = np.std(all_lengths)
                features['Pkt Len Var']  = np.var(all_lengths)
            else:
                features['Pkt Len Min']  = 0
                features['Pkt Len Max']  = 0
                features['Pkt Len Mean'] = 0
                features['Pkt Len Std']  = 0
                features['Pkt Len Var']  = 0

            # TCP flag counts
            features['FIN Flag Cnt']   = flow['flags']['FIN']
            features['SYN Flag Cnt']   = flow['flags']['SYN']
            features['RST Flag Cnt']   = flow['flags']['RST']
            features['PSH Flag Cnt']   = flow['flags']['PSH']
            features['ACK Flag Cnt']   = flow['flags']['ACK']
            features['URG Flag Cnt']   = flow['flags']['URG']
            features['CWE Flag Count'] = flow['flags']['CWE']
            features['ECE Flag Cnt']   = flow['flags']['ECE']

            # Ratios
            features['Down/Up Ratio'] = tot_bwd_pkts / tot_fwd_pkts if tot_fwd_pkts > 0 else 0
            features['Pkt Size Avg']  = np.mean(all_lengths) if all_lengths else 0
            features['Fwd Seg Size Avg'] = np.mean(fwd_lengths) if fwd_lengths else 0
            features['Bwd Seg Size Avg'] = np.mean(bwd_lengths) if bwd_lengths else 0

            # Bulk transfer
            for prefix in ('fwd', 'bwd'):
                cap = prefix.capitalize()
                if flow[f'{prefix}_bulk_duration_total'] > 0:
                    d = flow[f'{prefix}_bulk_duration_total']
                    n = flow[f'{prefix}_bulk_packet_count_total'] or 1
                    features[f'{cap} Byts/b Avg']    = flow[f'{prefix}_bulk_size_total_total'] / d
                    features[f'{cap} Pkts/b Avg']    = n / d
                    features[f'{cap} Blk Rate Avg']  = d / n
                else:
                    features[f'{cap} Byts/b Avg']   = 0
                    features[f'{cap} Pkts/b Avg']   = 0
                    features[f'{cap} Blk Rate Avg'] = 0

            # Subflow
            features['Subflow Fwd Pkts'] = np.mean(flow['fwd_subflow_packets']) if flow['fwd_subflow_packets'] else 0
            features['Subflow Fwd Byts'] = np.mean(flow['fwd_subflow_bytes'])   if flow['fwd_subflow_bytes']   else 0
            features['Subflow Bwd Pkts'] = np.mean(flow['bwd_subflow_packets']) if flow['bwd_subflow_packets'] else 0
            features['Subflow Bwd Byts'] = np.mean(flow['bwd_subflow_bytes'])   if flow['bwd_subflow_bytes']   else 0

            # Window bytes
            features['Init Fwd Win Byts'] = flow['fwd_win_bytes'] if flow['fwd_win_bytes'] is not None else 0
            features['Init Bwd Win Byts'] = flow['bwd_win_bytes'] if flow['bwd_win_bytes'] is not None else 0

            # Active data packets & min segment
            features['Fwd Act Data Pkts'] = sum(1 for p in flow['fwd_payload_lengths'] if p > 0)
            features['Fwd Seg Size Min']   = min(fwd_lengths) if fwd_lengths else 0

            # ── Custom features ──────────────────────────────────────
            features['Fwd_Bwd_Pkt_Ratio']  = tot_fwd_pkts / (tot_bwd_pkts + 1)
            features['Total_Pkts']          = tot_fwd_pkts + tot_bwd_pkts
            features['Total_Bytes']         = features['TotLen Fwd Pkts'] + features['TotLen Bwd Pkts']
            features['Fwd_Bwd_Byte_Ratio']  = features['TotLen Fwd Pkts'] / (features['TotLen Bwd Pkts'] + 1)
            features['Avg_Pkt_Size']        = (features['Fwd Pkt Len Mean'] + features['Bwd Pkt Len Mean']) / 2
            features['Total_Flags'] = (
                features['FIN Flag Cnt'] + features['SYN Flag Cnt'] +
                features['RST Flag Cnt'] + features['PSH Flag Cnt'] +
                features['ACK Flag Cnt'] + features['URG Flag Cnt'] +
                features['CWE Flag Count'] + features['ECE Flag Cnt'] +
                features['Fwd PSH Flags'] + features['Bwd PSH Flags'] +
                features['Fwd URG Flags'] + features['Bwd URG Flags']
            )

            features_list.append(features)

        return pd.DataFrame(features_list)

    # ================================================================
    # ✅ NEW: IP-level aggregation — الحل الأساسي لـ DoS detection
    # بيجمّع كل الـ flows من نفس الـ src_ip لنفس الـ dst_port
    # عشان يكوّن flow واحد كبير بدل آلاف flows صغيرة
    # ================================================================
    def aggregate_by_src_ip(self, df):
        """
        بعد الـ per-connection extraction، جمّع flows من نفس الـ src_ip
        لنفس الـ dst_port — ده بيخلي الموديل يشوف الـ DoS pattern الحقيقي.

        مثال:
            قبل: 50,000 flows × 1 packet كل flow → Benign
            بعد: 1 flow × 50,000 packets         → DoS attacks-Hulk ✅
        """
        if '_Src_IP' not in df.columns:
            print("⚠️ _Src_IP not found — skipping aggregation", flush=True)
            return df

        FLAG_COLS = [
            'FIN Flag Cnt', 'SYN Flag Cnt', 'RST Flag Cnt', 'PSH Flag Cnt',
            'ACK Flag Cnt', 'URG Flag Cnt', 'CWE Flag Count', 'ECE Flag Cnt',
            'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
        ]
        SUM_COLS = [
            'Tot Fwd Pkts', 'Tot Bwd Pkts',
            'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
            'Fwd Header Len', 'Bwd Header Len',
            'Fwd IAT Tot', 'Bwd IAT Tot',
            'Fwd Act Data Pkts',
        ] + FLAG_COLS

        SKIP_COLS = set(SUM_COLS) | {
            '_Src_IP', '_Dst_IP', '_Src_Port',
            'Dst Port', 'Protocol', 'Flow Duration',
            'Fwd Pkts/s', 'Bwd Pkts/s',
            'Total_Pkts', 'Total_Bytes',
            'Fwd_Bwd_Pkt_Ratio', 'Fwd_Bwd_Byte_Ratio',
            'Total_Flags', 'Avg_Pkt_Size',
            'Down/Up Ratio', 'Pkt Size Avg',
        }

        aggregated = []
        groups = df.groupby(['_Src_IP', 'Dst Port', 'Protocol'], sort=False)

        for (src_ip, dst_port, protocol), group in groups:
            if len(group) == 1:
                aggregated.append(group.iloc[0].to_dict())
                continue

            agg = {}

            # Metadata
            agg['_Src_IP']   = src_ip
            agg['_Dst_IP']   = group['_Dst_IP'].iloc[0]
            agg['_Src_Port'] = group['_Src_Port'].iloc[0]
            agg['Dst Port']  = dst_port
            agg['Protocol']  = protocol

            # Duration: مجموع (كأن الـ flows اتحصلت بالتسلسل)
            agg['Flow Duration'] = group['Flow Duration'].sum()

            # Sum columns
            for col in SUM_COLS:
                if col in group.columns:
                    agg[col] = group[col].sum()
                else:
                    agg[col] = 0

            # Packet rates: إعادة حساب على الـ duration الكلي
            dur_sec = agg['Flow Duration'] / 1_000_000
            if dur_sec > 0:
                agg['Fwd Pkts/s'] = agg['Tot Fwd Pkts'] / dur_sec
                agg['Bwd Pkts/s'] = agg['Tot Bwd Pkts'] / dur_sec
            else:
                agg['Fwd Pkts/s'] = 0
                agg['Bwd Pkts/s'] = 0

            # باقي الـ columns: mean
            for col in group.columns:
                if col not in SKIP_COLS:
                    try:
                        agg[col] = pd.to_numeric(group[col], errors='coerce').mean()
                    except Exception:
                        agg[col] = group[col].iloc[0]

            # إعادة حساب الـ custom features
            agg['Total_Pkts']        = agg['Tot Fwd Pkts'] + agg['Tot Bwd Pkts']
            agg['Total_Bytes']       = agg['TotLen Fwd Pkts'] + agg['TotLen Bwd Pkts']
            agg['Fwd_Bwd_Pkt_Ratio'] = agg['Tot Fwd Pkts'] / (agg['Tot Bwd Pkts'] + 1)
            agg['Fwd_Bwd_Byte_Ratio']= agg['TotLen Fwd Pkts'] / (agg['TotLen Bwd Pkts'] + 1)
            agg['Avg_Pkt_Size']      = (
                agg.get('Fwd Pkt Len Mean', 0) + agg.get('Bwd Pkt Len Mean', 0)
            ) / 2
            agg['Down/Up Ratio']     = agg['Tot Bwd Pkts'] / (agg['Tot Fwd Pkts'] or 1)
            agg['Pkt Size Avg']      = agg.get('Pkt Len Mean', 0)
            agg['Total_Flags']       = sum(agg.get(f, 0) for f in FLAG_COLS)

            aggregated.append(agg)

        result = pd.DataFrame(aggregated)
        print(f"✅ Aggregation: {len(df)} flows → {len(result)} flows", flush=True)
        return result

    # ================================================================
    # Main entry point
    # ================================================================
    def process_pcap(self, pcap_file):
        print(f"Reading PCAP file: {pcap_file}")
        print(f"Flow timeout: {self.FLOW_TIMEOUT}s, Active timeout: {self.ACTIVE_TIMEOUT}s")

        try:
            packets = rdpcap(pcap_file)
            print(f"Total packets: {len(packets)}")

            for i, packet in enumerate(packets):
                timestamp = float(packet.time)
                self.process_packet(packet, timestamp)

                if (i + 1) % 1000 == 0:
                    print(f"Processed {i + 1} packets...")

            print(f"Total flows identified: {len(self.flows)}")

            # Step 1: per-connection features
            print("Extracting per-connection features...")
            df = self.extract_features()

            # Step 2: ✅ aggregate by src_ip for DoS detection
            print("Aggregating flows by source IP...")
            df = self.aggregate_by_src_ip(df)

            # Step 3: شيل الـ Unnamed columns لو وجدت
            df = df.loc[:, ~df.columns.str.contains('^Unnamed')]
            df = df.dropna(axis=1, how='all')

            return df

        except Exception as e:
            print(f"Error processing PCAP: {e}")
            import traceback
            traceback.print_exc()
            return None


# ================================================================
# CLI
# ================================================================
def main():
    parser = argparse.ArgumentParser(
        description='Modified CICFlowMeter Feature Extractor v2.3 — with IP-level aggregation',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('pcap_file', help='Path to PCAP file')
    parser.add_argument('-o', '--output', default='cicflow_features_modified.csv')
    parser.add_argument('--flow-timeout',   type=float, default=180.0)
    parser.add_argument('--active-timeout', type=float, default=60.0)
    args = parser.parse_args()

    extractor = CICFlowMeterExtractor(
        flow_timeout=args.flow_timeout,
        active_timeout=args.active_timeout,
    )
    df = extractor.process_pcap(args.pcap_file)

    if df is not None and not df.empty:
        df.to_csv(args.output, index=False)
        print(f"\n{'='*60}")
        print(f"✓ Saved to   : {args.output}")
        print(f"✓ Total flows: {len(df)}")
        print(f"✓ Features   : {len(df.columns)}")
        print(f"{'='*60}")
        print(df.head())
    else:
        print("No features extracted!")
        sys.exit(1)


if __name__ == "__main__":
    main()