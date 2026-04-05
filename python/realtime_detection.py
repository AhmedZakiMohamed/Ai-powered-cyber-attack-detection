#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Real-Time Network Attack Detection System
AI-Powered Cyber Attack Detection using CICFlowMeter Features
✅ v3.0 - Sliding Window: capture كل 10s، تحليل آخر 60s مجمّعين
"""

import os
import time
import signal
import subprocess
from datetime import datetime
from pathlib import Path
from collections import deque
import threading
import queue

import pandas as pd
import numpy as np

from __pycache__.cicflowmeter_extractor import CICFlowMeterExtractor


class NetworkMonitor:
    """
    Real-time network monitoring and attack detection
    ✅ Sliding Window:
       - capture كل 10 ثانية  → نتيجة سريعة
       - تحليل آخر 6 captures  → 60 ثانية من الـ traffic مجمّعة
       - الموديل يشوف flows كافية يكتشف الهجمات
    """

    def __init__(self, interface='en0', capture_duration=10, model=None):
        self.interface        = interface
        self.capture_duration = capture_duration   # 10s per capture
        self.model            = model
        self.running          = False
        self.capture_queue    = queue.Queue()

        # ✅ Sliding window — آخر 6 DataFrames (6 × 10s = 60s)
        self.WINDOW_SIZE = 6
        self.df_buffer   = deque(maxlen=self.WINDOW_SIZE)

        # Directories
        self.temp_dir = Path.home() / "backend_temp"
        self.temp_dir.mkdir(parents=True, exist_ok=True)

        self.alerts_dir = Path.home() / "backend_alerts"
        self.alerts_dir.mkdir(parents=True, exist_ok=True)

        # Statistics
        self.stats = {
            'total_captures'  : 0,
            'total_flows'     : 0,
            'attacks_detected': 0,
            'start_time'      : None,
        }

    # =========================
    # Public controls
    # =========================
    def start(self):
        print("🚀 Starting network monitor...")
        print(f"   Interface     : {self.interface}")
        print(f"   Capture window: {self.capture_duration}s per capture")
        print(f"   Sliding window: {self.WINDOW_SIZE} captures = {self.capture_duration * self.WINDOW_SIZE}s analysis")
        self.running = True
        self.stats['start_time'] = datetime.now()

        threading.Thread(target=self._capture_loop,  daemon=True).start()
        threading.Thread(target=self._analysis_loop, daemon=True).start()

        try:
            while self.running:
                time.sleep(1)
                self._print_status()
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        self.running = False
        self._print_final_stats()

    # =========================
    # Capture traffic
    # =========================
    def _capture_loop(self):
        capture_count = 0

        while self.running:
            capture_count += 1
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            pcap_file = self.temp_dir / f"capture_{timestamp}.pcap"

            print(f"📡 Capture #{capture_count}: Starting ({self.capture_duration}s)...")

            try:
                # ✅ كبّر على en0 (external) و lo0 (loopback/SSH) في نفس الوقت
                cmd = [
                    'tcpdump',
                    '-i', self.interface,
                    '-w', str(pcap_file),
                    '--immediate-mode',
                ]

                # لو الـ interface مش lo0، كبّر على lo0 برضو في process منفصل
                lo0_pcap = self.temp_dir / f"{pcap_file.stem}_lo0.pcap"
                lo0_cmd = [
                    'tcpdump',
                    '-i', 'lo0',
                    '-w', str(lo0_pcap),
                    '--immediate-mode',
                ] if self.interface != 'lo0' else None

                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    preexec_fn=os.setsid if os.name != 'nt' else None
                )

                # ✅ شغّل lo0 capture في نفس الوقت
                lo0_process = None
                if lo0_cmd:
                    try:
                        lo0_process = subprocess.Popen(
                            lo0_cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            preexec_fn=os.setsid if os.name != 'nt' else None
                        )
                    except Exception:
                        lo0_process = None

                try:
                    process.wait(timeout=self.capture_duration)
                except subprocess.TimeoutExpired:
                    try:
                        if os.name != 'nt':
                            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                        else:
                            process.terminate()
                        process.wait(timeout=3)
                    except Exception:
                        pass

                # ✅ وقّف lo0 capture
                if lo0_process:
                    try:
                        if os.name != 'nt':
                            os.killpg(os.getpgid(lo0_process.pid), signal.SIGTERM)
                        else:
                            lo0_process.terminate()
                        lo0_process.wait(timeout=3)
                    except Exception:
                        pass

                # ✅ ادمج الـ pcap files لو الاتنين موجودين
                if lo0_pcap.exists() and lo0_pcap.stat().st_size > 24:
                    if pcap_file.exists() and pcap_file.stat().st_size > 24:
                        # دمج الاتنين
                        merged_pcap = self.temp_dir / f"{pcap_file.stem}_merged.pcap"
                        merge_cmd = ['mergecap', '-w', str(merged_pcap), str(pcap_file), str(lo0_pcap)]
                        try:
                            subprocess.run(merge_cmd, check=True, capture_output=True)
                            pcap_file.unlink()
                            lo0_pcap.rename(pcap_file)
                            merged_pcap.rename(pcap_file)
                        except Exception:
                            # لو mergecap مش موجود، استخدم الـ lo0 pcap بدل merge
                            lo0_pcap.rename(pcap_file)
                    else:
                        lo0_pcap.rename(pcap_file)
                elif lo0_pcap.exists():
                    lo0_pcap.unlink()

                if pcap_file.exists() and pcap_file.stat().st_size > 24:
                    size_kb = pcap_file.stat().st_size / 1024
                    print(f"✅ Capture #{capture_count}: Complete ({size_kb:.1f} KB)")
                    self.capture_queue.put(pcap_file)
                    self.stats['total_captures'] += 1
                else:
                    print(f"⚠️ Capture #{capture_count}: No traffic")
                    if pcap_file.exists():
                        pcap_file.unlink()

            except Exception as e:
                print(f"❌ Capture error: {e}")
                if pcap_file.exists():
                    pcap_file.unlink()

            time.sleep(1)

    # =========================
    # Analyze PCAP → Sliding Window
    # =========================
    def _analysis_loop(self):
        while self.running or not self.capture_queue.empty():
            try:
                pcap_file = self.capture_queue.get(timeout=2)
                print(f"🔬 Analyzing {pcap_file.name}", flush=True)

                # extractor جديد لكل capture
                extractor = CICFlowMeterExtractor(
                    flow_timeout=180,
                    active_timeout=60
                )
                df = extractor.process_pcap(str(pcap_file))

                if df is not None and len(df) > 0:
                    df = df.loc[:, ~df.columns.str.contains('^Unnamed')]
                    df = df.dropna(axis=1, how='all')

                    # ✅ أضف الـ DataFrame للـ sliding window buffer
                    self.df_buffer.append(df)

                    # ✅ ادمج آخر N captures في DataFrame واحد
                    combined_df = self._merge_window()
                    self.stats['total_flows'] = len(combined_df)

                    # حفظ CSV المدموج للـ ML model
                    csv_file = self.temp_dir / f"{pcap_file.stem}.csv"
                    combined_df.to_csv(csv_file, index=False)

                    window_sec = len(self.df_buffer) * self.capture_duration
                    print(
                        f"💾 Window: {len(self.df_buffer)} captures ({window_sec}s) → "
                        f"{len(combined_df)} flows → {csv_file}",
                        flush=True
                    )

                    # Rule-based detection على الـ combined data
                    rule_attacks = self._detect_attacks(combined_df)

                    if rule_attacks:
                        self.stats['attacks_detected'] += len(rule_attacks)
                        print(f"⚠️ Rule-based: {len(rule_attacks)} suspicious IPs", flush=True)
                        for a in rule_attacks:
                            print(f"   🚨 {a['src_ip']} → {a['type']} ({a['total_pkts']} pkts)", flush=True)
                    else:
                        print(f"✅ Normal traffic ({len(combined_df)} flows in {window_sec}s window)", flush=True)

                else:
                    print(f"⚠️ No flows extracted from {pcap_file.name}", flush=True)

                if pcap_file.exists():
                    pcap_file.unlink()

            except queue.Empty:
                continue
            except Exception as e:
                print(f"❌ Analysis error: {e}", flush=True)
                import traceback
                traceback.print_exc()

    # =========================
    # ✅ Sliding Window Merge
    # =========================
    def _merge_window(self):
        """
        بيدمج آخر N DataFrames في DataFrame واحد
        وبيعمل re-aggregation بالـ src_ip عشان يجمّع نفس الـ IP
        من captures مختلفة
        """
        if not self.df_buffer:
            return pd.DataFrame()

        combined = pd.concat(list(self.df_buffer), ignore_index=True)

        if '_Src_IP' not in combined.columns:
            return combined

        FLAG_COLS = [
            'FIN Flag Cnt', 'SYN Flag Cnt', 'RST Flag Cnt', 'PSH Flag Cnt',
            'ACK Flag Cnt', 'URG Flag Cnt', 'CWE Flag Count', 'ECE Flag Cnt',
            'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
        ]
        SUM_COLS = [
            'Tot Fwd Pkts', 'Tot Bwd Pkts',
            'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
            'Fwd Header Len', 'Bwd Header Len',
            'Fwd Act Data Pkts', 'Flow Duration',
        ] + FLAG_COLS

        SKIP_COLS = set(SUM_COLS) | {
            '_Src_IP', '_Dst_IP', '_Src_Port',
            'Dst Port', 'Protocol',
            'Fwd Pkts/s', 'Bwd Pkts/s',
            'Total_Pkts', 'Total_Bytes',
            'Fwd_Bwd_Pkt_Ratio', 'Fwd_Bwd_Byte_Ratio',
            'Total_Flags', 'Avg_Pkt_Size',
            'Down/Up Ratio', 'Pkt Size Avg',
        }

        aggregated = []
        groups = combined.groupby(['_Src_IP', 'Dst Port', 'Protocol'], sort=False)

        for (src_ip, dst_port, protocol), group in groups:
            agg = {
                '_Src_IP' : src_ip,
                '_Dst_IP' : group['_Dst_IP'].iloc[0] if '_Dst_IP' in group.columns else 'N/A',
                '_Src_Port': group['_Src_Port'].iloc[0] if '_Src_Port' in group.columns else 0,
                'Dst Port': dst_port,
                'Protocol': protocol,
            }

            for col in SUM_COLS:
                agg[col] = pd.to_numeric(group[col], errors='coerce').sum() if col in group.columns else 0

            dur_sec = agg['Flow Duration'] / 1_000_000
            agg['Fwd Pkts/s'] = agg['Tot Fwd Pkts'] / dur_sec if dur_sec > 0 else 0
            agg['Bwd Pkts/s'] = agg['Tot Bwd Pkts'] / dur_sec if dur_sec > 0 else 0

            for col in group.columns:
                if col not in SKIP_COLS:
                    try:
                        agg[col] = pd.to_numeric(group[col], errors='coerce').mean()
                    except Exception:
                        agg[col] = group[col].iloc[0]

            agg['Total_Pkts']         = agg['Tot Fwd Pkts'] + agg['Tot Bwd Pkts']
            agg['Total_Bytes']        = agg['TotLen Fwd Pkts'] + agg['TotLen Bwd Pkts']
            agg['Fwd_Bwd_Pkt_Ratio']  = agg['Tot Fwd Pkts'] / (agg['Tot Bwd Pkts'] + 1)
            agg['Fwd_Bwd_Byte_Ratio'] = agg['TotLen Fwd Pkts'] / (agg['TotLen Bwd Pkts'] + 1)
            agg['Down/Up Ratio']      = agg['Tot Bwd Pkts'] / (agg['Tot Fwd Pkts'] or 1)
            agg['Total_Flags']        = sum(agg.get(f, 0) for f in FLAG_COLS)

            aggregated.append(agg)

        return pd.DataFrame(aggregated)

    # =========================
    # Rule-based detector
    # =========================
    def _detect_attacks(self, df):
        """
        Rule-based detector على الـ combined sliding window data
        كل row = src_ip كامل على مدار آخر N captures
        """
        attacks = []

        if '_Src_IP' not in df.columns:
            return attacks

        for _, row in df.iterrows():
            src_ip     = row.get('_Src_IP', 'N/A')
            total_pkts = row.get('Total_Pkts', 0)
            total_syn  = row.get('SYN Flag Cnt', 0)
            dst_port   = row.get('Dst Port', 0)

            if src_ip == 'N/A':
                continue

            # تجاهل IPv6 link-local و private IPv6
            if str(src_ip).startswith(('fe80:', 'fd', 'fc', '::')):
                continue

            if total_syn > 200 and total_pkts > 500:
                attacks.append({
                    'src_ip'    : src_ip,
                    'type'      : 'DDoS/SYN_Flood',
                    'confidence': 0.90,
                    'total_pkts': total_pkts,
                    'total_syn' : total_syn,
                })
            elif dst_port in (80, 8080, 443) and total_pkts > 1000:
                attacks.append({
                    'src_ip'    : src_ip,
                    'type'      : 'DoS/HTTP_Flood',
                    'confidence': 0.85,
                    'total_pkts': total_pkts,
                    'dst_port'  : dst_port,
                })

        return attacks

    # =========================
    # Alerts
    # =========================
    def _handle_attacks(self, attacks, df):
        print("🚨 ATTACK DETECTED!")
        self._save_alert(attacks, df)

    def _save_alert(self, attacks, df):
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        alert_dir = self.alerts_dir / timestamp
        alert_dir.mkdir(exist_ok=True)

        df.to_csv(alert_dir / "features.csv", index=False)

        with open(alert_dir / "alert.txt", "w") as f:
            f.write(f"Total Attacks: {len(attacks)}\n")
            for a in attacks:
                f.write(f"  {a}\n")

        print(f"💾 Alert saved to {alert_dir}")

    # =========================
    # Status & stats
    # =========================
    def _print_status(self):
        if not self.stats['start_time']:
            return
        if int(time.time()) % 30 != 0:
            return

        uptime = datetime.now() - self.stats['start_time']
        print(
            f"📊 Uptime: {uptime} | "
            f"Captures: {self.stats['total_captures']} | "
            f"Flows: {self.stats['total_flows']} | "
            f"Attacks: {self.stats['attacks_detected']}"
        )

    def _print_final_stats(self):
        print("🛑 Monitor stopped")
        print(f"   Total captures : {self.stats['total_captures']}")
        print(f"   Total flows    : {self.stats['total_flows']}")
        print(f"   Attacks found  : {self.stats['attacks_detected']}")


# =========================
# Entry point
# =========================
def main():
    monitor = NetworkMonitor(
        interface='en0',
        capture_duration=10   # ✅ 10s per capture — سريع + sliding window يجمّع 60s
    )
    monitor.start()


if __name__ == '__main__':
    main()