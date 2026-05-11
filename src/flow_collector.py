from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp
from ryu.lib import hub

import os
import csv
import time
import pickle
from datetime import datetime

import numpy as np

try:
    import pandas as pd
except Exception:
    pd = None


class FlowController(app_manager.RyuApp):
    """
    Flow-based IDS sensor + classifier.

    Loads these artifacts from ./output/:
      - feature_names.pkl
      - ids_model.pkl
      - encoder.pkl
      - scaler.pkl
      - (optional) imputer.pkl

    Builds per-flow stats and every WINDOW seconds:
      - computes features in the same order as feature_names.pkl
      - scales using scaler.pkl
      - predicts using ids_model.pkl
      - decodes using encoder.pkl
      - logs an ALERT if label != Normal/BENIGN
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # ----------------------------
    # Config
    # ----------------------------
    WINDOW_SEC = 5
    OUTPUT_DIR = "output"  # you said you'll put pkls under ./output
    CSV_FILE = "traffic_log.csv"

    # If your trained model expects these features (your CRITICAL_FEATURES):
    # ['Protocol','Flow Duration','Tot Fwd Pkts','Tot Bwd Pkts',
    #  'TotLen Fwd Pkts','TotLen Bwd Pkts','Flow Byts/s','Flow Pkts/s']
    # we compute them here. If feature_names.pkl contains more columns,
    # we'll fill missing ones with 0.
    # ----------------------------

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.total_packets = 0

        # Per-canonical-flow stats
        # stats[key] = {
        #   'start': ts, 'last': ts,
        #   'fwd_pkts': int, 'bwd_pkts': int,
        #   'fwd_bytes': int, 'bwd_bytes': int,
        #   'last_snapshot': {...}  # for delta window
        # }
        self.stats = {}

        # Load ML artifacts
        self.feature_names, self.model, self.encoder, self.scaler, self.imputer = self._load_artifacts()

        # CSV init
        self._init_csv()

        self.logger.info("🚨 IDS FlowController started (FLOW STATS + ML INFERENCE)")
        self.logger.info("📦 Artifacts loaded from: ./%s", self.OUTPUT_DIR)
        self.logger.info("🧠 Model: %s", type(self.model).__name__)
        self.logger.info("🧾 Features expected: %d", len(self.feature_names))

        hub.spawn(self._infer_and_log_loop)

    # --------------------------------------------------
    # Load artifacts
    # --------------------------------------------------
    def _load_artifacts(self):
        def load_pkl(path):
            with open(path, "rb") as f:
                return pickle.load(f)

        base = self.OUTPUT_DIR
        fn_path = os.path.join(base, "feature_names.pkl")
        m_path = os.path.join(base, "ids_model.pkl")
        e_path = os.path.join(base, "encoder.pkl")
        s_path = os.path.join(base, "scaler.pkl")
        i_path = os.path.join(base, "imputer.pkl")  # optional

        if not os.path.exists(fn_path):
            raise FileNotFoundError(f"Missing {fn_path}")
        if not os.path.exists(m_path):
            raise FileNotFoundError(f"Missing {m_path}")
        if not os.path.exists(e_path):
            raise FileNotFoundError(f"Missing {e_path}")
        if not os.path.exists(s_path):
            raise FileNotFoundError(f"Missing {s_path}")

        feature_names = load_pkl(fn_path)
        model = load_pkl(m_path)
        encoder = load_pkl(e_path)
        scaler = load_pkl(s_path)

        imputer = None
        if os.path.exists(i_path):
            try:
                imputer = load_pkl(i_path)
            except Exception as ex:
                self.logger.warning("Could not load imputer.pkl (%s). Continuing without it.", ex)

        return feature_names, model, encoder, scaler, imputer

    # --------------------------------------------------
    # CSV init
    # --------------------------------------------------
    def _init_csv(self):
        with open(self.CSV_FILE, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp",
                "src_ip", "dst_ip",
                "protocol",
                "src_port", "dst_port",
                "flow_duration_s",
                "tot_fwd_pkts", "tot_bwd_pkts",
                "totlen_fwd_pkts", "totlen_bwd_pkts",
                "flow_pkts_s", "flow_byts_s",
                "prediction"
            ])

    # --------------------------------------------------
    # Table-miss: send ALL packets to controller
    # --------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]

        dp.send_msg(parser.OFPFlowMod(
            datapath=dp,
            priority=0,
            match=match,
            instructions=inst
        ))
        self.logger.info("📌 Table-miss installed (sensor mode)")

    # --------------------------------------------------
    # PACKET-IN = SENSOR
    # --------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        # Ignore LLDP
        if eth.ethertype == 0x88cc:
            return

        ip = pkt.get_protocol(ipv4.ipv4)
        if not ip:
            self._forward(msg, dp, in_port)
            return

        # Ignore 0.0.0.0 flows
        if ip.src == "0.0.0.0" or ip.dst == "0.0.0.0":
            self._forward(msg, dp, in_port)
            return

        proto_name = "OTHER"
        ip_proto_num = 0
        sport = dport = 0

        if ip.proto == 6:
            proto_name = "TCP"
            ip_proto_num = 6
            t = pkt.get_protocol(tcp.tcp)
            if t:
                sport, dport = t.src_port, t.dst_port
        elif ip.proto == 17:
            proto_name = "UDP"
            ip_proto_num = 17
            u = pkt.get_protocol(udp.udp)
            if u:
                sport, dport = u.src_port, u.dst_port
        elif ip.proto == 1:
            proto_name = "ICMP"
            ip_proto_num = 1
        else:
            ip_proto_num = int(ip.proto)

        # Approx packet length in bytes
        pkt_len = len(msg.data) if msg.data else 0

        # Canonicalize bidirectional flow
        key, direction = self._canonical_flow_key(ip.src, ip.dst, ip_proto_num, sport, dport)

        now = time.time()
        st = self.stats.get(key)
        if st is None:
            st = {
                "start": now,
                "last": now,
                "proto_num": ip_proto_num,
                "proto_name": proto_name,
                "a_ip": key[0], "a_port": key[1],
                "b_ip": key[2], "b_port": key[3],
                "fwd_pkts": 0, "bwd_pkts": 0,
                "fwd_bytes": 0, "bwd_bytes": 0,
                "last_snapshot": {
                    "fwd_pkts": 0, "bwd_pkts": 0,
                    "fwd_bytes": 0, "bwd_bytes": 0,
                    "last_ts": now
                }
            }
            self.stats[key] = st

        st["last"] = now

        # Update direction counters
        if direction == "fwd":
            st["fwd_pkts"] += 1
            st["fwd_bytes"] += pkt_len
        else:
            st["bwd_pkts"] += 1
            st["bwd_bytes"] += pkt_len

        self.total_packets += 1

        self._forward(msg, dp, in_port)

    # --------------------------------------------------
    # Canonical key for bidirectional grouping
    # key = (a_ip, a_port, b_ip, b_port, proto_num)
    # direction = 'fwd' if packet is a->b as stored, else 'bwd'
    # --------------------------------------------------
    def _canonical_flow_key(self, src_ip, dst_ip, proto_num, src_port, dst_port):
        left = (src_ip, src_port)
        right = (dst_ip, dst_port)

        if left <= right:
            # stored as src->dst
            key = (src_ip, src_port, dst_ip, dst_port, proto_num)
            return key, "fwd"
        else:
            # swap to keep canonical ordering
            key = (dst_ip, dst_port, src_ip, src_port, proto_num)
            return key, "bwd"

    # --------------------------------------------------
    # Forward packets (simple flood)
    # --------------------------------------------------
    def _forward(self, msg, dp, in_port):
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        actions = [parser.OFPActionOutput(ofp.OFPP_FLOOD)]
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data
        ))

    # --------------------------------------------------
    # Build feature vector for one flow
    # --------------------------------------------------
    def _build_features(self, st):
        duration = max(1e-6, st["last"] - st["start"])  # seconds

        tot_fwd_pkts = st["fwd_pkts"]
        tot_bwd_pkts = st["bwd_pkts"]
        totlen_fwd = st["fwd_bytes"]
        totlen_bwd = st["bwd_bytes"]

        total_pkts = tot_fwd_pkts + tot_bwd_pkts
        total_bytes = totlen_fwd + totlen_bwd

        flow_pkts_s = total_pkts / duration
        flow_byts_s = total_bytes / duration

        # Create dict for known features
        feat = {
            "Protocol": st["proto_num"],
            "Flow Duration": duration,
            "Tot Fwd Pkts": tot_fwd_pkts,
            "Tot Bwd Pkts": tot_bwd_pkts,
            "TotLen Fwd Pkts": totlen_fwd,
            "TotLen Bwd Pkts": totlen_bwd,
            "Flow Pkts/s": flow_pkts_s,
            "Flow Byts/s": flow_byts_s,
        }

        # Final ordered vector following feature_names.pkl
        x = [feat.get(name, 0.0) for name in self.feature_names]
        return np.array(x, dtype=float), feat

    # --------------------------------------------------
    # Predict label
    # --------------------------------------------------
    # --------------------------------------------------
    # Predict label
    # --------------------------------------------------
    def _predict_label(self, x_row):
        # x_row shape: (n_features,)
        X = x_row.reshape(1, -1)

        # If pandas available, keep column names (safer for sklearn pipelines)
        if pd is not None:
            X = pd.DataFrame(X, columns=self.feature_names)

        # Impute (optional)
        if self.imputer is not None:
            X = self.imputer.transform(X)

        # Scale
        X_scaled = self.scaler.transform(X)

        # Predict
        y_pred = self.model.predict(X_scaled)

        # Decode label
        try:
            label = self.encoder.inverse_transform(y_pred)[0]
        except Exception:
            label = str(y_pred[0])

        return label


    # --------------------------------------------------
    # Loop: infer and log (every WINDOW_SEC)
    # --------------------------------------------------
    def _infer_and_log_loop(self):
        while True:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            # Iterate over flows; infer on active flows
            for key, st in list(self.stats.items()):
                # Ignore very short-lived flows if needed (optional)
                # if (st["last"] - st["start"]) < 0.2:
                #     continue

                # Compute delta since last snapshot (to avoid spamming same flow)
                snap = st["last_snapshot"]
                d_fwd_pkts = st["fwd_pkts"] - snap["fwd_pkts"]
                d_bwd_pkts = st["bwd_pkts"] - snap["bwd_pkts"]
                d_fwd_bytes = st["fwd_bytes"] - snap["fwd_bytes"]
                d_bwd_bytes = st["bwd_bytes"] - snap["bwd_bytes"]

                # If no new activity in the window, skip
                if (d_fwd_pkts + d_bwd_pkts) <= 0:
                    continue

                # Build full feature vector from cumulative stats (not only delta)
                x_row, feat_dict = self._build_features(st)
                label = self._predict_label(x_row)

                # Decide "attack" vs "normal"
                label_upper = str(label).strip().upper()
                is_attack = not (label_upper in ["NORMAL", "BENIGN", "0"])  # keep flexible

                a_ip, a_port, b_ip, b_port, proto_num = key
                proto_name = st.get("proto_name", str(proto_num))

                if is_attack:
                    self.logger.warning(
                        "🚨🚨 IDS ALERT | %s | %s:%s ⇄ %s:%s | %s | PRED=%s",
                        now_str, a_ip, a_port, b_ip, b_port, proto_name, label
                    )
                else:
                    self.logger.info(
                        "✅ Flow OK | %s:%s ⇄ %s:%s | %s | PRED=%s",
                        a_ip, a_port, b_ip, b_port, proto_name, label
                    )

                # Save to CSV (one row per active flow per window)
                with open(self.CSV_FILE, "a", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow([
                        now_str,
                        a_ip, b_ip,
                        proto_name,
                        a_port, b_port,
                        feat_dict.get("Flow Duration", 0.0),
                        feat_dict.get("Tot Fwd Pkts", 0),
                        feat_dict.get("Tot Bwd Pkts", 0),
                        feat_dict.get("TotLen Fwd Pkts", 0),
                        feat_dict.get("TotLen Bwd Pkts", 0),
                        feat_dict.get("Flow Pkts/s", 0.0),
                        feat_dict.get("Flow Byts/s", 0.0),
                        label
                    ])

                # Update snapshot to avoid repeating same window deltas
                st["last_snapshot"] = {
                    "fwd_pkts": st["fwd_pkts"],
                    "bwd_pkts": st["bwd_pkts"],
                    "fwd_bytes": st["fwd_bytes"],
                    "bwd_bytes": st["bwd_bytes"],
                    "last_ts": time.time()
                }

            self.logger.info("📦 Window=%ds | Total packets seen: %d | Active flows: %d",
                             self.WINDOW_SEC, self.total_packets, len(self.stats))

            hub.sleep(self.WINDOW_SEC)

