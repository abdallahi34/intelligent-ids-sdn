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


class FlowControllerMulti(app_manager.RyuApp):
    """
    Flow-based IDS sensor + classifier (MULTI-ATTACK MODE).

    This version supports:
      - Multiclass (single label) models (LabelEncoder-like)
      - Multi-label models (multiple attacks at once) using MultiLabelBinarizer-like encoder
      - Multi-output / OvR models where predict() returns (n_samples, n_classes) binary matrix

    Loads artifacts from ./output_multi/:
      - feature_names.pkl
      - ids_model.pkl
      - encoder.pkl
      - scaler.pkl
      - (optional) imputer.pkl

    Every WINDOW seconds:
      - builds per-flow features in same order as feature_names.pkl
      - scales using scaler.pkl
      - predicts label(s)
      - logs ALERT if any label != Normal/BENIGN
      - deduplicates alerts per flow (only logs when label-set changes OR new activity)
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # ----------------------------
    # Config
    # ----------------------------
    WINDOW_SEC = 5
    OUTPUT_DIR = "output_multi"          # <=== your multi-attack artifacts folder
    CSV_FILE = "traffic_log_multi.csv"   # separate csv for multi

    # If your model is multi-label and supports predict_proba, threshold for "active" labels:
    PROBA_THRESHOLD = 0.50

    # If you want to consider these as normal labels (case-insensitive):
    NORMAL_ALIASES = {"NORMAL", "BENIGN", "0"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.total_packets = 0

        # Per-canonical-flow stats
        self.stats = {}

        # Load ML artifacts
        self.feature_names, self.model, self.encoder, self.scaler, self.imputer = self._load_artifacts()

        # CSV init
        self._init_csv()

        self.logger.info("🚨 IDS FlowControllerMulti started (FLOW STATS + MULTI-LABEL INFERENCE)")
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
        fn_path = os.path.join(base, "feature_names_multi.pkl")
        m_path = os.path.join(base, "ids_model_multi.pkl")
        e_path = os.path.join(base, "encoder_multi.pkl")
        s_path = os.path.join(base, "scaler_multi.pkl")
        i_path = os.path.join(base, "imputer_multi.pkl")  # optional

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
                "prediction_labels"  # comma-separated for multi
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
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        # Ignore LLDP
        if eth and eth.ethertype == 0x88cc:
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
                },
                # For multi: remember last emitted labels to reduce spam
                "last_emitted_labels": tuple()
            }
            self.stats[key] = st

        st["last"] = now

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
            key = (src_ip, src_port, dst_ip, dst_port, proto_num)
            return key, "fwd"
        else:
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

        x = [feat.get(name, 0.0) for name in self.feature_names]
        return np.array(x, dtype=float), feat

    # --------------------------------------------------
    # Prepare X for sklearn (keeps feature names if pandas available)
    # --------------------------------------------------
    def _prepare_X(self, x_row):
        X = x_row.reshape(1, -1)

        if pd is not None:
            X = pd.DataFrame(X, columns=self.feature_names)

        if self.imputer is not None:
            X = self.imputer.transform(X)

        X_scaled = self.scaler.transform(X)
        return X_scaled

    # --------------------------------------------------
    # Predict MULTI labels robustly
    # Returns: labels_list (list[str])
    # --------------------------------------------------
    def _predict_labels(self, x_row):
        X_scaled = self._prepare_X(x_row)

        # 1) Try probability-based multi-label extraction if possible
        #    (useful when model.predict_proba exists and encoder has classes_)
        labels_from_proba = self._labels_from_predict_proba(X_scaled)
        if labels_from_proba is not None:
            return labels_from_proba

        # 2) Otherwise rely on model.predict()
        y_pred = self.model.predict(X_scaled)

        # y_pred may be:
        # - shape (1,) for multiclass
        # - shape (1, n_classes) for multi-label binary indicators
        # - list/array-like
        return self._decode_y_pred(y_pred)

    def _labels_from_predict_proba(self, X_scaled):
        if not hasattr(self.model, "predict_proba"):
            return None

        try:
            proba = self.model.predict_proba(X_scaled)
        except Exception:
            return None

        # Common multi-label patterns:
        # - proba is list of arrays (one per class/output), each shape (n_samples, 2) or (n_samples, k)
        # - proba is array shape (n_samples, n_classes)
        classes = getattr(self.encoder, "classes_", None)
        if classes is None:
            return None

        try:
            # Case A: list of (n_samples, 2) for each label
            if isinstance(proba, list) and len(proba) == len(classes):
                active = []
                for i, p in enumerate(proba):
                    # take probability of "1" class if binary
                    if hasattr(p, "shape") and len(p.shape) == 2 and p.shape[1] >= 2:
                        p1 = float(p[0, 1])
                    else:
                        # fallback
                        p1 = float(np.ravel(p)[0])
                    if p1 >= self.PROBA_THRESHOLD:
                        active.append(str(classes[i]))
                return active

            # Case B: array (n_samples, n_classes)
            proba_arr = np.asarray(proba)
            if proba_arr.ndim == 2 and proba_arr.shape[1] == len(classes):
                active_idx = np.where(proba_arr[0] >= self.PROBA_THRESHOLD)[0].tolist()
                return [str(classes[i]) for i in active_idx]

        except Exception:
            return None

        return None

    def _decode_y_pred(self, y_pred):
        # Normalize to numpy
        y = np.asarray(y_pred)

        # Multi-label (binary indicator matrix) case
        if y.ndim == 2 and y.shape[0] == 1:
            row = y[0]

            # Some models output probabilities; if so, threshold them
            if np.issubdtype(row.dtype, np.floating):
                row = (row >= self.PROBA_THRESHOLD).astype(int)

            # If encoder is MultiLabelBinarizer-like, inverse_transform expects (n_samples, n_classes)
            try:
                inv = self.encoder.inverse_transform(np.array([row]))
                # MultiLabelBinarizer returns tuple of tuples
                if isinstance(inv, (list, tuple)) and len(inv) > 0:
                    return [str(x) for x in inv[0]]
            except Exception:
                pass

            # Fallback: if encoder has classes_, map active indices
            classes = getattr(self.encoder, "classes_", None)
            if classes is not None and len(classes) == len(row):
                idx = [i for i, v in enumerate(row) if int(v) == 1]
                return [str(classes[i]) for i in idx]

            # Last fallback
            idx = [i for i, v in enumerate(row) if int(v) == 1]
            return [f"CLASS_{i}" for i in idx]

        # Multiclass case (single label)
        try:
            # LabelEncoder-like: y is (1,)
            label = self.encoder.inverse_transform(y)[0]
            return [str(label)]
        except Exception:
            # Maybe already string-like
            try:
                return [str(y.ravel()[0])]
            except Exception:
                return ["UNKNOWN"]

    # --------------------------------------------------
    # Decide if labels indicate attack
    # --------------------------------------------------
    def _is_attack_labels(self, labels):
        # Empty labels -> treat as normal
        if not labels:
            return False

        # If ALL labels are normal aliases => normal
        labels_upper = {str(l).strip().upper() for l in labels}
        if labels_upper.issubset(self.NORMAL_ALIASES):
            return False

        # If there is at least one non-normal label => attack
        return True

    # --------------------------------------------------
    # Loop: infer and log (every WINDOW_SEC)
    # --------------------------------------------------
    def _infer_and_log_loop(self):
        while True:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            active_flows = 0

            for key, st in list(self.stats.items()):
                snap = st["last_snapshot"]
                d_fwd_pkts = st["fwd_pkts"] - snap["fwd_pkts"]
                d_bwd_pkts = st["bwd_pkts"] - snap["bwd_pkts"]
                d_pkts = d_fwd_pkts + d_bwd_pkts

                # No new activity in this window
                if d_pkts <= 0:
                    continue

                active_flows += 1

                x_row, feat_dict = self._build_features(st)
                labels = self._predict_labels(x_row)

                # Normalize labels: remove empties, keep stable ordering
                labels = [l for l in labels if str(l).strip() != ""]
                labels_sorted = tuple(sorted(set([str(l) for l in labels])))

                is_attack = self._is_attack_labels(labels_sorted)

                a_ip, a_port, b_ip, b_port, proto_num = key
                proto_name = st.get("proto_name", str(proto_num))

                # Dedup: only emit if label-set changed OR it's an attack (we still log attacks each window if you want)
                # If you want STRICT dedup even for attacks, uncomment the stricter condition below.
                last_emitted = st.get("last_emitted_labels", tuple())

                should_emit = True
                # Strict dedup (uncomment if you want no repeated alerts when labels unchanged):
                # should_emit = (labels_sorted != last_emitted)

                if should_emit:
                    if is_attack:
                        self.logger.warning(
                            "🚨🚨 IDS MULTI-ALERT | %s | %s:%s ⇄ %s:%s | %s | PRED=%s",
                            now_str, a_ip, a_port, b_ip, b_port, proto_name, ",".join(labels_sorted) if labels_sorted else "UNKNOWN"
                        )
                    else:
                        self.logger.info(
                            "✅ Flow OK | %s:%s ⇄ %s:%s | %s | PRED=%s",
                            a_ip, a_port, b_ip, b_port, proto_name, ",".join(labels_sorted) if labels_sorted else "NORMAL"
                        )

                    st["last_emitted_labels"] = labels_sorted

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
                        ",".join(labels_sorted) if labels_sorted else ""
                    ])

                # Update snapshot (so we only process if new packets arrive)
                st["last_snapshot"] = {
                    "fwd_pkts": st["fwd_pkts"],
                    "bwd_pkts": st["bwd_pkts"],
                    "fwd_bytes": st["fwd_bytes"],
                    "bwd_bytes": st["bwd_bytes"],
                    "last_ts": time.time()
                }

            self.logger.info(
                "📦 Window=%ds | Total packets seen: %d | Active flows this window: %d | Tracked flows: %d",
                self.WINDOW_SEC, self.total_packets, active_flows, len(self.stats)
            )

            hub.sleep(self.WINDOW_SEC)
