# Architecture & Design Notes

## SDN + IDS Integration

### Why SDN for IDS?

Traditional IDS systems (like Snort or Suricata) operate passively by mirroring traffic. In an SDN environment, the centralized controller has a **global view of the network** and can:

- Inspect every flow before it is forwarded
- React to threats by modifying flow tables in real time (future work)
- Apply ML inference centrally without per-device agents

### OpenFlow Table-Miss Strategy

Both controllers (`flow_collector.py` and `ids_controller.py`) install a **table-miss flow entry** on every connected switch at startup. This sends all unmatched packets to the controller via Packet-In messages, effectively putting the switch into **full sensor mode**.

```
Priority 0 (table-miss):
  match: any
  action: OUTPUT → CONTROLLER
```

This means every packet is inspected by the ML classifier, which is intentional for a research/lab setting. In production, you would install proactive forwarding rules and only inspect suspicious flows.

### Bidirectional Flow Canonicalization

Network flows are bidirectional (client → server and server → client belong to the same logical flow). The controllers normalize this with a canonical key:

```python
# Always store as (lower_ip, lower_port) ↔ (higher_ip, higher_port)
if (src_ip, src_port) <= (dst_ip, dst_port):
    key = (src_ip, src_port, dst_ip, dst_port, proto)
    direction = "fwd"
else:
    key = (dst_ip, dst_port, src_ip, src_port, proto)
    direction = "bwd"
```

This ensures both directions update the same flow statistics entry.

### Inference Window

The ML inference loop runs every `WINDOW_SEC = 5` seconds in a Ryu hub greenthread. For each active flow (one that received at least one new packet in the current window), it:

1. Computes cumulative flow features
2. Scales using the fitted `StandardScaler`
3. Predicts with the loaded model
4. Logs alert or normal verdict
5. Writes one row to the CSV log

Flows with no new activity in the window are skipped to avoid redundant inference.

## Multi-label Controller

`ids_controller.py` extends the base design to support models that can predict **multiple simultaneous attack types** per flow. It handles three common prediction output formats from sklearn:

1. **`predict_proba` list** (one array per class, shape `(n_samples, 2)`) — for OvR classifiers
2. **`predict_proba` array** (shape `(n_samples, n_classes)`) — for native multiclass
3. **`predict` binary indicator matrix** (shape `(n_samples, n_classes)`) — for MultiLabelBinarizer output

A configurable `PROBA_THRESHOLD = 0.50` controls when a class is considered "active".

## Dataset

The **InSDN** dataset was chosen because it is specifically designed for SDN environments and includes traffic captured from an OVS-based network topology. It contains multiple attack categories relevant to SDN threats:

- DoS / DDoS
- Probe / Port Scanning
- Remote-to-Local (R2L)
- User-to-Root (U2R)
- Botnet traffic

Reference: El-Din Moustafa, N., et al. "InSDN: A Novel SDN Intrusion Detection Dataset." *IEEE Access* (2020).

## Limitations & Future Work

- **Table-miss mode** is not scalable to high-traffic networks — in production, use sampling or dedicated flow export (sFlow/NetFlow/IPFIX)
- **Feature set is minimal** (8 features) — richer features (inter-arrival time, TCP flags, payload entropy) would improve accuracy
- **No active response** — the IDS only detects; future work could install drop/rate-limit rules via the controller on confirmed attacks
- **Single switch topology** — extending to multi-switch topologies would require distributed flow state management
