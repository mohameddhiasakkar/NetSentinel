import json

import pandas as pd
import streamlit as st

from database.storage import (
    get_recent_alerts,
    get_recent_scans,
    get_summary,
    initialize_database,
    save_alerts,
    save_scan,
    save_traffic,
)
from modules.detection_engine import DEFAULT_SENSITIVE_PORTS, detect_threats
from modules.packet_capture import capture_packets, list_interfaces
from modules.report_generator import export_report, generate_report
from modules.scanner import scan_network
from modules.traffic_analyzer import analyze_traffic


st.set_page_config(
    page_title="NetSentinel",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

initialize_database()

st.markdown(
    """
    <style>
    .block-container { padding-top: 1.4rem; padding-bottom: 2rem; }
    .ns-kicker {
        color: #8EA0B8;
        letter-spacing: 0.14em;
        text-transform: uppercase;
        font-size: 0.75rem;
        margin-bottom: 0.2rem;
    }
    .ns-title { font-size: 1.8rem; font-weight: 700; margin: 0; }
    .ns-card {
        background: #162033;
        border: 1px solid #243049;
        border-radius: 14px;
        padding: 0.9rem 1rem 0.7rem;
    }
    .ns-label { color: #8EA0B8; font-size: 0.82rem; }
    .ns-value { font-size: 1.7rem; font-weight: 700; line-height: 1.2; }
    div[data-testid="stSidebar"] { border-right: 1px solid #243049; }
    </style>
    """,
    unsafe_allow_html=True,
)


PORT_PRESETS = {
    "Common services": "22,53,80,443,445,3389,8080",
    "Web only": "80,443,8080,8443",
    "Well-known (1-1024)": "1-1024",
    "Custom": "",
}


def _init_state():
    st.session_state.setdefault("packets", [])
    st.session_state.setdefault("scan_results", [])
    st.session_state.setdefault("scan_target", "")
    st.session_state.setdefault("traffic_stats", {})
    st.session_state.setdefault("alerts", [])
    st.session_state.setdefault("alerts_saved", False)
    st.session_state.setdefault("report_bytes", None)
    st.session_state.setdefault("using_sample", False)


def _sample_session():
    packets = []
    for port in range(20, 42):
        packets.append({
            "timestamp": "sample",
            "source": "10.0.0.8",
            "destination": "10.0.0.1",
            "protocol": "TCP",
            "source_port": 40000 + port,
            "destination_port": port,
            "tcp_flags": "S",
            "size": 60,
        })
    for index in range(4):
        packets.append({
            "timestamp": "sample",
            "source": "10.0.0.15",
            "destination": "10.0.0.1",
            "protocol": "TCP",
            "source_port": 51000 + index,
            "destination_port": 22,
            "tcp_flags": "PA",
            "size": 120,
        })
    packets.append({
        "timestamp": "sample",
        "source": "10.0.0.15",
        "destination": "1.1.1.1",
        "protocol": "UDP",
        "source_port": 53000,
        "destination_port": 53,
        "tcp_flags": None,
        "size": 80,
    })
    st.session_state.packets = packets
    st.session_state.scan_target = "10.0.0.0/24"
    st.session_state.scan_results = [{
        "ip": "10.0.0.1",
        "status": "up",
        "ports": [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": ""},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "version": ""},
        ],
    }]
    st.session_state.traffic_stats = {}
    st.session_state.alerts = []
    st.session_state.alerts_saved = False
    st.session_state.report_bytes = None
    st.session_state.using_sample = True


def _chart(mapping, label):
    if not mapping:
        return None
    frame = pd.DataFrame({label: list(mapping.keys()), "count": list(mapping.values())})
    return frame.sort_values("count", ascending=False)


def _hosts_frame(results):
    rows = []
    for host in results:
        ports = host.get("ports") or []
        open_ports = [port for port in ports if port.get("state") == "open"]
        services = ", ".join(
            f"{port['port']}/{port.get('service') or 'unknown'}"
            for port in open_ports
        )
        rows.append({
            "IP": host.get("ip"),
            "Status": host.get("status"),
            "Open ports": len(open_ports),
            "Services": services or "—",
        })
    return pd.DataFrame(rows)


def _render_alerts(alerts):
    if not alerts:
        st.info("No alerts for this capture.")
        return

    for alert in alerts:
        severity = alert.get("severity", "LOW")
        text = f"{severity} · {alert.get('source_ip') or 'unknown'} — {alert.get('description')}"
        if severity == "HIGH":
            st.error(text)
        elif severity == "MEDIUM":
            st.warning(text)
        else:
            st.info(text)


def page_dashboard():
    summary = get_summary()
    st.markdown('<div class="ns-kicker">Overview</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Security dashboard</p>', unsafe_allow_html=True)
    st.caption("Live session on the left of each pair, stored history on the right.")

    cards = [
        ("Hosts this session", len(st.session_state.scan_results), f"{summary['scans']} scans stored"),
        ("Packets this session", len(st.session_state.packets), f"{summary['traffic_runs']} analyses stored"),
        ("Alerts this session", len(st.session_state.alerts), f"{summary['alerts']} alerts stored"),
        ("High severity stored", summary["high"], f"{summary['medium']} medium · {summary['low']} low"),
    ]
    columns = st.columns(4)
    for column, (label, value, detail) in zip(columns, cards):
        column.markdown(
            f"""
            <div class="ns-card">
              <div class="ns-label">{label}</div>
              <div class="ns-value">{value}</div>
              <div class="ns-label">{detail}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    left, right = st.columns(2)
    with left:
        st.subheader("Recent alerts")
        alerts = get_recent_alerts(20)
        if alerts:
            st.dataframe(pd.DataFrame(alerts), use_container_width=True, hide_index=True)
        else:
            st.info("No stored alerts yet. Run threat detection after a capture.")

    with right:
        st.subheader("Recent scans")
        scans = get_recent_scans(8)
        if scans:
            st.dataframe(
                pd.DataFrame([
                    {
                        "When": scan["created_at"],
                        "Target": scan["target"],
                        "Hosts": len(json.loads(scan["results"])),
                    }
                    for scan in scans
                ]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No scans stored yet.")

    if st.session_state.traffic_stats:
        st.subheader("Latest protocol mix")
        chart = _chart(st.session_state.traffic_stats.get("protocols"), "protocol")
        if chart is not None:
            st.bar_chart(chart, x="protocol", y="count", use_container_width=True)


def page_start():
    st.markdown('<div class="ns-kicker">Start here</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">How NetSentinel works</p>', unsafe_allow_html=True)
    st.write(
        "NetSentinel is a general network monitoring dashboard. "
        "It discovers hosts, captures packet metadata, reviews traffic, "
        "flags unusual activity, and exports a report."
    )
    st.caption("User: Mohamed Dhia Sakkar · All rights reserved")

    if st.button("Load sample session", type="primary"):
        _sample_session()
        st.success("Sample session loaded.")

    if st.session_state.using_sample:
        st.caption("Sample data is loaded for this session.")


def page_scanner():
    st.markdown('<div class="ns-kicker">Discovery</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Network scanner</p>', unsafe_allow_html=True)
    st.caption("Scans stay on private addresses and networks no larger than a /16.")

    target = st.text_input(
        "Private network target",
        value=st.session_state.scan_target,
        placeholder="192.168.1.0/24 or 192.168.1.20",
    )
    preset = st.selectbox("Port preset", list(PORT_PRESETS))
    ports = PORT_PRESETS[preset] or st.text_input(
        "Custom ports",
        value="22,80,443",
        help="Examples: 22,80,443 or 1-1024 or 80,443,8000-8100",
    )
    detailed = st.checkbox("Look up service versions (slower)")
    timeout = st.slider("Scan time limit (seconds)", min_value=30, max_value=900, value=180, step=30)

    if st.button("Start scan", type="primary"):
        try:
            with st.spinner("Scanning the private network..."):
                results = scan_network(target, ports, detailed=detailed, timeout=int(timeout))
            st.session_state.scan_results = results
            st.session_state.scan_target = target.strip()
            st.session_state.using_sample = False
            save_scan(st.session_state.scan_target, results)
            st.success(f"Discovered {len(results)} host(s).")
        except Exception as error:
            st.error(str(error))

    results = st.session_state.scan_results
    if not results:
        return

    st.dataframe(_hosts_frame(results), use_container_width=True, hide_index=True)
    for host in results:
        ports_found = host.get("ports") or []
        label = f"{host.get('ip')} · {host.get('status')} · {len(ports_found)} port(s)"
        with st.expander(label):
            if ports_found:
                st.dataframe(pd.DataFrame(ports_found), use_container_width=True, hide_index=True)
            else:
                st.caption("No port details returned for this host.")


def page_capture():
    st.markdown('<div class="ns-kicker">Capture</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Packet capture</p>', unsafe_allow_html=True)
    st.caption("Only packet metadata is kept: addresses, ports, flags, and size.")

    interfaces = list_interfaces()
    options = ["Default interface"] + interfaces
    selected = st.selectbox("Network interface", options)
    protocol = st.selectbox("Traffic to keep", ["all", "tcp", "udp", "icmp"])
    use_port = st.checkbox("Only one port")
    port = st.number_input("Port", min_value=1, max_value=65535, value=443, disabled=not use_port)
    count = st.number_input("Maximum packets", min_value=1, max_value=10000, value=100)
    timeout = st.number_input("Capture timeout (seconds)", min_value=1, max_value=300, value=30)

    capture_col, sample_col = st.columns(2)
    start_capture = capture_col.button("Start capture", type="primary")
    if sample_col.button("Use sample packets instead"):
        _sample_session()
        st.success("Sample packets loaded. You can analyze them without capturing.")

    if start_capture:
        interface = None if selected == "Default interface" else selected
        try:
            with st.spinner(f"Capturing on {selected}..."):
                packets = capture_packets(
                    interface=interface,
                    count=int(count),
                    timeout=int(timeout),
                    protocol=protocol,
                    port=int(port) if use_port else None,
                )
            st.session_state.packets = packets
            st.session_state.traffic_stats = {}
            st.session_state.alerts = []
            st.session_state.alerts_saved = False
            st.session_state.report_bytes = None
            st.session_state.using_sample = False
            st.success(f"Captured {len(packets)} IP packet(s).")
        except Exception as error:
            st.error(str(error))

    packets = st.session_state.packets
    if not packets:
        if not interfaces:
            st.warning("No network interfaces were found besides loopback.")
        return

    frame = pd.DataFrame(packets)
    protocol_counts = frame["protocol"].value_counts()
    columns = st.columns(3)
    columns[0].metric("Packets", len(frame))
    columns[1].metric("Protocols", protocol_counts.size)
    columns[2].metric("Bytes", int(frame["size"].sum()))
    st.dataframe(frame, use_container_width=True, hide_index=True)


def page_analysis():
    st.markdown('<div class="ns-kicker">Analysis</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Traffic analysis</p>', unsafe_allow_html=True)

    if not st.session_state.packets:
        st.info("Capture packets first.")
        return

    stats = analyze_traffic(st.session_state.packets)
    st.session_state.traffic_stats = stats

    columns = st.columns(2)
    columns[0].metric("Total packets", stats["total_packets"])
    columns[1].metric("Total bytes", stats["total_bytes"])

    charts = [
        ("Protocols", "protocols", "protocol"),
        ("Top source IPs", "top_sources", "source"),
        ("Top destination IPs", "top_destinations", "destination"),
        ("Destination ports", "top_ports", "port"),
    ]
    left, right = st.columns(2)
    for index, (title, key, label) in enumerate(charts):
        column = left if index % 2 == 0 else right
        with column:
            st.subheader(title)
            chart = _chart(stats.get(key) or {}, label)
            if chart is None:
                st.caption("Nothing to chart.")
            else:
                st.bar_chart(chart, x=label, y="count", use_container_width=True)

    if st.button("Save traffic analysis"):
        save_traffic(st.session_state.packets, stats)
        st.success("Traffic analysis saved.")


def page_detection():
    st.markdown('<div class="ns-kicker">Detection</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Threat detection</p>', unsafe_allow_html=True)
    st.caption(
        "Each rule is optional. Lower a threshold to make it stricter, "
        "or raise it so only louder activity is flagged."
    )

    with st.expander("Detection rules", expanded=True):
        volume = st.number_input("Packets from one source", min_value=1, value=500)
        ports_limit = st.number_input("Distinct destination ports", min_value=1, value=20)
        hosts_limit = st.number_input("Distinct destinations", min_value=1, value=50)
        extra = st.text_input(
            "Extra ports to watch",
            placeholder="21,25,3306",
            help="Added to " + ", ".join(
                f"{name} ({port})" for port, name in DEFAULT_SENSITIVE_PORTS.items()
            ),
        )

    if st.button("Analyze captured traffic", type="primary"):
        if not st.session_state.packets:
            st.warning("Capture packets, or load the sample, before running detection.")
        else:
            try:
                watched = {}
                raw_extra = extra.strip()
                if raw_extra:
                    for piece in raw_extra.split(","):
                        piece = piece.strip()
                        if not piece:
                            continue
                        number = int(piece)
                        if number < 1 or number > 65535:
                            raise ValueError(f"Port {piece} is outside 1-65535.")
                        watched[number] = f"port {number}"
                st.session_state.alerts = detect_threats(
                    st.session_state.packets,
                    volume_threshold=int(volume),
                    port_threshold=int(ports_limit),
                    host_threshold=int(hosts_limit),
                    sensitive_ports=watched,
                )
                st.session_state.alerts_saved = False
                saved_count = save_alerts(st.session_state.alerts)
                st.session_state.alerts_saved = True
                st.session_state.report_bytes = None
                st.success(
                    f"Analysis finished with {len(st.session_state.alerts)} alert(s); "
                    f"{saved_count} saved to history."
                )
            except ValueError as error:
                st.error(
                    "Could not complete detection. Check the extra-port values "
                    f"and try again. Details: {error}"
                )
            except Exception as error:
                st.error(f"Could not complete detection or save its results: {error}")
            except Exception as error:
                st.error(f"Could not complete detection or save its alerts: {error}")

    alerts = st.session_state.alerts
    _render_alerts(alerts)

    if alerts and st.session_state.alerts_saved:
        st.caption("These alerts were saved to stored history automatically.")


def page_reports():
    st.markdown('<div class="ns-kicker">Export</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Security report</p>', unsafe_allow_html=True)

    if st.button("Generate report", type="primary"):
        try:
            stats = st.session_state.traffic_stats or analyze_traffic(st.session_state.packets)
            st.session_state.traffic_stats = stats
            report = generate_report(
                st.session_state.scan_results,
                stats,
                st.session_state.alerts,
            )
            report_path = export_report(report)
            st.session_state.report_bytes = json.dumps(
                report, indent=4, ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
            st.success("Report generated successfully.")
            st.caption(f"Saved report: {report_path}")
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            st.session_state.report_bytes = None
            st.error(f"Could not generate report: {error}")

    report_bytes = st.session_state.report_bytes
    if not report_bytes:
        st.info("Generate a report from the current scan, capture, and alerts.")
        return

    report = json.loads(report_bytes.decode("utf-8"))
    summary = report["summary"]
    columns = st.columns(3)
    columns[0].metric("Hosts", summary["discovered_hosts"])
    columns[1].metric("Packets", summary["captured_packets"])
    columns[2].metric("Alerts", summary["total_alerts"])
    st.download_button(
        "Download JSON report",
        data=report_bytes,
        file_name="netsentinel_report.json",
        mime="application/json",
    )


_init_state()

with st.sidebar:
    st.markdown("### 🛡️ NetSentinel")
    st.caption("Mohamed Dhia Sakkar · All rights reserved")
    page = st.radio(
        "Module",
        [
            "Start here",
            "Dashboard",
            "Network scanner",
            "Packet capture",
            "Traffic analysis",
            "Threat detection",
            "Reports",
        ],
        label_visibility="collapsed",
    )
    st.divider()
    summary = get_summary()
    st.caption(
        f"Stored · {summary['scans']} scans · {summary['alerts']} alerts · "
        f"{len(list_interfaces())} interfaces"
    )

pages = {
    "Start here": page_start,
    "Dashboard": page_dashboard,
    "Network scanner": page_scanner,
    "Packet capture": page_capture,
    "Traffic analysis": page_analysis,
    "Threat detection": page_detection,
    "Reports": page_reports,
}
pages[page]()
