import html
import json
import platform
import socket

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
from modules.network_overview_demo import page_network_overview_demo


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
    :root { --ns-accent:#55D6BE; --ns-muted:#91A4BD; --ns-border:rgba(148,163,184,.16); }
    .block-container { max-width:1480px; padding-top:1.8rem; padding-bottom:3rem; }
    [data-testid="stSidebar"] { background:linear-gradient(180deg,#101C2F 0%,#0B1423 100%); border-right:1px solid var(--ns-border); }
    [data-testid="stSidebar"] [data-testid="stRadio"] label { border-radius:10px; padding:.28rem .45rem; }
    .ns-brand { font-size:1.25rem; font-weight:800; letter-spacing:-.03em; margin-bottom:.15rem; }
    .ns-brand span { color:var(--ns-accent); }
    .ns-kicker { display:inline-block; color:var(--ns-accent); background:rgba(85,214,190,.10); border:1px solid rgba(85,214,190,.20); border-radius:999px; letter-spacing:.10em; text-transform:uppercase; font-size:.68rem; font-weight:700; padding:.28rem .65rem; margin-bottom:.7rem; }
    .ns-title { font-size:clamp(1.8rem,3vw,2.5rem); font-weight:800; letter-spacing:-.045em; line-height:1.12; margin:0 0 .35rem 0; }
    .ns-hero { background:linear-gradient(125deg,#172D45 0%,#163B4A 58%,#174B4C 100%); border:1px solid rgba(85,214,190,.20); border-radius:22px; padding:1.7rem 1.8rem; margin:.4rem 0 1.3rem 0; }
    .ns-hero h2 { font-size:clamp(1.65rem,3vw,2.35rem); line-height:1.12; letter-spacing:-.04em; margin:0 0 .6rem 0; color:#F4FBFF; }
    .ns-hero p { color:#C5D9E5; font-size:1rem; max-width:760px; margin:0; }
    .ns-card { background:linear-gradient(155deg,#17283E 0%,#111E31 100%); border:1px solid var(--ns-border); border-radius:16px; padding:1rem 1.05rem; min-height:112px; }
    .ns-panel { background:linear-gradient(155deg,#17283E 0%,#111E31 100%); border:1px solid var(--ns-border); border-radius:16px; padding:1.1rem 1.2rem; min-height:145px; }
    .ns-panel-heading { color:var(--ns-muted); font-size:.84rem; font-weight:650; }
    .ns-placeholder-value { color:#F4F8FC; font-size:1.35rem; font-weight:750; margin:.55rem 0 .35rem; }
    .ns-panel-note { color:var(--ns-muted); font-size:.82rem; line-height:1.5; }
    .ns-panel, .ns-card { overflow-wrap:anywhere; }
    @media (max-width: 700px) {
      .block-container { padding-left:1rem; padding-right:1rem; padding-top:1rem; }
      .ns-hero { padding:1.2rem; border-radius:16px; }
      .ns-panel { min-height:unset; }
    }
    .ns-label { color:var(--ns-muted); font-size:.82rem; }
    .ns-value { font-size:1.85rem; font-weight:800; line-height:1.25; color:#F4F8FC; margin:.18rem 0; }
    .ns-step { background:rgba(20,34,56,.72); border:1px solid var(--ns-border); border-radius:15px; padding:1rem; min-height:130px; }
    .ns-step strong { color:#F4F8FC; }
    div[data-testid="stMetric"] { background:rgba(20,34,56,.72); border:1px solid var(--ns-border); border-radius:14px; padding:.85rem 1rem; }
    .stButton > button, .stDownloadButton > button { border-radius:11px; font-weight:650; min-height:2.7rem; }
    .stButton > button[kind="primary"] { box-shadow:0 5px 18px rgba(85,214,190,.13); }
    div[data-testid="stAlert"] { border-radius:12px; }
    div[data-testid="stDataFrame"] { border:1px solid var(--ns-border); border-radius:12px; overflow:hidden; }
    hr { border-color:var(--ns-border); }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
    /* NetSentinel visual refresh */
    :root { --ns-bg:#080f1c; --ns-surface:#101d30; --ns-line:rgba(148,163,184,.13); }
    [data-testid="stAppViewContainer"] { background:radial-gradient(ellipse at 78% 0%,rgba(23,75,92,.22),transparent 34%),linear-gradient(180deg,#091321 0%,#0a1423 100%); }
    [data-testid="stHeader"] { background:rgba(8,15,28,.78); }
    .block-container { max-width:1560px; padding-top:1.35rem; }
    [data-testid="stSidebar"] { background:linear-gradient(180deg,#0d1a2b 0%,#081321 100%); border-right:1px solid rgba(85,214,190,.13); }
    [data-testid="stSidebar"] [data-testid="stRadio"] > div { gap:.3rem; }
    [data-testid="stSidebar"] [data-testid="stRadio"] label { padding:.55rem .7rem; border:1px solid transparent; transition:all .18s ease; }
    [data-testid="stSidebar"] [data-testid="stRadio"] label:hover { background:rgba(85,214,190,.07); border-color:rgba(85,214,190,.15); }
    .ns-livebar { display:flex; align-items:center; gap:.65rem; padding:.72rem 1rem; margin:.25rem 0 1.25rem; border:1px solid rgba(85,214,190,.18); border-radius:13px; background:linear-gradient(100deg,rgba(19,55,66,.55),rgba(16,29,48,.72)); color:#c4d7e4; font-size:.82rem; }
    .ns-live-dot { width:8px; height:8px; flex:0 0 8px; border-radius:50%; background:#55d6be; box-shadow:0 0 0 4px rgba(85,214,190,.12),0 0 15px rgba(85,214,190,.65); animation:ns-pulse 1.8s infinite; }
    @keyframes ns-pulse { 0%,100% { box-shadow:0 0 0 3px rgba(85,214,190,.10),0 0 10px rgba(85,214,190,.45); } 50% { box-shadow:0 0 0 7px rgba(85,214,190,.04),0 0 19px rgba(85,214,190,.75); } }
    .ns-live-spacer { flex:1; }
    .ns-live-tag { color:#65e0c7; font-weight:750; letter-spacing:.08em; font-size:.68rem; }
    .ns-card,.ns-panel,.ns-step { box-shadow:0 10px 28px rgba(0,0,0,.13); transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease; }
    .ns-card:hover,.ns-panel:hover,.ns-step:hover { transform:translateY(-2px); border-color:rgba(85,214,190,.28); box-shadow:0 14px 34px rgba(0,0,0,.22); }
    .ns-card { background:linear-gradient(145deg,rgba(25,44,66,.96),rgba(14,27,45,.98)); }
    .ns-panel { background:linear-gradient(145deg,rgba(23,43,64,.96),rgba(13,26,43,.98)); }
    div[data-testid="stMetric"] { background:linear-gradient(145deg,rgba(24,44,66,.92),rgba(13,26,43,.96)); border:1px solid var(--ns-line); box-shadow:0 8px 24px rgba(0,0,0,.12); }
    div[data-testid="stMetric"] label { color:#91a9c0; }
    .stButton > button,.stDownloadButton > button { border:1px solid rgba(85,214,190,.2); transition:all .18s ease; }
    .stButton > button:hover,.stDownloadButton > button:hover { border-color:rgba(85,214,190,.65); box-shadow:0 0 0 3px rgba(85,214,190,.08); transform:translateY(-1px); }
    div[data-testid="stDataFrame"] { background:rgba(13,26,43,.7); }
    h1,h2,h3 { letter-spacing:-.035em; }
    @media (prefers-reduced-motion: reduce) { .ns-live-dot { animation:none; } .ns-card,.ns-panel,.ns-step { transition:none; } }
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
    st.session_state.setdefault("nav_page", "Dashboard")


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
    """Show real local host metadata and persisted application history."""
    summary = get_summary()

    try:
        hostname = html.escape(socket.gethostname() or "Unavailable")
    except OSError:
        hostname = "Unavailable"

    operating_system = html.escape(f"{platform.system()} {platform.release()}".strip())
    architecture = html.escape(platform.machine() or "Unknown")
    python_version = html.escape(platform.python_version())

    st.markdown(
        '<div class="ns-livebar"><span class="ns-live-dot"></span>'
        '<span class="ns-live-tag">SESSION ACTIVE</span>'
        '<span class="ns-live-spacer"></span>'
        '<span>LOCAL-FIRST · READ-ONLY COMPUTER STATUS</span></div>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="ns-kicker">LOCAL WORKSPACE</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Your computer at a glance</p>', unsafe_allow_html=True)
    st.caption(
        "This dashboard reads basic information from the computer running NetSentinel "
        "and displays actual records saved by this installation."
    )

    if st.session_state.using_sample:
        st.warning("Sample workspace active. Session examples are simulated and are not live network data.")
    else:
        st.success("Local workspace ready. Computer details are read automatically.")

    st.markdown("### Application history")
    cards = [
        ("Saved scans", summary["scans"], "Stored in this installation"),
        ("Traffic analyses", summary["traffic_runs"], "Saved analysis records"),
        ("Saved alerts", summary["alerts"], "Stored detection records"),
        ("High severity alerts", summary["high"], f'{summary["medium"]} medium · {summary["low"]} low'),
    ]
    columns = st.columns(4)
    for column, (label, value, detail) in zip(columns, cards):
        column.markdown(
            f"""
            <div class="ns-card">
              <div class="ns-label">{label}</div>
              <div class="ns-value">{value:,}</div>
              <div class="ns-label">{detail}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("### This computer")
    computer_left, computer_right = st.columns(2)
    with computer_left:
        st.markdown(
            f"""
            <div class="ns-panel">
              <div class="ns-panel-heading">Computer name</div>
              <div class="ns-placeholder-value">{hostname}</div>
              <div class="ns-panel-note">Read from the local operating system.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with computer_right:
        st.markdown(
            f"""
            <div class="ns-panel">
              <div class="ns-panel-heading">Operating system</div>
              <div class="ns-placeholder-value">{operating_system}</div>
              <div class="ns-panel-note">Architecture: {architecture} · Python: {python_version}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.info(
        "This is a local computer overview, not a live network monitor. "
        "It does not invent device names or counts, and it does not display your "
        "private IP address, MAC address, or Wi-Fi name."
    )

    st.markdown("### Recent activity")
    left, right = st.columns(2)
    with left:
        st.markdown("**Recent alerts**")
        recent_alerts = get_recent_alerts(8)
        if recent_alerts:
            st.dataframe(pd.DataFrame(recent_alerts), use_container_width=True, hide_index=True)
        else:
            st.caption("No saved alerts yet.")
    with right:
        st.markdown("**Recent scans**")
        scans = get_recent_scans(8)
        if scans:
            st.dataframe(
                pd.DataFrame([
                    {
                        "When": scan["created_at"],
                        "Target": scan["target"],
                        "Hosts recorded": len(json.loads(scan["results"])),
                    }
                    for scan in scans
                ]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("No saved scans yet.")

    if st.session_state.traffic_stats:
        st.markdown("### Current session protocol summary")
        chart = _chart(st.session_state.traffic_stats.get("protocols"), "protocol")
        if chart is not None:
            st.bar_chart(chart, x="protocol", y="count", use_container_width=True)


def page_start():
    st.markdown('<div class="ns-kicker">Welcome to NetSentinel</div>', unsafe_allow_html=True)
    st.markdown(
        """
        <section class="ns-hero">
            <h2>Your network. Your visibility. One workspace.</h2>
            <p>
                Explore network activity, review traffic insights, understand alerts,
                and create clear reports from one friendly dashboard.
            </p>
        </section>
        """,
        unsafe_allow_html=True,
    )

    action_col, info_col = st.columns([1.05, 1.4], gap="large")
    with action_col:
        st.subheader("Get started")
        st.write("New here? Load a sample session to explore the app without live capture.")
        if st.button("Load sample workspace", type="primary", use_container_width=True):
            _sample_session()
            st.success("Sample workspace is ready. Open Dashboard or Threat detection.")
        if st.session_state.using_sample:
            st.caption("Sample data is active in this browser session.")
    with info_col:
        st.subheader("A simple workflow")
        steps = st.columns(3)
        for column, number, heading, detail in [
            (steps[0], "01", "Collect", "Use sample data or an available local feature."),
            (steps[1], "02", "Understand", "Review traffic summaries and detection results."),
            (steps[2], "03", "Share", "Generate a JSON report for your records."),
        ]:
            column.markdown(
                f'<div class="ns-step"><span class="ns-kicker">{number}</span>'
                f'<br><strong>{heading}</strong><p>{detail}</p></div>',
                unsafe_allow_html=True,
            )

    st.divider()
    st.caption("NetSentinel · A local-first network monitoring workspace")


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
    st.markdown(
        '<div class="ns-brand">🛡️ Net<span>Sentinel</span></div>',
        unsafe_allow_html=True,
    )
    st.caption("Network visibility, made clearer.")
    st.divider()
    page = st.radio(
        "WORKSPACE",
        [
            "Dashboard",
            "This computer",
            "Network scanner",
            "Packet capture",
            "Traffic analysis",
            "Threat detection",
            "Reports",
        ],
        key="nav_page",
        label_visibility="collapsed",
    )
    st.markdown(
        '<a href="https://mohamed-dhia-sakkar-portfolio.onrender.com/#home" '
        'target="_blank" rel="noopener noreferrer">🌐 My Portfolio ↗</a>',
        unsafe_allow_html=True,
    )
    st.divider()
    summary = get_summary()
    st.caption("STORED HISTORY")
    st.caption(f"{summary['scans']} scans · {summary['alerts']} alerts")
    st.caption("When launched locally, data is stored on this computer.")

pages = {
    "Dashboard": page_dashboard,
    "This computer": page_network_overview_demo,
    "Network scanner": page_scanner,
    "Packet capture": page_capture,
    "Traffic analysis": page_analysis,
    "Threat detection": page_detection,
    "Reports": page_reports,
}
pages[page]()


# Presentation-only refinement: consistent visual hierarchy and responsive layout.
st.markdown("""
<style>
:root {
  --ns-bg: #0b1120;
  --ns-panel: #111c2f;
  --ns-panel-soft: #152238;
  --ns-border: rgba(148, 163, 184, .16);
  --ns-text: #e6edf7;
  --ns-muted: #91a1b8;
  --ns-accent: #38bdf8;
}
.stApp {
  background:
    radial-gradient(ellipse at 12% 0%, rgba(14, 165, 233, .10), transparent 34%),
    linear-gradient(180deg, #0b1120 0%, #0d1627 100%);
  color: var(--ns-text);
}
[data-testid="stHeader"] { background: rgba(11, 17, 32, .72); }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0d1729 0%, #101d32 100%);
  border-right: 1px solid var(--ns-border);
}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {
  color: var(--ns-muted);
}
[data-testid="stSidebar"] [role="radiogroup"] { gap: .35rem; }
[data-testid="stSidebar"] [role="radiogroup"] label {
  padding: .58rem .72rem;
  border: 1px solid transparent;
  border-radius: 10px;
  transition: background .18s ease, border-color .18s ease;
}
[data-testid="stSidebar"] [role="radiogroup"] label:hover {
  background: rgba(56, 189, 248, .08);
  border-color: var(--ns-border);
}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
  background: rgba(14, 165, 233, .13);
  border-color: rgba(56, 189, 248, .28);
}
.block-container {
  max-width: 1440px;
  padding-top: 2.1rem;
  padding-bottom: 3rem;
}
h1, h2, h3 { letter-spacing: -.025em; color: var(--ns-text); }
h1 { font-weight: 750; }
h2, h3 { font-weight: 680; }
.ns-title {
  font-size: clamp(1.8rem, 3vw, 2.45rem);
  line-height: 1.12;
  font-weight: 780;
  letter-spacing: -.045em;
  color: #f1f6ff;
  margin: .2rem 0 1.25rem;
}
.ns-kicker {
  color: var(--ns-accent);
  text-transform: uppercase;
  font-size: .72rem;
  font-weight: 750;
  letter-spacing: .14em;
  margin-bottom: .45rem;
}
[data-testid="stMetric"] {
  background: linear-gradient(145deg, rgba(21, 34, 56, .94), rgba(16, 28, 47, .94));
  border: 1px solid var(--ns-border);
  border-radius: 15px;
  padding: 1rem 1.05rem;
  box-shadow: 0 10px 28px rgba(0, 0, 0, .12);
}
[data-testid="stMetricLabel"] { color: var(--ns-muted); }
[data-testid="stMetricValue"] { color: #f3f7ff; font-weight: 760; }
div[data-testid="stVerticalBlockBorderWrapper"] {
  border-color: var(--ns-border);
  border-radius: 15px;
}
[data-testid="stDataFrame"], [data-testid="stTable"] {
  border: 1px solid var(--ns-border);
  border-radius: 12px;
  overflow: hidden;
}
.stButton > button, .stDownloadButton > button {
  border-radius: 10px;
  min-height: 2.65rem;
  font-weight: 650;
  transition: transform .15s ease, box-shadow .15s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  transform: translateY(-1px);
  box-shadow: 0 8px 20px rgba(2, 132, 199, .16);
}
.stTextInput input, .stNumberInput input, .stSelectbox [data-baseweb="select"],
.stTextArea textarea {
  border-radius: 10px;
}
[data-testid="stAlert"] { border-radius: 12px; }
hr { border-color: var(--ns-border); }
small, [data-testid="stCaptionContainer"] { color: var(--ns-muted); }
@media (max-width: 760px) {
  .block-container { padding: 1.25rem 1rem 2rem; }
  [data-testid="stMetric"] { padding: .8rem; }
  .ns-title { margin-bottom: 1rem; }
}
</style>
""", unsafe_allow_html=True)
