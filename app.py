
import streamlit as st
import pandas as pd

from database.storage import (
    initialize_database,
    save_scan,
    save_traffic,
    save_alert,
    get_recent_alerts
)

from modules.scanner import scan_network
from modules.packet_capture import capture_packets
from modules.traffic_analyzer import analyze_traffic
from modules.detection_engine import detect_threats
from modules.report_generator import generate_report, export_report


st.set_page_config(
    page_title="NetSentinel",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()

st.title("🛡️ NetSentinel")
st.caption("Network Monitoring & Threat Detection Platform")

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Module",
    [
        "Dashboard",
        "Network Scanner",
        "Packet Capture",
        "Traffic Analysis",
        "Threat Detection",
        "Reports"
    ]
)

if "packets" not in st.session_state:
    st.session_state.packets = []

if "scan_results" not in st.session_state:
    st.session_state.scan_results = []

if "traffic_stats" not in st.session_state:
    st.session_state.traffic_stats = {}

if "alerts" not in st.session_state:
    st.session_state.alerts = []


if page == "Dashboard":

    st.subheader("Security Overview")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Discovered Hosts",
        len(st.session_state.scan_results)
    )

    col2.metric(
        "Captured Packets",
        len(st.session_state.packets)
    )

    col3.metric(
        "Security Alerts",
        len(st.session_state.alerts)
    )

    st.subheader("Recent Security Alerts")

    alerts = get_recent_alerts()

    if alerts:
        st.dataframe(pd.DataFrame(alerts), use_container_width=True)
    else:
        st.info("No stored alerts yet.")


elif page == "Network Scanner":

    st.subheader("Network Discovery")

    target = st.text_input(
        "Private network target",
        placeholder="192.168.0.0/24"
    )

    ports = st.text_input("Ports", value="1-1024")

    if st.button("Start Network Scan"):

        try:
            with st.spinner("Scanning authorized network..."):
                results = scan_network(target, ports)

            st.session_state.scan_results = results
            save_scan(target, results)

            st.success(f"Discovered {len(results)} hosts.")

        except Exception as error:
            st.error(str(error))

    if st.session_state.scan_results:
        st.json(st.session_state.scan_results)


elif page == "Packet Capture":

    st.subheader("Network Packet Capture")

    interface = st.text_input(
        "Network interface",
        placeholder="wlp3s0"
    )

    count = st.number_input(
        "Maximum packets",
        min_value=1,
        max_value=10000,
        value=100
    )

    timeout = st.number_input(
        "Capture timeout (seconds)",
        min_value=1,
        max_value=120,
        value=30
    )

    if st.button("Start Capture"):

        try:
            with st.spinner("Capturing packet metadata..."):
                packets = capture_packets(
                    interface=interface or None,
                    count=int(count),
                    timeout=int(timeout)
                )

            st.session_state.packets = packets

            st.success(f"Captured {len(packets)} packets.")

        except Exception as error:
            st.error(str(error))

    if st.session_state.packets:
        st.dataframe(
            pd.DataFrame(st.session_state.packets),
            use_container_width=True
        )


elif page == "Traffic Analysis":

    st.subheader("Traffic Analysis")

    if st.session_state.packets:

        stats = analyze_traffic(st.session_state.packets)
        st.session_state.traffic_stats = stats

        col1, col2 = st.columns(2)

        col1.metric("Total Packets", stats["total_packets"])
        col2.metric("Total Bytes", stats["total_bytes"])

        st.subheader("Protocol Distribution")
        st.bar_chart(stats["protocols"])

        st.subheader("Top Source IPs")
        st.bar_chart(stats["top_sources"])

        st.subheader("Destination Ports")
        st.bar_chart(stats["top_ports"])

        if st.button("Save Traffic Analysis"):
            save_traffic(st.session_state.packets, stats)
            st.success("Traffic analysis saved.")

    else:
        st.info("Capture packets first.")


elif page == "Threat Detection":

    st.subheader("Threat Detection Engine")

    if st.button("Analyze Captured Traffic"):

        if not st.session_state.packets:
            st.warning("Capture packets before running detection.")

        else:
            alerts = detect_threats(st.session_state.packets)

            st.session_state.alerts = alerts

            for alert in alerts:
                save_alert(
                    alert["severity"],
                    alert["description"],
                    alert["source_ip"]
                )

            st.success(f"Analysis completed: {len(alerts)} alerts.")

    for alert in st.session_state.alerts:

        severity = alert["severity"]

        if severity == "HIGH":
            st.error(alert["description"])

        elif severity == "MEDIUM":
            st.warning(alert["description"])

        else:
            st.info(alert["description"])


elif page == "Reports":

    st.subheader("Security Reports")

    if st.button("Generate JSON Report"):

        stats = (
            st.session_state.traffic_stats
            or analyze_traffic(st.session_state.packets)
        )

        report = generate_report(
            st.session_state.scan_results,
            stats,
            st.session_state.alerts
        )

        path = export_report(report)

        with open(path, "rb") as file:
            st.download_button(
                "Download Security Report",
                data=file,
                file_name="netsentinel_report.json",
                mime="application/json"
            )

        st.success("Report generated.")
