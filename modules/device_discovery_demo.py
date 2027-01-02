"""Clearly labelled, non-networking device-discovery UI demo.

This page uses documentation-only example addresses and never probes a network.
"""
import pandas as pd
import streamlit as st


DEMO_DEVICES = [
    {"IP address": "192.0.2.10", "Hostname": "router.example.invalid", "Device type": "Router", "Status": "Example", "Source": "Simulated"},
    {"IP address": "192.0.2.21", "Hostname": "laptop.example.invalid", "Device type": "Laptop", "Status": "Example", "Source": "Simulated"},
    {"IP address": "198.51.100.14", "Hostname": "phone.example.invalid", "Device type": "Mobile", "Status": "Example", "Source": "Simulated"},
    {"IP address": "203.0.113.8", "Hostname": "printer.example.invalid", "Device type": "Printer", "Status": "Example", "Source": "Simulated"},
]


def page_device_discovery_demo():
    st.markdown('<div class="ns-kicker">DEVICE DISCOVERY · DEMO</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Device discovery</p>', unsafe_allow_html=True)
    st.warning(
        "**DEMO MODE — NOT A REAL NETWORK SCAN.** "
        "The addresses and hostnames below are documentation examples. "
        "This page does not run Nmap, send packets, or discover devices."
    )

    st.caption("Preview the discovery workflow and dashboard layout without contacting any network.")

    if "ns_demo_discovery_results" not in st.session_state:
        st.session_state.ns_demo_discovery_results = []

    run_col, clear_col = st.columns([1, 1])
    run_demo = run_col.button("▶ Run demo discovery", type="primary", use_container_width=True)
    clear_demo = clear_col.button("Clear demo results", use_container_width=True)

    if clear_demo:
        st.session_state.ns_demo_discovery_results = []
        st.rerun()

    if run_demo:
        progress = st.progress(0, text="Preparing simulated results…")
        for value, message in [
            (25, "Loading example network profile…"),
            (55, "Building example device records…"),
            (85, "Preparing dashboard table…"),
            (100, "Demo complete — no network activity occurred."),
        ]:
            progress.progress(value, text=message)
        st.session_state.ns_demo_discovery_results = [dict(row) for row in DEMO_DEVICES]
        st.success("Demo results loaded. These are simulated examples, not detected devices.")

    results = st.session_state.ns_demo_discovery_results
    if not results:
        st.info("No demo results loaded. Select **Run demo discovery** to preview the interface.")
        st.metric("Example devices", "—")
        return

    st.markdown("### Discovery summary")
    a, b, c = st.columns(3)
    a.metric("Example devices", len(results))
    b.metric("Real devices detected", "0")
    c.metric("Network requests sent", "0")

    st.markdown("### Example device inventory")
    frame = pd.DataFrame(results)
    st.dataframe(frame, use_container_width=True, hide_index=True)

    st.download_button(
        "Export demo CSV",
        data=frame.to_csv(index=False).encode("utf-8"),
        file_name="netsentinel_demo_devices.csv",
        mime="text/csv",
        use_container_width=True,
    )
    with st.expander("What this demo does"):
        st.markdown(
            "- Shows the intended discovery workflow and results table.\n"
            "- Uses only reserved documentation IP ranges and example.invalid hostnames.\n"
            "- Does not invoke Nmap or any scanner module.\n"
            "- Does not collect, store, or identify other devices.\n"
            "- Demo records remain in the current Streamlit session."
        )
