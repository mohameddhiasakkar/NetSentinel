"""Privacy-conscious local computer overview and manual device inventory.

This page intentionally does not inspect Wi-Fi, read network addresses, discover
hosts, scan ports, or capture packets. Device entries are supplied by the user
and remain in the current Streamlit session.
"""

import platform
import socket

import pandas as pd
import streamlit as st


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">LOCAL WORKSPACE</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption(
        "A privacy-conscious overview of this computer, with an optional "
        "manual inventory for devices you choose to record."
    )

    try:
        hostname = socket.gethostname() or "Unavailable"
    except OSError:
        hostname = "Unavailable"

    system = platform.system() or "Unknown"
    release = platform.release() or "Unknown"
    machine = platform.machine() or "Unknown"
    python_version = platform.python_version()

    st.markdown("### Computer information")
    first, second, third = st.columns(3)
    first.metric("Computer name", hostname)
    second.metric("Operating system", system)
    third.metric("OS version", release)

    left, right = st.columns(2)
    with left:
        st.markdown("#### Runtime")
        st.write({"Python": python_version, "Architecture": machine})
    with right:
        st.markdown("#### App environment")
        st.write({"Mode": "Local process", "Host details": "Session-only display"})

    st.divider()
    st.markdown("### Network context")
    st.info(
        "This page is a local inventory view, not an automatic Wi-Fi scanner. "
        "It does not discover other devices or identify their owners. "
        "Hosted deployments cannot inspect a visitor's private Wi-Fi network."
    )
    st.caption(
        "Enter only information for your own network and devices you are "
        "authorized to manage. Values below are kept in this Streamlit session."
    )

    st.session_state.setdefault("ns_manual_network_label", "")
    st.session_state.setdefault("ns_manual_local_ip", "")
    st.session_state.setdefault("ns_manual_gateway", "")
    st.session_state.setdefault("ns_manual_devices", [])

    st.markdown("#### Network details")
    net_left, net_mid, net_right = st.columns(3)
    with net_left:
        network_label = st.text_input(
            "Wi-Fi / network name (manual)",
            key="ns_manual_network_label",
            placeholder="Example: Home Wi-Fi",
        )
    with net_mid:
        local_ip = st.text_input(
            "This computer's local IP (manual)",
            key="ns_manual_local_ip",
            placeholder="Example: 192.168.1.20",
        )
    with net_right:
        gateway = st.text_input(
            "Router / gateway IP (manual)",
            key="ns_manual_gateway",
            placeholder="Example: 192.168.1.1",
        )
    st.caption("These values are not detected or verified automatically.")

    st.divider()
    st.markdown("### Device inventory")
    st.caption(
        "Add devices you own or administer. Names and addresses are manual "
        "records, not discovered identities; an IP address does not identify a person."
    )

    with st.form("ns_add_manual_device", clear_on_submit=True):
        device_name = st.text_input(
            "Device name",
            placeholder="Example: Personal laptop",
            max_chars=80,
        )
        device_type = st.selectbox(
            "Device type",
            ["Computer", "Phone", "Tablet", "Router", "Printer", "Smart device", "Other"],
        )
        device_ip = st.text_input(
            "Device local IP (optional, manual)",
            placeholder="Example: 192.168.1.25",
            max_chars=45,
        )
        device_note = st.text_input(
            "Optional note",
            placeholder="Example: Windows laptop",
            max_chars=120,
        )
        submitted = st.form_submit_button("Add device", type="primary")

    if submitted:
        clean_name = device_name.strip()
        if not clean_name:
            st.warning("Enter a device name before adding it.")
        else:
            st.session_state.ns_manual_devices.append(
                {
                    "Device name": clean_name,
                    "Type": device_type,
                    "Local IP": device_ip.strip() or "—",
                    "Note": device_note.strip() or "—",
                    "Source": "Manual entry",
                }
            )
            st.success(f"Added {clean_name} to this session's inventory.")

    devices = st.session_state.ns_manual_devices
    if devices:
        st.dataframe(
            pd.DataFrame(devices),
            use_container_width=True,
            hide_index=True,
        )
        if st.button("Clear manual inventory"):
            st.session_state.ns_manual_devices = []
            st.rerun()
    else:
        st.info("No devices added yet. Add names manually to build a simple inventory.")

    st.caption(
        "Privacy: network details and device inventory are not saved to the "
        "database or sent to a remote service. They last only for this "
        "Streamlit session. Avoid screenshots or exports containing private addresses."
    )
