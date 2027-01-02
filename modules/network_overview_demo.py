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
        "NetSentinel does not automatically read your Wi-Fi name, private IP, "
        "MAC address, router address, or nearby devices on this page. "
        "A hosted service such as Render also cannot inspect the private network "
        "of the computer visiting the website."
    )
    st.caption(
        "You can add a descriptive network label below if you want. "
        "Do not enter passwords, public identifiers, or information you do not "
        "want visible in this browser session."
    )

    st.session_state.setdefault("ns_manual_network_label", "")
    st.session_state.setdefault("ns_manual_devices", [])

    network_label = st.text_input(
        "Optional network label (manual)",
        key="ns_manual_network_label",
        placeholder="Example: Home Wi-Fi",
        help="A label you type yourself; NetSentinel does not detect the Wi-Fi network.",
    )
    st.caption(f"Network label: {network_label.strip() or 'Not provided'}")

    st.divider()
    st.markdown("### Device inventory")
    st.caption(
        "Manual inventory only — these entries are not discovered or verified "
        "by NetSentinel. Avoid entering IP or MAC addresses."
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
        "Privacy: this page does not save the manual inventory to the database "
        "or send it to a remote service. Entries last only for the current "
        "Streamlit session."
    )
