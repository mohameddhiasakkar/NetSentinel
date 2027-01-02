"""Privacy-conscious local computer overview and manual device inventory.

This page intentionally does not inspect Wi-Fi, read network addresses, discover
hosts, scan ports, or capture packets. Device entries are supplied by the user
and remain in the current Streamlit session.
"""

import ipaddress
import platform
import socket
import uuid

import pandas as pd
import streamlit as st


DEVICE_TYPES = [
    "Computer",
    "Phone",
    "Tablet",
    "Router",
    "Printer",
    "Smart device",
    "Other",
]


def _valid_optional_ip(value: str, field_name: str) -> str | None:
    """Return a normalized IP address, or None for an empty optional field."""
    value = value.strip()
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        st.warning(f"{field_name} must be a valid IPv4 or IPv6 address.")
        return None


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">LOCAL WORKSPACE</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption(
        "A privacy-conscious overview of this computer, with a manual inventory "
        "for devices you choose to record."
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
        "This page does not automatically read Wi-Fi details or discover devices. "
        "Hosted deployments cannot inspect a visitor's private Wi-Fi network. "
        "All network values below are entered manually."
    )

    st.session_state.setdefault("ns_manual_network_label", "")
    st.session_state.setdefault("ns_manual_local_ip", "")
    st.session_state.setdefault("ns_manual_gateway", "")
    st.session_state.setdefault("ns_manual_devices", [])

    st.markdown("#### Network details")
    net_left, net_mid, net_right = st.columns(3)
    with net_left:
        st.text_input(
            "Wi-Fi / network name",
            key="ns_manual_network_label",
            placeholder="Example: Home Wi-Fi",
            max_chars=80,
        )
    with net_mid:
        st.text_input(
            "This computer's local IP",
            key="ns_manual_local_ip",
            placeholder="Example: 192.168.1.20",
        )
    with net_right:
        st.text_input(
            "Router / gateway IP",
            key="ns_manual_gateway",
            placeholder="Example: 192.168.1.1",
        )

    st.caption(
        "Network name is free text. IP addresses are manual entries and are "
        "not checked against your actual network."
    )

    st.divider()
    st.markdown("### Device inventory")
    devices = st.session_state.ns_manual_devices
    st.caption(
        "Record devices you own or administer. Names and addresses are manual "
        "records; an IP address does not identify a person."
    )

    metric_col, detail_col = st.columns([1, 2])
    metric_col.metric("Devices recorded", len(devices))
    detail_col.caption(
        "Entries exist only in this browser session and are cleared when the "
        "session ends or you clear the inventory."
    )

    with st.form("ns_add_manual_device", clear_on_submit=True):
        device_name = st.text_input(
            "Device name",
            placeholder="Example: Personal laptop",
            max_chars=80,
        )
        device_type = st.selectbox("Device type", DEVICE_TYPES)
        device_ip = st.text_input(
            "Device local IP (optional)",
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
        clean_ip = device_ip.strip()
        normalized_ip = None

        if not clean_name:
            st.warning("Enter a device name before adding it.")
        elif clean_ip:
            try:
                normalized_ip = str(ipaddress.ip_address(clean_ip))
            except ValueError:
                st.warning("Device local IP must be a valid IPv4 or IPv6 address.")
        if clean_name and (not clean_ip or normalized_ip):
            st.session_state.ns_manual_devices.append(
                {
                    "id": uuid.uuid4().hex,
                    "Device name": clean_name,
                    "Type": device_type,
                    "Local IP": normalized_ip or "—",
                    "Note": device_note.strip() or "—",
                    "Source": "Manual entry",
                }
            )
            st.success(f"Added {clean_name} to this session's inventory.")
            st.rerun()

    devices = st.session_state.ns_manual_devices
    if devices:
        display_rows = [
            {key: value for key, value in device.items() if key != "id"}
            for device in devices
        ]
        st.dataframe(
            pd.DataFrame(display_rows),
            use_container_width=True,
            hide_index=True,
        )

        st.markdown("#### Manage inventory")
        remove_col, clear_col = st.columns(2)
        with remove_col:
            device_options = {
                f"{device['Device name']} · {device['Type']} · {device['id'][:6]}": device["id"]
                for device in devices
            }
            selected_device = st.selectbox(
                "Select a device to remove",
                list(device_options.keys()),
                key="ns_remove_device_selection",
            )
            if st.button("Remove selected device", use_container_width=True):
                selected_id = device_options[selected_device]
                st.session_state.ns_manual_devices = [
                    device for device in devices if device["id"] != selected_id
                ]
                st.rerun()
        with clear_col:
            st.write("")
            st.write("")
            if st.button("Clear entire inventory", use_container_width=True):
                st.session_state.ns_manual_devices = []
                st.rerun()
    else:
        st.info("No devices recorded yet. Add a device using the form above.")

    st.divider()
    st.markdown("### Privacy")
    st.success(
        "This page does not automatically discover devices, inspect Wi-Fi, "
        "or read your private IP or MAC address."
    )
    st.caption(
        "The network details and device inventory are stored only in Streamlit "
        "session state by this page. They are not written to the NetSentinel "
        "database or sent to a remote service by this module. Avoid sharing "
        "screenshots or exports containing private network information."
    )
