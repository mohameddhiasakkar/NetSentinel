"""Local computer information for the NetSentinel workspace.

This page displays basic host metadata only. It does not inspect Wi-Fi,
enumerate network devices, scan addresses, or capture traffic.
"""

import platform
import socket
import sys
from pathlib import Path

import streamlit as st


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">LOCAL WORKSPACE</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption(
        "Information is read automatically from the computer running NetSentinel. "
        "No sample devices or invented network details are displayed."
    )

    try:
        hostname = socket.gethostname() or "Unavailable"
    except OSError:
        hostname = "Unavailable"

    system = platform.system() or "Unknown"
    release = platform.release() or "Unknown"
    machine = platform.machine() or "Unknown"
    python_version = platform.python_version()
    project_folder = str(Path(__file__).resolve().parent.parent)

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
        st.markdown("#### Application")
        st.write({"Mode": "Local process", "Project folder": project_folder})

    st.divider()
    st.markdown("### Network information")
    st.info(
        "This page currently reports computer details only. It does not read the "
        "connected Wi-Fi name, IP configuration, gateway, or other devices. "
        "A hosted Render instance cannot access a visitor's private network."
    )
    st.caption(
        "Privacy: these host details are displayed in this local session only. "
        "They are not written to the NetSentinel database by this page."
    )
