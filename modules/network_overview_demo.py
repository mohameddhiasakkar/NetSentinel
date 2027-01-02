import pandas as pd
import streamlit as st


def page_network_overview_demo():
    """Illustrative network inventory; does not inspect or discover devices."""
    st.markdown('<div class="ns-kicker">NETWORK OVERVIEW · DEMO</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Live network</p>', unsafe_allow_html=True)
    st.caption("A visual preview using fictional data. It does not read your Wi-Fi details or discover devices.")

    st.info("Demo data only — replace these examples with an inventory file you have permission to use.")

    a, b, c, d = st.columns(4)
    cards = [
        (a, "Network name (SSID)", "Demo-WiFi-5G", "Example only"),
        (b, "This computer", "DESKTOP-DEMO", "Example device name"),
        (c, "Subnet", "10.0.0.0/24", "Private range · example"),
        (d, "Gateway", "10.0.0.1", "Example default route"),
    ]
    for col, label, value, note in cards:
        col.markdown(
            f'<div class="ns-card"><div class="ns-label">{label}</div>'
            f'<div class="ns-value" style="font-size:1.25rem">{value}</div>'
            f'<div class="ns-label">{note}</div></div>',
            unsafe_allow_html=True,
        )

    st.markdown("### Device inventory")
    st.caption("Fictional sample records to demonstrate the layout.")
    rows = [
        {"Device": "Gateway", "IP address": "10.0.0.1", "MAC address": "02:00:00:00:00:01", "Vendor": "Demo vendor", "Status": "Online"},
        {"Device": "workstation.local", "IP address": "10.0.0.15", "MAC address": "02:00:00:00:00:15", "Vendor": "Demo vendor", "Status": "Online"},
        {"Device": "This computer", "IP address": "10.0.0.42", "MAC address": "02:00:00:00:00:42", "Vendor": "Demo vendor", "Status": "Online"},
        {"Device": "Smart-TV-LivingRoom", "IP address": "10.0.0.88", "MAC address": "02:00:00:00:00:88", "Vendor": "Demo vendor", "Status": "Offline"},
        {"Device": "Phone-Demo-01", "IP address": "10.0.0.211", "MAC address": "02:00:00:00:00:211", "Vendor": "Demo vendor", "Status": "Online"},
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.caption("Example refresh: manual · Last updated: not applicable · 5 fictional devices")
    st.divider()
    st.markdown("### Use your own inventory")
    st.write("You can prepare a CSV with columns: Device, IP address, MAC address, Vendor, Status. This preview currently displays sample data only.")
