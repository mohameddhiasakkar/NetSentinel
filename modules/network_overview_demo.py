import pandas as pd
import streamlit as st


REQUIRED_COLUMNS = ["Device", "IP address", "MAC address", "Vendor", "Status"]


def page_network_overview_demo():
    """Display only an inventory explicitly supplied by the current user."""
    st.markdown('<div class="ns-kicker">NETWORK INVENTORY</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">Your network inventory</p>', unsafe_allow_html=True)
    st.caption(
        "This page never displays fictional devices or scans a network. "
        "Upload an inventory file you created or are authorized to use."
    )

    st.info(
        "Automatic Wi-Fi and device discovery is not available in a hosted browser. "
        "A website on Render cannot inspect a visitor's private Wi-Fi network. "
        "This page therefore shows only data you explicitly provide."
    )

    uploaded = st.file_uploader(
        "Upload your network inventory (CSV)",
        type=["csv"],
        help=(
            "Expected columns: Device, IP address, MAC address, Vendor, Status. "
            "The file is read for this session and is not written to NetSentinel's database."
        ),
    )

    if uploaded is None:
        st.markdown("### Device inventory")
        st.caption("No inventory loaded.")
        st.markdown(
            """
            **CSV format**

            Include these column names in your file:

            - `Device`
            - `IP address`
            - `MAC address`
            - `Vendor`
            - `Status`

            You can leave fields blank when the information is unknown.
            """
        )
        return

    try:
        inventory = pd.read_csv(uploaded, dtype=str).fillna("")
    except (UnicodeDecodeError, pd.errors.ParserError, ValueError) as error:
        st.error(f"Could not read this CSV file: {error}")
        return

    missing = [column for column in REQUIRED_COLUMNS if column not in inventory.columns]
    if missing:
        st.error("The CSV is missing required columns: " + ", ".join(missing))
        st.caption("Please use the column names shown above, then upload the file again.")
        return

    inventory = inventory[REQUIRED_COLUMNS]
    st.markdown("### Device inventory")
    first, second = st.columns(2)
    first.metric("Records loaded", len(inventory))
    second.metric(
        "Online records",
        int(inventory["Status"].str.strip().str.lower().isin(["online", "up", "active"]).sum()),
    )

    if inventory.empty:
        st.info("The uploaded inventory contains no device records.")
    else:
        st.dataframe(inventory, use_container_width=True, hide_index=True)

    st.caption(
        "Inventory source: user-uploaded CSV · Session only · "
        "No network scan or background monitoring was performed."
    )
