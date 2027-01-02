"""Native Streamlit page for read-only local computer information."""
import ipaddress
import json
import urllib.error
import urllib.request

import pandas as pd
import streamlit as st


AGENT_URL = "http://127.0.0.1:8765/api/v1/system"


def _read_local_agent():
    """Read the fixed local-agent status endpoint; never execute remote commands."""
    request = urllib.request.Request(
        AGENT_URL,
        headers={"Origin": "http://localhost:8501", "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if payload.get("service") != "NetSentinel Local Agent" or payload.get("schema_version") != 4:
        raise ValueError("The local agent returned an unsupported response.")
    return payload


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">LOCAL SYSTEM STATUS</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption("Live, read-only information from this computer's local NetSentinel agent.")

    if st.button("↻ Refresh computer information", type="primary"):
        st.rerun()

    try:
        data = _read_local_agent()
        st.success("Connected to NetSentinel Local Agent")
        st.caption("Updated locally whenever this page is refreshed.")

        st.subheader("Computer information")
        cards = [
            ("Computer name", data.get("computer_name")),
            ("Operating system", data.get("operating_system")),
            ("OS version / kernel", data.get("os_version")),
            ("Linux distribution / platform", data.get("os_pretty_name")),
            ("Processor", data.get("cpu_model")),
            ("Logical CPU cores", data.get("cpu_cores")),
            ("Architecture", data.get("architecture")),
            ("Total memory", data.get("memory_total")),
            ("Available memory", data.get("memory_available")),
            ("Used memory", data.get("memory_used")),
            ("System storage", data.get("disk_total")),
            ("Used storage", data.get("disk_used")),
            ("Free storage", data.get("disk_free")),
            ("System uptime", (
                f"{int(data.get('uptime_seconds')) // 86400}d "
                f"{(int(data.get('uptime_seconds')) % 86400) // 3600}h "
                f"{(int(data.get('uptime_seconds')) % 3600) // 60}m"
                if isinstance(data.get("uptime_seconds"), (int, float))
                else "Unavailable"
            )),
            ("CPU load average (1 / 5 / 15 min)", (
                " / ".join(str(value) for value in data.get("load_average", []))
                if isinstance(data.get("load_average"), list) and data.get("load_average")
                else "Unavailable"
            )),
        ]
        for start in range(0, len(cards), 2):
            cols = st.columns(2)
            for col, (label, value) in zip(cols, cards[start:start + 2]):
                with col:
                    st.metric(label, value if value not in (None, "") else "Unavailable")

        st.subheader("Network adapters")
        adapters = data.get("network_adapters")
        # Accept the agent's current list-of-names schema and fail visibly for
        # missing or unexpected values instead of rendering an empty section.
        if isinstance(adapters, (list, tuple)):
            adapter_names = [
                str(name).strip()
                for name in adapters
                if isinstance(name, (str, int)) and str(name).strip()
            ]
        else:
            adapter_names = []

        if adapter_names:
            adapter_table = pd.DataFrame(
                [
                    {"Interface name": name, "Details": "Name reported by the local agent"}
                    for name in adapter_names
                ]
            )
            st.dataframe(
                adapter_table,
                use_container_width=True,
                hide_index=True,
            )
            st.caption(f"{len(adapter_names)} interface name(s) reported.")
        else:
            st.info(
                "No network adapter names were returned by the local agent. "
                "Restart the agent and refresh this page. The dashboard will not "
                "guess adapter names."
            )

        st.subheader("Network connection")
        network_cols = st.columns(3)
        network_cols[0].metric("Local IPv4 address", data.get("local_ipv4") or "Unavailable")
        network_cols[1].metric("Network interface", data.get("network_interface") or "Unavailable")
        network_cols[2].metric("Default gateway", data.get("default_gateway") or "Unavailable")

        st.subheader("Wi-Fi information")
        wifi_left, wifi_right = st.columns(2)
        wifi_left.metric("Wi-Fi network (SSID)", data.get("wifi_ssid") or "Unavailable")
        wifi_right.metric("Wi-Fi signal", data.get("wifi_signal") or "Unavailable")
        st.caption("Shows the address assigned to this computer and the Wi-Fi link currently connected to it.")

        st.subheader("Installed utilities")
        tools = data.get("tools") or {}
        utility_cols = st.columns(3)
        for col, name, label in zip(utility_cols, ("nmap", "wireshark", "tshark"), ("Nmap", "Wireshark", "TShark")):
            item = tools.get(name) or {}
            with col:
                st.metric(label, "Installed" if item.get("installed") else "Not installed")
                st.caption(item.get("version") or "Version unavailable")
    except (OSError, urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as error:
        st.warning("Local computer information is unavailable.")
        st.code("python agent/netsentinel_agent.py", language="bash")
        st.caption(f"Start the local agent from the NetSentinel project folder, then refresh this page. Details: {error}")

    with st.expander("Privacy and collection details"):
        st.markdown(
            "- Reads a fixed set of read-only computer information from 127.0.0.1.\n"
            "- Displays adapter names only; interface type, Wi-Fi SSID, signal and MAC are marked unavailable.\n"
            "- Does not invent values when the operating system or agent cannot provide them.\n"
            "- The Streamlit page does not embed a separate HTML iframe.\n"
            "- This page does not automatically scan networks or capture traffic."
        )

    st.divider()
    st.markdown('<div class="ns-kicker">DEVICE INVENTORY</div>', unsafe_allow_html=True)
    st.subheader("Device inventory")
    st.caption(
        "DEVICE INVENTORY — SESSION ONLY. Add devices yourself or import a CSV "
        "export from a source you trust. This table does not discover or scan devices."
    )

    columns = ["IP address", "Device name", "MAC address", "Device type", "Notes"]
    if "ns_device_inventory" not in st.session_state:
        st.session_state.ns_device_inventory = []
    if "ns_device_inventory_version" not in st.session_state:
        st.session_state.ns_device_inventory_version = 0

    uploaded = st.file_uploader(
        "Import a device inventory CSV",
        type=["csv"],
        key="ns_device_inventory_upload",
        help="Expected columns: IP address, Device name, MAC address, Device type, Notes.",
    )
    if uploaded is not None and st.session_state.get("ns_device_inventory_imported") != (
        uploaded.name, uploaded.size
    ):
        try:
            imported = pd.read_csv(uploaded, dtype=str).fillna("")
            aliases = {
                str(column).strip().lower(): column for column in imported.columns
            }
            ip_column = next(
                (aliases[name] for name in ("ip address", "ip", "address") if name in aliases),
                None,
            )
            if ip_column is None:
                st.error("CSV import needs an 'IP address' or 'IP' column.")
            else:
                rows = []
                for _, source_row in imported.iterrows():
                    row = {
                        "IP address": str(source_row.get(ip_column, "")).strip(),
                        "Device name": "",
                        "MAC address": "",
                        "Device type": "",
                        "Notes": "",
                    }
                    for target, names in {
                        "Device name": ("device name", "hostname", "name"),
                        "MAC address": ("mac address", "mac", "hardware address"),
                        "Device type": ("device type", "type", "vendor"),
                        "Notes": ("notes", "note", "description"),
                    }.items():
                        source_column = next(
                            (aliases[name] for name in names if name in aliases), None
                        )
                        if source_column is not None:
                            row[target] = str(source_row.get(source_column, "")).strip()
                    try:
                        ipaddress.ip_address(row["IP address"])
                    except ValueError:
                        continue
                    if row["IP address"]:
                        rows.append(row)
                st.session_state.ns_device_inventory = rows
                st.session_state.ns_device_inventory_version += 1
                st.session_state.ns_device_inventory_imported = (
                    uploaded.name, uploaded.size
                )
                st.success(f"Imported {len(rows)} valid inventory row(s).")
        except (UnicodeDecodeError, pd.errors.ParserError, ValueError) as error:
            st.error(f"Could not read this CSV: {error}")

    inventory = pd.DataFrame(st.session_state.ns_device_inventory, columns=columns)
    edited = st.data_editor(
        inventory,
        key=f"ns_device_inventory_editor_{st.session_state.ns_device_inventory_version}",
        num_rows="dynamic",
        hide_index=True,
        use_container_width=True,
        column_config={
            "IP address": st.column_config.TextColumn("IP address", help="IPv4 or IPv6 address"),
            "Device name": st.column_config.TextColumn("Device name"),
            "MAC address": st.column_config.TextColumn("MAC address"),
            "Device type": st.column_config.TextColumn("Device type"),
            "Notes": st.column_config.TextColumn("Notes"),
        },
    )

    edited = edited.fillna("")
    valid_rows = []
    invalid_ips = []
    for row in edited.to_dict(orient="records"):
        ip_value = str(row.get("IP address", "")).strip()
        if not any(str(value).strip() for value in row.values()):
            continue
        try:
            ipaddress.ip_address(ip_value)
            valid_rows.append({column: str(row.get(column, "")).strip() for column in columns})
        except ValueError:
            invalid_ips.append(ip_value or "(blank IP)")

    if invalid_ips:
        st.warning(
            "Correct these rows before they are included: " + ", ".join(invalid_ips[:8])
        )
    st.session_state.ns_device_inventory = valid_rows

    search = st.text_input(
        "Search inventory",
        placeholder="Filter by IP, name, MAC, type or notes",
        key="ns_device_inventory_search",
    )
    visible = pd.DataFrame(valid_rows, columns=columns)
    if search.strip() and not visible.empty:
        mask = visible.astype(str).apply(
            lambda column: column.str.contains(search.strip(), case=False, regex=False)
        ).any(axis=1)
        visible = visible[mask]

    metric_col, action_col = st.columns([1, 2])
    metric_col.metric("Recorded devices", len(valid_rows))
    with action_col:
        if st.button("Clear inventory", key="ns_device_inventory_clear"):
            st.session_state.ns_device_inventory = []
            st.session_state.ns_device_inventory_version += 1
            st.session_state.ns_device_inventory_imported = None
            st.rerun()

    st.caption(f"Showing {len(visible)} of {len(valid_rows)} recorded device(s).")
    st.download_button(
        "Export inventory as CSV",
        data=visible.to_csv(index=False).encode("utf-8"),
        file_name="netsentinel_device_inventory.csv",
        mime="text/csv",
        disabled=visible.empty,
        key="ns_device_inventory_export",
    )
    st.info(
        "Privacy: inventory entries stay in this Streamlit session and are not written "
        "to NetSentinel's database. Closing or refreshing the browser session may clear them. "
        "Imported CSV data is processed in memory."
    )
