"""This Computer page: local system details plus a session-only, user-managed network inventory.

Network identity and device records are entered by the user. This page does not discover,
probe, enumerate, or collect information about other devices on the LAN.
"""
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components


def _init_network_state():
    st.session_state.setdefault("ns_wifi_name", "")
    st.session_state.setdefault("ns_wifi_interface", "")
    st.session_state.setdefault("ns_gateway", "")
    st.session_state.setdefault("ns_connection_status", "Connected")
    st.session_state.setdefault("ns_device_inventory", [])


def _render_network_overview():
    st.markdown("### Wi-Fi and router details")
    st.caption(
        "Enter the details you want to keep visible. NetSentinel does not read Wi-Fi "
        "credentials or automatically inspect your router."
    )
    with st.form("ns_network_details_form"):
        wifi_col, router_col = st.columns(2)
        with wifi_col:
            wifi_name = st.text_input(
                "Wi-Fi network name (SSID)",
                value=st.session_state.ns_wifi_name,
                placeholder="Your Wi-Fi name",
            )
            interface = st.text_input(
                "Connected network interface",
                value=st.session_state.ns_wifi_interface,
                placeholder="e.g. wlan0 or Wi-Fi",
            )
        with router_col:
            gateway = st.text_input(
                "Router / gateway address",
                value=st.session_state.ns_gateway,
                placeholder="e.g. 192.168.1.1",
            )
            connection_status = st.selectbox(
                "Connection status",
                ["Connected", "Disconnected", "Unknown"],
                index=["Connected", "Disconnected", "Unknown"].index(
                    st.session_state.ns_connection_status
                ),
            )
        if st.form_submit_button("Save network details", type="primary"):
            st.session_state.ns_wifi_name = wifi_name.strip()
            st.session_state.ns_wifi_interface = interface.strip()
            st.session_state.ns_gateway = gateway.strip()
            st.session_state.ns_connection_status = connection_status
            st.success("Network details saved for this session.")

    status_col, ssid_col, gateway_col = st.columns(3)
    status_col.metric("Connection", st.session_state.ns_connection_status)
    ssid_col.metric("Wi-Fi name", st.session_state.ns_wifi_name or "Not entered")
    gateway_col.metric("Router / gateway", st.session_state.ns_gateway or "Not entered")
    if st.session_state.ns_wifi_interface:
        st.caption(f"Interface: {st.session_state.ns_wifi_interface}")

    st.divider()
    st.markdown("### Device inventory")
    st.caption(
        "Add devices you own or are authorized to document. These are manual records, "
        "not live scan results. All entries disappear when this app session ends."
    )
    with st.form("ns_add_device_form", clear_on_submit=True):
        name = st.text_input("Device name", placeholder="e.g. My phone")
        device_type = st.selectbox(
            "Device type",
            ["Computer", "Mobile", "Router", "Printer", "IoT", "Other"],
        )
        ip_address = st.text_input("Local IP address (optional)", placeholder="e.g. 192.168.1.20")
        mac_address = st.text_input("MAC address (optional)", placeholder="AA:BB:CC:DD:EE:FF")
        submitted = st.form_submit_button("Add device")
        if submitted:
            if not name.strip():
                st.error("Enter a device name before adding it.")
            else:
                st.session_state.ns_device_inventory.append({
                    "Device": name.strip(),
                    "Type": device_type,
                    "Local IP": ip_address.strip() or "—",
                    "MAC": mac_address.strip() or "—",
                })
                st.success(f"Added {name.strip()} to this session's inventory.")

    devices = st.session_state.ns_device_inventory
    total_col, types_col = st.columns(2)
    total_col.metric("Registered devices", len(devices))
    types_col.metric("Device types", len({item["Type"] for item in devices}))
    if devices:
        st.dataframe(pd.DataFrame(devices), use_container_width=True, hide_index=True)
        if st.button("Clear device inventory", type="secondary"):
            st.session_state.ns_device_inventory = []
            st.rerun()
    else:
        st.info("No devices registered yet. Add a device above to create your inventory.")

    st.caption(
        "Privacy: this inventory is stored only in Streamlit's current session state. "
        "It is not written to the SQLite database or included in reports."
    )


def page_network_overview_demo():
    _init_network_state()
    st.markdown('<div class="ns-kicker">LOCAL WORKSPACE</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer & network</p>', unsafe_allow_html=True)
    st.caption(
        "View basic details from your own computer, record your Wi-Fi/router details, "
        "and maintain a temporary inventory of devices you choose to document."
    )
    st.info(
        "The local agent reports computer hardware and adapter names only. "
        "Wi-Fi details and device inventory below are user-entered. NetSentinel does "
        "not automatically discover LAN devices or collect their addresses."
    )

    components.html(
        """
        <div style="font-family:inherit;color:var(--text-color,#e8eef7)">
          <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:14px">
            <button id="ns-refresh" style="border:0;border-radius:9px;padding:10px 16px;background:#55D6BE;color:#082126;font-weight:700;cursor:pointer">Connect / Refresh computer</button>
            <span id="ns-status" aria-live="polite">Agent not checked yet</span>
          </div>
          <div id="ns-error" style="display:none;padding:12px;border:1px solid #d97706;border-radius:10px;margin-bottom:12px"></div>
          <div id="ns-details" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px"></div>
          <div id="ns-interfaces" style="margin-top:16px"></div>
          <p style="font-size:12px;opacity:.72;margin-top:14px">Computer information is fetched directly from the local agent at 127.0.0.1. This component does not upload it to the NetSentinel server.</p>
        </div>
        <script>
        const endpoint = "http://127.0.0.1:8765/api/v1/system";
        const statusEl = document.getElementById("ns-status");
        const errorEl = document.getElementById("ns-error");
        const detailsEl = document.getElementById("ns-details");
        const interfacesEl = document.getElementById("ns-interfaces");
        const esc = value => String(value ?? "Unavailable").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
        function card(label, value, note) {
          return '<div style="padding:14px;border:1px solid rgba(140,160,180,.28);border-radius:12px"><div style="font-size:12px;opacity:.7">' + esc(label) + '</div><div style="font-size:18px;font-weight:700;margin-top:6px;overflow-wrap:anywhere">' + esc(value) + '</div><div style="font-size:11px;opacity:.65;margin-top:5px">' + esc(note || "") + '</div></div>';
        }
        async function refresh() {
          statusEl.textContent = "Connecting to local agent…";
          errorEl.style.display = "none";
          detailsEl.innerHTML = "";
          interfacesEl.innerHTML = "";
          try {
            const response = await fetch(endpoint, {method:"GET", mode:"cors", cache:"no-store"});
            if (!response.ok) throw new Error("Agent returned HTTP " + response.status);
            const data = await response.json();
            if (data.service !== "NetSentinel Local Agent" || data.schema_version !== 1) throw new Error("Unrecognized agent response.");
            detailsEl.innerHTML = [
              card("Computer", data.computer_name, ""),
              card("Operating system", data.operating_system, data.os_version),
              card("Processor", data.cpu_model, data.cpu_cores + " logical cores"),
              card("Memory", data.memory_total, data.memory_available + " available"),
              card("System storage", data.disk_total, data.disk_free + " free"),
              card("Architecture", data.architecture, "")
            ].join("");
            const names = Array.isArray(data.network_adapters) ? data.network_adapters : [];
            interfacesEl.innerHTML = '<div style="font-weight:700;margin-bottom:7px">Network adapter names</div><div style="font-size:13px;opacity:.8">' + (names.length ? names.map(esc).join(" · ") : "No adapter names reported") + '</div>';
            statusEl.textContent = "Connected · updated " + new Date().toLocaleTimeString();
          } catch (error) {
            statusEl.textContent = "Not connected";
            errorEl.style.display = "block";
            errorEl.innerHTML = '<strong>Local agent unavailable.</strong><br>' + esc(error.message) + '<br><br>Run <code>python agent/netsentinel_agent.py</code> on this computer, then select Connect / Refresh. If the agent is running, check its allowed-origin setting in the README.';
          }
        }
        document.getElementById("ns-refresh").addEventListener("click", refresh);
        refresh();
        </script>
        """,
        height=440,
        scrolling=False,
    )

    _render_network_overview()

    with st.expander("What does the local agent collect?"):
        st.markdown(
            "- Computer name, OS and version, CPU model and core count.\n"
            "- Total and available RAM.\n"
            "- Total and free space on the system drive.\n"
            "- Network adapter names only.\n\n"
            "**Not collected:** Wi-Fi passwords, browser history, files, processes, "
            "packet contents, or information about other devices on the network."
        )
