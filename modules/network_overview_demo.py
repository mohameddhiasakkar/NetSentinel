"""Automatic, read-only local computer overview."""
import ipaddress

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">AUTOMATIC LOCAL STATUS</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption(
        "NetSentinel reads supported system information from the local agent. "
        "When launched with run.sh or run.bat, the agent starts automatically."
    )

    components.html(
        """
        <div style="font-family:inherit;color:var(--text-color,#e8eef7)">
          <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:14px">
            <span id="ns-status" aria-live="polite">Checking local agent…</span>
            <button id="ns-refresh" type="button" style="border:0;border-radius:9px;padding:9px 14px;background:#55D6BE;color:#082126;font-weight:700;cursor:pointer">Refresh now</button>
            <span style="font-size:12px;opacity:.65">Automatic refresh every 30 seconds</span>
          </div>
          <div id="ns-error" role="status" style="display:none;padding:12px;border:1px solid #d97706;border-radius:10px;margin-bottom:12px"></div>
          <div id="ns-details" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px"></div>
          <section style="margin-top:18px;padding:15px;border:1px solid rgba(140,160,180,.28);border-radius:12px">
            <div style="font-weight:700;margin-bottom:8px">Network adapters on this computer</div>
            <div id="ns-adapters" style="font-size:13px;opacity:.85">Waiting for local agent…</div>
          </section>
          <section style="margin-top:12px;padding:15px;border:1px solid rgba(140,160,180,.28);border-radius:12px">
            <div style="font-weight:700;margin-bottom:10px">Installed security utilities</div>
            <div id="ns-tools" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px"></div>
            <div style="font-size:12px;opacity:.7;margin-top:9px">NetSentinel checks installation and version only. It does not launch scans or packet captures automatically.</div>
          </section>
          <section style="margin-top:12px;padding:15px;border:1px solid rgba(140,160,180,.28);border-radius:12px">
            <div style="font-weight:700;margin-bottom:8px">Information availability</div>
            <div style="font-size:13px;line-height:1.65">
              <div>Computer, OS, CPU, memory and storage: <strong>Automatic</strong></div>
              <div>Network adapter names: <strong>Automatic</strong></div>
              <div>Wi-Fi name and router information: <strong>Not available in this build</strong></div>
              <div>Other LAN devices: <strong>Not collected</strong></div>
            </div>
          </section>
          <p style="font-size:12px;opacity:.7;margin-top:14px">
            Information is read from the local agent at 127.0.0.1 and rendered in this browser.
            It is not uploaded to the hosted NetSentinel server.
          </p>
        </div>
        <script>
        (() => {
          const endpoint = "http://127.0.0.1:8765/api/v1/system";
          const statusEl = document.getElementById("ns-status");
          const errorEl = document.getElementById("ns-error");
          const detailsEl = document.getElementById("ns-details");
          const adaptersEl = document.getElementById("ns-adapters");
          const toolsEl = document.getElementById("ns-tools");
          const esc = value => String(value ?? "Unavailable").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
          function card(label, value, note) {
            return '<div style="padding:14px;border:1px solid rgba(140,160,180,.28);border-radius:12px"><div style="font-size:12px;opacity:.7">' + esc(label) + '</div><div style="font-size:18px;font-weight:700;margin-top:6px;overflow-wrap:anywhere">' + esc(value) + '</div><div style="font-size:11px;opacity:.65;margin-top:5px">' + esc(note || "") + '</div></div>';
          }
          async function refresh() {
            statusEl.textContent = "Connecting to local agent…";
            errorEl.style.display = "none";
            try {
              const response = await fetch(endpoint, {method:"GET", mode:"cors", cache:"no-store"});
              if (!response.ok) throw new Error("Agent returned HTTP " + response.status);
              const data = await response.json();
              if (data.service !== "NetSentinel Local Agent" || data.schema_version !== 1) throw new Error("Unrecognized agent response.");
              detailsEl.innerHTML = [
                card("Computer", data.computer_name, "Local hostname"),
                card("Operating system", data.operating_system, data.os_version),
                card("Processor", data.cpu_model, data.cpu_cores + " logical cores"),
                card("Memory", data.memory_total, data.memory_available + " available"),
                card("System storage", data.disk_total, data.disk_free + " free"),
                card("Architecture", data.architecture, "System architecture")
              ].join("");
              const names = Array.isArray(data.network_adapters) ? data.network_adapters : [];
              adaptersEl.textContent = names.length ? names.join(" · ") : "No adapter names reported";
              const tools = data.tools || {};
              toolsEl.innerHTML = ["nmap", "wireshark", "tshark"].map(name => {
                const item = tools[name] || {};
                const state = item.installed ? "Installed" : "Not installed";
                return card(name === "tshark" ? "TShark (CLI)" : name[0].toUpperCase() + name.slice(1), state, item.version || "Status unavailable");
              }).join("");
              statusEl.textContent = "● Connected · updated " + new Date().toLocaleTimeString();
            } catch (error) {
              statusEl.textContent = "○ Local agent unavailable";
              errorEl.style.display = "block";
              errorEl.textContent = "If you launched the app manually, start the agent with: python agent/netsentinel_agent.py. " + error.message;
              detailsEl.innerHTML = "";
              adaptersEl.textContent = "Unavailable until the local agent is running.";
              toolsEl.innerHTML = "";
            }
          }
          document.getElementById("ns-refresh").addEventListener("click", refresh);
          refresh();
          window.setInterval(refresh, 30000);
        })();
        </script>
        """,
        height=790,
        scrolling=False,
    )

    with st.expander("Privacy and collection details"):
        st.markdown(
            "- Automatically reads computer name, OS, CPU, memory, storage and adapter names.\n"
            "- Checks whether Nmap, Wireshark and TShark are installed and reads their version strings.\n"
            "- The agent listens only on loopback (127.0.0.1).\n"
            "- It does not automatically scan networks, capture traffic, collect credentials, or enumerate LAN devices.\n"
            "- The browser displays the local response; it is not sent to the hosted dashboard."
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
