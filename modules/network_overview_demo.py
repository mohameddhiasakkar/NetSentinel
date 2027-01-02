"""This Computer page: privacy-first view supplied by the user's own local agent."""
import streamlit as st
import streamlit.components.v1 as components


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">LOCAL WORKSPACE</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption("Connect the optional NetSentinel Local Agent to view information about the computer running your browser—not the hosted NetSentinel server.")
    st.info("The agent reads a small, fixed set of local system details. It does not scan your network or collect private IP addresses, MAC addresses, Wi-Fi names, passwords, files, or information about other devices.")
    components.html(
        """
        <div style="font-family:inherit;color:var(--text-color,#e8eef7)">
          <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:14px">
            <button id="ns-refresh" style="border:0;border-radius:9px;padding:10px 16px;background:#55D6BE;color:#082126;font-weight:700;cursor:pointer">Connect / Refresh</button>
            <span id="ns-status" aria-live="polite">Agent not checked yet</span>
          </div>
          <div id="ns-error" style="display:none;padding:12px;border:1px solid #d97706;border-radius:10px;margin-bottom:12px"></div>
          <div id="ns-details" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px"></div>
          <div id="ns-interfaces" style="margin-top:16px"></div>
          <p style="font-size:12px;opacity:.72;margin-top:14px">Data is fetched directly from 127.0.0.1 on this computer and displayed in this page. It is not uploaded to the NetSentinel server by this component.</p>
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
    with st.expander("What is collected?"):
        st.markdown("- Computer name, OS and version, CPU model and core count.\n- Total and available RAM.\n- Total and free space on the system drive.\n- Network adapter names only.\n\n**Not collected:** local/public IP addresses, MAC addresses, SSID/Wi-Fi passwords, browser history, files, processes, packet contents, or other devices on the network.")
