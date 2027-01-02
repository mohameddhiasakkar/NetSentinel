"""Automatic, read-only local computer overview.

The local agent exposes basic information about the computer running the browser.
This page intentionally does not collect Wi-Fi credentials, enumerate LAN devices,
or run network scans.
"""
import streamlit as st
import streamlit.components.v1 as components


def page_network_overview_demo():
    st.markdown('<div class="ns-kicker">AUTOMATIC LOCAL STATUS</div>', unsafe_allow_html=True)
    st.markdown('<p class="ns-title">This computer</p>', unsafe_allow_html=True)
    st.caption(
        "NetSentinel reads supported system information from the local agent. "
        "No manual inventory is required."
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
            <div style="font-weight:700;margin-bottom:8px">Network information availability</div>
            <div style="font-size:13px;line-height:1.65">
              <div>Computer and operating-system details: <strong>Automatic</strong></div>
              <div>CPU, memory and system storage: <strong>Automatic</strong></div>
              <div>Network adapter names: <strong>Automatic</strong></div>
              <div>Wi-Fi name, router details and other LAN devices: <strong>Not collected by this version</strong></div>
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
              statusEl.textContent = "● Connected · updated " + new Date().toLocaleTimeString();
            } catch (error) {
              statusEl.textContent = "○ Local agent unavailable";
              errorEl.style.display = "block";
              errorEl.textContent = "Start the local agent on this computer with: python agent/netsentinel_agent.py. " + error.message;
              detailsEl.innerHTML = "";
              adaptersEl.textContent = "Unavailable until the local agent is running.";
            }
          }
          document.getElementById("ns-refresh").addEventListener("click", refresh);
          refresh();
          window.setInterval(refresh, 30000);
        })();
        </script>
        """,
        height=650,
        scrolling=False,
    )

    with st.expander("Privacy and collection details"):
        st.markdown(
            "- Automatically reads computer name, OS, CPU, memory, storage and adapter names.\n"
            "- The agent listens only on loopback (127.0.0.1).\n"
            "- The page does not collect Wi-Fi passwords, IP/MAC addresses, files, processes, "
            "packet contents, or details about other devices.\n"
            "- The browser displays the local response; it is not sent to the hosted dashboard."
        )
