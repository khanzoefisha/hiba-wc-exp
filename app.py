# streamlit_osint_dashboard.py
import streamlit as st
import requests
import json
import socket
import pandas as pd
import whois
import dns.resolver
import networkx as nx
import matplotlib.pyplot as plt
from datetime import datetime
from collections import defaultdict

st.set_page_config(page_title="Company OSINT Recon Dashboard", layout="wide")

# ---------- Helpers ----------
CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3389: "RDP",
    3306: "MySQL",
    5432: "Postgres",
    6379: "Redis"
}

def fetch_crt_sh_subdomains(domain):
    """Query crt.sh for certificates mentioning the domain; return unique hostnames."""
    try:
        url = CRT_SH_URL.format(domain=domain)
        r = requests.get(url, timeout=20)
        if r.status_code != 200:
            return []
        data = r.json()
        names = set()
        for entry in data:
            name_field = entry.get("name_value") or entry.get("common_name")
            if not name_field:
                continue
            # name_value can contain multiple hostnames separated by \n
            for hn in str(name_field).splitlines():
                hn = hn.strip()
                # ignore wildcard prefix
                hn = hn.lstrip("*.") 
                if hn.endswith(domain):
                    names.add(hn)
        return sorted(names)
    except Exception as e:
        st.error(f"crt.sh fetch error: {e}")
        return []

def resolve_host(host):
    """Resolve A and AAAA records for a host"""
    ips = set()
    for rec in ("A", "AAAA"):
        try:
            answers = dns.resolver.resolve(host, rec, lifetime=5)
            for r in answers:
                ips.add(r.to_text())
        except Exception:
            pass
    return sorted(ips)

def whois_lookup(domain):
    """Simple whois query (uses python-whois)"""
    try:
        w = whois.whois(domain)
        # whois returns objects that may not be JSON serializable, convert useful fields
        result = {
            "domain_name": w.domain_name,
            "registrar": w.registrar,
            "whois_server": w.whois_server,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers,
            "emails": w.emails,
            "status": w.status,
            "raw": str(w.text)[:10000]  # keep first part
        }
        return result
    except Exception as e:
        return {"error": str(e)}

def port_scan(ip, ports=None, timeout=1.0):
    """Check common ports on an IP (very lightweight). Returns dict port->open(bool)."""
    if ports is None:
        ports = COMMON_PORTS.keys()
    results = {}
    for p in ports:
        try:
            s = socket.socket()
            s.settimeout(timeout)
            s.connect((ip, p))
            s.close()
            results[p] = True
        except Exception:
            results[p] = False
    return results

def build_graph(domain, subdomains_map, ip_map):
    """Create a networkx graph: domain -> subdomain -> ip"""
    G = nx.Graph()
    G.add_node(domain, type="domain")
    for sub in subdomains_map:
        G.add_node(sub, type="subdomain")
        G.add_edge(domain, sub)
        for ip in ip_map.get(sub, []):
            G.add_node(ip, type="ip")
            G.add_edge(sub, ip)
    return G

def draw_graph(G):
    plt.figure(figsize=(8,6))
    pos = nx.spring_layout(G, seed=42)
    node_colors = []
    sizes = []
    labels = {}
    for n,d in G.nodes(data=True):
        t = d.get("type","other")
        if t == "domain":
            node_colors.append(0.6)
            sizes.append(600)
        elif t == "subdomain":
            node_colors.append(0.3)
            sizes.append(300)
        elif t == "ip":
            node_colors.append(0.9)
            sizes.append(200)
        else:
            node_colors.append(0.5)
            sizes.append(100)
        labels[n] = n
    nx.draw_networkx_nodes(G, pos, node_size=sizes, cmap=plt.cm.Set2, node_color=node_colors)
    nx.draw_networkx_edges(G, pos, alpha=0.6)
    nx.draw_networkx_labels(G, pos, labels={k:(k if len(k)<20 else k[:17]+"...") for k in labels}, font_size=8)
    plt.axis("off")
    st.pyplot(plt.gcf())
    plt.clf()

# ---------- Streamlit UI ----------
st.title("🔎 Company OSINT Recon Dashboard (Streamlit MVP)")
st.markdown("""
Passive, public-data OSINT for a company/domain.
- Uses crt.sh for certificate-based subdomain discovery, DNS resolution, WHOIS, and light port checks.
- **Do not** use active intrusive scans without permission.
""")

with st.sidebar:
    st.header("Scan options")
    domain_input = st.text_input("Target domain (e.g., example.com)", value="")
    run_scan_btn = st.button("Run Scan")
    max_subdomains = st.number_input("Max subdomains to show", value=200, min_value=10, max_value=5000)
    do_port_scan = st.checkbox("Perform light port check on discovered IPs", value=True)
    port_timeout = st.number_input("Port scan timeout (s)", value=0.8, min_value=0.1, max_value=5.0, format="%.2f")
    export_json = st.checkbox("Show export options", value=True)

# placeholders for results
if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if run_scan_btn:
    domain = domain_input.strip().lower()
    if not domain:
        st.warning("Please enter a target domain.")
    else:
        scan_time = datetime.utcnow().isoformat() + "Z"
        st.info(f"Starting passive scan for **{domain}** — this may take ~10-60s depending on DNS responses.")
        progress = st.progress(0)

        # Step 1: crt.sh subdomains
        progress.progress(5)
        subdomains = fetch_crt_sh_subdomains(domain)
        progress.progress(20)
        if not subdomains:
            st.info("No subdomains found via crt.sh (or crt.sh rate-limited).")
        else:
            st.success(f"Found {len(subdomains)} candidate hostname(s) from crt.sh.")
        subdomains = subdomains[:int(max_subdomains)]

        # Step 2: Resolve subdomains to IPs
        progress.progress(30)
        sub_to_ips = {}
        for i, sub in enumerate(subdomains):
            sub_to_ips[sub] = resolve_host(sub)
            if i % 10 == 0:
                progress.progress(30 + int(20 * (i/ max(1, len(subdomains)))))
        progress.progress(55)

        # Step 3: Resolve domain itself
        domain_ips = resolve_host(domain)

        # Step 4: WHOIS
        whois_res = whois_lookup(domain)
        progress.progress(70)

        # Step 5: Port scans (light) if chosen
        port_results = {}
        if do_port_scan:
            all_ips = set(domain_ips)
            for ips in sub_to_ips.values():
                all_ips.update(ips)
            all_ips = sorted(all_ips)
            st.info(f"Will check ports on {len(all_ips)} IP(s).")
            for idx, ip in enumerate(all_ips):
                port_results[ip] = port_scan(ip, timeout=float(port_timeout))
                # progress visual
                progress.progress(70 + int(20 * ((idx+1)/ max(1,len(all_ips)))))
        progress.progress(95)

        # Build scan summary
        scan = {
            "domain": domain,
            "time": scan_time,
            "subdomains": subdomains,
            "domain_ips": domain_ips,
            "sub_to_ips": sub_to_ips,
            "whois": whois_res,
            "port_results": port_results
        }
        st.session_state.scan_history.insert(0, scan)
        st.success(f"Scan completed for {domain} — results saved in session.")

# ---------- Show last scan ----------
if st.session_state.scan_history:
    st.header("Recent Scans")
    for idx, scan in enumerate(st.session_state.scan_history[:5]):
        with st.expander(f"{scan['domain']} — {scan['time']}"):
            col1, col2 = st.columns([2,3])
            with col1:
                st.subheader("Summary")
                st.write(f"Domain: **{scan['domain']}**")
                st.write("Domain IPs:", scan.get("domain_ips", []))
                st.write("Subdomains found:", len(scan.get("subdomains", [])))
                if scan.get("port_results"):
                    open_count = sum(1 for ip,r in scan["port_results"].items() if any(r.values()))
                    st.write(f"IPs with at least one common port open: {open_count}")
            with col2:
                st.subheader("WHOIS (summary)")
                who = scan.get("whois", {})
                if who.get("error"):
                    st.write("WHOIS error:", who["error"])
                else:
                    st.write("Registrar:", who.get("registrar"))
                    st.write("Creation:", who.get("creation_date"))
                    st.write("Expiry:", who.get("expiration_date"))
                    st.write("Name servers:", who.get("name_servers"))

            st.subheader("Subdomains and resolved IPs")
            rows = []
            for s in scan.get("subdomains", []):
                ips = scan["sub_to_ips"].get(s, [])
                rows.append({"subdomain": s, "ips": ",".join(ips) if ips else ""})
            df = pd.DataFrame(rows)
            st.dataframe(df, height=240)

            if scan.get("port_results"):
                st.subheader("Port scan (sample)")
                pr = []
