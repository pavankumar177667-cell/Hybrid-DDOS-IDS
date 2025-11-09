import streamlit as st
import requests
import time
import json

st.set_page_config(page_title="Hybrid DDoS IDS", layout="wide")
st.title("Live Hybrid DoS/DDoS Detection Dashboard")

API_URL = st.text_input("API URL", "http://127.0.0.1:5000")
token = st.text_input("JWT Token", type="password")

col1, col2 = st.columns(2)

with col1:
    st.subheader("Normal Traffic")
    if st.button("Send Normal"):
        data = {
            "flow_duration": 2.0,
            "packet_count": 5,
            "Flow Pkts/s": 2.5,
            "byte_count": 500,
            "SYN Flag Cnt": 1,
            "protocol": 6
        }
        try:
            r = requests.post(f"{API_URL}/detect", json=data,
                              headers={"Authorization": f"Bearer {token}"})
            st.json(r.json())
        except:
            st.error("API Error")

with col2:
    st.subheader("Attack (HR DDoS)")
    if st.button("Send Attack"):
        data = {
            "flow_duration": 1.0,
            "packet_count": 3000,
            "Flow Pkts/s": 3000,
            "byte_count": 300000,
            "SYN Flag Cnt": 2800,
            "protocol": 6
        }
        try:
            r = requests.post(f"{API_URL}/detect", json=data,
                              headers={"Authorization": f"Bearer {token}"})
            st.json(r.json())
        except:
            st.error("API Error")

st.subheader("Live Monitoring")
placeholder = st.empty()

if st.button("Start Live Monitoring"):
    with st.spinner("Monitoring..."):
        while True:
            try:
                r = requests.get(f"{API_URL}/health")
                if r.status_code == 200:
                    # Simulate real-time check
                    data = {
                        "flow_duration": 1.0,
                        "packet_count": 1000,
                        "Flow Pkts/s": 1000,
                        "byte_count": 100000,
                        "SYN Flag Cnt": 900,
                        "protocol": 6
                    }
                    r = requests.post(f"{API_URL}/detect", json=data,
                                      headers={"Authorization": f"Bearer {token}"})
                    result = r.json()
                    with placeholder.container():
                        if "ALERT" in result.get("result", ""):
                            st.error(f"ALERT: {result['result']}")
                            st.json(result)
                        else:
                            st.success("Normal Traffic")
                    time.sleep(2)
                else:
                    st.error("API Down")
            except:
                st.error("Connection failed")
                time.sleep(5)
