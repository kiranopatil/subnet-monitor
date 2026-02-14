from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pythonping import ping
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

app = FastAPI()

SUBNET = "192.168.0.0/24"
COMMON_PORTS = [22, 80, 443, 445, 3389]  # SSH, HTTP, HTTPS, SMB, RDP


def ping_host(ip):
    response = ping(str(ip), count=1, timeout=1)
    if response.success():
        return str(ip)
    return None


def scan_ports(ip, ports):
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except:
            pass
    return open_ports


def scan_subnet(subnet):
    network = ipaddress.ip_network(subnet, strict=False)
    active_hosts = []

    # Ping hosts in parallel
    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(ping_host, ip) for ip in network.hosts()]
        for future in as_completed(futures):
            result = future.result()
            if result:
                active_hosts.append(result)

    results = []

    # Scan ports for active hosts
    for host in active_hosts:
        open_ports = scan_ports(host, COMMON_PORTS)
        results.append({
            "ip": host,
            "open_ports": open_ports
        })

    return results


@app.get("/scan")
def scan():
    return scan_subnet(SUBNET)


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """
    <html>
        <head><title>Subnet Monitor</title></head>
        <body>
            <h1>Subnet Monitor with Port Scan</h1>
            <button onclick="loadData()">Scan Network</button>
            <table border="1" id="results"></table>

            <script>
                async function loadData() {
                    const res = await fetch("/scan");
                    const data = await res.json();

                    let table = "<tr><th>IP</th><th>Open Ports</th></tr>";
                    data.forEach(host => {
                        table += `<tr>
                            <td>${host.ip}</td>
                            <td>${host.open_ports.join(", ") || "None"}</td>
                        </tr>`;
                    });

                    document.getElementById("results").innerHTML = table;
                }
            </script>
        </body>
    </html>
    """

