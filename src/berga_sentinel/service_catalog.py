"""Catálogo de nomes prováveis associado às portas inspecionadas."""

COMMON_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "MS-RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 515: "LPD printer",
    554: "RTSP", 631: "IPP printer", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5555: "Possible Android ADB",
    5900: "VNC", 5985: "WinRM HTTP", 5986: "WinRM HTTPS",
    5357: "WSD (descoberta de dispositivos/impressoras)",
    8000: "HTTP-alt", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9100: "JetDirect printer",
    # Portas típicas de equipamentos de rede, câmeras/DVR, IoT e bancos de dados
    # expostos por engano; só conexão TCP e leitura do que o serviço anuncia.
    1521: "Oracle DB", 1883: "MQTT", 5000: "HTTP-alt (UPnP/NAS)", 5001: "HTTPS-alt (NAS)",
    6379: "Redis", 7547: "TR-069 (gerência da operadora)", 8081: "HTTP-alt", 8291: "MikroTik Winbox",
    8554: "RTSP-alt", 8883: "MQTT sobre TLS", 8888: "HTTP-alt", 27017: "MongoDB",
    34567: "DVR/NVR (XMEye)", 37777: "DVR/NVR (Dahua)", 49152: "UPnP HTTP",
}

HTTP_PORTS = {80, 631, 5000, 7547, 8000, 8080, 8081, 8888, 49152}
HTTPS_PORTS = {443, 5001, 8443}
# Serviços que se apresentam sozinhos ao conectar (o auditor só lê, não envia comandos).
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 3306, 5900}
DATABASE_PORTS = {1433, 1521, 3306, 5432, 6379, 27017}
CAMERA_PORTS = {554, 8554, 34567, 37777}
LIKELY_PRINTER_PORTS = {515, 631, 9100}
WINDOWS_PORTS = {135, 139, 445, 3389, 5985, 5986}
