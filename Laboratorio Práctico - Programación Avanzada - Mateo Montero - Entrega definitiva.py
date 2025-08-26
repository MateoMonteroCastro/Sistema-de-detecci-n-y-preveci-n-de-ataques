'''
Mateo Montero Castro - Universidad Fidélitas - Programación Avanzada - Lab
'''

import os
import re
import logging
import smtplib
from datetime import datetime
from collections import Counter
from email.mime.text import MIMEText

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_DISPONIBLE = True
except Exception:
    SCAPY_DISPONIBLE = False

INCIDENTE_LOG = "incident_log.txt"
NETWORK_LOG = "network_monitor.log"
VULN_REPORTE = "vulnerabilities_report.txt"
HTTP_LOG = "http_traffic.log"
INFORME_HTML = "reporte_seguridad.html"

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "usuario@ejemplo.com"
SMTP_PASS = "clave_ficticia"
ALERTA_TO = "destino@ejemplo.com"

logging.basicConfig(filename=NETWORK_LOG,
                    level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")

def timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def registrar_incidente(tipo, descripcion, severidad="info"):
    linea = f"{timestamp()} | {tipo} | {severidad} | {descripcion}\n"
    with open(INCIDENTE_LOG, "a", encoding="utf-8") as f:
        f.write(linea)
    print(f"Incidente registrado: {tipo} - {descripcion}")
    if severidad.lower() in ("alta", "critica"):
        enviar_alerta(f"Alerta: {tipo}", descripcion)

def enviar_alerta(asunto, mensaje):
    msg = MIMEText(mensaje, _charset="utf-8")
    msg["Subject"] = asunto
    msg["From"] = SMTP_USER
    msg["To"] = ALERTA_TO
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, ALERTA_TO, msg.as_string())
    print("Alerta enviada exitosamente.")

_detectar_scan_cuenta = {}

def _detectar_scan(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src = packet[IP].src
        dst = packet[IP].dst
        dport = packet[TCP].dport
        if packet[TCP].flags == 0x02:  # SYN
            key = (src, dst)
            _detectar_scan_cuenta[key] = _detectar_scan_cuenta.get(key, 0) + 1
            if _detectar_scan_cuenta[key] >= 20:
                descripcion = f"Posible escaneo de puertos desde {src} hacia {dst}. Último puerto {dport}"
                registrar_incidente("Escaneo de Puertos", descripcion, severidad="alta")
                _detectar_scan_cuenta[key] = 0

def monitorear_red():
    if not SCAPY_DISPONIBLE:
        print("Scapy no está instalado. No se puede monitorear red.")
        return
    print("Monitoreando tráfico de red por 60 segundos...")
    sniff(prn=_detectar_scan, store=False, timeout=60)

PATRONES_LOG = [
    ("Failed password", "Intento fallido de autenticación"),
    ("Invalid user", "Usuario inválido"),
    ("SQL Injection", "Patrón SQLi en logs"),
]

def analizar_logs(ruta=INCIDENTE_LOG):
    if not os.path.exists(ruta):
        print(f"No existe {ruta}")
        return
    with open(ruta, "r", encoding="utf-8", errors="ignore") as f:
        for linea in f:
            for patron, desc in PATRONES_LOG:
                if re.search(patron, linea, re.IGNORECASE):
                    print(f"{desc}: {linea.strip()}")

def escanear_vulnerabilidades(host="localhost"):
    cmd = f"nmap -sV --script vulners -oN {VULN_REPORTE} {host}"
    print(f"Ejecutando {cmd}...")
    rc = os.system(cmd)
    if rc == 0:
        registrar_incidente("Escaneo de Vulnerabilidades", f"Reporte en {VULN_REPORTE}")
    else:
        print("Error al ejecutar nmap.")

def bloquear_ip(ip):
    cmd = f"iptables -A INPUT -s {ip} -j DROP"
    rc = os.system(cmd)
    if rc == 0:
        registrar_incidente("Bloqueo de IP", f"IP bloqueada {ip}", severidad="alta")
    else:
        print("No se pudo aplicar iptables (requiere root).")

PATRONES_WEB = [
    ("SELECT * FROM", "Posible SQLi"),
    ("<script>", "Posible XSS"),
]

def analizar_trafico_http(ruta=HTTP_LOG):
    if not os.path.exists(ruta):
        print(f"No existe {ruta}")
        return
    hallazgos = 0
    with open(ruta, "r", encoding="utf-8", errors="ignore") as f:
        for linea in f:
            for desc, patron in PATRONES_WEB:  # ← corregido aquí
                if re.search(patron, linea, re.IGNORECASE):
                    print(f"{desc}: {linea.strip()}")
                    hallazgos += 1
    if hallazgos:
        registrar_incidente("Análisis de Tráfico Web", f"{hallazgos} hallazgos en {ruta}", severidad="alta")

def generar_informe_html(salida=INFORME_HTML):
    incidentes = []
    if os.path.exists(INCIDENTE_LOG):
        with open(INCIDENTE_LOG, "r", encoding="utf-8") as f:
            for linea in f:
                inc = [p.strip() for p in linea.split("|")]
                if len(inc) == 4:
                    incidentes.append(inc)  # ← corregido aquí

    por_tipo = Counter([i[1] for i in incidentes])
    por_sev = Counter([i[2] for i in incidentes])

    html = ["<html><meta charset='utf-8'><title>Reporte</title></head><body>"]
    html.append("<h1>Reporte de Seguridad</h1>")
    html.append(f"<p>Incidentes registrados: {len(incidentes)}</p>")
    html.append("<ul>")
    for k, c in por_tipo.items():
        html.append(f"<li>{k}: {c}</li>")
    html.append("</ul>")
    html.append("<h2>Por severidad</h2><ul>")
    for k, c in por_sev.items():
        html.append(f"<li>{k}: {c}</li>")
    html.append("</ul>")
    html.append("<h2>Detalles</h2>")
    html.append("<ul>")
    for inc in incidentes:
        html.append(f"<li>{' | '.join(inc)}</li>")
    html.append("</ul></body></html>")

    with open(salida, "w", encoding="utf-8") as f:
        f.write("\n".join(html))
    print(f"Informe generado en {salida}")

def menu():
    while True:
        print("""
        --- SISTEMA DE SEGURIDAD ---
        1. Monitoreo de Red
        2. Análisis de Registro
        3. Escaneo de Vulnerabilidades
        4. Bloquear IP
        5. Análisis de Tráfico Web
        6. Enviar Alerta de Prueba
        7. Generar Informe HTML
        8. Salir
        """)
        
        opcion = input("Seleccione una opción: ")
        if opcion == "1":
            monitorear_red()
        elif opcion == "2":
            analizar_logs()
        elif opcion == "3":
            h = input("Host (ENTER=localhost): ") or "localhost"
            escanear_vulnerabilidades(h)
        elif opcion == "4":
            ip = input("IP a bloquear: ")
            bloquear_ip(ip)
        elif opcion == "5":
            analizar_trafico_http()
        elif opcion == "6":
            enviar_alerta("Prueba", "Este es un mensaje de prueba")
        elif opcion == "7":
            generar_informe_html()
        elif opcion == "8":
            break
        else:
            print("Opción no válida")

if __name__ == "__main__":
    menu()
