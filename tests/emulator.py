"""Instala o APK compilado e exercita uma auditoria pelo botão exibido."""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET


def adb(*args):
    return subprocess.check_output(["adb", *args], text=True, timeout=30)


def wait_for_label(text):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        adb("shell", "uiautomator", "dump", "/sdcard/sentinel-ui.xml")
        nodes = ET.fromstring(adb("exec-out", "cat", "/sdcard/sentinel-ui.xml"))
        for node in nodes.iter("node"):
            if node.get("text", "").startswith(text):
                return node
        time.sleep(1)
    raise RuntimeError(f"Texto ausente após 90 segundos: {text}")


adb("shell", "wm", "size", "1080x2400")
adb("shell", "wm", "density", "320")
adb("install", "-r", sys.argv[1])
adb("shell", "am", "start", "-W", "-n", "br.com.sentinel/.MainActivity")
button = wait_for_label("Iniciar auditoria")
x1, y1, x2, y2 = map(int, re.findall(r"\d+", button.attrib["bounds"]))
adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
wait_for_label("Auditoria concluída")
wait_for_label("Confirmação de comprometimento exige análise independente.")
adb("shell", "rm", "-f", "/sdcard/sentinel-ui.xml")
print("APK instalado, auditoria concluída e ressalva de confirmação exibida.")


def tap(node):
    left, top, right, bottom = map(int, re.findall(r"\d+", node.attrib["bounds"]))
    adb("shell", "input", "tap", str((left + right) // 2), str((top + bottom) // 2))


def find_visible(test):
    adb("shell", "uiautomator", "dump", "/sdcard/sentinel-ui.xml")
    tree = ET.fromstring(adb("exec-out", "cat", "/sdcard/sentinel-ui.xml"))
    return next((n for n in tree.iter("node") if test(n.attrib)), None)


# Exercita a entrada real pelo seletor Android, com uma captura sintética.
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as folder:
    sample = Path(folder) / "sentinel-teste.csv"
    sample.write_text(
        "IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info,BytesSent,BytesRcvd,PktsSent,PktsRcvd,FirstSeen,LastSeen\n"
        "6,10.0.0.1,12345,192.0.2.4,80,10100,Teste,org.example.app,TLS,Closed,mtalk.google.com,100,20,1,1,0,1\n",
        encoding="utf-8",
    )
    adb("push", str(sample), "/sdcard/Download/sentinel-teste.csv")

# Reabre a atividade para não atravessar os achados da auditoria anterior.
adb("shell", "am", "force-stop", "br.com.sentinel")
adb("shell", "am", "start", "-W", "-n", "br.com.sentinel/.MainActivity")
for _ in range(10):
    item = find_visible(lambda a: a.get("text") == "Comparar conexões do PCAPdroid")
    if item is not None:
        tap(item)
        break
    adb("shell", "input", "swipe", "520", "1750", "520", "850", "400")
else:
    raise RuntimeError("Botão de importação ausente")
time.sleep(1)
file_node = find_visible(lambda a: a.get("text") == "sentinel-teste.csv")
if file_node is None:
    menu = find_visible(lambda a: a.get("content-desc", "").lower() in ("show roots", "open navigation drawer"))
    if menu is None:
        raise RuntimeError("Menu de locais indisponível no seletor")
    tap(menu)
    tap(wait_for_label("Downloads"))
    file_node = wait_for_label("sentinel-teste.csv")
tap(file_node)
summary = wait_for_label("Conexões analisadas: 1")
assert "Revisar porta ou protocolo · Grupos: 1" in summary.get("text", "")
assert "org.example.app" in summary.get("text", "")
adb("shell", "rm", "-f", "/sdcard/Download/sentinel-teste.csv", "/sdcard/sentinel-ui.xml")
print("CSV importado pelo seletor do Android e divergência de porta exibida com o pacote.")
