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
