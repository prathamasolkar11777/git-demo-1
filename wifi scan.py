import platform
import re
import subprocess


class WifiScanner:
    """Singleton Wi-Fi scanner.

    Ensures only one scanner instance exists while providing a simple
    scan() method to detect nearby wireless networks.
    """

    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return

        self._initialized = True
        self.os_name = platform.system().lower()

    def scan(self):
        """Return a list of nearby Wi-Fi networks as dictionaries."""
        if self.os_name == "windows":
            command = ["netsh", "wlan", "show", "network", "mode=bssid"]
        elif self.os_name == "linux":
            command = ["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY", "dev", "wifi", "list"]
        elif self.os_name == "darwin":
            command = ["airport", "-s"]
        else:
            raise OSError("This operating system does not support Wi-Fi scanning.")

        result = subprocess.run(command, capture_output=True, text=True)

        if result.returncode != 0:
            raise RuntimeError(f"Unable to scan Wi-Fi networks: {result.stderr.strip() or result.stdout.strip()}")

        return self._parse_output(result.stdout)

    def _parse_output(self, output):
        if self.os_name == "windows":
            return self._parse_windows_output(output)
        if self.os_name == "linux":
            return self._parse_linux_output(output)
        if self.os_name == "darwin":
            return self._parse_macos_output(output)
        return []

    def _parse_windows_output(self, output):
        networks = []
        current = {}

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            ssid_match = re.match(r"SSID\s*\d+\s*:\s*(.+)", stripped, re.IGNORECASE)
            if ssid_match:
                if current:
                    networks.append(current)
                current = {"ssid": ssid_match.group(1).strip()}
                continue

            if current and ":" in stripped:
                key, value = [part.strip() for part in stripped.split(":", 1)]
                key_lower = key.lower()

                if "signal" in key_lower:
                    current["signal"] = value
                elif "authentication" in key_lower:
                    current["security"] = value
                elif "encryption" in key_lower:
                    current["encryption"] = value

        if current:
            networks.append(current)

        return networks

    def _parse_linux_output(self, output):
        networks = []
        for line in output.splitlines():
            if not line.strip() or line.startswith("IN-USE"):
                continue
            parts = [part.strip() for part in line.split(":")]
            if len(parts) >= 3:
                ssid = parts[0]
                signal = parts[1]
                security = parts[2] if parts[2] else "Unknown"
                networks.append({"ssid": ssid, "signal": signal, "security": security})
        return networks

    def _parse_macos_output(self, output):
        networks = []
        for line in output.splitlines()[1:]:
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) >= 5:
                ssid = " ".join(parts[0:-3])
                signal = parts[-3]
                security = parts[-2]
                networks.append({"ssid": ssid, "signal": signal, "security": security})
        return networks


if __name__ == "__main__":
    scanner = WifiScanner()
    try:
        networks = scanner.scan()

        if not networks:
            print("No Wi-Fi networks found.")
        else:
            print("Available Wi-Fi networks:")
            for index, network in enumerate(networks, start=1):
                ssid = network.get("ssid", "Unknown")
                signal = network.get("signal", "N/A")
                security = network.get("security", "N/A")
                print(f"{index}. {ssid} | Signal: {signal} | Security: {security}")

    except Exception as error:
        print(f"Error: {error}")
