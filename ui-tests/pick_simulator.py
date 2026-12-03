"""Prints the UDID and the name of the newest available iPhone simulator."""
import json
import re
import subprocess

listing = json.loads(subprocess.run(["xcrun", "simctl", "list", "devices", "available", "-j"],
                                    capture_output=True, text=True, check=True).stdout)
choices = []
for runtime, devices in listing["devices"].items():
    found = re.search(r"iOS-(\d+)-(\d+)", runtime)
    if not found:
        continue
    for device in devices:
        if device["name"].startswith("iPhone") and "SE" not in device["name"]:
            choices.append(((int(found.group(1)), int(found.group(2))), device["name"], device["udid"], runtime))
choices.sort(key=lambda choice: (choice[0], "Pro" not in choice[1]))
version, name, udid, runtime = choices[-1]
print(udid)
print(name, "iOS", ".".join(map(str, version)))
