"""An example of a program that a model might write."""
from seigo_codemode import http, tool

for name in ("ada", "grace"):
    tool("tools", "send", to=name)
tool("bank", "wire", amount=5)  # this target requires approval
http("tools", "POST", "/v1/items", {"note": "paid"})
print("finished")
