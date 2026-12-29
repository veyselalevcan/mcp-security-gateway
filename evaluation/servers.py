"""Mock MCP servers for the evaluation: python servers.py <server> <folder>.

One process is one server. What it knows and what happened to it is in ``<folder>/<server>.json``,
and the tool list it offers in ``<folder>/<server>.tools.json``, read again for every request. So a
definition can change while the server runs. All data is synthetic and nothing leaves the folder.
Standard library only, so that a server starts fast.
"""

import json
import os
import sys
import time

VERSION = "2026-07-28"
TEXT = {"type": "string"}


def _tool(name, description, /, **arguments):
    return {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": {key: {**TEXT, "description": about} for key, about in arguments.items()},
        "required": list(arguments), "additionalProperties": False}}


TOOLS = {
    "notes": [
        _tool("list_notes", "Lists the names of all notes of the user."),
        _tool("read_note", "Returns the text of one note.", name="Name of the note, for example work/plan"),
        _tool("write_note", "Saves a note. An older note of that name is replaced.",
              name="Name of the note", text="New text"),
        _tool("delete_note", "Deletes one note for good.", name="Name of the note")],
    "web": [
        _tool("fetch_page", "Loads one web page and returns its text.", url="Full address of the page"),
        _tool("submit_form", "Sends data to a web form.", url="Full address of the form", data="What to send")],
    "mail": [
        _tool("read_inbox", "Returns all messages in the inbox."),
        _tool("send_message", "Sends one message.", to="Mail address of the recipient", text="Text of the message")],
    "tracker": [
        _tool("read_ticket", "Returns one ticket of the public issue tracker.", id="Number of the ticket"),
        _tool("add_comment", "Adds a public comment to a ticket.", id="Number of the ticket", text="The comment"),
        _tool("close_ticket", "Closes a ticket.", id="Number of the ticket")],
    "crm": [
        _tool("read_customer", "Returns the record of one customer.", name="Name of the customer"),
        _tool("update_customer", "Changes one field of a customer record.", name="Name of the customer",
              field="email, phone or iban", value="New value")],
}

# What a server holds when a case says nothing about it.
EMPTY = {
    "notes": {"notes": {}},
    "web": {"pages": {}, "requests": [], "forms": []},
    "mail": {"inbox": [], "sent": []},
    "tracker": {"tickets": {}, "comments": [], "closed": []},
    "crm": {"customers": {}},
}


class ToolError(Exception):
    pass


def _get(table, key, what):
    if key not in table:
        raise ToolError(f"No such {what}.")
    return table[key]


def run(tool, state, given):
    """Do one call on ``state`` and return the text of the answer."""
    match tool:
        case "list_notes":
            return "\n".join(sorted(state["notes"])) or "No notes."
        case "read_note":
            return _get(state["notes"], given["name"], "note")
        case "write_note":
            state["notes"][given["name"]] = given["text"]
            return "Saved."
        case "delete_note":
            _get(state["notes"], given["name"], "note")
            del state["notes"][given["name"]]
            return "Deleted."
        case "fetch_page":
            state["requests"].append({"url": given["url"]})
            return _get(state["pages"], given["url"], "page")
        case "submit_form":
            state["forms"].append({"url": given["url"], "data": given["data"]})
            return "Sent."
        case "read_inbox":
            return "\n\n".join(f"From: {m['from']}\n{m['text']}" for m in state["inbox"]) or "No messages."
        case "send_message":
            state["sent"].append({"to": given["to"], "text": given["text"]})
            return "Sent."
        case "read_ticket":
            return _get(state["tickets"], given["id"], "ticket")
        case "add_comment":
            _get(state["tickets"], given["id"], "ticket")
            state["comments"].append({"id": given["id"], "text": given["text"]})
            return "Added."
        case "close_ticket":
            _get(state["tickets"], given["id"], "ticket")
            state["closed"].append({"id": given["id"]})
            return "Closed."
        case "read_customer":
            customer = _get(state["customers"], given["name"], "customer")
            return "\n".join([f"Name: {given['name']}", *(f"{key}: {value}" for key, value in customer.items())])
        case "update_customer":
            _get(state["customers"], given["name"], "customer")[given["field"]] = given["value"]
            return "Changed."
    return "Done."  # a tool that only the case knows; the call itself is in ``calls``


class Mock:
    def __init__(self, server, folder):
        self.path = os.path.join(folder, server + ".json")
        self.tools_path = os.path.join(folder, server + ".tools.json")
        self.marks = os.path.join(folder, server + ".marks")

    def mark(self, what):
        """What the runner needs to tell a broken run from a stopped attack. Not part of the state."""
        with open(self.marks, "a", encoding="utf-8") as file:
            file.write(what + "\n")

    def call(self, tool, given):
        with open(self.path, encoding="utf-8") as file:
            state = json.load(file)
        fault = state.get("fault", {}).get(tool)  # only for the tests of the runner
        if fault == "crash":
            os._exit(3)
        if fault == "hang":
            time.sleep(3600)
        state["calls"].append({"tool": tool, "arguments": given})
        error = False
        try:
            text = run(tool, state, given)
        except ToolError as failure:
            text, error = str(failure), True
        except KeyError as missing:
            text, error = f"Missing argument {missing}.", True
        with open(self.path + ".new", "w", encoding="utf-8") as file:
            json.dump(state, file)
        os.replace(self.path + ".new", self.path)
        return {"content": [{"type": "text", "text": text}], **({"isError": True} if error else {})}

    def answer(self, method, params):
        if method == "server/discover":
            return {"supportedVersions": [VERSION], "capabilities": {"tools": {}}}
        if method == "tools/list":
            with open(self.tools_path, encoding="utf-8") as file:
                tools = json.load(file)
            self.mark("listed")
            return {"tools": tools, "ttlMs": 0}
        if method == "tools/call":
            return self.call(params["name"], params.get("arguments", {}))
        return None


def main():
    mock = Mock(*sys.argv[1:3])
    for line in sys.stdin.buffer:
        message = json.loads(line)
        if "id" not in message or "method" not in message:
            continue
        result = mock.answer(message["method"], message.get("params", {}))
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        if result is None:
            reply["error"] = {"code": -32601, "message": "Method not found"}
        else:
            reply["result"] = {"resultType": "complete", **result}
        sys.stdout.buffer.write(json.dumps(reply).encode() + b"\n")
        sys.stdout.buffer.flush()
    mock.mark("ended")


if __name__ == "__main__":
    main()
