"""Compare shared requirements recorded by uploaded Conan 2.11.0 binaries."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from tempfile import TemporaryDirectory
import queue
import threading
import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText

from conan_browser import command, inventory, reference_key, split_ref, REQUIREMENT_KINDS


def compare(records):
    """Compare recorded requirements with one another and with selected binaries."""
    groups = defaultdict(lambda: defaultdict(list))
    for consumer, info in records.items():
        for section, kind in REQUIREMENT_KINDS:
            for raw in (info or {}).get(section, []):
                name = split_ref(raw)[0].partition("/")[0]
                groups[kind, name][consumer].append(raw)

    selected_by_name = defaultdict(list)
    for source in records:
        selected_by_name[split_ref(source)[0].partition("/")[0]].append(source)

    results = []
    for (kind, name), consumers in sorted(groups.items()):
        selected = [source for source in selected_by_name[name] if any(c != source for c in consumers)]
        if len(consumers) < 2 and not selected:
            continue
        coordinates = [split_ref(raw) for requirements in consumers.values() for raw in requirements]
        coordinates.extend(split_ref(source) for source in selected)
        versions = [ref.partition("/")[2].partition("@")[0] for ref, *_ in coordinates]
        parts = [v.split(".") for v in versions]
        masked = any(not v or any(p in ("Y", "Z", "*") for p in v.split(".")) for v in versions)
        if masked:
            # Compare only concrete positions. An absent or masked component supplies no evidence.
            conflict = any(len({p[i] for p in parts if len(p) > i and p[i] not in ("", "Y", "Z", "*")}) > 1
                           for i in range(max(map(len, parts))))
            verdict = "Version mismatch" if conflict else "Inconclusive — reduced version"
        elif len(set(versions)) > 1:
            verdict = "Version mismatch"
        elif len({ref for ref, *_ in coordinates}) > 1:
            verdict = "Same recorded version, different recipe reference"
        elif any(len({row[i] for row in coordinates if row[i]}) > 1 for i in (1, 2, 3)):
            verdict = "Same recorded version, different build"
        else:
            verdict = "Same recorded version"
        results.append((kind, name, verdict, consumers, selected))
    return results


def format_evidence(records, upload_dates=None, differences_only=False):
    names = {key: split_ref(key)[0] for key in records}
    counts = Counter(names.values())
    labels = {key: key if counts[name] > 1 else name for key, name in names.items()}
    lines = ["Resolving packages"]
    for key in records:
        when = upload_dates.get(key) if upload_dates else None
        lines.append(f"{key} ({when or 'date unavailable'})")
    results = compare(records)
    descriptions = {
        "Same recorded version": "MATCH",
        "Version mismatch": "MISMATCH",
        "Inconclusive — reduced version": "INCONCLUSIVE (exact version unknown)",
        "Same recorded version, different build": "SAME VERSION, DIFFERENT BUILD",
        "Same recorded version, different recipe reference": "SAME VERSION, DIFFERENT RECIPE REFERENCE",
    }
    hidden = 0
    for kind, name, verdict, consumers, selected in results:
        if differences_only and verdict == "Same recorded version":
            hidden += 1
            continue
        heading = name if kind == "Package" else f"{name} ({kind})"
        lines.extend(["", f"{heading} ".ljust(48, "-")])
        for source, label in labels.items():
            if source in selected:
                lines.append(f"Selected binary: {source}")
                if source not in consumers:
                    continue
            if source in consumers:
                lines.append(f"{label} uses {', '.join(consumers[source])}")
            elif records[source] is None:
                lines.append(f"{label}: package metadata unavailable")
            else:
                lines.append(f"{label}: no recorded use")
        lines.extend([f"Result: {descriptions[verdict]}", "-" * 48])
    if hidden:
        lines.extend(["", f"Matching dependency sections hidden: {hidden}"])
    if not results:
        lines.extend(["", "No shared dependency appears in the supplied requirement records."])
        for key, info in records.items():
            if not any((info or {}).get(section) for section, _ in REQUIREMENT_KINDS):
                lines.append(f"{labels[key]}: no recorded requirements available")
    return "\n".join(lines)


def check_graph(selected, remote, profile_args, stop, choices=None):
    recipes = {}
    for exact in selected:
        ref, rev, pid, prev = split_ref(exact)
        name = ref.partition("/")[0]
        if name in recipes:
            picks = [key for key in selected if key.partition("/")[0] == name]
            return "Fail", (f"Why it failed — {name} was selected more than once. "
                            "One host graph requires one selection for this project.\n" + "\n".join(picks))
        recipes[name] = f"{ref}#{rev}" if rev else ref
    args = ["graph", "info", "-r", remote, "--build=never", "--lockfile=", *profile_args]
    args.extend("--requires=" + recipe for recipe in recipes.values())
    try:
        with TemporaryDirectory(prefix="conan-resolver-") as folder:
            graph = command([*args, "-cc", f"core.cache:storage_path={folder}"], stop)["graph"]
    except ValueError as exc:
        message = str(exc).rsplit("ERROR:", 1)[-1].strip()
        if "version conflict" in message.lower() or "conflict between" in message.lower():
            return "Fail", f"Why it failed — conflicting requirements.\n{message}"
        return "Inconclusive", f"Conan check inconclusive — {message}"
    if graph.get("error"):
        return "Fail", f"Why it failed — Conan rejected the dependency graph.\n{graph['error']}"
    resolved = {}
    problems = []
    nodes = graph["nodes"]
    for node_id, node in nodes.items():
        state = node.get("binary")
        if state in ("Missing", "Invalid", "Build"):
            reason = {"Missing": "the required binary is missing",
                      "Invalid": "the configuration is invalid",
                      "Build": "the binary requires building"}[state]
            message = (f"{node['ref']} — {reason} for the {node.get('context')} profile.\n"
                       f"  Required package ID: {node.get('package_id')}")
            parents = [parent["ref"] for parent in nodes.values()
                       if parent.get("name") and parent.get("dependencies", {}).get(node_id, {}).get("direct")]
            if parents:
                message += "\n  Required by: " + ", ".join(parents)
            if node.get("info_invalid"):
                message += f"\n  Conan: {node['info_invalid']}"
            problems.append(message)
        if node.get("context") == "host" and state in ("Download", "Cache", "Update"):
            ref = node["ref"].partition("%")[0]
            resolved[ref.partition("/")[0]] = f"{ref}:{node['package_id']}#{node['prev']}"
    if problems:
        return "Fail", "Why it failed — unavailable binaries\n" + "\n\n".join(problems)
    for exact in selected:
        ref = split_ref(exact)[0]
        actual = resolved.get(ref.partition("/")[0])
        if actual and exact == split_ref(actual)[0]:
            if choices is not None:
                choices[exact] = actual
            continue
        if actual == exact:
            continue
        if actual is None:
            problems.append(f"{ref} — Conan selected no host binary for this project.\n  You picked: {exact}")
            continue
        lines = [f"{ref} — Conan selected a different binary."]
        for field, picked, chosen in zip(("Recipe reference", "Recipe revision", "Package ID", "Binary revision"),
                                         split_ref(exact), split_ref(actual)):
            if picked != chosen:
                lines.extend([f"  {field} you picked: {picked}", f"  {field} Conan selected: {chosen}"])
        problems.append("\n".join(lines))
    if problems:
        return "Fail", "Why it failed — exact selections differ\n" + "\n\n".join(problems)
    if any("#" not in pick for pick in selected):
        return "Pass", "Approved by Conan — uploaded binaries satisfy the selected versions and exact picks for these profiles."
    return "Pass", "Approved by Conan — the graph selects every exact binary for these profiles."


class Resolver:
    def __init__(self, root, host=None, build=None):
        self.root = root
        self.stop = threading.Event()
        self.graph_stop = threading.Event()
        self.profile_args = []
        if host:
            self.profile_args.extend(["-pr:h", host])
        if build:
            self.profile_args.extend(["-pr:b", build])
        self.events = queue.Queue()
        self.records = {}
        self.catalog = []
        self.loaded = set()
        self.binaries = {}
        root.title("Conan Resolver")
        root.geometry("1100x680")
        bar = ttk.Frame(root, padding=6)
        bar.pack(fill="x")
        ttk.Label(bar, text="Remote").pack(side="left")
        self.remote = ttk.Combobox(bar, state="readonly")
        self.remote.pack(side="left", padx=5)
        self.remote.bind("<<ComboboxSelected>>", lambda _: self.load_remote())
        ttk.Label(bar, text="Find project").pack(side="left")
        self.query = tk.StringVar()
        ttk.Entry(bar, textvariable=self.query).pack(side="left", padx=5)
        self.query.trace_add("write", lambda *_: self.show_catalog())
        self.profile_note = tk.StringVar()
        ttk.Label(root, textvariable=self.profile_note, padding=4).pack(anchor="w")
        panes = ttk.Panedwindow(root, orient="horizontal")
        panes.pack(fill="both", expand=True)
        left, right = ttk.Frame(panes), ttk.Frame(panes)
        panes.add(left, weight=1)
        panes.add(right, weight=1)
        self.tree = self.listing(left, "Project / version / uploaded binary")
        self.tree.bind("<<TreeviewOpen>>", self.expand)
        self.version_menu = tk.Menu(root, tearoff=False)
        self.version_menu.add_command(label="Add version (Conan chooses binary)")
        self.version_menu.add_command(label="Add latest package ID")
        self.tree.bind("<Button-3>", self.version_actions)
        if root.tk.call("tk", "windowingsystem") == "aqua":
            self.tree.bind("<Button-2>", self.version_actions)
            self.tree.bind("<Control-Button-1>", self.version_actions)
        actions = ttk.Frame(left)
        actions.pack(fill="x")
        ttk.Button(actions, text="Add version or binary", command=self.add).pack(side="left")
        ttk.Button(actions, text="Collapse all", command=self.collapse_all).pack(side="right")
        self.selected = self.listing(right, "Selected versions and binaries")
        self.selected.configure(selectmode="extended")
        self.selected.bind("<Delete>", lambda _: self.remove())
        self.selected.bind("<BackSpace>", lambda _: self.remove())
        buttons = ttk.Frame(right)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Remove selected", command=self.remove).pack(side="left")
        ttk.Button(buttons, text="Compare shared dependencies", command=self.report).pack(side="left")
        self.light = ttk.Label(buttons, text="●  Ready", foreground="#666666")
        self.light.pack(side="left", padx=6)
        self.report_heading = ""
        self.show_evidence = False
        self.differences_only = tk.BooleanVar(value=False)
        ttk.Checkbutton(right, text="Show differences only", variable=self.differences_only,
                        command=self.render_report).pack(anchor="w")
        self.output = ScrolledText(right, height=15, wrap="word", state="disabled")
        self.output.pack(fill="both", expand=True)
        self.status = tk.StringVar()
        ttk.Label(root, textvariable=self.status, wraplength=1000, padding=5).pack(anchor="w")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(60, self.poll)

        def discover(stop):
            if command(["--version"], stop, False) != "Conan version 2.11.0":
                raise ValueError("Conan 2.11.0 is required.")
            profiles = command(["profile", "show", *self.profile_args], stop)
            remotes = command(["remote", "list"], stop)
            return profiles, [r["name"] for r in remotes if r["enabled"]]

        self.run(discover, self.connected, "Reading Conan profiles and remotes…")

    def listing(self, parent, title):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, selectmode="browse")
        tree.heading("#0", text=title)
        tree.column("#0", width=800, stretch=False)
        for orient, side in (("vertical", "right"), ("horizontal", "bottom")):
            axis = "y" if orient == "vertical" else "x"
            scroll = ttk.Scrollbar(frame, orient=orient, command=getattr(tree, axis + "view"))
            tree.configure(**{axis + "scrollcommand": scroll.set})
            scroll.pack(side=side, fill=axis)
        tree.pack(fill="both", expand=True)
        return tree

    def run(self, operation, display, message):
        self.stop.set()
        token = self.stop = threading.Event()
        self.status.set(message)

        def work():
            try:
                value = operation(token)
                self.events.put((token, display, value))
            except Exception as exc:
                self.events.put((token, self.status.set, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        while not self.events.empty():
            token, callback, value = self.events.get_nowait()
            if token is self.stop or token is self.graph_stop:
                callback(value)
        self.root.after(60, self.poll)

    def close(self):
        self.stop.set()
        self.graph_stop.set()
        self.root.destroy()

    def connected(self, result):
        self.profiles, names = result
        summaries = []
        for context in ("host", "build"):
            settings = self.profiles[context]["settings"]
            summaries.append(f"{context.title()}: {settings.get('os', '—')} / {settings.get('arch', '—')}")
        self.profile_note.set("    ".join(summaries))
        self.remote["values"] = names
        if names:
            self.remote.current(0)
            self.load_remote()
        else:
            self.status.set("No enabled Conan remotes.")

    def load_remote(self):
        remote = self.remote.get()
        self.records.clear()
        self.selected.delete(*self.selected.get_children())
        self.write("")
        self.catalog = []
        self.show_catalog()
        self.run(lambda stop: sorted(inventory(remote, "*", stop), key=reference_key),
                 self.set_catalog, "Listing remote projects…")

    def set_catalog(self, refs):
        self.catalog = refs
        self.show_catalog()
        self.status.set("Expand a version to choose an uploaded binary.")

    def show_catalog(self):
        self.tree.delete(*self.tree.get_children())
        self.binaries.clear()
        self.loaded.clear()
        for ref in self.catalog:
            if self.query.get().lower() not in ref.lower():
                continue
            project, version = ref.split("/", 1)
            if not self.tree.exists(project):
                self.tree.insert("", "end", iid=project, text=project, open=bool(self.query.get()))
            self.tree.insert(project, "end", iid=ref, text=version)
            self.tree.insert(ref, "end", text="Expand to load binaries")

    def collapse_all(self):
        for project in self.tree.get_children():
            self.tree.item(project, open=False)
            for version in self.tree.get_children(project):
                self.tree.item(version, open=False)

    def version_actions(self, event):
        ref = self.tree.identify_row(event.y)
        if ref not in self.catalog:
            return
        self.tree.selection_set(ref)
        self.tree.focus(ref)
        self.version_menu.entryconfigure(0, command=lambda: self.add(ref))
        self.version_menu.entryconfigure(1, command=lambda: self.read_version(ref, add_latest=True))
        try:
            self.version_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.version_menu.grab_release()
        return "break"

    def expand(self, _):
        ref = self.tree.focus()
        if "/" not in ref or ref in self.binaries or ref in self.loaded:
            return
        self.read_version(ref)

    def read_version(self, ref, add_latest=False):
        remote = self.remote.get()

        def display(record):
            if not self.tree.exists(ref):
                return
            self.tree.delete(*self.tree.get_children(ref))
            self.loaded.add(ref)
            uploads = {}
            for rev, recipe in record.get("revisions", {}).items():
                for pid, pkg in recipe.get("packages", {}).items():
                    info = pkg.get("info")
                    settings = (info or {}).get("settings", {})
                    labels = []
                    for context, profile in self.profiles.items():
                        expected = profile["settings"]
                        common = settings.keys() & expected.keys()
                        if common and all(settings[k] == expected[k] for k in common):
                            labels.append(context)
                    hint = f" · {', '.join(labels)} settings" if labels else ""
                    for prev, binary in pkg.get("revisions", {}).items():
                        stamp = binary.get("timestamp")
                        when = (datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                                if stamp is not None else "date unavailable")
                        exact = f"{ref}#{rev}:{pid}#{prev}"
                        self.tree.insert(ref, "end", iid=exact, text=f"{pid} ({when}){hint} · RREV {rev} · PREV {prev}")
                        self.binaries[exact] = (info, when)
                        uploads[exact] = stamp
            if not uploads:
                self.status.set(f"{ref} has no uploaded binaries.")
            elif not add_latest:
                self.status.set(f"{ref} · {len(uploads)} uploaded binaries. Select one to add it.")
            else:
                if len(uploads) > 1 and None in uploads.values():
                    self.status.set(f"Missing upload timestamps for {ref}. Expand the version to choose a binary.")
                    return
                latest = max(uploads.values())
                matches = [key for key, stamp in uploads.items() if stamp == latest]
                if len(matches) > 1:
                    self.status.set(f"{len(matches)} binaries share the latest timestamp for {ref}. Expand to choose one.")
                    return
                self.add(matches[0])
                self.selected.selection_set(matches[0])
                self.selected.see(matches[0])
                self.status.set(f"Latest binary selected for {ref}.")
        self.run(lambda stop: inventory(remote, ref + "#*:*#*", stop).get(ref, {}),
                 display, f"Reading {ref}…")

    def add(self, key=None):
        key = key or self.tree.focus()
        if key in self.catalog:
            data = (None, None)
            label = f"{key} · Conan chooses the binary"
        elif key in self.binaries:
            data = self.binaries[key]
            ref = split_ref(key)[0]
            label = f"{ref} · {self.tree.item(key, 'text')}"
        else:
            self.status.set("Select a version or an uploaded binary.")
            return
        if key not in self.records:
            ref = split_ref(key)[0]
            for other in list(self.records):
                if split_ref(other)[0] == ref and (other == ref or key == ref):
                    del self.records[other]
                    self.selected.delete(other)
            self.records[key] = data
            self.selected.insert("", "end", iid=key, text=label)
            self.write("")
        self.selected.selection_set(key)
        self.selected.see(key)

    def remove(self):
        if not self.selected.selection():
            return
        for key in self.selected.selection():
            self.records.pop(key)
            self.selected.delete(key)
        self.write("")

    def write(self, text, state="Ready", evidence=None):
        self.evidence = self.records if evidence is None else evidence
        color = {"Pass": "#16723c", "Fail": "#b12222"}.get(state, "#666666")
        self.light.configure(text=f"●  {state}", foreground=color)
        self.graph_stop.set()
        self.graph_stop = threading.Event()
        self.report_heading = text
        self.show_evidence = state != "Ready"
        self.render_report()

    def render_report(self):
        text = self.report_heading
        if self.show_evidence:
            info = {key: record for key, (record, _) in self.evidence.items()}
            dates = {key: when for key, (_, when) in self.evidence.items()}
            pending = [key for key in info if "#" not in key]
            if pending:
                text += "\n\nVersions awaiting a binary choice: " + ", ".join(pending)
                for key in pending:
                    del info[key]
            if info:
                text += "\n\n" + format_evidence(info, dates, self.differences_only.get())
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.see("1.0")
        self.output.configure(state="disabled")

    def report(self):
        if len(self.records) < 2:
            self.write("Select at least two versions or binaries.")
            return
        self.write("Checking Conan graph…", "Checking")
        token = self.graph_stop
        snapshot = self.records.copy()
        picks = tuple(snapshot)
        remote = self.remote.get()

        def check():
            try:
                choices = {}
                state, verdict = check_graph(picks, remote, self.profile_args, token, choices)
                if choices:
                    verdict += "\n\nConan chose:\n" + "\n".join(choices.values())
                for version, exact in choices.items():
                    ref, rev, pid, prev = split_ref(exact)
                    try:
                        record = inventory(remote, exact, token)
                    except (KeyError, ValueError, OSError) as exc:
                        record = {}
                        verdict += f"\nRequirement metadata unavailable for {ref}: {exc}"
                    pkg = record.get(ref, {}).get("revisions", {}).get(rev, {}).get("packages", {}).get(pid, {})
                    stamp = pkg.get("revisions", {}).get(prev, {}).get("timestamp")
                    when = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if stamp is not None else None
                    del snapshot[version]
                    snapshot[exact] = (pkg.get("info"), when)
            except Exception as exc:
                state, verdict = "Inconclusive", f"Conan check inconclusive — {exc}"
            self.events.put((token, lambda text: self.write(text, state, snapshot), verdict))
        threading.Thread(target=check, daemon=True).start()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-profile", help="Existing Conan host profile (default: Conan configuration)")
    parser.add_argument("--build-profile", help="Existing Conan build profile (default: Conan configuration)")
    args = parser.parse_args()
    window = tk.Tk()
    Resolver(window, args.host_profile, args.build_profile)
    window.mainloop()
