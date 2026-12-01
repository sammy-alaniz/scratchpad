"""Desktop remote browser for Conan 2.11.0. Run with python conan_browser.py.

The remote inventory comes from Conan's list command. Recorded requirements
come from each uploaded binary's package-ID metadata.
The browser saves each remote account's inventory under ~/.conan_browser.
Reset remote index clears its saved inventory and scans the remote again.
Index workers sets the parallel recipe reads for each new batch (1–8, default 2).
https://github.com/conan-io/conan/blob/2.11.0/conan/cli/commands/list.py
https://github.com/conan-io/conan/blob/2.11.0/conans/model/info.py
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import ast
import tempfile
import tokenize
import webbrowser
import calendar
import datetime as dt
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import queue
import re
import sqlite3
import subprocess
import threading
from time import monotonic
import tkinter as tk
from tkinter import ttk
import uuid


class Cancelled(Exception):
    pass


class StaleScan(RuntimeError):
    pass


def command(args, stop, formatted=True):
    argv = ["conan", *args]
    if formatted:
        argv += ["-f", "json", "-cc", "core:non_interactive=True"]
    if stop.is_set():
        raise Cancelled()
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, encoding="utf-8", errors="replace") as proc:
        while True:
            if stop.is_set():
                proc.kill()
                proc.communicate()
                raise Cancelled()
            try:
                out, err = proc.communicate(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                continue
    if proc.returncode:
        raise ValueError(err.strip() or f"Conan exited with code {proc.returncode}")
    return json.loads(out) if formatted else out.strip()


def inventory(remote, pattern, stop):
    data = command(["list", pattern, "-r", remote], stop)[remote]
    if "error" in data:
        raise ValueError(data["error"])
    return data


def remote_accounts(stop):
    users = command(["remote", "list-users"], stop)
    return {u["name"]: u["user_name"] for u in users if u["authenticated"]}


def source_fields(text):
    """Read the literal URL fields in common Conan source and scm mappings."""
    try:
        data = json.loads(text)
    except ValueError:
        # Handle block mappings, quoted version keys, and block lists of URLs.
        data = {}
        stack = [(-1, ())]
        for line in text.splitlines():
            stripped = line.lstrip(" ")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(stripped)
            while len(stack) > 1 and indent <= stack[-1][0]:
                if indent == stack[-1][0] and stripped.startswith("- "):
                    break
                stack.pop()
            path = stack[-1][1]
            if stripped.startswith("- "):
                value = stripped[2:].strip()
            else:
                match = re.fullmatch(r"""("[^"]*"|'[^']*'|[\w.+-]+):(?:\s+(.*)|$)""", stripped)
                if not match:
                    continue
                path += (match[1].strip("\"'"),)
                value = (match[2] or "").strip()
                if not value or value.startswith("#"):
                    stack.append((indent, path))
                    continue
            value = re.split(r"\s+#", value, 1)[0].strip().strip("\"'")
            data.setdefault(path, []).append(value)
        return data

    fields = {}

    def visit(path, value):
        if isinstance(value, dict):
            for key, child in value.items():
                visit(path + (key,), child)
        elif isinstance(value, list):
            for child in value:
                visit(path, child)
        elif isinstance(value, str):
            fields.setdefault(path, []).append(value)

    visit((), data)
    return fields


def repository_links(folder, version):
    links = []

    def add(label, url):
        if not isinstance(url, str) or re.search(r"[\s\x00-\x1f]", url):
            return
        if not re.match(r"^(?:(?:https?|ssh|git)://[^/]+/|[\w.-]+@[\w.-]+:).+", url, re.I):
            return
        if (label, url) not in links:
            links.append((label, url))

    data = folder / "conandata.yml"
    if data.is_file():
        fields = source_fields(data.read_text(encoding="utf-8-sig"))
        for path in (("sources", version), ("sources",), ("scm",), ("git",)):
            for url in fields.get(path + ("url",), ()):
                git = (path[0] in ("scm", "git") or path + ("commit",) in fields
                       or url.rstrip("/").endswith(".git") or url.startswith(("git@", "ssh://", "git://")))
                add("Source Git" if git else "Source download", url)

    recipe = folder / "conanfile.py"
    if recipe.is_file():
        with tokenize.open(recipe) as stream:
            module = ast.parse(stream.read())
        for cls in module.body:
            if not isinstance(cls, ast.ClassDef) or not any(
                getattr(base, "id", getattr(base, "attr", "")) == "ConanFile" for base in cls.bases
            ):
                continue
            for node in cls.body:
                if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "url" for t in node.targets
                ) and isinstance(node.value, ast.Constant):
                    add("Recipe URL", node.value.value)
    return links


def fetch_links(remote, ref, rev, stop):
    pinned = f"{ref}#{rev}"
    with tempfile.TemporaryDirectory(prefix="conan-browser-") as folder:
        config = ["-cc", f"core.cache:storage_path={folder}"]
        command(["download", pinned, "--only-recipe", "-r", remote, *config], stop)
        result = command(["cache", "path", pinned, *config], stop)
        return repository_links(Path(result["cache_path"]), ref.split("/", 1)[1].partition("@")[0])


def artifacts(ref, data):
    for rev, recipe in data.get("revisions", {}).items():
        yield ref, rev, "", "", recipe.get("timestamp"), "Recipe revision"
        for pid, package in recipe.get("packages", {}).items():
            yield ref, rev, pid, "", None, "Package ID"
            for prev, binary in package.get("revisions", {}).items():
                yield ref, rev, pid, prev, binary.get("timestamp"), "Binary revision"


def merge_record(saved, current):
    """Retain immutable upload coordinates that vanished from the latest listing."""
    merged = dict(saved)
    for key, value in current.items():
        if key in ("revisions", "packages"):
            children = dict(saved.get(key, {}))
            for coordinate, child in value.items():
                children[coordinate] = merge_record(children.get(coordinate, {}), child)
            merged[key] = children
        else:
            merged[key] = value
    return merged


def item_refs(ref, record):
    yield ref, "version"
    for _, rev, pid, prev, _, kind in artifacts(ref, record):
        key = ref + "#" + rev
        if pid:
            key += ":" + pid
        if prev:
            key += "#" + prev
        yield key, kind.lower()


def day(value, end=False):
    if not value.strip():
        return None
    value = value.strip()
    if " " in value:
        instant = dt.datetime.strptime(value, "%Y-%m-%d %H:%M")
        interval = 60
    else:
        instant = dt.datetime.combine(dt.date.fromisoformat(value), dt.time())
        interval = 86400
    return instant.replace(tzinfo=dt.timezone.utc).timestamp() + (interval if end else 0)


def pick_datetime(entry, variable, title):
    popup = tk.Toplevel(entry)
    popup.title(title)
    popup.transient(entry.winfo_toplevel())
    popup.resizable(False, False)
    value = variable.get().strip()
    try:
        stamp = day(value)
        initial = dt.datetime.fromtimestamp(stamp, dt.timezone.utc) if stamp is not None else None
    except ValueError:
        initial = None
    initial = initial or dt.datetime.now(dt.timezone.utc)
    selected = initial.date()
    month_title = tk.StringVar(popup)
    body = ttk.Frame(popup, padding=8)
    body.pack()
    header = ttk.Frame(body)
    header.pack(fill="x")
    grid = ttk.Frame(body)
    grid.pack(pady=4)

    def draw():
        month_title.set(selected.strftime("%B %Y"))
        for widget in grid.winfo_children():
            widget.destroy()
        for column, name in enumerate(calendar.day_abbr):
            ttk.Label(grid, text=name).grid(row=0, column=column)
        for row, week in enumerate(calendar.Calendar().monthdayscalendar(selected.year, selected.month), 1):
            for col, number in enumerate(week):
                if number:
                    button = ttk.Button(grid, text=str(number), width=3,
                                        command=lambda n=number: select(n))
                    button.grid(row=row, column=col)
                    if number == selected.day:
                        button.state(["pressed"])

    def select(number):
        nonlocal selected
        selected = selected.replace(day=number)
        draw()

    def move(delta):
        nonlocal selected
        year, month = divmod(selected.year * 12 + selected.month - 1 + delta, 12)
        if 1 <= year <= 9999:
            month += 1
            selected = dt.date(year, month, min(selected.day, calendar.monthrange(year, month)[1]))
            draw()

    ttk.Button(header, text="‹", width=3, command=lambda: move(-1)).pack(side="left")
    ttk.Button(header, text="›", width=3, command=lambda: move(1)).pack(side="right")
    ttk.Label(header, textvariable=month_title, anchor="center").pack(fill="x")
    draw()
    clock = ttk.Frame(body)
    clock.pack(fill="x")
    timed = tk.BooleanVar(popup, value=" " in value)
    hour = tk.StringVar(popup, value=initial.strftime("%H"))
    minute = tk.StringVar(popup, value=initial.strftime("%M"))
    inputs = []
    def toggle_time():
        for field in inputs:
            field.configure(state="readonly" if timed.get() else "disabled")

    ttk.Checkbutton(clock, text="Use UTC time", variable=timed, command=toggle_time).pack(side="left")
    for var, limit in ((hour, 24), (minute, 60)):
        if inputs:
            ttk.Label(clock, text=":").pack(side="left")
        field = ttk.Spinbox(clock, textvariable=var, values=[f"{i:02}" for i in range(limit)],
                            width=3, wrap=True)
        field.pack(side="left")
        inputs.append(field)
    toggle_time()

    def apply():
        result = selected.isoformat()
        if timed.get():
            result += f" {hour.get()}:{minute.get()}"
        variable.set(result)
        popup.destroy()

    actions = ttk.Frame(body)
    actions.pack(fill="x", pady=(6, 0))
    ttk.Button(actions, text="Cancel", command=popup.destroy).pack(side="left")
    ttk.Button(actions, text="Apply", command=apply).pack(side="right")
    popup.bind("<Escape>", lambda _: popup.destroy())
    popup.update_idletasks()
    x = min(entry.winfo_rootx(), popup.winfo_screenwidth() - popup.winfo_reqwidth())
    y = min(entry.winfo_rooty() + entry.winfo_height(), popup.winfo_screenheight() - popup.winfo_reqheight())
    popup.geometry(f"+{max(0, x)}+{max(0, y)}")
    popup.grab_set()
    popup.focus_set()



REQUIREMENT_KINDS = (("requires", "Package"), ("build_requires", "Build"), ("python_requires", "Python"))


class Index:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path)
        try:
            self._create_schema()
        except sqlite3.Error:
            self.db.close()
            raise

    def _create_schema(self):
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS items(
                ref TEXT, rev TEXT, pid TEXT, prev TEXT, stamp REAL, kind TEXT
            );
            CREATE INDEX IF NOT EXISTS items_by_ref ON items(ref);
            CREATE INDEX IF NOT EXISTS catalog_refs ON items(ref) WHERE kind = 'Recipe';
            CREATE TABLE IF NOT EXISTS requirements(
                ref TEXT, rev TEXT, pid TEXT, raw TEXT, kind TEXT, project TEXT,
                PRIMARY KEY(ref, rev, pid, raw, kind)
            );
            CREATE INDEX IF NOT EXISTS requirements_by_project ON requirements(project);
            CREATE TABLE IF NOT EXISTS records(ref TEXT PRIMARY KEY, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS missing_history(
                id INTEGER PRIMARY KEY, coordinate TEXT NOT NULL, kind TEXT NOT NULL,
                missing_since TEXT NOT NULL, returned TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS currently_missing ON missing_history(coordinate)
                WHERE returned IS NULL;
            CREATE TABLE IF NOT EXISTS preferences(
                id INTEGER PRIMARY KEY CHECK(id = 1), exclusions TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan(
                id INTEGER PRIMARY KEY CHECK(id = 1), owner TEXT, ready INTEGER, saved TEXT
            );
            INSERT OR IGNORE INTO scan VALUES (1, '', 0, '');
        """)

    @classmethod
    def open_remote(cls, remote, url, account, reset=False):
        folder = Path.home() / ".conan_browser"
        folder.mkdir(mode=0o700, exist_ok=True)
        scope = json.dumps([remote, url, account]).encode("utf-8")
        path = folder / (hashlib.sha256(scope).hexdigest() + ".sqlite3")
        try:
            return cls(path)
        except sqlite3.DatabaseError as exc:
            # Recreate an unreadable cache only on an explicit reset. Busy or
            # inaccessible databases must not be mistaken for corruption.
            code = getattr(exc, "sqlite_errorcode", 0) & 0xff
            if not reset or code not in (11, 26):  # SQLITE_CORRUPT, SQLITE_NOTADB
                raise
        path.unlink()
        return cls(path)

    def close(self):
        self.db.close()

    def exclusions(self):
        row = self.db.execute("SELECT exclusions FROM preferences WHERE id = 1").fetchone()
        return tuple(json.loads(row[0])) if row else None

    def save_exclusions(self, patterns):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            changed = patterns != (self.exclusions() or ())
            if changed:
                self._delete_inventory()
                self.db.execute("UPDATE scan SET owner = '', ready = 0, saved = ''")
            self.db.execute("INSERT OR REPLACE INTO preferences VALUES (1, ?)", (json.dumps(patterns),))
        return changed

    def snapshot(self):
        # Use one read transaction so a simultaneous reset cannot mix generations.
        with self.db:
            self.db.execute("BEGIN")
            ready, saved = self.db.execute("SELECT ready, saved FROM scan").fetchone()
            refs, done = self._scan_progress()
        return bool(ready), saved, refs, done

    def _scan_progress(self):
        refs = [ref for (ref,) in self.db.execute(
            "SELECT ref FROM items WHERE kind = 'Recipe' ORDER BY ref")]
        done = {ref for (ref,) in self.db.execute("SELECT ref FROM records ORDER BY ref")}
        return refs, done

    def get_record(self, ref):
        row = self.db.execute("SELECT data FROM records WHERE ref = ?", (ref,)).fetchone()
        return json.loads(row[0]) if row else None

    def start_scan(self, reset=False):
        token = uuid.uuid4().hex
        with self.db:
            self.db.execute("UPDATE scan SET owner = ?", (token,))
            if reset:
                self._delete_inventory()
                self.db.execute("UPDATE scan SET ready = 0, saved = ''")
        return token

    def resume_scan(self):
        token = uuid.uuid4().hex
        with self.db:
            updated = self.db.execute("UPDATE scan SET owner = ? WHERE ready = 1 AND saved = ''", (token,))
            if not updated.rowcount:
                raise StaleScan("The stored scan changed. Reopen this remote to load its current inventory.")
            refs, done = self._scan_progress()
        return token, refs, done

    def _claim_write(self, token):
        # Acquire SQLite's writer lock and validate ownership in a single statement.
        updated = self.db.execute("UPDATE scan SET owner = owner WHERE owner = ? AND owner != ''", (token,))
        if not updated.rowcount:
            raise StaleScan("Another scan replaced this one. Reopen this remote to load its current inventory.")

    def _delete_inventory(self):
        for table in ("items", "requirements", "records"):
            self.db.execute(f"DELETE FROM {table}")

    def set_catalog(self, token, refs):
        with self.db:
            self._claim_write(token)
            self._delete_inventory()
            self._insert_items((ref, "", "", "", None, "Recipe") for ref in dict.fromkeys(refs))
            self.db.execute("UPDATE scan SET ready = 1, saved = ''")

    def store(self, token, ref, record):
        data = json.dumps(record, separators=(",", ":"))
        with self.db:
            self._claim_write(token)
            listed = self.db.execute("SELECT 1 FROM items WHERE ref = ? AND kind = 'Recipe'", (ref,))
            if not listed.fetchone():
                raise StaleScan("The recipe is absent from the current remote inventory.")
            self.db.execute("DELETE FROM items WHERE ref = ? AND kind != 'Recipe'", (ref,))
            self._insert_items(artifacts(ref, record))
            self._replace_requirements(ref, record)
            self.db.execute("INSERT OR REPLACE INTO records VALUES (?,?)", (ref, data))

    def finish_scan(self, token):
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with self.db:
            self._claim_write(token)
            pending = self.db.execute("""
                SELECT 1 FROM items WHERE kind = 'Recipe'
                AND NOT EXISTS(SELECT 1 FROM records WHERE records.ref = items.ref) LIMIT 1
            """).fetchone()
            if pending or not self.db.execute("SELECT ready FROM scan").fetchone()[0]:
                raise StaleScan("Cannot mark an incomplete inventory as complete. Reopen this remote to resume.")
            self.db.execute("UPDATE scan SET owner = '', saved = ?", (stamp,))
        return stamp

    def begin_update(self):
        token = uuid.uuid4().hex
        with self.db:
            claimed = self.db.execute("UPDATE scan SET owner=? WHERE ready=1 AND saved!=''", (token,))
            if not claimed.rowcount:
                raise StaleScan("Complete the initial scan before updating.")
            self.db.execute("DROP TABLE IF EXISTS temp.update_records")
            self.db.execute("CREATE TEMP TABLE update_records(ref TEXT PRIMARY KEY, data TEXT NOT NULL)")
        return token

    def stage_update(self, ref, record):
        with self.db:
            self.db.execute("INSERT INTO temp.update_records VALUES (?,?)", (ref, json.dumps(record)))

    def commit_update(self, token):
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        added = Counter()
        with self.db:
            self._claim_write(token)
            missing = {key for key, in self.db.execute(
                "SELECT coordinate FROM missing_history WHERE returned IS NULL")}
            vanished = []
            returned = []
            refs = self.db.execute("SELECT ref FROM records UNION SELECT ref FROM temp.update_records").fetchall()
            for ref, in refs:
                original, observed = self.db.execute("""
                    SELECT (SELECT data FROM records WHERE ref=?),
                           (SELECT data FROM temp.update_records WHERE ref=?)
                """, (ref, ref)).fetchone()
                old = json.loads(original) if original is not None else {}
                new = json.loads(observed) if observed is not None else {}
                before = dict(item_refs(ref, old)) if original is not None else {}
                after = dict(item_refs(ref, new)) if observed is not None else {}
                vanished.extend((key, before[key], stamp) for key in before.keys() - after.keys() - missing)
                returned.extend((stamp, key) for key in after.keys() & missing)
                added.update(after[key] for key in after.keys() - before.keys())
                if original is None:
                    self._insert_items([(ref, "", "", "", None, "Recipe")])
                if observed is None or (original is not None and new == old):
                    continue
                merged = merge_record(old, new)
                if original is None or merged != old:
                    self.db.execute("DELETE FROM items WHERE ref=? AND kind!='Recipe'", (ref,))
                    self._insert_items(artifacts(ref, merged))
                    self._replace_requirements(ref, merged)
                    self.db.execute("INSERT OR REPLACE INTO records VALUES (?,?)", (ref, json.dumps(merged)))
            self.db.executemany("INSERT INTO missing_history(coordinate,kind,missing_since) VALUES (?,?,?)", vanished)
            self.db.executemany("UPDATE missing_history SET returned=? WHERE coordinate=? AND returned IS NULL", returned)
            self.db.execute("UPDATE scan SET owner='', saved=?", (stamp,))
            self.db.execute("DROP TABLE temp.update_records")
        return added, len(vanished), len(returned)

    def clear(self):
        self.start_scan(reset=True)

    def add_requirements(self, ref, record):
        with self.db:
            self._replace_requirements(ref, record)

    def _replace_requirements(self, ref, record):
        def rows():
            for rev, recipe in record.get("revisions", {}).items():
                for pid, package in recipe.get("packages", {}).items():
                    info = package.get("info") or {}
                    for section, kind in REQUIREMENT_KINDS:
                        for raw in info.get(section, ()):
                            project = raw.partition("/")[0]
                            yield ref, rev, pid, raw, kind, project

        self.db.execute("DELETE FROM requirements WHERE ref = ?", (ref,))
        self.db.executemany("INSERT OR IGNORE INTO requirements VALUES (?,?,?,?,?,?)", rows())

    def users(self, target, upstream=None):
        """Yield remote binaries with recorded requirements matching the selected coordinates."""
        selected, *selected_pins = target
        project, slash, _ = selected.partition("/")
        sql = "SELECT ref, rev, pid, raw, kind FROM requirements WHERE project = ?"
        params = [project]
        if upstream is not None:
            sql += " AND ref = ?"
            params.append(upstream)
        rows = self.db.execute(sql + " ORDER BY ref, rev, pid, raw, kind", params)
        for ref, rev, pid, raw, kind in rows:
            recorded, *pins = split_ref(raw)
            if slash and not same_version(recorded, selected, allow_reduced=not any(pins)):
                continue
            if any(needed and supplied and needed != supplied
                   for needed, supplied in zip(selected_pins, pins)):
                continue
            version_exact = not slash or recorded == selected
            pins_exact = all(not needed or supplied for needed, supplied in zip(selected_pins, pins))
            label = "Exact" if version_exact and pins_exact else "Possible"
            yield ref, rev, pid, raw, kind, label

    def add(self, rows):
        with self.db:
            self._insert_items(rows)

    def _insert_items(self, rows):
        self.db.executemany("INSERT INTO items VALUES (?,?,?,?,?,?)", rows)

    def search(self, name, digest, start, end):
        low, high = day(start), day(end, True)
        if low is not None and high is not None and low >= high:
            raise ValueError("End date precedes start date")
        where = ["instr(lower(ref),lower(?)) > 0"]
        params = [name.strip()]
        if digest.strip():
            where.append("(instr(lower(rev),?) OR instr(lower(pid),?) OR instr(lower(prev),?))")
            params.extend([digest.strip().lower()] * 3)
        if low is not None:
            where.append("stamp >= ?")
            params.append(low)
        if high is not None:
            where.append("stamp < ?")
            params.append(high)
        if not digest.strip() and low is None and high is None:
            where.append("kind = 'Recipe'")
        sql = "SELECT * FROM items WHERE " + " AND ".join(where)
        return self.db.execute(sql + " ORDER BY ref, rev, pid, prev", params).fetchall()


def version_key(label):
    version, _, namespace = label.partition("@")
    parts = re.split(r"([0-9]+)", version.casefold())
    return tuple(int(part) if i % 2 else part for i, part in enumerate(parts)), version, namespace


def split_ref(ref):
    recipe, _, binary = ref.partition(":")
    versioned, _, revision = recipe.partition("#")
    package, _, prev = binary.partition("#")
    return versioned, revision, package, prev


def reference_key(raw):
    ref, rev, pid, prev = split_ref(raw)
    project, _, version = ref.partition("/")
    return project, version_key(version), rev, pid, prev


def same_version(recorded, available, allow_reduced=True):
    """Match exact refs and the version masks used in Conan package-ID metadata."""
    if recorded == available:
        return True
    name, _, namespace = recorded.partition("@")
    other, _, other_namespace = available.partition("@")
    project, _, version = name.partition("/")
    other_project, _, candidate = other.partition("/")
    if not allow_reduced or project != other_project or namespace != other_namespace:
        return False
    # Mirror Conan 2.11's _VersionRepr.major/minor/patch. The server
    # can store any of these shorter forms without the package-ID mode.
    parts = candidate.rsplit("+", 1)[0].split("-", 1)[0].split(".")
    if not parts[0].isdigit():
        return version == parts[0]
    major, minor, patch = [str(int(p)) if p.isdecimal() else p
                           for p in (parts + ["0", "0"])[:3]]
    return version in (f"{major}.Y.Z", f"{major}.{minor}.Z", f"{major}.{minor}.{patch}")


WORKER_COUNTS = tuple(range(1, 9))
DEFAULT_WORKERS = 2


def worker_setting_path():
    return Path.home() / ".conan_browser" / "index-workers"


def load_worker_count():
    try:
        count = int(worker_setting_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return DEFAULT_WORKERS
    return count if count in WORKER_COUNTS else DEFAULT_WORKERS


class Browser:
    scopes = ("Project", "Version", "Recipe revision", "Package ID", "Binary revision")

    def __init__(self, root):
        self.root = root
        root.title("Conan remote browser")
        root.geometry("1190x700")
        self.events = queue.Queue()
        self.jobs = {}
        self.index = Index()
        self.remotes = {}
        self.accounts = {}
        self.refs = []
        self.filtered = {}
        self.left_targets = {}
        self.history = []
        self.current = None
        self.coverage = "Indexing"
        self.scan_total = None
        self.scan_count = 0
        self.scan_baseline = 0
        self.scan_started = None
        self.users_for = None
        self.upstreams = {}
        self.scope = tk.StringVar()
        self.users_status = tk.StringVar()
        self.remote, self.url, self.status = (tk.StringVar() for _ in range(3))
        self.details, self.info_status = tk.StringVar(), tk.StringVar()
        self.filters = [tk.StringVar() for _ in range(4)]
        self.rev, self.pid = tk.StringVar(), tk.StringVar()

        self.workers = tk.StringVar(value=str(load_worker_count()))
        bar = ttk.Frame(root, padding=8)
        bar.pack(fill="x")
        ttk.Label(bar, text="Remote").pack(side="left")
        self.selector = ttk.Combobox(bar, textvariable=self.remote, state="readonly")
        self.selector.pack(side="left", padx=6)
        self.selector.bind("<<ComboboxSelected>>", lambda _: self.refresh())
        ttk.Label(bar, text="Index workers").pack(side="left", padx=(8, 2))
        workers_box = ttk.Combobox(bar, textvariable=self.workers, values=WORKER_COUNTS,
                                   state="readonly", width=3)
        workers_box.pack(side="left", padx=(0, 8))
        workers_box.bind("<<ComboboxSelected>>", self.save_workers)
        ttk.Label(bar, textvariable=self.url).pack(side="left")
        self.reset_button = ttk.Button(bar, text="Reset remote index", command=self.reset_cache, state="disabled")
        self.reset_button.pack(side="right", padx=6)
        self.update_button = ttk.Button(bar, text="Update DB", state="disabled",
                                       command=lambda: self.refresh(update=True))
        self.update_button.pack(side="right")
        ttk.Button(bar, text="Refresh / Retry", command=self.discover).pack(side="right")

        bar = ttk.Frame(root, padding=8)
        bar.pack(fill="x")
        for label, var in zip(("Name / reference", "Hash contains", "From (UTC)", "Through (UTC)"), self.filters):
            ttk.Label(bar, text=label).pack(side="left")
            field = ttk.Entry(bar, textvariable=var, width=16)
            field.pack(side="left", padx=4)
            field.bind("<Return>", lambda _: self.search())
            if var in self.filters[2:]:
                ttk.Button(bar, text="Calendar", command=lambda e=field, v=var, t=label:
                           pick_datetime(e, v, t)).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text="Search", command=self.search).pack(side="left")

        panes = ttk.Panedwindow(root, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8)
        left, right = ttk.Frame(panes), ttk.Frame(panes, padding=8)
        panes.add(left, weight=1)
        panes.add(right, weight=1)
        self.results = self.tree(left, "Projects and versions", ("Record", "Date (UTC)"))
        self.results.bind("<<TreeviewSelect>>", self.select)
        self.results.bind("<<TreeviewOpen>>", self.open_result)
        ttk.Label(right, textvariable=self.details, wraplength=530).pack(anchor="w")
        self.version_stats = tk.StringVar()
        ttk.Label(right, textvariable=self.version_stats, wraplength=530).pack(anchor="w")
        self.links_frame = ttk.Frame(right)
        self.links_frame.pack(fill="x")
        self.revisions = self.choice(right, "Recipe revision", self.rev, self.choose_recipe)
        self.packages = self.choice(right, "Package ID", self.pid, self.choose_binary)
        ttk.Button(right, text="Back", command=self.back).pack(anchor="w")
        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        requirements, users = ttk.Frame(self.tabs), ttk.Frame(self.tabs)
        self.tabs.add(requirements, text="Recorded requirements")
        self.tabs.add(users, text="Used by")
        self.settings_tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(self.settings_tab, text="Edit search settings")
        self.history_tab = ttk.Frame(self.tabs)
        self.tabs.add(self.history_tab, text="Removal history")
        self.removals = self.tree(self.history_tab, "Missing from remote listing", ("Kind", "Detected UTC", "Seen again UTC"))
        self.project_names = None
        self.projects_status = tk.StringVar(value="Projects to index")
        header = ttk.Frame(self.settings_tab)
        header.pack(fill="x")
        ttk.Label(header, textvariable=self.projects_status).pack(side="left")
        ttk.Button(header, text="Reload list", command=self.load_projects).pack(side="right")
        listing = ttk.Frame(self.settings_tab)
        listing.pack(fill="both", expand=True)
        self.project_list = ttk.Treeview(listing, show="tree", height=5, selectmode="browse")
        scroll = ttk.Scrollbar(listing, command=self.project_list.yview)
        self.project_list.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.project_list.pack(fill="both", expand=True)
        self.project_list.bind("<ButtonRelease-1>", self.toggle_project)
        self.project_list.bind("<space>", self.toggle_project)
        ttk.Label(self.settings_tab, text="Excluded names or patterns (one per line)").pack(anchor="w")
        self.exclude_text = tk.Text(self.settings_tab, height=2, width=32, wrap="none")
        self.exclude_text.pack(fill="x", pady=2)
        self.exclude_text.bind("<<Modified>>", self.sync_projects)
        self.apply_button = ttk.Button(self.settings_tab, text="Apply and start indexing",
                                       command=self.apply_settings, state="disabled")
        self.apply_button.pack(anchor="w")
        ttk.Label(requirements, textvariable=self.info_status, wraplength=530).pack(anchor="w")
        self.deps = self.tree(requirements, "Recorded requirements", ("Kind",))
        self.deps.bind("<<TreeviewOpen>>", self.expand_requirement)
        self.deps.bind("<ButtonRelease-1>", self.follow)
        self.deps.bind("<Return>", self.follow)
        self.scope_box = self.choice(users, "Look up", self.scope, self.update_users)
        ttk.Label(users, textvariable=self.users_status, wraplength=530).pack(anchor="w")
        self.users_tree = self.tree(users, "Upstream project / binary", ("Match", "Kind", "Recorded requirement"))
        self.users_tree.column("Recorded requirement", width=235, minwidth=140)
        self.users_tree.bind("<ButtonRelease-1>", self.open_upstream)
        self.users_tree.bind("<Return>", self.open_upstream)
        self.tabs.bind("<<NotebookTabChanged>>", self.tab_changed)
        log_frame = ttk.LabelFrame(root, text="Indexing log", padding=4)
        log_frame.pack(fill="x", padx=8, pady=(6, 0))
        self.log_text = tk.Text(log_frame, height=6, wrap="none", state="disabled",
                                font="TkFixedFont", takefocus=True)
        scroll = ttk.Scrollbar(log_frame, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(fill="both", expand=True)
        footer = ttk.Frame(root, padding=4)
        footer.pack(fill="x")
        self.start_button = ttk.Button(footer, text="Start", command=self.start_index, state="disabled")
        self.pause_button = ttk.Button(footer, text="Pause", command=self.pause_index, state="disabled")
        self.pause_button.pack(side="right", padx=3)
        self.start_button.pack(side="right", padx=3)
        ttk.Label(footer, textvariable=self.status, wraplength=930, padding=2).pack(side="left")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.reset_detail()
        root.after(50, self.poll)
        self.discover(force=False)

    def log(self, message):
        box = self.log_text
        follow = box.yview()[1] >= 0.999
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        box.configure(state="normal")
        box.insert("end", f"{stamp}  {message}\n")
        excess = int(box.index("end-1c").split(".")[0]) - 501
        if excess > 0:
            box.delete("1.0", f"{excess + 1}.0")
        if follow:
            box.see("end")
        box.configure(state="disabled")

    def tree(self, parent, heading, columns):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=columns, selectmode="browse")
        tree.heading("#0", text=heading)
        tree.column("#0", width=300)
        for column in columns:
            tree.heading(column, text=column)
            tree.column(column, width=100)
        scroll = ttk.Scrollbar(frame, command=tree.yview)
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        def collapse_all():
            pending = list(tree.get_children())
            while pending:
                item = pending.pop()
                children = tree.get_children(item)
                if children:
                    tree.item(item, open=False)
                    pending.extend(children)

        ttk.Button(frame, text="Collapse all", command=collapse_all).grid(
            row=2, column=0, sticky="e", pady=2)
        return tree

    def choice(self, parent, label, var, callback):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", pady=3)
        ttk.Label(frame, text=label, width=15).pack(side="left")
        box = ttk.Combobox(frame, textvariable=var, state="readonly")
        box.pack(fill="x", expand=True)
        box.bind("<<ComboboxSelected>>", lambda _: callback())
        return box

    def cancel(self, key):
        token = self.jobs.pop(key, None)
        if token:
            token.set()

    def run(self, key, task, failed):
        self.cancel(key)
        token = self.jobs[key] = threading.Event()

        def emit(fn, *args):
            self.events.put((key, token, fn, args))

        def work():
            try:
                task(token, emit)
            except Cancelled:
                pass
            except Exception as exc:
                emit(failed, str(exc))
        threading.Thread(target=work).start()

    def poll(self):
        for _ in range(32):
            try:
                key, token, fn, args = self.events.get_nowait()
            except queue.Empty:
                break
            if self.jobs.get(key) is token:
                try:
                    fn(*args)
                except (sqlite3.Error, StaleScan, OSError) as exc:
                    self.cancel(key)
                    self.finished(f"Index incomplete. {exc} · Refresh / Retry.")
        self.root.after(50, self.poll)

    def close(self):
        for token in self.jobs.values():
            token.set()
        self.index.close()
        self.root.destroy()

    def discover(self, force=True):
        self.status.set("Checking Conan…")

        def task(stop, emit):
            version = command(["--version"], stop, False)
            if version != "Conan version 2.11.0":
                raise ValueError(f"Expected Conan 2.11.0. Found {version}")
            remotes = command(["remote", "list"], stop)
            accounts = remote_accounts(stop)
            emit(self.connected, {r["name"]: r["url"] for r in remotes if r["enabled"]}, accounts, force)
        self.run("discover", task, self.status.set)

    def connected(self, remotes, accounts, force):
        self.remotes = remotes
        self.accounts = accounts
        self.selector["values"] = list(remotes)
        if self.remote.get() not in remotes:
            self.remote.set(next(iter(remotes), ""))
        self.refresh(force=force)

    def save_workers(self, _):
        count = int(self.workers.get())
        path = worker_setting_path()
        temporary = path.with_name(f".index-workers-{uuid.uuid4().hex}.tmp")
        try:
            path.parent.mkdir(mode=0o700, exist_ok=True)
            temporary.write_text(str(count), encoding="utf-8")
            temporary.replace(path)
        except OSError as exc:
            self.log(f"Worker count applies for this session. Could not save preference: {exc}")
            try:
                temporary.unlink()
            except OSError:
                pass  # The preference may be on an unwritable filesystem.
        if self.coverage == "Indexing" and "inventory" in self.jobs:
            self.worker_changes.put(count)
            self.log(f"Requested {count} workers for the next batch.")
        else:
            self.log(f"Next scan will use up to {count} indexing workers.")

    def pause_index(self):
        if self.coverage != "Indexing" or "inventory" not in self.jobs:
            return
        self.cancel("inventory")
        self.coverage = "Paused"
        self.pause_button.state(["disabled"])
        self.start_button.state(["!disabled"])
        progress = (f"{self.scan_count} / {self.scan_total} references saved"
                    if self.scan_total is not None else "waiting for catalog")
        self.status.set(f"Paused · {progress}")
        self.log(self.status.get())
        self.update_users()

    def show_removals(self):
        self.removals.delete(*self.removals.get_children())
        for key, kind, stamp, returned in self.index.db.execute(
                "SELECT coordinate,kind,missing_since,returned FROM missing_history ORDER BY id DESC"):
            self.removals.insert("", "end", text=key, values=(kind, stamp, returned or "—"))

    def tab_changed(self, _):
        if self.tabs.select() == str(self.history_tab):
            self.show_removals()
            return
        if self.tabs.select() == str(self.settings_tab):
            if self.project_names is None and "projects" not in self.jobs:
                self.load_projects()
        else:
            self.update_users()

    def load_projects(self):
        remote = self.remote.get()
        if not remote or self.apply_button.instate(["disabled"]):
            return
        account = self.accounts.get(remote) or ""
        self.projects_status.set("Reading project names…")

        def task(stop, emit):
            refs = inventory(remote, "*", stop)
            accounts = remote_accounts(stop)
            if (accounts.get(remote) or "") != account:
                emit(self.account_changed, accounts)
                return
            emit(self.show_projects, sorted({ref.partition("/")[0] for ref in refs}))

        self.run("projects", task, lambda msg: self.projects_status.set(f"List failed. {msg}"))

    def show_projects(self, names):
        self.project_names = names
        self.project_list.delete(*self.project_list.get_children())
        for name in names:
            self.project_list.insert("", "end", iid=name)
        self.sync_projects()

    def exclusion_lines(self):
        return {line.strip() for line in self.exclude_text.get("1.0", "end").splitlines() if line.strip()}

    def sync_projects(self, event=None):
        if event and not self.exclude_text.edit_modified():
            return
        self.exclude_text.edit_modified(False)
        if self.project_names is None:
            return
        patterns = self.exclusion_lines()
        included = 0
        for name in self.project_names:
            checked = not any(fnmatchcase(name, pat) for pat in patterns)
            included += checked
            self.project_list.item(name, text=("☑  " if checked else "☐  ") + name)
        self.projects_status.set(f"{included} of {len(self.project_names)} projects checked")

    def toggle_project(self, event):
        tree = self.project_list
        name = tree.focus() if event.keysym == "space" else tree.identify_row(event.y)
        if not name:
            return
        patterns = self.exclusion_lines()
        wildcard = next((p for p in sorted(patterns) if p != name and fnmatchcase(name, p)), None)
        if wildcard:
            self.projects_status.set(f"Remove the pattern {wildcard} to include {name}.")
            return "break"
        patterns.symmetric_difference_update({name})
        self.exclude_text.delete("1.0", "end")
        self.exclude_text.insert("1.0", "\n".join(sorted(patterns)))
        self.sync_projects()
        return "break"

    def apply_settings(self):
        patterns = tuple(sorted(self.exclusion_lines()))
        if any("/" in pattern for pattern in patterns):
            self.status.set("Enter project names without a version or channel, for example zlib or test-*.")
            return
        try:
            changed = self.index.save_exclusions(patterns)
        except sqlite3.Error as exc:
            self.status.set(f"Could not save search settings. {exc}")
            return
        self.tabs.select(0)
        if changed or self.coverage not in ("Complete", "Indexing"):
            self.refresh(force=changed)
        else:
            self.log("Search settings saved.")

    def start_index(self):
        if self.coverage == "Awaiting settings":
            self.apply_settings()
            return
        if self.remote.get() and self.start_button.instate(["!disabled"]):
            # A paused refresh may still be listing recipes while an older
            # complete snapshot is on disk. In that case request a new catalog.
            self.refresh(force=self.coverage == "Complete" or self.scan_total is None)

    def begin_estimate(self, completed, total, started=None):
        self.scan_count = self.scan_baseline = completed
        self.scan_total = total
        self.scan_started = started if started is not None else monotonic()
        self.status.set(f"{self.scan_origin} · {completed} / {total} · estimating time remaining…")

    def reset_cache(self):
        if self.remote.get():
            self.cancel("discover")
            self.refresh(force=True, reset=True)

    def refresh(self, force=False, reset=False, update=False):
        self.update_button.state(["disabled"])
        self.removals.delete(*self.removals.get_children())
        if "inventory" in self.jobs and self.coverage == "Indexing":
            self.log("Previous scan interrupted.")
        self.cancel("inventory")
        self.start_button.state(["disabled"])
        self.pause_button.state(["disabled"])
        self.scan_total = None
        self.scan_started = None
        self.coverage = "Indexing"
        self.reset_detail()
        self.history.clear()
        self.refs = []
        self.left_targets.clear()
        self.filtered.clear()
        self.results.delete(*self.results.get_children())
        remote = self.remote.get()
        self.url.set(self.remotes.get(remote, ""))
        self.index.close()
        self.index = Index()
        self.reset_button.state(["disabled"])
        self.cancel("projects")
        self.project_names = None
        self.project_list.delete(*self.project_list.get_children())
        self.projects_status.set("Projects to index")
        self.apply_button.state(["disabled"])
        self.exclude_text.delete("1.0", "end")
        if not remote:
            self.status.set("No enabled remotes configured.")
            return

        account = self.accounts.get(remote) or ""
        self.reset_button.state(["!disabled"])
        try:
            cache = Index.open_remote(remote, self.url.get(), account, reset=reset)
            self.index.close()
            self.index = cache
            saved_patterns = cache.exclusions()
            patterns = saved_patterns or ()
            self.exclude_text.insert("1.0", "\n".join(patterns))
            self.apply_button.state(["!disabled"])
            if self.tabs.select() == str(self.settings_tab):
                self.load_projects()
            if self.tabs.select() == str(self.history_tab):
                self.show_removals()
            resume = False
            done = set()
            refs = []
            if update:
                generation = cache.begin_update()
                self.refs = cache.snapshot()[2]
                self.search()
            elif reset:
                generation = cache.start_scan(reset=True)
                self.log(f"{remote} · Cleared saved inventory.")
            else:
                ready, saved_at, refs, done = cache.snapshot()
                if not ready and saved_patterns is None:
                    self.coverage = "Awaiting settings"
                    self.tabs.select(self.settings_tab)
                    self.status.set("Choose project exclusions, then start indexing.")
                    self.start_button.state(["!disabled"])
                    return
                if saved_at and not force:
                    self.log(f"{remote} · Opened saved index from {saved_at}.")
                    self.refs = refs
                    self.search()
                    scope_note = " · project exclusions active" if patterns else ""
                    self.finished(f"Opened completed index · {len(refs)} references{scope_note} · saved {saved_at}", True)
                    return
                resume = ready and not force
                if resume:
                    generation, refs, done = cache.resume_scan()
                else:
                    generation = cache.start_scan()
                self.refs = refs
                self.search()
        except (OSError, sqlite3.Error, StaleScan) as exc:
            self.finished(f"Could not open the saved index. {exc} · Refresh / Retry.")
            return

        self.scan_origin = (f"Resumed · {len(done)} of {len(refs)} already saved"
                            if resume else "New scan")
        self.status.set(self.scan_origin)

        if patterns:
            self.scan_origin += " · project exclusions active"
        if update:
            self.scan_origin = "Update DB"
        worker_count = int(self.workers.get())
        changes = self.worker_changes = queue.SimpleQueue()
        self.log(f"{remote} · {self.status.get()} · up to {worker_count} indexing workers")
        if resume:
            self.begin_estimate(len(done), len(refs))
        else:
            self.status.set(f"{self.scan_origin} · listing projects…")
        self.pause_button.state(["disabled"] if update else ["!disabled"])

        def task(stop, emit):
            # A listing can sign in through Conan's configured credential provider.
            # Verify the account before persisting the catalog or a batch of records.
            def same_account():
                accounts = remote_accounts(stop)
                if (accounts.get(remote) or "") == account:
                    return True
                if update:
                    raise ValueError("Remote account changed. Reopen the remote before updating.")
                emit(self.account_changed, accounts)
                return False

            if resume:
                pending = [ref for ref in refs if ref not in done]
                total = len(refs)
            else:
                catalog = inventory(remote, "*", stop)
                pending = sorted(ref for ref in catalog if not any(
                    fnmatchcase(ref.partition("/")[0], pattern) for pattern in patterns))
                if patterns:
                    emit(self.log, f"Project exclusions skipped {len(catalog) - len(pending)} versioned references.")
                if not same_account():
                    return
                total = len(pending)
                if not update:
                    emit(self.catalog, generation, pending, monotonic())

            def fetch_record(ref):
                if stop.is_set():
                    raise Cancelled()
                emit(self.log, f"Reading {ref}")
                result = inventory(remote, ref + "#*:*#*", stop)
                if update and ref not in result:
                    raise ValueError("Reference changed during listing. Retry Update DB.")
                return result.get(ref, {})

            completed = total - len(pending)
            # Keep outstanding requests bounded. Check the Conan account after
            # each group has finished and before handing records to SQLite.
            limit = worker_count
            offset = 0
            measured_count = 0
            measured_seconds = 0.0
            with ThreadPoolExecutor(max_workers=max(WORKER_COUNTS)) as pool:
                while offset < len(pending):
                    if stop.is_set():
                        raise Cancelled()
                    next_limit = limit
                    while True:
                        try:
                            next_limit = changes.get_nowait()
                        except queue.Empty:
                            break
                    if next_limit != limit:
                        limit = next_limit
                        measured_count = 0
                        measured_seconds = 0.0
                        emit(self.log, f"Worker limit changed to {limit}. Measuring new rate…")
                    started = monotonic()
                    group = pending[offset:offset + limit]
                    offset += len(group)
                    futures = {pool.submit(fetch_record, ref): ref for ref in group}
                    records = []
                    error = None
                    for future in as_completed(futures):
                        ref = futures[future]
                        try:
                            records.append((ref, future.result()))
                        except Cancelled:
                            raise
                        except Exception as exc:
                            if error is None:
                                error = f"{ref}: {exc}"
                    if stop.is_set():
                        raise Cancelled()
                    if not same_account():
                        return
                    measured_seconds += monotonic() - started
                    measured_count += len(records)
                    for ref, record in records:
                        completed += 1
                        if update:
                            emit(self.index.stage_update, ref, record)
                        else:
                            emit(self.indexed, generation, ref, record, completed, total)
                    if records and measured_seconds > 0:
                        emit(self.show_rate, limit, measured_count / measured_seconds, completed, total)
                    if error is not None:
                        raise ValueError(error)
            if update:
                emit(self.update_complete, generation)
            else:
                emit(self.scan_complete, generation, total)

        def failed(message):
            if update:
                self.finished(f"Update DB stopped. Saved inventory retained. {message}", True)
                return
            self.finished(f"Index incomplete. {message}\nFor login errors run conan remote login {remote}, then Refresh / Retry.")
        self.run("inventory", task, failed)

    def account_changed(self, accounts):
        self.accounts = accounts
        self.refresh(force=True)

    def catalog(self, generation, refs, started):
        self.index.set_catalog(generation, refs)
        self.begin_estimate(0, len(refs), started)
        self.log(f"Catalog received · {len(refs)} versioned references.")
        self.reset_detail()
        self.history.clear()
        self.refs = refs
        self.search()

    def indexed(self, generation, ref, record, count, total):
        self.index.store(generation, ref, record)
        self.log(f"Indexed {ref} · {count}/{total}")
        self.update_users(upstream=ref)
        self.scan_count = count

    def show_rate(self, limit, rate, count, total):
        estimate = dt.timedelta(seconds=round((total - count) / rate))
        summary = f"Up to {limit} workers · {rate * 60:.1f} refs/min"
        self.log(f"{summary} · {count}/{total}")
        self.status.set(f"{self.scan_origin} · {count} / {total} · {summary} · about {estimate} remaining")

    def update_complete(self, generation):
        added, missing, returned = self.index.commit_update(generation)
        self.refs = self.index.snapshot()[2]
        self.reset_detail()
        self.history.clear()
        self.search()
        if self.tabs.select() == str(self.history_tab):
            self.show_removals()
        summary = ", ".join(f"{count} new {kind}(s)" for kind, count in sorted(added.items()))
        self.finished(f"Update DB complete · {summary or 'no new uploads'} · "
                      f"{missing} newly missing · {returned} seen again. See Removal history.", True)

    def scan_complete(self, generation, total):
        saved_at = self.index.finish_scan(generation)
        self.finished(f"Index complete · {self.scan_origin} · {total} references · saved {saved_at}", True)

    def finished(self, message, complete=False):
        self.log(message if complete else "Scan incomplete. See status below for the error.")
        self.pause_button.state(["disabled"])
        self.start_button.state(["!disabled"] if self.remote.get() else ["disabled"])
        self.update_button.state(["!disabled"] if complete else ["disabled"])
        self.coverage = "Complete" if complete else "Index incomplete"
        self.status.set(message)
        self.update_users()
        if any(v.get().strip() for v in self.filters[1:]):
            self.search()

    def search(self):
        try:
            rows = self.index.search(*(v.get() for v in self.filters))
        except ValueError as exc:
            self.status.set(f"Use YYYY-MM-DD or YYYY-MM-DD HH:MM (UTC). {exc}")
            return
        self.results.delete(*self.results.get_children())
        self.filtered = {}
        self.left_targets = {}
        groups = {}
        rows.sort(key=lambda row: reference_key(row[0]))
        for ref, rev, pid, prev, stamp, kind in rows:
            if ref not in self.filtered:
                project, version = ref.split("/", 1)
                if project not in groups:
                    groups[project] = self.results.insert("", "end", text=project, open=any(v.get() for v in self.filters))
                    self.left_targets[groups[project]] = (project, "", "", "")
                item = self.results.insert(groups[project], "end", text=version)
                self.left_targets[item] = (ref, "", "", "")
                self.filtered[ref] = []
                if rev:
                    self.results.insert(item, "end", text="Loading…")
            if rev:
                self.filtered[ref].append((ref, rev, pid, prev, stamp, kind))

    def open_result(self, _):
        item = self.results.focus()
        target = self.left_targets.get(item)
        if not target or target[1]:
            return
        rows = self.filtered.get(target[0], [])
        children = self.results.get_children(item)
        if rows and children and children[0] not in self.left_targets:
            self.results.delete(*children)
            for ref, rev, pid, prev, stamp, kind in rows:
                date = dt.datetime.fromtimestamp(stamp, dt.timezone.utc).date() if stamp is not None else "—"
                child = self.results.insert(item, "end", text=prev or pid or rev, values=(kind, str(date)))
                self.left_targets[child] = (ref, rev, pid, prev)

    def select(self, _):
        selection = self.results.selection()
        if selection:
            target = self.left_targets.get(selection[0])
            if target:
                self.history.clear()
                self.show_ref(target)

    def clear_deps(self):
        for key in list(self.jobs):
            if key.startswith("matches/"):
                self.cancel(key)
        self.deps.delete(*self.deps.get_children())
        self.requirements = {}
        self.destinations = {}

    def display_links(self, message, links=()):
        for widget in self.links_frame.winfo_children():
            widget.destroy()
        if message:
            ttk.Label(self.links_frame, text=message, wraplength=530).pack(anchor="w")
        for label, url in links:
            row = ttk.Frame(self.links_frame)
            row.pack(fill="x")
            ttk.Label(row, text=label, width=16).pack(side="left")
            entry = ttk.Entry(row)
            entry.insert(0, url)
            entry.configure(state="readonly")
            entry.pack(side="left", fill="x", expand=True)
            if url.lower().startswith(("https://", "http://")):
                ttk.Button(row, text="Open", command=lambda u=url: webbrowser.open(u)).pack(side="left")
            else:
                def copy(u=url):
                    self.root.clipboard_clear()
                    self.root.clipboard_append(u)
                ttk.Button(row, text="Copy", command=copy).pack(side="left")

    def lookup_links(self, ref, rev=""):
        remote = self.remote.get()
        self.display_links(f"Reading repository links for {ref}…")

        def task(stop, emit):
            selected = rev
            if not selected:
                revisions = inventory(remote, ref + "#*", stop).get(ref, {}).get("revisions", {})
                if not revisions:
                    raise ValueError(f"No uploaded revision found for {ref}.")
                selected = max(revisions, key=lambda r: revisions[r].get("timestamp") or 0)
            links = fetch_links(remote, ref, selected, stop)
            title = f"{ref}#{selected}"
            if not any(label == "Source Git" for label, _ in links):
                title += " · Git URL unavailable"
            emit(self.display_links, title, links)
        self.run("links", task, lambda msg: self.display_links(f"Repository lookup failed. {msg}"))

    def reset_detail(self):
        self.version_stats.set("")
        self.cancel("links")
        self.display_links("")
        self.cancel("detail")
        self.current = None
        self.users_for = None
        self.users_tree.delete(*self.users_tree.get_children())
        self.upstreams.clear()
        self.scope.set("")
        self.scope_box["values"] = ()
        self.users_status.set("Select a project or version.")
        self.clear_deps()
        self.rev.set("")
        self.pid.set("")
        self.revisions["values"] = ()
        self.packages["values"] = ()
        self.details.set("Select a project version.")
        self.info_status.set("")

    def show_ref(self, target, scope=None, evidence=None):
        self.reset_detail()
        ref, rev, pid, prev = self.current = target
        self.details.set(ref + (f"\nSelected binary revision  {prev}" if prev else ""))
        self.configure_scope(scope)
        if "/" not in ref:
            versions = [r for r in self.refs if r.partition("/")[0] == ref]
            if versions:
                self.lookup_links(max(versions, key=reference_key))
            self.info_status.set("Expand the project to inspect a version, or select Used by.")
            return
        remote = self.remote.get()

        def display(record):
            self.record = record
            revisions = record.get("revisions", {})
            package_ids = set()
            binary_revisions = 0
            for recipe in revisions.values():
                for package_id, package in recipe.get("packages", {}).items():
                    package_ids.add(package_id)
                    binary_revisions += len(package.get("revisions", {}))
            self.version_stats.set(
                f"This version · Binary revisions: {binary_revisions} · "
                f"Recipe revisions: {len(revisions)} · Unique package IDs: {len(package_ids)}"
            )
            ordered = sorted(revisions, key=lambda r: revisions[r].get("timestamp") or 0, reverse=True)
            self.revisions["values"] = ordered
            if not ordered or (rev and rev not in revisions):
                self.info_status.set("Recipe revision unavailable on this remote.")
                return
            self.rev.set(rev or ordered[0])
            self.choose_recipe(pid, prev, explicit=False)
            if evidence:
                for item, raw in self.requirements.items():
                    if (raw, self.deps.set(item, "Kind")) == evidence:
                        self.deps.selection_set(item)
                        self.deps.focus(item)
                        self.deps.see(item)
                        break

        record = self.index.get_record(ref)
        if record is not None:
            display(record)
            return
        self.info_status.set("Reading uploaded package metadata…")

        def task(stop, emit):
            record = inventory(remote, ref + "#*:*#*", stop).get(ref, {})
            emit(display, record)
        self.run("detail", task, self.info_status.set)

    def choose_recipe(self, pid="", prev="", explicit=True):
        ref = self.current[0]
        rev = self.rev.get()
        self.lookup_links(ref, rev)
        packages = self.record["revisions"][rev].get("packages", {})
        labels = {}
        for package_id in sorted(packages):
            revisions = packages[package_id].get("revisions", {})
            latest = max((r["timestamp"] for r in revisions.values() if r.get("timestamp") is not None),
                         default=None)
            date = (dt.datetime.fromtimestamp(latest, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    if latest is not None else "date unavailable")
            labels[package_id] = f"{package_id} ({date})"
        self.packages["values"] = list(labels.values())
        selected = pid or next(iter(labels), "")
        self.pid.set(labels.get(selected, selected))
        self.current = (ref, rev, selected, prev)
        self.choose_binary(prev, explicit=False)
        if explicit:
            self.configure_scope("Recipe revision")

    def choose_binary(self, prev="", explicit=True):
        self.clear_deps()
        ref, rev = self.current[:2]
        pid = self.pid.get().partition(" ")[0]
        self.current = (ref, rev, pid, prev)
        self.configure_scope("Package ID" if explicit and pid else self.scope.get())
        self.details.set(ref + (f"\nSelected binary revision  {prev}" if prev else ""))
        package = self.record["revisions"][rev].get("packages", {}).get(pid)
        if package is None:
            self.info_status.set("No matching uploaded binary for this recipe revision.")
            return
        info = package.get("info")
        if info is None:
            self.info_status.set("The server supplied no package metadata for this binary.")
            return
        settings = [f"{k}={v}" for section in ("settings", "options")
                    for k, v in info.get(section, {}).items()]
        for section, label in REQUIREMENT_KINDS:
            for requirement in sorted(info.get(section, []), key=reference_key):
                item = self.deps.insert("", "end", text=requirement, values=(label,))
                self.requirements[item] = requirement
                self.deps.insert(item, "end", text="Loading…")
        message = ("Expand a requirement, then click a matching upload."
                   if self.requirements else "No requirements recorded for this package ID.")
        if prev:
            message += "\nRequirements are reported per package ID."
        self.info_status.set("\n".join(filter(None, [", ".join(settings), message])))

    def expand_requirement(self, _):
        item = self.deps.focus()
        requirement = self.requirements.pop(item, None)
        if requirement is None:
            return
        ref, rev, pid, prev = split_ref(requirement)
        refs = [r for r in self.refs if same_version(ref, r, allow_reduced=not (rev or pid or prev))]
        refs.sort(key=reference_key)
        known = {r: self.index.get_record(r) for r in refs} if rev or pid or prev else {}
        remote = self.remote.get()

        def display(matches):
            self.deps.delete(*self.deps.get_children(item))
            for target in matches:
                name, rrev, package, _ = target
                text = name + (f"#{rrev}" if rrev else "") + (f":{package}" if package else "")
                node = self.deps.insert(item, "end", text=text, values=("Remote match",))
                self.destinations[node] = target
            if not matches:
                self.deps.insert(item, "end", text="No matching upload on this remote.")

        def task(stop, emit):
            matches = []
            for candidate in refs:
                if not (rev or pid or prev):
                    matches.append((candidate, "", "", ""))
                    continue
                record = known.get(candidate)
                if record is None:
                    record = inventory(remote, candidate + "#*:*#*", stop).get(candidate, {})
                for rrev, data in record.get("revisions", {}).items():
                    if rev and rev != rrev:
                        continue
                    packages = data.get("packages", {})
                    if pid and pid not in packages:
                        continue
                    if prev and prev not in packages.get(pid, {}).get("revisions", {}):
                        continue
                    matches.append((candidate, rrev, pid, prev))
            emit(display, matches)

        def failed(message):
            self.deps.delete(*self.deps.get_children(item))
            self.deps.insert(item, "end", text=message)
            self.requirements[item] = requirement
        self.run("matches/" + item, task, failed)

    def follow(self, event):
        item = self.deps.focus() if event.keysym == "Return" else self.deps.identify_row(event.y)
        if item in self.destinations:
            self.history.append((self.current, self.scope.get(), 0, None))
            self.show_ref(self.destinations[item])
            return "break"

    def configure_scope(self, preferred):
        ref, rev, pid, prev = self.current
        scopes = [self.scopes[0]]
        for value, label in zip(("/" in ref, rev, pid, prev), self.scopes[1:]):
            if not value:
                break
            scopes.append(label)
        self.scope_box["values"] = scopes
        self.scope.set(preferred if preferred in scopes else scopes[-1])
        self.update_users()

    def update_users(self, upstream=None):
        if not self.current or self.tabs.index("current") != 1:
            return
        ref, rev, pid, prev = self.current
        depth = self.scopes.index(self.scope.get())
        target = (ref if depth else ref.partition("/")[0], rev if depth >= 2 else "",
                  pid if depth >= 3 else "", prev if depth == 4 else "")
        if target != self.users_for:
            self.users_tree.delete(*self.users_tree.get_children())
            self.upstreams.clear()
            self.users_for = target
            upstream = None

        tree = self.users_tree
        changed_projects = set()
        for source, rrev, package, raw, kind, label in self.index.users(target, upstream):
            project, version = source.split("/", 1)
            path = (project, version, rrev)
            parent = ""
            for i, title in enumerate(path, 1):
                key = json.dumps(path[:i])
                if not tree.exists(key):
                    tree.insert(parent, "end", iid=key, text=title)
                    if i == 2:
                        changed_projects.add(parent)
                parent = key
            leaf = json.dumps((*path, package, raw, kind))
            if leaf not in self.upstreams:
                tree.insert(parent, "end", iid=leaf, text=package, values=(label, kind, raw))
                self.upstreams[leaf] = ((source, rrev, package, ""), (raw, kind))

        for project_item in changed_projects:
            versions = sorted(tree.get_children(project_item),
                              key=lambda item: version_key(tree.item(item, "text")))
            tree.set_children(project_item, *versions)

        if not self.upstreams and self.coverage == "Complete":
            db = self.index.db
            project = ref.partition("/")[0]
            if depth and db.execute("SELECT 1 FROM requirements WHERE project = ? LIMIT 1",
                                    (project,)).fetchone():
                message = "Other recorded requirements name this project. Choose Project under Look up to see them."
            elif not db.execute("SELECT 1 FROM requirements LIMIT 1").fetchone():
                has_binaries = db.execute("SELECT 1 FROM items WHERE kind = 'Package ID' LIMIT 1").fetchone()
                message = ("The indexed binaries contain no recorded requirements."
                           if has_binaries else "This index contains no uploaded binaries.")
            else:
                message = "No recorded requirement in this saved index matches the selection."
            message += " Use Refresh / Retry to check for newer uploads."
        else:
            message = f"{len(self.upstreams)} matching requirement records."
        if self.upstreams:
            message += " Records can include transitive requirements."
        if self.coverage != "Complete":
            message += f" Partial results · {self.coverage}."
        name, rrev, package, binary_rev = target
        selected = name + (f"#{rrev}" if rrev else "") + (f":{package}" if package else "")
        if binary_rev:
            selected += f"#{binary_rev}"
        self.users_status.set(f"{selected}\n{message}")

    def open_upstream(self, event):
        tree = self.users_tree
        item = tree.focus() if event.keysym == "Return" else tree.identify_row(event.y)
        if item in self.upstreams:
            target, evidence = self.upstreams[item]
            self.history.append((self.current, self.scope.get(), 1, item))
            self.tabs.select(0)
            self.show_ref(target, evidence=evidence)
            return "break"

    def back(self):
        if self.history:
            target, scope, tab, leaf = self.history.pop()
            self.tabs.select(tab)
            self.show_ref(target, scope)
            if leaf and self.users_tree.exists(leaf):
                self.users_tree.see(leaf)
                self.users_tree.selection_set(leaf)
                self.users_tree.focus(leaf)


if __name__ == "__main__":
    window = tk.Tk()
    Browser(window)
    window.mainloop()
