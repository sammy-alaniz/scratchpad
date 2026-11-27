"""Browse upload timestamps in a Conan Browser index. Optionally pass its .sqlite3 path."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from math import ceil
from pathlib import Path
import sqlite3
import tkinter as tk
from tkinter import filedialog, ttk


from conan_browser import day, pick_datetime


KINDS = ("Recipe revision", "Binary revision")
COLORS = ("#28789b", "#d88738")
DAYS = 30


class Timeline:
    def __init__(self, root, path=None):
        self.root = root
        self.path = None
        self.first = None
        self.selected = None
        self.counts = {}
        root.title("Conan upload timeline")
        root.geometry("920x530")
        bar = ttk.Frame(root, padding=8)
        bar.pack(fill="x")
        for label, action in (("Open index", self.choose), ("Refresh", self.refresh),
                              ("‹ Previous", lambda: self.move(-1)),
                              ("Next ›", lambda: self.move(1)), ("Latest 30 days", self.latest)):
            ttk.Button(bar, text=label, command=action).pack(side="left", padx=2)
        controls = ttk.Frame(root, padding=(8, 0))
        controls.pack(fill="x")
        self.bounds = (tk.StringVar(), tk.StringVar())
        for title, var in zip(("From (UTC)", "Through (UTC)"), self.bounds):
            ttk.Label(controls, text=title).pack(side="left")
            entry = ttk.Entry(controls, textvariable=var, width=18)
            entry.pack(side="left", padx=3)
            entry.bind("<Return>", lambda _: self.apply_range())
            ttk.Button(controls, text="Calendar", command=lambda e=entry, v=var, t=title:
                       pick_datetime(e, v, t)).pack(side="left", padx=(0, 8))
        ttk.Button(controls, text="Apply range", command=self.apply_range).pack(side="left")
        self.status = tk.StringVar(value="Open a Conan Browser SQLite index to view uploads.")
        ttk.Label(root, textvariable=self.status, padding=6).pack(anchor="w")
        legend = ttk.Frame(root)
        legend.pack(anchor="w", padx=10)
        for kind, color in zip(KINDS, COLORS):
            ttk.Label(legend, text="■ " + kind, foreground=color).pack(side="left", padx=5)
        self.chart = tk.Canvas(root, height=195, background="white", highlightthickness=0)
        self.chart.pack(fill="x", padx=10)
        self.chart.bind("<Configure>", lambda _: self.draw())
        self.chart.bind("<Button-1>", self.click)
        self.caption = tk.StringVar()
        ttk.Label(root, textvariable=self.caption, padding=6).pack(anchor="w")
        frame = ttk.Frame(root)
        frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.rows = ttk.Treeview(frame, columns=("Time (UTC)", "Kind", "Conan reference"), show="headings")
        for name, width in zip(self.rows["columns"], (165, 135, 595)):
            self.rows.heading(name, text=name)
            self.rows.column(name, width=width, stretch=name == "Conan reference")
        scrollbar = ttk.Scrollbar(frame, command=self.rows.yview)
        scrollbar.pack(side="right", fill="y")
        self.rows.configure(yscrollcommand=scrollbar.set)
        self.rows.pack(fill="both", expand=True)
        if path is None:
            indexes = list((Path.home() / ".conan_browser").glob("*.sqlite3"))
            if len(indexes) == 1:
                path = indexes[0]
        if path:
            self.open(path)

    def choose(self):
        folder = Path.home() / ".conan_browser"
        path = filedialog.askopenfilename(parent=self.root, title="Open Conan Browser index",
                                          initialdir=folder if folder.is_dir() else Path.home(),
                                          filetypes=[("SQLite indexes", "*.sqlite3"), ("All files", "*")])
        if path:
            self.open(path)

    def open(self, path):
        self.path = Path(path).resolve()
        self.latest()

    def latest(self):
        self.first = self.selected = None
        self.refresh()

    def apply_range(self):
        if self.path is None:
            self.status.set("Open an index before applying a range.")
            return
        try:
            start = day(self.bounds[0].get())
            end = day(self.bounds[1].get(), end=True)
            if start is None or end is None or start >= end:
                raise ValueError("Choose a start and a through date in chronological order.")
        except (ValueError, OverflowError, OSError) as exc:
            self.status.set(f"Invalid UTC range. {exc}")
            return
        self.set_range(start, end)
        self.refresh()

    def set_range(self, start, end):
        span = end - start
        self.first, self.end = start, end
        self.selected = None
        self.bucket = next((n for n in (60, 300, 900, 3600, 21600, 86400)
                            if span <= 60 * n), 86400 * ceil(span / (60 * 86400)))
        self.slots = ceil(span / self.bucket)
        for var, stamp in zip(self.bounds, (start, end - 60)):
            var.set(datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M"))

    def move(self, direction):
        if self.first is not None:
            shift = direction * (self.end - self.first)
            self.set_range(self.first + shift, self.end + shift)
            self.refresh()

    def click(self, event):
        if self.first is not None:
            offset = int((event.x - 40) // self.step())
            if 0 <= offset < self.slots:
                self.selected = offset
                self.refresh()

    def step(self):
        return max(1, (self.chart.winfo_width() - 52) / self.slots)

    def refresh(self):
        self.rows.delete(*self.rows.get_children())
        self.counts.clear()
        self.caption.set("")
        if not self.path:
            return
        try:
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
                db.execute("BEGIN")
                saved, = db.execute("SELECT saved FROM scan WHERE id=1").fetchone()
                if self.first is None:
                    latest, = db.execute("SELECT max(stamp) FROM items WHERE kind IN (?,?)", KINDS).fetchone()
                    anchor = datetime.now(timezone.utc).timestamp() if latest is None else latest
                    end = (int(anchor // 86400) + 1) * 86400
                    self.set_range(end - DAYS * 86400, end)
                for offset, kind, count in db.execute("""
                    SELECT CAST((stamp - ?) / ? AS INTEGER), kind, count(*) FROM items
                    WHERE stamp >= ? AND stamp < ? AND kind IN (?,?) GROUP BY 1, 2
                """, (self.first, self.bucket, self.first, self.end, *KINDS)):
                    self.counts.setdefault(offset, {})[kind] = count
                if self.selected is None and self.counts:
                    self.selected = max(self.counts)
                if self.selected is not None:
                    low = self.first + self.selected * self.bucket
                    high = min(self.end, low + self.bucket)
                    for stamp, kind, ref, rev, pid, prev in db.execute("""
                        SELECT stamp,kind,ref,rev,pid,prev FROM items
                        WHERE stamp >= ? AND stamp < ? AND kind IN (?,?) ORDER BY stamp,ref,rev,pid,prev
                    """, (low, high, *KINDS)):
                        ident = f"{ref}#{rev}" + (f":{pid}#{prev}" if pid else "")
                        clock = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                        self.rows.insert("", "end", values=(clock, kind, ident))
                    label = datetime.fromtimestamp(low, timezone.utc).strftime("%Y-%m-%d %H:%M")
                    until = datetime.fromtimestamp(high - 60, timezone.utc).strftime("%Y-%m-%d %H:%M")
                    self.caption.set(f"{label} through {until} UTC · {len(self.rows.get_children())} revisions")
                else:
                    self.caption.set("No timestamped revisions in this period.")
                self.status.set(f"{self.slots} intervals · {self.path.name[:12]} · "
                                + (f"Index saved {saved}" if saved else "Partial index"))
        except (sqlite3.Error, TypeError, ValueError, OverflowError, OSError) as exc:
            self.first = self.selected = None
            self.status.set(f"Could not read {self.path.name}. {exc}")
        self.draw()

    def draw(self):
        c = self.chart
        c.delete("all")
        if self.first is None:
            return
        peak = max((sum(group.values()) for group in self.counts.values()), default=1)
        bottom = c.winfo_height() - 32
        step = self.step()
        c.create_text(35, 14, text=str(peak), anchor="e")
        c.create_text(35, bottom, text="0", anchor="e")
        for i in range(self.slots):
            x = 40 + i * step
            current = datetime.fromtimestamp(self.first + self.bucket * i, timezone.utc)
            if i == self.selected:
                c.create_rectangle(x, 4, x + step, bottom + 2, fill="#e4edf4", outline="")
            y = bottom
            for kind, color in zip(KINDS, COLORS):
                count = self.counts.get(i, {}).get(kind, 0)
                if count:
                    top = y - count * (bottom - 14) / peak
                    c.create_rectangle(x + 1, top, x + step - 1, y, fill=color, outline="")
                    y = top
            if i % max(1, ceil(self.slots / 6)) == 0:
                c.create_text(x, bottom + 14, text=current.strftime("%b %d" if self.bucket >= 86400 else "%H:%M"), anchor="w")
        c.create_line(40, bottom, 40 + self.slots * step, bottom, fill="#86929a")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", nargs="?", type=Path)
    args = parser.parse_args()
    window = tk.Tk()
    Timeline(window, args.index)
    window.mainloop()
