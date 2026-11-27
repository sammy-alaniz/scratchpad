"""Browse upload timestamps in a Conan Browser index. Optionally pass its .sqlite3 path."""
import argparse
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tkinter as tk
from tkinter import filedialog, ttk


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
                              ("‹ 30 days", lambda: self.move(-DAYS)),
                              ("30 days ›", lambda: self.move(DAYS)), ("Latest", self.latest)):
            ttk.Button(bar, text=label, command=action).pack(side="left", padx=2)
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
        for name, width in zip(self.rows["columns"], (100, 135, 660)):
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

    def move(self, days):
        if self.first:
            self.first += timedelta(days=days)
            self.selected = None
            self.refresh()

    def click(self, event):
        if self.first:
            offset = int((event.x - 40) // self.step())
            if 0 <= offset < DAYS:
                self.selected = self.first + timedelta(days=offset)
                self.refresh()

    def step(self):
        return max(1, (self.chart.winfo_width() - 52) / DAYS)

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
                    end = datetime.now(timezone.utc).date() if latest is None else datetime.fromtimestamp(latest, timezone.utc).date()
                    self.first = end - timedelta(days=DAYS - 1)
                start = datetime.combine(self.first, datetime.min.time(), timezone.utc).timestamp()
                for offset, kind, count in db.execute("""
                    SELECT CAST((stamp - ?) / 86400 AS INTEGER), kind, count(*) FROM items
                    WHERE stamp >= ? AND stamp < ? AND kind IN (?,?) GROUP BY 1, 2
                """, (start, start, start + DAYS * 86400, *KINDS)):
                    self.counts.setdefault(offset, {})[kind] = count
                if self.selected is None and self.counts:
                    self.selected = self.first + timedelta(days=max(self.counts))
                if self.selected:
                    low = start + (self.selected - self.first).days * 86400
                    for stamp, kind, ref, rev, pid, prev in db.execute("""
                        SELECT stamp,kind,ref,rev,pid,prev FROM items
                        WHERE stamp >= ? AND stamp < ? AND kind IN (?,?) ORDER BY stamp,ref,rev,pid,prev
                    """, (low, low + 86400, *KINDS)):
                        ident = f"{ref}#{rev}" + (f":{pid}#{prev}" if pid else "")
                        clock = datetime.fromtimestamp(stamp, timezone.utc).strftime("%H:%M:%S")
                        self.rows.insert("", "end", values=(clock, kind, ident))
                    self.caption.set(f"{self.selected} UTC · {len(self.rows.get_children())} revisions")
                else:
                    self.caption.set("No timestamped revisions in this period.")
                end = self.first + timedelta(days=DAYS - 1)
                self.status.set(f"{self.first} through {end} UTC · {self.path.name[:12]} · "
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
        for i in range(DAYS):
            x = 40 + i * step
            current = self.first + timedelta(days=i)
            if current == self.selected:
                c.create_rectangle(x, 4, x + step, bottom + 2, fill="#e4edf4", outline="")
            y = bottom
            for kind, color in zip(KINDS, COLORS):
                count = self.counts.get(i, {}).get(kind, 0)
                if count:
                    top = y - count * (bottom - 14) / peak
                    c.create_rectangle(x + 1, top, x + step - 1, y, fill=color, outline="")
                    y = top
            if i % 5 == 0:
                c.create_text(x, bottom + 14, text=current.strftime("%b %d"), anchor="w")
        c.create_line(40, bottom, 40 + DAYS * step, bottom, fill="#86929a")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", nargs="?", type=Path)
    args = parser.parse_args()
    window = tk.Tk()
    Timeline(window, args.index)
    window.mainloop()
