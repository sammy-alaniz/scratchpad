# Conan Browser

A Tkinter desktop browser for Conan 2.11.0 remotes. Launch it in an environment with Python, Tkinter, and the Conan 2.11.0 executable on PATH.

```bash
python conan_browser.py
```

Select a configured remote and expand a project to browse its versions. Search by reference, hash, or UTC upload date. The Recorded requirements and Used by tabs use metadata from uploaded binaries. Reduced versions can produce possible matches.

The browser reuses your Conan credentials and saves its search index in `~/.conan_browser`. Choose 1–8 indexing workers (default 2). The indexing log shows progress, and the footer provides an estimate and Start/Pause controls. Refresh / Retry scans for changes. Reset remote index clears the selected account's saved inventory for that remote and scans again.

[Conan 2.11.0 source](https://github.com/conan-io/conan/tree/2.11.0)

Run `python upload_timeline.py` from this directory to view indexed recipe and binary revisions by UTC day. Select UTC From and Through dates or times with the calendars and click **Apply range**. Through includes the selected day or minute. Click a bar for exact timestamps and references. Previous and Next move by the selected duration. The timeline opens a single saved index automatically. Use **Open index** to choose another, or pass a SQLite file path when launching. Refresh rereads the index as the browser adds records.

Run `python conan_resolver.py` to compare shared dependencies recorded by two or more uploaded binaries. Expand a version on the left, select a binary revision and add it on the right. Click **Compare shared dependencies** to see the recorded requirement from each consumer. Package, build and Python requirements are compared separately. Each package ID shows its binary revision’s UTC upload timestamp. The first line of the comparison reports a current Conan graph check using the selected remote, the host and build profiles, and a temporary package cache. Approval requires an available graph and an exact match for every selected host binary. The historical requirement evidence appears below it. Use `--host-profile NAME` and `--build-profile NAME` to override Conan's configured profiles. Reduced versions can leave the historical dependency unknown, and matching recorded versions do not establish ABI compatibility.

In the resolver, select a version and click **Add version or binary** to let Conan choose an uploaded binary for your profiles. You can mix versions with pinned binaries. Select one or more entries on the right and use **Remove selected** or Delete to remove them from the comparison.

After an index completes, **Update DB** manually checks all included versions on the remote, including new binary uploads to older versions. The previous inventory stays searchable while the checks run. A successful update merges new records and records newly missing uploads in the **Removal history** tab, with UTC detection and reappearance times. A missing listing can also reflect changed visibility. The saved history is specific to the remote and account. Refresh / Retry still rebuilds the inventory.
