#!/usr/bin/env python3
"""Desktop API inspector for websites the user is authorized to test.

The tool starts a separate browser session, observes the traffic the user creates
in that session, redacts sensitive fields locally, and offers selected-record
JSON export. It does not proxy, replay, modify, or bypass website traffic.
"""

from __future__ import annotations

import json
import queue
import threading
import time
import tkinter as tk
from dataclasses import dataclass, asdict
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any
from urllib.parse import urlsplit

from redaction import redact_body, redact_headers, redact_url

try:
    from playwright.sync_api import Browser, Page, Request, Response, sync_playwright
except ModuleNotFoundError:  # pragma: no cover - surfaced in the GUI.
    Browser = Page = Request = Response = Any  # type: ignore[misc,assignment]
    sync_playwright = None

APP_TITLE = "Authorized API Inspector"
MAX_RECORDS = 1_500


@dataclass
class CaptureRecord:
    captured_at: str
    method: str
    status: int | None
    resource_type: str
    url: str
    request_headers: dict[str, str]
    request_body: str | None
    response_headers: dict[str, str]
    response_body: str | None
    response_content_type: str | None

    def to_export_dict(self) -> dict[str, Any]:
        return asdict(self)


class InspectorApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(APP_TITLE)
        self.root.minsize(1050, 640)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.events: queue.Queue[CaptureRecord | tuple[str, str]] = queue.Queue()
        self.records: list[CaptureRecord] = []
        self.visible_records: list[CaptureRecord] = []
        self.capture_thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.browser: Browser | None = None

        self.url_var = tk.StringVar(value="https://example.com")
        self.filter_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready. Enter an authorized website and start a local browser session.")

        self._build_ui()
        self.root.after(150, self._drain_events)

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill=tk.BOTH, expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        note = (
            "Local-only inspector. It captures traffic you initiate in its separate browser session. "
            "Sensitive headers, query parameters, and JSON fields are redacted before display and export."
        )
        ttk.Label(outer, text=note, foreground="#8a4b08", wraplength=990).grid(
            row=0, column=0, sticky="ew", pady=(0, 10)
        )

        controls = ttk.LabelFrame(outer, text="Capture session", padding=10)
        controls.grid(row=1, column=0, sticky="ew")
        controls.columnconfigure(1, weight=1)
        ttk.Label(controls, text="Start URL:").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.url_entry = ttk.Entry(controls, textvariable=self.url_var)
        self.url_entry.grid(row=0, column=1, sticky="ew")
        self.start_button = ttk.Button(controls, text="Start capture", command=self.start_capture)
        self.start_button.grid(row=0, column=2, padx=(8, 0))
        self.stop_button = ttk.Button(controls, text="Stop", command=self.stop_capture, state=tk.DISABLED)
        self.stop_button.grid(row=0, column=3, padx=(8, 0))
        ttk.Label(
            controls,
            text="The desktop tool records redacted metadata only; response bodies are withheld.",
        ).grid(row=1, column=1, columnspan=3, sticky="w", pady=(7, 0))

        actions = ttk.Frame(outer)
        actions.grid(row=2, column=0, sticky="ew", pady=10)
        actions.columnconfigure(1, weight=1)
        ttk.Label(actions, text="Filter:").grid(row=0, column=0, sticky="w")
        filter_entry = ttk.Entry(actions, textvariable=self.filter_var)
        filter_entry.grid(row=0, column=1, sticky="ew", padx=(6, 10))
        filter_entry.bind("<KeyRelease>", lambda _event: self.render_rows())
        ttk.Button(actions, text="Clear", command=self.clear_records).grid(row=0, column=2, padx=(0, 6))
        ttk.Button(actions, text="Export selected JSON", command=self.export_selected).grid(row=0, column=3)

        main_pane = ttk.Panedwindow(outer, orient=tk.VERTICAL)
        main_pane.grid(row=3, column=0, sticky="nsew")

        table_frame = ttk.Frame(main_pane, padding=(0, 0, 0, 6))
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(
            table_frame,
            columns=("time", "method", "status", "type", "url"),
            show="headings",
            selectmode="extended",
        )
        columns = {
            "time": ("Time", 105),
            "method": ("Method", 75),
            "status": ("Status", 70),
            "type": ("Type", 105),
            "url": ("Redacted URL", 650),
        }
        for key, (label, width) in columns.items():
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w", stretch=(key == "url"))
        self.tree.grid(row=0, column=0, sticky="nsew")
        table_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        table_scroll.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=table_scroll.set)
        self.tree.bind("<<TreeviewSelect>>", self.show_selected_detail)
        main_pane.add(table_frame, weight=3)

        detail_frame = ttk.LabelFrame(main_pane, text="Selected record (redacted)", padding=5)
        detail_frame.columnconfigure(0, weight=1)
        detail_frame.rowconfigure(0, weight=1)
        self.detail = tk.Text(detail_frame, wrap="none", height=15, state=tk.DISABLED)
        self.detail.grid(row=0, column=0, sticky="nsew")
        detail_scroll = ttk.Scrollbar(detail_frame, orient=tk.VERTICAL, command=self.detail.yview)
        detail_scroll.grid(row=0, column=1, sticky="ns")
        self.detail.configure(yscrollcommand=detail_scroll.set)
        main_pane.add(detail_frame, weight=2)

        ttk.Label(outer, textvariable=self.status_var, anchor="w").grid(
            row=4, column=0, sticky="ew", pady=(8, 0)
        )

    @staticmethod
    def _validate_url(url: str) -> str:
        parsed = urlsplit(url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Enter a complete http:// or https:// URL.")
        return url.strip()

    def start_capture(self) -> None:
        if sync_playwright is None:
            messagebox.showerror(
                APP_TITLE,
                "Playwright is not installed. Run: python -m pip install -r requirements.txt\n"
                "Then: python -m playwright install chromium",
            )
            return
        try:
            start_url = self._validate_url(self.url_var.get())
        except ValueError as error:
            messagebox.showwarning(APP_TITLE, str(error))
            return

        self.clear_records()
        self.stop_event.clear()
        self.start_button.configure(state=tk.DISABLED)
        self.stop_button.configure(state=tk.NORMAL)
        self.status_var.set("Opening a separate browser session. Use it only on websites you are authorized to test.")
        self.capture_thread = threading.Thread(
            target=self._capture_worker,
            args=(start_url,),
            daemon=True,
        )
        self.capture_thread.start()

    def stop_capture(self) -> None:
        self.stop_event.set()
        self.status_var.set("Stopping capture session…")

    def _capture_worker(self, start_url: str) -> None:
        assert sync_playwright is not None
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=False)
                self.browser = browser
                context = browser.new_context()
                context.on(
                    "requestfinished",
                    lambda request: self._capture_request_finished(request),
                )
                page = context.new_page()
                page.goto(start_url, wait_until="domcontentloaded", timeout=45_000)
                self.events.put(("status", "Capture running in the separate browser. Close it or press Stop when finished."))
                while browser.is_connected() and not self.stop_event.is_set():
                    page.wait_for_timeout(250)
                context.close()
                browser.close()
        except Exception as error:  # Browser/runtime failures should be visible rather than silent.
            self.events.put(("error", f"Capture session ended: {error}"))
        finally:
            self.browser = None
            self.events.put(("stopped", "Capture stopped. Select one or more records to export."))

    def _capture_request_finished(self, request: Request) -> None:
        try:
            response = request.response()
            response_headers = response.headers if response else {}
            content_type = response_headers.get("content-type", "")
            request_body = redact_body(request.post_data, request.headers.get("content-type", ""))
            # Reading arbitrary response bodies from a synchronous callback can stall
            # a browser session and may expose sensitive data. The desktop inspector
            # deliberately captures only redacted metadata; the add-on offers an
            # opt-in, bounded textual preview for users who need it.
            response_body: str | None = None

            record = CaptureRecord(
                captured_at=time.strftime("%H:%M:%S"),
                method=request.method,
                status=response.status if response else None,
                resource_type=request.resource_type,
                url=redact_url(request.url),
                request_headers=redact_headers(request.headers),
                request_body=request_body,
                response_headers=redact_headers(response_headers),
                response_body=response_body,
                response_content_type=content_type or None,
            )
            self.events.put(record)
        except Exception as error:
            self.events.put(("status", f"Skipped one request: {error}"))

    def _drain_events(self) -> None:
        records_added = False
        try:
            while True:
                event = self.events.get_nowait()
                if isinstance(event, CaptureRecord):
                    self.records.append(event)
                    if len(self.records) > MAX_RECORDS:
                        self.records.pop(0)
                    records_added = True
                else:
                    event_type, message = event
                    self.status_var.set(message)
                    if event_type in {"stopped", "error"}:
                        self.start_button.configure(state=tk.NORMAL)
                        self.stop_button.configure(state=tk.DISABLED)
        except queue.Empty:
            pass
        if records_added:
            self.render_rows()
            self.status_var.set(f"Captured {len(self.records)} record(s).")
        self.root.after(150, self._drain_events)

    def render_rows(self) -> None:
        filter_text = self.filter_var.get().strip().lower()
        self.visible_records = [
            record
            for record in self.records
            if not filter_text
            or filter_text in record.url.lower()
            or filter_text in record.method.lower()
            or filter_text in record.resource_type.lower()
            or filter_text in str(record.status or "")
        ]
        self.tree.delete(*self.tree.get_children())
        for index, record in enumerate(self.visible_records):
            self.tree.insert(
                "",
                tk.END,
                iid=str(index),
                values=(
                    record.captured_at,
                    record.method,
                    record.status if record.status is not None else "—",
                    record.resource_type,
                    record.url,
                ),
            )
        self._set_detail("")

    def show_selected_detail(self, _event: object | None = None) -> None:
        selected = self.tree.selection()
        if not selected:
            self._set_detail("")
            return
        try:
            record = self.visible_records[int(selected[0])]
        except (IndexError, ValueError):
            return
        self._set_detail(json.dumps(record.to_export_dict(), indent=2, ensure_ascii=False))

    def _set_detail(self, text: str) -> None:
        self.detail.configure(state=tk.NORMAL)
        self.detail.delete("1.0", tk.END)
        self.detail.insert("1.0", text)
        self.detail.configure(state=tk.DISABLED)

    def clear_records(self) -> None:
        self.records.clear()
        self.visible_records.clear()
        self.tree.delete(*self.tree.get_children())
        self._set_detail("")
        self.status_var.set("Capture list cleared.")

    def export_selected(self) -> None:
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo(APP_TITLE, "Select one or more captured records to export.")
            return
        try:
            chosen = [self.visible_records[int(item)].to_export_dict() for item in selected]
        except (IndexError, ValueError):
            messagebox.showerror(APP_TITLE, "The selected records are no longer available.")
            return

        path = filedialog.asksaveasfilename(
            title="Export selected redacted records",
            defaultextension=".json",
            filetypes=[("JSON file", "*.json")],
            initialfile="redacted-api-capture.json",
        )
        if not path:
            return
        try:
            Path(path).write_text(json.dumps(chosen, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError as error:
            messagebox.showerror(APP_TITLE, f"Could not write export: {error}")
            return
        self.status_var.set(f"Exported {len(chosen)} selected redacted record(s).")

    def on_close(self) -> None:
        self.stop_event.set()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    InspectorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
