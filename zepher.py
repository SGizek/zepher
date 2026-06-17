#!/usr/bin/env python3
"""
Zepher - Local HTTP/HTTPS Intercepting Proxy
Single-file application using mitmproxy + PyQt6
"""

import sys
import json
import asyncio
import threading
import traceback
import uuid
import copy
from datetime import datetime
from typing import Optional, Any

# ── PyQt6 imports ────────────────────────────────────────────────────────────
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QSplitter, QListWidget, QListWidgetItem, QTabWidget, QTextEdit,
    QTreeWidget, QTreeWidgetItem, QPushButton, QLineEdit, QLabel,
    QSpinBox, QCheckBox, QComboBox, QGroupBox, QFormLayout,
    QMessageBox, QHeaderView, QFrame, QScrollArea, QMenu,
    QDialog, QDialogButtonBox, QTableWidget, QTableWidgetItem,
    QAbstractItemView, QSizePolicy
)
from PyQt6.QtCore import (
    Qt, QThread, pyqtSignal, QObject, QTimer, QMutex, QMutexLocker
)
from PyQt6.QtGui import QColor, QFont, QAction, QKeySequence, QCursor

# ── mitmproxy imports ────────────────────────────────────────────────────────
from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster


# ═══════════════════════════════════════════════════════════════════════════════
# SESSION STORE
# ═══════════════════════════════════════════════════════════════════════════════

class SessionStore(QObject):
    """In-memory store for captured requests/responses."""

    session_updated = pyqtSignal(str)   # emits session_id

    def __init__(self):
        super().__init__()
        self._mutex = QMutex()
        self._sessions: dict[str, dict] = {}  # id -> session dict
        self._order: list[str] = []

    def add_or_update(self, session_id: str, data: dict):
        with QMutexLocker(self._mutex):
            if session_id not in self._sessions:
                self._sessions[session_id] = {}
                self._order.append(session_id)
            self._sessions[session_id].update(data)
        self.session_updated.emit(session_id)

    def get(self, session_id: str) -> Optional[dict]:
        with QMutexLocker(self._mutex):
            return copy.deepcopy(self._sessions.get(session_id))

    def get_all_ids(self) -> list[str]:
        with QMutexLocker(self._mutex):
            return list(self._order)

    def clear(self):
        with QMutexLocker(self._mutex):
            self._sessions.clear()
            self._order.clear()

    def count(self) -> int:
        with QMutexLocker(self._mutex):
            return len(self._sessions)


# ═══════════════════════════════════════════════════════════════════════════════
# RULE ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class Rule:
    """A single rule with conditions and an action."""

    def __init__(self, rule_id: str, name: str,
                 condition_type: str, condition_value: str,
                 action_type: str, action_value: str,
                 enabled: bool = True):
        self.id = rule_id
        self.name = name
        self.condition_type = condition_type   # url_contains / method_eq / status_eq / json_path_exists / json_path_eq
        self.condition_value = condition_value
        self.action_type = action_type         # modify_json / replace_body / add_header / log / block
        self.action_value = action_value
        self.enabled = enabled

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name,
            "condition_type": self.condition_type,
            "condition_value": self.condition_value,
            "action_type": self.action_type,
            "action_value": self.action_value,
            "enabled": self.enabled,
        }


class RuleEngine(QObject):
    """Evaluates rules against request/response flows."""

    log_event = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self._mutex = QMutex()
        self._rules: list[Rule] = []

    def add_rule(self, rule: Rule):
        with QMutexLocker(self._mutex):
            self._rules.append(rule)

    def remove_rule(self, rule_id: str):
        with QMutexLocker(self._mutex):
            self._rules = [r for r in self._rules if r.id != rule_id]

    def toggle_rule(self, rule_id: str, enabled: bool):
        with QMutexLocker(self._mutex):
            for r in self._rules:
                if r.id == rule_id:
                    r.enabled = enabled
                    break

    def get_rules(self) -> list[Rule]:
        with QMutexLocker(self._mutex):
            return list(self._rules)

    def _parse_json_path(self, path: str, data: Any) -> tuple[bool, Any]:
        """Navigate a dot-separated JSON path. Returns (found, value)."""
        parts = path.split(".")
        current = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            elif isinstance(current, list):
                try:
                    current = current[int(part)]
                except (ValueError, IndexError):
                    return False, None
            else:
                return False, None
        return True, current

    def _set_json_path(self, path: str, data: Any, value: Any) -> bool:
        """Set a value at a dot-separated JSON path."""
        parts = path.split(".")
        current = data
        for part in parts[:-1]:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return False
        last = parts[-1]
        if isinstance(current, dict):
            current[last] = value
            return True
        return False

    def _check_condition(self, rule: Rule, url: str, method: str,
                         status: Optional[int], body_json: Optional[dict]) -> bool:
        ct = rule.condition_type
        cv = rule.condition_value
        try:
            if ct == "url_contains":
                return cv.lower() in url.lower()
            elif ct == "method_eq":
                return method.upper() == cv.upper()
            elif ct == "status_eq":
                return status is not None and str(status) == str(cv)
            elif ct == "json_path_exists":
                if body_json is None:
                    return False
                found, _ = self._parse_json_path(cv, body_json)
                return found
            elif ct == "json_path_eq":
                if body_json is None:
                    return False
                parts = cv.split("==", 1)
                if len(parts) != 2:
                    return False
                path, expected = parts[0].strip(), parts[1].strip()
                found, val = self._parse_json_path(path, body_json)
                return found and str(val) == expected
        except Exception:
            return False
        return False

    def apply_to_request(self, flow: http.HTTPFlow) -> bool:
        """Apply enabled rules to a request. Returns True if blocked."""
        url = flow.request.pretty_url
        method = flow.request.method
        try:
            body_json = json.loads(flow.request.content.decode("utf-8", errors="replace"))
        except Exception:
            body_json = None

        with QMutexLocker(self._mutex):
            rules_snapshot = list(self._rules)

        for rule in rules_snapshot:
            if not rule.enabled:
                continue
            if not self._check_condition(rule, url, method, None, body_json):
                continue
            try:
                result = self._apply_action_request(rule, flow, body_json)
                self.log_event.emit(
                    f"[{datetime.now().strftime('%H:%M:%S')}] Rule '{rule.name}' matched {method} {url}"
                )
                if result == "blocked":
                    return True
            except Exception as e:
                self.log_event.emit(f"[ERROR] Rule '{rule.name}': {e}")
        return False

    def apply_to_response(self, flow: http.HTTPFlow):
        """Apply enabled rules to a response."""
        url = flow.request.pretty_url
        method = flow.request.method
        status = flow.response.status_code if flow.response else None
        try:
            body_json = json.loads(flow.response.content.decode("utf-8", errors="replace"))
        except Exception:
            body_json = None

        with QMutexLocker(self._mutex):
            rules_snapshot = list(self._rules)

        for rule in rules_snapshot:
            if not rule.enabled:
                continue
            if not self._check_condition(rule, url, method, status, body_json):
                continue
            try:
                self._apply_action_response(rule, flow, body_json)
                self.log_event.emit(
                    f"[{datetime.now().strftime('%H:%M:%S')}] Rule '{rule.name}' matched response {status} {url}"
                )
            except Exception as e:
                self.log_event.emit(f"[ERROR] Rule '{rule.name}': {e}")

    def _apply_action_request(self, rule: Rule, flow: http.HTTPFlow,
                               body_json: Optional[dict]) -> str:
        at = rule.action_type
        av = rule.action_value
        if at == "block":
            flow.kill()
            return "blocked"
        elif at == "log":
            self.log_event.emit(f"  LOG: {flow.request.method} {flow.request.pretty_url}")
        elif at == "add_header":
            parts = av.split(":", 1)
            if len(parts) == 2:
                flow.request.headers[parts[0].strip()] = parts[1].strip()
        elif at == "modify_json" and body_json is not None:
            parts = av.split("=", 1)
            if len(parts) == 2:
                path, val = parts[0].strip(), parts[1].strip()
                try:
                    val = json.loads(val)
                except Exception:
                    pass
                if self._set_json_path(path, body_json, val):
                    flow.request.content = json.dumps(body_json).encode("utf-8")
        return "ok"

    def _apply_action_response(self, rule: Rule, flow: http.HTTPFlow,
                                body_json: Optional[dict]):
        at = rule.action_type
        av = rule.action_value
        if at == "modify_json" and body_json is not None:
            parts = av.split("=", 1)
            if len(parts) == 2:
                path, val = parts[0].strip(), parts[1].strip()
                try:
                    val = json.loads(val)
                except Exception:
                    pass
                if self._set_json_path(path, body_json, val):
                    new_body = json.dumps(body_json).encode("utf-8")
                    flow.response.content = new_body
        elif at == "replace_body":
            try:
                new_json = json.loads(av)
                flow.response.content = json.dumps(new_json).encode("utf-8")
                flow.response.headers["content-type"] = "application/json"
            except Exception:
                flow.response.content = av.encode("utf-8")
        elif at == "add_header":
            parts = av.split(":", 1)
            if len(parts) == 2 and flow.response:
                flow.response.headers[parts[0].strip()] = parts[1].strip()
        elif at == "log":
            status = flow.response.status_code if flow.response else "?"
            self.log_event.emit(f"  LOG: Response {status} for {flow.request.pretty_url}")


# ═══════════════════════════════════════════════════════════════════════════════
# PROXY ENGINE (mitmproxy addon + async master)
# ═══════════════════════════════════════════════════════════════════════════════

class ZepherAddon:
    """mitmproxy addon that stores sessions and applies rules."""

    def __init__(self, store: SessionStore, rule_engine: RuleEngine):
        self.store = store
        self.rule_engine = rule_engine

    def request(self, flow: http.HTTPFlow):
        sid = flow.id
        try:
            req = flow.request
            self.store.add_or_update(sid, {
                "id": sid,
                "method": req.method,
                "url": req.pretty_url,
                "req_headers": dict(req.headers),
                "req_body": req.content.decode("utf-8", errors="replace"),
                "timestamp": datetime.now().isoformat(),
                "status": "→",
            })
            # Apply request rules
            blocked = self.rule_engine.apply_to_request(flow)
            if blocked:
                self.store.add_or_update(sid, {"status": "BLOCKED"})
        except Exception as e:
            self.rule_engine.log_event.emit(f"[ERROR] request hook: {e}")

    def response(self, flow: http.HTTPFlow):
        sid = flow.id
        try:
            resp = flow.response
            self.store.add_or_update(sid, {
                "status": str(resp.status_code),
                "resp_headers": dict(resp.headers),
                "resp_body": resp.content.decode("utf-8", errors="replace"),
            })
            # Apply response rules
            self.rule_engine.apply_to_response(flow)
            # Re-capture body after potential modification
            self.store.add_or_update(sid, {
                "resp_body": flow.response.content.decode("utf-8", errors="replace"),
                "status": str(flow.response.status_code),
            })
        except Exception as e:
            self.rule_engine.log_event.emit(f"[ERROR] response hook: {e}")


class ProxyEngine(QObject):
    """Manages the mitmproxy master in a background thread."""

    started = pyqtSignal()
    stopped = pyqtSignal()
    error = pyqtSignal(str)

    def __init__(self, store: SessionStore, rule_engine: RuleEngine):
        super().__init__()
        self.store = store
        self.rule_engine = rule_engine
        self._master: Optional[DumpMaster] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False

    def start(self, host: str, port: int):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, args=(host, port), daemon=True)
        self._thread.start()

    def stop(self):
        if not self._running:
            return
        self._running = False
        if self._master and self._loop:
            self._loop.call_soon_threadsafe(self._master.shutdown)

    def _run(self, host: str, port: int):
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._async_run(host, port))
        except Exception as e:
            self.error.emit(str(e))
        finally:
            self._running = False
            self._loop.close()
            self.stopped.emit()

    async def _async_run(self, host: str, port: int):
        opts = options.Options(
            listen_host=host,
            listen_port=port,
            ssl_insecure=True,
        )
        self._master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        addon = ZepherAddon(self.store, self.rule_engine)
        self._master.addons.add(addon)
        self.started.emit()
        try:
            await self._master.run()
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════════════
# JSON TREE EDITOR
# ═══════════════════════════════════════════════════════════════════════════════

class JsonTreeEditor(QWidget):
    """Editable JSON tree with expand/collapse, copy path, search."""

    json_modified = pyqtSignal(str)   # emits modified JSON string

    def __init__(self, parent=None):
        super().__init__(parent)
        self._data: Optional[Any] = None
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        # Search bar
        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search:"))
        self._search = QLineEdit()
        self._search.setPlaceholderText("Key or value...")
        self._search.textChanged.connect(self._on_search)
        search_row.addWidget(self._search)
        layout.addLayout(search_row)

        # Toolbar
        btn_row = QHBoxLayout()
        self._btn_expand = QPushButton("Expand All")
        self._btn_collapse = QPushButton("Collapse All")
        self._btn_add = QPushButton("Add Key")
        self._btn_remove = QPushButton("Remove Key")
        self._btn_copy_path = QPushButton("Copy Path")
        for b in [self._btn_expand, self._btn_collapse,
                  self._btn_add, self._btn_remove, self._btn_copy_path]:
            btn_row.addWidget(b)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        # Tree
        self._tree = QTreeWidget()
        self._tree.setColumnCount(2)
        self._tree.setHeaderLabels(["Key", "Value"])
        self._tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self._tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._tree.setEditTriggers(QAbstractItemView.EditTrigger.DoubleClicked)
        self._tree.itemChanged.connect(self._on_item_changed)
        layout.addWidget(self._tree)

        # Status
        self._status = QLabel("No JSON loaded")
        layout.addWidget(self._status)

        # Connections
        self._btn_expand.clicked.connect(self._tree.expandAll)
        self._btn_collapse.clicked.connect(self._tree.collapseAll)
        self._btn_add.clicked.connect(self._add_key)
        self._btn_remove.clicked.connect(self._remove_key)
        self._btn_copy_path.clicked.connect(self._copy_path)

    def load_json(self, json_str: str):
        self._tree.blockSignals(True)
        self._tree.clear()
        try:
            self._data = json.loads(json_str)
            self._populate(self._tree.invisibleRootItem(), self._data)
            self._tree.expandToDepth(1)
            self._status.setText(f"JSON loaded ({len(json_str)} bytes)")
        except json.JSONDecodeError as e:
            self._data = None
            self._status.setText(f"Invalid JSON: {e}")
            error_item = QTreeWidgetItem(["Parse Error", str(e)])
            self._tree.addTopLevelItem(error_item)
        finally:
            self._tree.blockSignals(False)

    def load_text(self, text: str):
        self._tree.blockSignals(True)
        self._tree.clear()
        self._data = None
        item = QTreeWidgetItem(["(raw text)", ""])
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        text_item = QTreeWidgetItem(["", text[:2000]])
        item.addChild(text_item)
        self._tree.addTopLevelItem(item)
        self._status.setText("Raw text (not JSON)")
        self._tree.blockSignals(False)

    def _populate(self, parent, data, key: str = ""):
        if isinstance(data, dict):
            for k, v in data.items():
                child = self._make_item(str(k), v)
                parent.addChild(child)
                if isinstance(v, (dict, list)):
                    self._populate(child, v, str(k))
        elif isinstance(data, list):
            for i, v in enumerate(data):
                child = self._make_item(f"[{i}]", v)
                parent.addChild(child)
                if isinstance(v, (dict, list)):
                    self._populate(child, v, f"[{i}]")

    def _make_item(self, key: str, value: Any) -> QTreeWidgetItem:
        if isinstance(value, (dict, list)):
            t = "object" if isinstance(value, dict) else f"array[{len(value)}]"
            item = QTreeWidgetItem([key, t])
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        else:
            item = QTreeWidgetItem([key, json.dumps(value)])
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsEditable)
        item.setData(0, Qt.ItemDataRole.UserRole, key)
        return item

    def _on_item_changed(self, item: QTreeWidgetItem, column: int):
        if column != 1:
            return
        if self._data is None:
            return
        path = self._get_item_path(item)
        raw = item.text(1)
        try:
            val = json.loads(raw)
        except Exception:
            val = raw
        self._set_at_path(self._data, path, val)
        self.json_modified.emit(json.dumps(self._data, indent=2))

    def _get_item_path(self, item: QTreeWidgetItem) -> list[str]:
        path = []
        current = item
        while current.parent():
            path.insert(0, current.data(0, Qt.ItemDataRole.UserRole) or current.text(0))
            current = current.parent()
        path.insert(0, current.data(0, Qt.ItemDataRole.UserRole) or current.text(0))
        return path

    def _set_at_path(self, data: Any, path: list[str], value: Any):
        current = data
        for key in path[:-1]:
            if isinstance(current, dict):
                if key in current:
                    current = current[key]
                else:
                    return
            elif isinstance(current, list):
                idx_str = key.strip("[]")
                try:
                    current = current[int(idx_str)]
                except (ValueError, IndexError):
                    return
        last = path[-1]
        if isinstance(current, dict):
            current[last] = value
        elif isinstance(current, list):
            idx_str = last.strip("[]")
            try:
                current[int(idx_str)] = value
            except (ValueError, IndexError):
                pass

    def _copy_path(self):
        item = self._tree.currentItem()
        if not item:
            return
        path = self._get_item_path(item)
        dot_path = ".".join(str(p).strip("[]") for p in path)
        QApplication.clipboard().setText(dot_path)
        self._status.setText(f"Copied path: {dot_path}")

    def _add_key(self):
        item = self._tree.currentItem()
        if not item:
            QMessageBox.warning(self, "Add Key", "Select a parent node first.")
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Add Key")
        form = QFormLayout(dlg)
        key_edit = QLineEdit()
        val_edit = QLineEdit()
        val_edit.setPlaceholderText('e.g. "hello" or 42 or true')
        form.addRow("Key:", key_edit)
        form.addRow("Value (JSON):", val_edit)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(dlg.accept)
        bb.rejected.connect(dlg.reject)
        form.addRow(bb)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        k = key_edit.text().strip()
        v_raw = val_edit.text().strip()
        if not k:
            return
        try:
            v = json.loads(v_raw)
        except Exception:
            v = v_raw
        path = self._get_item_path(item)
        node = self._data
        for part in path:
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                node = None
                break
        if isinstance(node, dict):
            node[k] = v
            self._tree.blockSignals(True)
            child = self._make_item(k, v)
            item.addChild(child)
            item.setExpanded(True)
            self._tree.blockSignals(False)
            self.json_modified.emit(json.dumps(self._data, indent=2))

    def _remove_key(self):
        item = self._tree.currentItem()
        if not item or not item.parent():
            QMessageBox.warning(self, "Remove Key", "Select a non-root key to remove.")
            return
        path = self._get_item_path(item)
        if len(path) < 1:
            return
        parent_path = path[:-1]
        last_key = path[-1]
        node = self._data
        for part in parent_path:
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                node = None
                break
        if isinstance(node, dict) and last_key in node:
            del node[last_key]
        elif isinstance(node, list):
            idx_str = last_key.strip("[]")
            try:
                del node[int(idx_str)]
            except (ValueError, IndexError):
                pass
        parent_item = item.parent()
        idx = parent_item.indexOfChild(item)
        parent_item.takeChild(idx)
        self.json_modified.emit(json.dumps(self._data, indent=2))

    def _on_search(self, text: str):
        text = text.lower()
        def match_item(item: QTreeWidgetItem) -> bool:
            hit = text in item.text(0).lower() or text in item.text(1).lower()
            child_hit = False
            for i in range(item.childCount()):
                if match_item(item.child(i)):
                    child_hit = True
            visible = hit or child_hit
            item.setHidden(not visible if text else False)
            return visible

        for i in range(self._tree.topLevelItemCount()):
            match_item(self._tree.topLevelItem(i))

    def get_json_str(self) -> Optional[str]:
        if self._data is None:
            return None
        return json.dumps(self._data, indent=2)


# ═══════════════════════════════════════════════════════════════════════════════
# RULES PANEL
# ═══════════════════════════════════════════════════════════════════════════════

class RulesPanel(QWidget):
    """UI for creating/editing/viewing rules and execution logs."""

    def __init__(self, rule_engine: RuleEngine, parent=None):
        super().__init__(parent)
        self.rule_engine = rule_engine
        rule_engine.log_event.connect(self._on_log)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(6)

        # ── Add Rule Form ─────────────────────────────────────────────
        grp = QGroupBox("New Rule")
        form = QFormLayout(grp)

        self._rule_name = QLineEdit()
        self._rule_name.setPlaceholderText("Rule name")
        form.addRow("Name:", self._rule_name)

        self._cond_type = QComboBox()
        self._cond_type.addItems([
            "url_contains", "method_eq", "status_eq",
            "json_path_exists", "json_path_eq"
        ])
        form.addRow("Condition:", self._cond_type)

        self._cond_value = QLineEdit()
        self._cond_value.setPlaceholderText(
            "/api/user  |  POST  |  404  |  user.coins  |  user.name==John"
        )
        form.addRow("Condition Value:", self._cond_value)

        self._action_type = QComboBox()
        self._action_type.addItems([
            "modify_json", "replace_body", "add_header", "log", "block"
        ])
        form.addRow("Action:", self._action_type)

        self._action_value = QLineEdit()
        self._action_value.setPlaceholderText(
            'user.coins=999999  |  {"error":"x"}  |  X-Header: value'
        )
        form.addRow("Action Value:", self._action_value)

        btn_add = QPushButton("Add Rule")
        btn_add.clicked.connect(self._add_rule)
        form.addRow("", btn_add)

        layout.addWidget(grp)

        # ── Rules Table ───────────────────────────────────────────────
        layout.addWidget(QLabel("Active Rules:"))
        self._table = QTableWidget(0, 6)
        self._table.setHorizontalHeaderLabels([
            "Enabled", "Name", "Condition", "Value", "Action", "Action Value"
        ])
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._table_ctx_menu)
        layout.addWidget(self._table)

        btn_del = QPushButton("Delete Selected Rule")
        btn_del.clicked.connect(self._delete_rule)
        layout.addWidget(btn_del)

        # ── Execution Log ──────────────────────────────────────────────
        layout.addWidget(QLabel("Execution Log:"))
        self._log = QTextEdit()
        self._log.setReadOnly(True)
        self._log.setMaximumHeight(160)
        self._log.setFont(QFont("Courier New", 9))
        layout.addWidget(self._log)

        btn_clear_log = QPushButton("Clear Log")
        btn_clear_log.clicked.connect(self._log.clear)
        layout.addWidget(btn_clear_log)

    def _add_rule(self):
        name = self._rule_name.text().strip()
        ctype = self._cond_type.currentText()
        cval = self._cond_value.text().strip()
        atype = self._action_type.currentText()
        aval = self._action_value.text().strip()
        if not name:
            QMessageBox.warning(self, "Add Rule", "Please enter a rule name.")
            return
        rule = Rule(
            rule_id=str(uuid.uuid4()),
            name=name,
            condition_type=ctype,
            condition_value=cval,
            action_type=atype,
            action_value=aval,
        )
        self.rule_engine.add_rule(rule)
        self._refresh_table()
        self._rule_name.clear()
        self._cond_value.clear()
        self._action_value.clear()

    def _delete_rule(self):
        rows = self._table.selectedItems()
        if not rows:
            return
        row = self._table.currentRow()
        rule_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if rule_id:
            self.rule_engine.remove_rule(rule_id)
            self._refresh_table()

    def _table_ctx_menu(self, pos):
        row = self._table.rowAt(pos.y())
        if row < 0:
            return
        menu = QMenu(self)
        act_toggle = QAction("Toggle Enable/Disable", self)
        act_delete = QAction("Delete Rule", self)
        menu.addAction(act_toggle)
        menu.addAction(act_delete)
        action = menu.exec(QCursor.pos())
        if action == act_delete:
            rule_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole)
            if rule_id:
                self.rule_engine.remove_rule(rule_id)
                self._refresh_table()
        elif action == act_toggle:
            rule_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole)
            if rule_id:
                chk = self._table.item(row, 0)
                enabled = chk.checkState() == Qt.CheckState.Checked
                self.rule_engine.toggle_rule(rule_id, not enabled)
                self._refresh_table()

    def _refresh_table(self):
        rules = self.rule_engine.get_rules()
        self._table.setRowCount(len(rules))
        for i, rule in enumerate(rules):
            chk = QTableWidgetItem()
            chk.setCheckState(Qt.CheckState.Checked if rule.enabled else Qt.CheckState.Unchecked)
            chk.setData(Qt.ItemDataRole.UserRole, rule.id)
            self._table.setItem(i, 0, chk)
            self._table.setItem(i, 1, QTableWidgetItem(rule.name))
            self._table.setItem(i, 2, QTableWidgetItem(rule.condition_type))
            self._table.setItem(i, 3, QTableWidgetItem(rule.condition_value))
            self._table.setItem(i, 4, QTableWidgetItem(rule.action_type))
            self._table.setItem(i, 5, QTableWidgetItem(rule.action_value))

    def _on_log(self, message: str):
        self._log.append(message)
        # Auto-scroll
        sb = self._log.verticalScrollBar()
        sb.setValue(sb.maximum())


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN WINDOW
# ═══════════════════════════════════════════════════════════════════════════════

class MainWindow(QMainWindow):
    """Zepher main window: session list + tabbed detail panel."""

    def __init__(self):
        super().__init__()
        self.store = SessionStore()
        self.rule_engine = RuleEngine()
        self.proxy = ProxyEngine(self.store, self.rule_engine)

        self.store.session_updated.connect(self._on_session_updated)
        self.proxy.started.connect(self._on_proxy_started)
        self.proxy.stopped.connect(self._on_proxy_stopped)
        self.proxy.error.connect(self._on_proxy_error)

        self._current_session_id: Optional[str] = None
        self._modified_response_body: Optional[str] = None

        self._build_ui()
        self.setWindowTitle("Zepher — Local Proxy")
        self.resize(1280, 760)

    # ── UI Construction ────────────────────────────────────────────────────────

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(6)

        # Top bar
        root.addLayout(self._build_top_bar())

        # Main splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_session_list())
        splitter.addWidget(self._build_right_panel())
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        root.addWidget(splitter)

        # Status bar
        self.status_label = QLabel("Proxy stopped.")
        self.statusBar().addWidget(self.status_label)

    def _build_top_bar(self) -> QHBoxLayout:
        row = QHBoxLayout()

        self._btn_start = QPushButton("▶  Start Proxy")
        self._btn_stop = QPushButton("■  Stop Proxy")
        self._btn_stop.setEnabled(False)
        self._btn_clear = QPushButton("🗑  Clear Sessions")

        row.addWidget(QLabel("Port:"))
        self._port_spin = QSpinBox()
        self._port_spin.setRange(1024, 65535)
        self._port_spin.setValue(8080)
        self._port_spin.setFixedWidth(80)
        row.addWidget(self._port_spin)

        row.addWidget(self._btn_start)
        row.addWidget(self._btn_stop)
        row.addWidget(self._btn_clear)
        row.addStretch()

        lbl_info = QLabel("Configure your browser/app to use proxy 127.0.0.1:<port>")
        lbl_info.setStyleSheet("color: gray; font-size: 11px;")
        row.addWidget(lbl_info)

        self._btn_start.clicked.connect(self._start_proxy)
        self._btn_stop.clicked.connect(self._stop_proxy)
        self._btn_clear.clicked.connect(self._clear_sessions)

        return row

    def _build_session_list(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addWidget(QLabel("Requests"))

        self._filter_edit = QLineEdit()
        self._filter_edit.setPlaceholderText("Filter URL...")
        self._filter_edit.textChanged.connect(self._apply_filter)
        layout.addWidget(self._filter_edit)

        self._session_list = QListWidget()
        self._session_list.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._session_list.currentItemChanged.connect(self._on_session_selected)
        layout.addWidget(self._session_list)

        self._count_label = QLabel("0 sessions")
        layout.addWidget(self._count_label)
        return w

    def _build_right_panel(self) -> QTabWidget:
        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_request_viewer(), "Request")
        self._tabs.addTab(self._build_response_viewer(), "Response")
        self._json_tab_idx = self._tabs.addTab(self._build_json_editor(), "JSON Editor")
        self._tabs.addTab(self._build_rules_panel(), "Rules Engine")
        return self._tabs

    def _build_request_viewer(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(4, 4, 4, 4)

        self._req_url = QLineEdit()
        self._req_url.setReadOnly(True)
        self._req_url.setPlaceholderText("URL")

        self._req_method = QLineEdit()
        self._req_method.setReadOnly(True)
        self._req_method.setPlaceholderText("Method")
        self._req_method.setFixedWidth(80)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("Method:"))
        top_row.addWidget(self._req_method)
        top_row.addWidget(QLabel("URL:"))
        top_row.addWidget(self._req_url)
        layout.addLayout(top_row)

        layout.addWidget(QLabel("Headers:"))
        self._req_headers = QTextEdit()
        self._req_headers.setReadOnly(True)
        self._req_headers.setMaximumHeight(130)
        self._req_headers.setFont(QFont("Courier New", 9))
        layout.addWidget(self._req_headers)

        layout.addWidget(QLabel("Body:"))
        self._req_body = QTextEdit()
        self._req_body.setReadOnly(True)
        self._req_body.setFont(QFont("Courier New", 9))
        layout.addWidget(self._req_body)

        return w

    def _build_response_viewer(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(4, 4, 4, 4)

        status_row = QHBoxLayout()
        status_row.addWidget(QLabel("Status:"))
        self._resp_status = QLineEdit()
        self._resp_status.setReadOnly(True)
        self._resp_status.setFixedWidth(60)
        status_row.addWidget(self._resp_status)
        status_row.addStretch()
        layout.addLayout(status_row)

        layout.addWidget(QLabel("Headers:"))
        self._resp_headers = QTextEdit()
        self._resp_headers.setReadOnly(True)
        self._resp_headers.setMaximumHeight(130)
        self._resp_headers.setFont(QFont("Courier New", 9))
        layout.addWidget(self._resp_headers)

        layout.addWidget(QLabel("Body:"))
        self._resp_body = QTextEdit()
        self._resp_body.setReadOnly(True)
        self._resp_body.setFont(QFont("Courier New", 9))
        layout.addWidget(self._resp_body)

        return w

    def _build_json_editor(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(4, 4, 4, 4)

        self._json_editor = JsonTreeEditor()
        self._json_editor.json_modified.connect(self._on_json_modified)
        layout.addWidget(self._json_editor)

        apply_row = QHBoxLayout()
        self._btn_apply_json = QPushButton("Apply JSON to Response")
        self._btn_apply_json.setEnabled(False)
        self._btn_apply_json.clicked.connect(self._apply_json_changes)
        apply_row.addWidget(self._btn_apply_json)
        self._apply_status = QLabel("")
        apply_row.addWidget(self._apply_status)
        apply_row.addStretch()
        layout.addLayout(apply_row)

        return w

    def _build_rules_panel(self) -> QWidget:
        return RulesPanel(self.rule_engine)

    # ── Proxy Controls ─────────────────────────────────────────────────────────

    def _start_proxy(self):
        port = self._port_spin.value()
        self._btn_start.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self.status_label.setText(f"Starting proxy on 127.0.0.1:{port}...")
        self.proxy.start("127.0.0.1", port)

    def _stop_proxy(self):
        self.proxy.stop()
        self._btn_stop.setEnabled(False)
        self.status_label.setText("Stopping proxy...")

    def _clear_sessions(self):
        self.store.clear()
        self._session_list.clear()
        self._count_label.setText("0 sessions")
        self._clear_viewers()

    def _clear_viewers(self):
        self._req_url.clear()
        self._req_method.clear()
        self._req_headers.clear()
        self._req_body.clear()
        self._resp_status.clear()
        self._resp_headers.clear()
        self._resp_body.clear()
        self._json_editor.load_text("")

    # ── Proxy Signals ──────────────────────────────────────────────────────────

    def _on_proxy_started(self):
        port = self._port_spin.value()
        self.status_label.setText(f"● Proxy running on 127.0.0.1:{port}")

    def _on_proxy_stopped(self):
        self._btn_start.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self.status_label.setText("Proxy stopped.")

    def _on_proxy_error(self, msg: str):
        self._btn_start.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self.status_label.setText(f"Proxy error: {msg}")
        QMessageBox.critical(self, "Proxy Error", msg)

    # ── Session List ───────────────────────────────────────────────────────────

    def _on_session_updated(self, session_id: str):
        # Called from background thread via signal, executes on main thread.
        session = self.store.get(session_id)
        if session is None:
            return

        method = session.get("method", "?")
        url = session.get("url", "")
        status = session.get("status", "…")
        display = f"{method}  {status}  {url}"

        # Find or create list item
        for i in range(self._session_list.count()):
            item = self._session_list.item(i)
            if item.data(Qt.ItemDataRole.UserRole) == session_id:
                item.setText(display)
                self._color_item(item, status)
                # If this is the currently selected session, refresh viewers
                if session_id == self._current_session_id:
                    self._populate_viewers(session)
                return

        # New item
        item = QListWidgetItem(display)
        item.setData(Qt.ItemDataRole.UserRole, session_id)
        self._color_item(item, status)
        self._session_list.addItem(item)
        self._apply_filter(self._filter_edit.text())
        self._count_label.setText(f"{self._session_list.count()} sessions")

    def _color_item(self, item: QListWidgetItem, status: str):
        if status.startswith("2"):
            item.setForeground(QColor("#2a9d2a"))
        elif status.startswith("4"):
            item.setForeground(QColor("#c0392b"))
        elif status.startswith("5"):
            item.setForeground(QColor("#e67e22"))
        elif status == "BLOCKED":
            item.setForeground(QColor("#8e44ad"))
        else:
            item.setForeground(QColor("#555"))

    def _apply_filter(self, text: str):
        text = text.lower()
        for i in range(self._session_list.count()):
            item = self._session_list.item(i)
            item.setHidden(bool(text) and text not in item.text().lower())

    def _on_session_selected(self, current: Optional[QListWidgetItem], _previous):
        if current is None:
            self._current_session_id = None
            return
        sid = current.data(Qt.ItemDataRole.UserRole)
        self._current_session_id = sid
        session = self.store.get(sid)
        if session:
            self._populate_viewers(session)

    def _populate_viewers(self, session: dict):
        # Request tab
        self._req_url.setText(session.get("url", ""))
        self._req_method.setText(session.get("method", ""))
        headers = session.get("req_headers", {})
        self._req_headers.setPlainText("\n".join(f"{k}: {v}" for k, v in headers.items()))
        body = session.get("req_body", "")
        try:
            pretty = json.dumps(json.loads(body), indent=2)
            self._req_body.setPlainText(pretty)
        except Exception:
            self._req_body.setPlainText(body)

        # Response tab
        self._resp_status.setText(session.get("status", ""))
        resp_headers = session.get("resp_headers", {})
        self._resp_headers.setPlainText("\n".join(f"{k}: {v}" for k, v in resp_headers.items()))
        resp_body = session.get("resp_body", "")
        try:
            pretty = json.dumps(json.loads(resp_body), indent=2)
            self._resp_body.setPlainText(pretty)
        except Exception:
            self._resp_body.setPlainText(resp_body)

        # JSON editor tab
        ct = session.get("resp_headers", {}).get("content-type", "")
        if resp_body:
            try:
                json.loads(resp_body)
                self._json_editor.load_json(resp_body)
                self._btn_apply_json.setEnabled(True)
            except Exception:
                self._json_editor.load_text(resp_body)
                self._btn_apply_json.setEnabled(False)
        else:
            self._json_editor.load_text("(no response body yet)")
            self._btn_apply_json.setEnabled(False)

        self._modified_response_body = None
        self._apply_status.setText("")

    # ── JSON Editor Apply ──────────────────────────────────────────────────────

    def _on_json_modified(self, new_json: str):
        self._modified_response_body = new_json

    def _apply_json_changes(self):
        if self._modified_response_body is None:
            return
        if self._current_session_id is None:
            return
        # Store the modification in the session store
        self.store.add_or_update(self._current_session_id, {
            "resp_body": self._modified_response_body,
            "resp_body_modified": True,
        })
        # Also update the response viewer
        self._resp_body.setPlainText(self._modified_response_body)
        self._apply_status.setText("✓ Applied to stored session")
        # Note: changes applied here are stored for reference.
        # Real-time response modification is handled by the Rules Engine.

    # ── Window Close ──────────────────────────────────────────────────────────

    def closeEvent(self, event):
        self.proxy.stop()
        event.accept()


# ═══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Zepher")
    app.setStyle("Fusion")

    # Dark-ish palette
    from PyQt6.QtGui import QPalette
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(42, 42, 42))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(230, 230, 230))
    palette.setColor(QPalette.ColorRole.Base, QColor(28, 28, 28))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(38, 38, 38))
    palette.setColor(QPalette.ColorRole.Text, QColor(220, 220, 220))
    palette.setColor(QPalette.ColorRole.Button, QColor(55, 55, 55))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(230, 230, 230))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(0, 122, 204))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(255, 255, 255))
    palette.setColor(QPalette.ColorRole.BrightText, QColor(255, 80, 80))
    palette.setColor(QPalette.ColorRole.Link, QColor(80, 160, 255))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(60, 60, 60))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(220, 220, 220))
    app.setPalette(palette)

    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
