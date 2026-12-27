"""SQLite 访问层：线程局部连接、进程级写锁、显式 BEGIN IMMEDIATE 事务、内嵌 schema。

设计要点（与项目内的实测结论一致）：
  - `journal_mode=WAL` 只在建库时设一次；`synchronous=NORMAL` 是 per-connection 的，
    必须在每个新连接上设置，否则每次提交都 fsync，吞吐掉一个数量级。
  - 写事务用 `BEGIN IMMEDIATE` + 进程级 RLock 串行化，避免 SQLite busy handler 指数退避
    把写 p99 拉高；嵌套 `with db.write()` 复用外层事务（同一线程重入）。
  - 连接登记在 `_conns`，`close()` 统一关闭（含工作线程/请求线程创建的连接），
    Windows 下临时目录清理不会因句柄泄漏报 PermissionError。
"""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  key_id TEXT PRIMARY KEY,
  prefix TEXT NOT NULL UNIQUE,
  secret_sha256 TEXT NOT NULL,
  name TEXT NOT NULL,
  scopes TEXT NOT NULL,
  rate_capacity REAL NOT NULL,
  rate_refill REAL NOT NULL,
  created_at REAL NOT NULL,
  revoked_at REAL
);

CREATE TABLE IF NOT EXISTS assets (
  asset_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  owner_team TEXT NOT NULL,
  criticality TEXT NOT NULL,
  environment TEXT NOT NULL,
  internet_exposed INTEGER NOT NULL DEFAULT 0,
  tags TEXT NOT NULL DEFAULT '{}',
  state TEXT NOT NULL DEFAULT 'active',
  revision INTEGER NOT NULL DEFAULT 1,
  last_scan_id TEXT,
  last_scanned_at REAL,
  scan_seq INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  decommissioned_at REAL
);

CREATE TABLE IF NOT EXISTS scans (
  scan_id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL,
  scanner TEXT NOT NULL,
  scanned_at REAL NOT NULL,
  received_at REAL NOT NULL,
  component_count INTEGER NOT NULL,
  digest TEXT NOT NULL,
  seq INTEGER NOT NULL,
  opened INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0,
  fixed INTEGER NOT NULL DEFAULT 0,
  reopened INTEGER NOT NULL DEFAULT 0,
  unverified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_asset ON scans(asset_id, scanned_at DESC);

CREATE TABLE IF NOT EXISTS components (
  asset_id TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  package TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL,
  direct INTEGER NOT NULL DEFAULT 1,
  purl TEXT,
  version_valid INTEGER NOT NULL DEFAULT 1,
  first_seen_scan TEXT NOT NULL,
  last_seen_scan TEXT NOT NULL,
  PRIMARY KEY (asset_id, ecosystem, package, path)
);
CREATE INDEX IF NOT EXISTS idx_components_pkg ON components(ecosystem, package);

CREATE TABLE IF NOT EXISTS advisories (
  advisory_id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL,
  content_sha TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  cvss_vector TEXT,
  cvss_score REAL NOT NULL,
  exploit_status TEXT NOT NULL,
  published_at REAL NOT NULL,
  modified_at REAL NOT NULL,
  withdrawn INTEGER NOT NULL DEFAULT 0,
  refs TEXT NOT NULL DEFAULT '[]',
  affected TEXT NOT NULL,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS advisory_packages (
  advisory_id TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  package TEXT NOT NULL,
  PRIMARY KEY (advisory_id, ecosystem, package)
);
CREATE INDEX IF NOT EXISTS idx_advpkg ON advisory_packages(ecosystem, package);

CREATE TABLE IF NOT EXISTS findings (
  finding_id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  package TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT '',
  introduced_version TEXT NOT NULL,
  detected_version TEXT NOT NULL,
  fixed_version TEXT,
  state TEXT NOT NULL,
  state_reason TEXT,
  resolved_at REAL,
  resolved_by_scan TEXT,
  first_seen_at REAL NOT NULL,
  last_seen_at REAL NOT NULL,
  last_scan_id TEXT,
  severity TEXT NOT NULL,
  cvss_score REAL NOT NULL,
  exploit_status TEXT NOT NULL,
  risk_score REAL NOT NULL,
  priority TEXT NOT NULL,
  sla_policy_version INTEGER NOT NULL,
  sla_due_at REAL,
  unverified INTEGER NOT NULL DEFAULT 0,
  reopen_count INTEGER NOT NULL DEFAULT 0,
  overdue_notified_at REAL,
  revision INTEGER NOT NULL DEFAULT 1,
  UNIQUE (asset_id, advisory_id, ecosystem, package, path)
);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_adv ON findings(advisory_id);
CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state, sla_due_at);

CREATE TABLE IF NOT EXISTS exceptions (
  exception_id TEXT PRIMARY KEY,
  scope_type TEXT NOT NULL,
  finding_id TEXT,
  advisory_id TEXT NOT NULL,
  asset_id TEXT,
  owner_team TEXT,
  environment TEXT,
  kind TEXT NOT NULL,
  justification TEXT NOT NULL,
  expires_at REAL NOT NULL,
  status TEXT NOT NULL,
  requester TEXT NOT NULL,
  requester_id TEXT NOT NULL,
  reviewer TEXT,
  review_note TEXT,
  created_at REAL NOT NULL,
  decided_at REAL,
  revoked_at REAL,
  expired_at REAL,
  revision INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_exc_finding_active
  ON exceptions(finding_id)
  WHERE scope_type = 'finding' AND status IN ('pending', 'approved');
CREATE INDEX IF NOT EXISTS idx_exc_adv ON exceptions(advisory_id, status);

CREATE TABLE IF NOT EXISTS sla_policies (
  version INTEGER PRIMARY KEY,
  config TEXT NOT NULL,
  created_at REAL NOT NULL,
  created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
  job_id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  dedupe_key TEXT,
  status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  visible_at REAL NOT NULL,
  lease_owner TEXT,
  lease_token TEXT,
  lease_until REAL,
  last_error TEXT,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_jobs_claim ON jobs(status, visible_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_jobs_dedupe_queued
  ON jobs(dedupe_key) WHERE dedupe_key IS NOT NULL AND status = 'queued';

CREATE TABLE IF NOT EXISTS idempotency (
  principal TEXT NOT NULL,
  key TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  body_sha256 TEXT NOT NULL,
  status INTEGER NOT NULL,
  response TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (principal, key)
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  type TEXT NOT NULL,
  subject TEXT,
  actor TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_subject ON events(subject, id);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: str) -> None:
        self.path = str(path)
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._write_lock = threading.RLock()
        self._closed = False
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        init = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        try:
            init.execute("PRAGMA journal_mode=WAL")
            init.executescript(SCHEMA_SQL)
            init.execute("PRAGMA user_version=1")
        finally:
            init.close()

    def _new_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        with self._conns_lock:
            self._conns.append(conn)
        return conn

    def _get(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            if self._closed:
                raise RuntimeError("database is closed")
            conn = self._new_conn()
            self._local.conn = conn
        return conn

    def conn(self) -> sqlite3.Connection:
        """读连接（自动提交，不走写锁）。"""
        return self._get()

    @contextmanager
    def write(self):
        """写事务：进程级串行 + BEGIN IMMEDIATE；可重入（嵌套复用外层事务）。"""
        with self._write_lock:
            conn = self._get()
            depth = getattr(self._local, "depth", 0)
            if depth:
                self._local.depth = depth + 1
                try:
                    yield conn
                finally:
                    self._local.depth = depth
                return
            conn.execute("BEGIN IMMEDIATE")
            self._local.depth = 1
            try:
                yield conn
            except BaseException:
                self._local.depth = 0
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            else:
                self._local.depth = 0
                conn.execute("COMMIT")

    def close(self) -> None:
        self._closed = True
        with self._conns_lock:
            conns, self._conns = self._conns, []
        for c in conns:
            try:
                c.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()
