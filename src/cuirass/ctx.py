"""应用上下文：数据库、时钟、限流器、配置、指标、后台工作线程。"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .auth import RateLimiter
from .config import Config
from .db import Database
from .metrics import Metrics


class Clock:
    """可注入时钟：生产用系统时间；测试/演练通过 set/advance 做时间旅行。"""

    def __init__(self, fixed: float | None = None) -> None:
        self._lock = threading.Lock()
        self._fixed = fixed

    def now(self) -> float:
        with self._lock:
            return self._fixed if self._fixed is not None else time.time()

    def set(self, ts: float) -> None:
        with self._lock:
            self._fixed = float(ts)

    def advance(self, seconds: float) -> float:
        with self._lock:
            base = self._fixed if self._fixed is not None else time.time()
            self._fixed = base + float(seconds)
            return self._fixed

    def release(self) -> None:
        with self._lock:
            self._fixed = None

    @property
    def is_manual(self) -> bool:
        with self._lock:
            return self._fixed is not None


@dataclass
class AppContext:
    db: Database
    clock: Clock
    limiter: RateLimiter
    config: Config
    metrics: Metrics
    worker: object | None = None
    bootstrap_token: str | None = None
    admin_key_id: str | None = None
    _closed: bool = field(default=False, repr=False)

    def now(self) -> float:
        return self.clock.now()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        worker = self.worker
        if worker is not None:
            try:
                worker.stop()
                worker.join(timeout=3.0)
            except Exception:
                pass
            self.worker = None
        self.db.close()
