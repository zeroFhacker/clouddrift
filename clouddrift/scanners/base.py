"""CloudDrift — BaseScanner"""
from __future__ import annotations
import logging
import time
from abc import ABC, abstractmethod
from clouddrift.models import ScannerResult, Provider, ScanReport


class BaseScanner(ABC):
    NAME: str = "base"
    PROVIDER: Provider = Provider.AWS

    def __init__(self, config: dict, report: ScanReport):
        self.config = config
        self.report = report
        self.logger = logging.getLogger(f"clouddrift.{self.NAME}")

    @abstractmethod
    def run(self) -> ScannerResult:
        ...

    def safe_run(self) -> ScannerResult:
        start = time.monotonic()
        try:
            self.logger.info(f"[{self.NAME}] Starting...")
            result = self.run()
            result.duration_seconds = time.monotonic() - start
            self.logger.info(f"[{self.NAME}] Done — {result.finding_count} findings in {result.resources_scanned} resources")
            return result
        except Exception as exc:
            self.logger.error(f"[{self.NAME}] Failed: {exc}")
            self.report.errors.append({"scanner": self.NAME, "error": str(exc)})
            return ScannerResult(
                scanner_name=self.NAME,
                provider=self.PROVIDER,
                errors=[str(exc)],
                duration_seconds=time.monotonic() - start,
            )
