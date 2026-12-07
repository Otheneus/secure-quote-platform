"""Application Insights via the Azure Monitor OpenTelemetry distro.

Enabled only when APPLICATIONINSIGHTS_CONNECTION_STRING is present, so local
runs and tests have no exporter.
"""

from __future__ import annotations

import logging

log = logging.getLogger("sqp")


def setup_telemetry(connection_string: str | None) -> bool:
    if not connection_string:
        return False
    try:  # pragma: no cover - needs Azure
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(connection_string=connection_string, logger_name="sqp")
        return True
    except ImportError:  # pragma: no cover
        log.warning("azure-monitor-opentelemetry not installed; telemetry off")
        return False
