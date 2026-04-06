"""
Windows Service wrapper for the Ignite Local Agent.

Allows the Local Agent to run as a Windows service (starts at boot,
runs in background, managed via services.msc or sc.exe).

Requires pywin32: pip install pywin32
"""

import logging
import sys

logger = logging.getLogger(__name__)

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    PYWIN32_AVAILABLE = True
except ImportError:
    PYWIN32_AVAILABLE = False


if PYWIN32_AVAILABLE:

    class IgniteLocalService(win32serviceutil.ServiceFramework):
        """Windows Service that runs the Ignite Local Agent."""

        _svc_name_ = "IgniteLocalAgent"
        _svc_display_name_ = "Ignite Local Agent"
        _svc_description_ = (
            "Monitors approved Windows applications for resource usage, "
            "network activity, and system impact."
        )

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.agent = None

        def SvcStop(self):
            """Called when the service is asked to stop."""
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.stop_event)
            if self.agent:
                self.agent.stop()

        def SvcDoRun(self):
            """Called when the service starts."""
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )

            from ignite.local.agent import LocalAgent
            from ignite.local.config import LocalAgentConfig

            config = LocalAgentConfig.from_env()
            self.agent = LocalAgent(config)

            try:
                self.agent.start()
            except Exception as e:
                servicemanager.LogErrorMsg(f"Ignite Local Agent error: {e}")


def install_service():
    """Install the Ignite Local Agent as a Windows service."""
    if not PYWIN32_AVAILABLE:
        print("ERROR: pywin32 is required. Install with: pip install pywin32")
        sys.exit(1)

    sys.argv = ["", "install"]
    win32serviceutil.HandleCommandLine(IgniteLocalService)


def remove_service():
    """Remove the Ignite Local Agent Windows service."""
    if not PYWIN32_AVAILABLE:
        print("ERROR: pywin32 is required.")
        sys.exit(1)

    sys.argv = ["", "remove"]
    win32serviceutil.HandleCommandLine(IgniteLocalService)


if __name__ == "__main__":
    if PYWIN32_AVAILABLE:
        if len(sys.argv) == 1:
            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(IgniteLocalService)
            servicemanager.StartServiceCtrlDispatcher()
        else:
            win32serviceutil.HandleCommandLine(IgniteLocalService)
    else:
        print("pywin32 is required to run as a Windows service.")
        print("Install with: pip install pywin32")
        print("Or run directly with: python -m ignite.local.agent")
