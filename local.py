import time
import threading
import ctypes
import sys
import etw


def is_admin():
    """Check if script is running with admin privileges"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


class AppMonitor(etw.ETW):
    """Monitor application launches and focus changes on Windows using ETW"""

    def __init__(self, event_callback=None):
        # Windows Kernel Process provider - detects process creation/termination
        # Using broader keywords to ensure compatibility
        providers = [
            etw.ProviderInfo(
                'Microsoft-Windows-Kernel-Process',
                etw.GUID('{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}'),
                any_keywords=0xFFFFFFFF,  # All keywords for compatibility
                level=4  # Informational level
            )
        ]
        self.event_callback = event_callback or self._default_callback
        self.session_name = 'AppMonitorSession'
        try:
            super().__init__(
                providers=providers,
                event_callback=self._on_etw_event,
                session_name=self.session_name
            )
        except TypeError:
            # Fallback if session_name not supported in this ETW version
            super().__init__(
                providers=providers,
                event_callback=self._on_etw_event
            )
        self.monitored_apps = set()

    def _default_callback(self, app_name, event_type):
        """Default callback logs app events"""
        print(f"[{event_type.upper()}] {app_name}")

    def _on_etw_event(self, event):
        """Process ETW events and detect app launches"""
        try:
            # Extract process name from event payload
            if hasattr(event, 'payload') and event.payload:
                image_name = event.payload.get('ImageName', '')
                process_id = event.payload.get('ProcessID', '')
                
                if image_name:
                    app_name = image_name.split('\\')[-1]  # Get filename only
                    event_type = 'launched' if event.event_id == 1 else 'terminated'
                    
                    if event_type == 'launched':
                        self.monitored_apps.add(app_name)
                    elif app_name in self.monitored_apps:
                        self.monitored_apps.discard(app_name)
                    
                    self.event_callback(app_name, event_type)
        except Exception as e:
            print(f"Error processing event: {e}")

    def start(self):
        """Start monitoring app launches"""
        print("Starting app monitor... Press Ctrl+C to stop.")
        self.do_capture_setup()
        super().start()

    def stop(self):
        """Stop monitoring"""
        super().stop()
        self.do_capture_teardown()
        print("App monitor stopped.")

    def do_capture_setup(self):
        """Setup before capture starts"""
        self.monitored_apps.clear()

    def do_capture_teardown(self):
        """Cleanup after capture stops"""
        print(f"Apps that were running: {self.monitored_apps}")


def my_capture(duration=None):
    """
    Capture app launches in the background
    
    Args:
        duration: How long to monitor in seconds (None = run indefinitely)
    """
    # Check for admin privileges
    if not is_admin():
        print("ERROR: This script requires administrator privileges!")
        print("Please run this script as Administrator.")
        sys.exit(1)
    
    monitor = AppMonitor()
    
    try:
        monitor.start()
        if duration:
            time.sleep(duration)
    except PermissionError as e:
        print(f"Permission Error: {e}")
        print("Make sure you're running as Administrator!")
    except Exception as e:
        print(f"Error: {e}")
    finally:
        try:
            monitor.stop()
        except:
            pass


if __name__ == "__main__":
    # Run for 60 seconds (change or remove to run indefinitely)
    my_capture(duration=60)