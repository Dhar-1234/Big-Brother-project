"""Constants shared across Cloud and Local agents."""

# Directories that an application should NEVER write to
BANNED_DIRECTORIES = [
    "C:\\Windows\\System32",
    "C:\\Windows\\SysWOW64",
    "C:\\Windows\\security",
    "C:\\Windows\\Boot",
    "C:\\Windows\\servicing",
    "C:\\Program Files\\Windows Defender",
    "C:\\ProgramData\\Microsoft\\Windows Defender",
]

# Ports commonly associated with reverse shells / C2 frameworks
SUSPICIOUS_PORTS = [4444, 5555, 8888, 31337, 1234, 6666, 9999]

# How often to collect metrics during the "during" monitoring phase (seconds)
METRICS_COLLECTION_INTERVAL = 2.0

# Max .exe upload size (bytes) — 500 MB
MAX_EXE_SIZE_BYTES = 500 * 1024 * 1024

# How long the sandbox can run before being killed (seconds)
SANDBOX_TIMEOUT_SECONDS = 300

# Staging directory inside the cloud agent container
STAGING_DIR = "C:\\ignite\\staging"

# Results database path
REGISTRY_DB_PATH = "C:\\ignite\\data\\registry.db"
