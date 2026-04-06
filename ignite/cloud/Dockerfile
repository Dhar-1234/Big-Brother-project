# Ignite Cloud Agent — Windows Server Core container
# Hosts the FastAPI web service that accepts .exe uploads and orchestrates testing

FROM mcr.microsoft.com/windows/servercore:ltsc2022

SHELL ["powershell", "-Command"]

# Install Python 3.13
RUN Invoke-WebRequest -Uri https://www.python.org/ftp/python/3.13.2/python-3.13.2-amd64.exe -OutFile python-installer.exe ; \
    Start-Process python-installer.exe -Args '/quiet InstallAllUsers=1 PrependPath=1' -Wait ; \
    Remove-Item python-installer.exe

# Install Docker CLI (for managing sandbox containers)
RUN Invoke-WebRequest -Uri https://download.docker.com/win/static/stable/x86_64/docker-27.4.1.zip -OutFile docker.zip ; \
    Expand-Archive docker.zip -DestinationPath C:\ ; \
    Remove-Item docker.zip ; \
    [Environment]::SetEnvironmentVariable('Path', $env:Path + ';C:\docker', 'Machine')

WORKDIR C:\app

# Install Python dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir ".[cloud]"

# Copy application code
COPY ignite/ C:\app\ignite\

# Create staging and data directories
RUN New-Item -ItemType Directory -Path C:\ignite\staging -Force ; \
    New-Item -ItemType Directory -Path C:\ignite\data -Force

EXPOSE 8000

# Run the FastAPI server
CMD ["python", "-m", "uvicorn", "ignite.cloud.app:app", "--host", "0.0.0.0", "--port", "8000"]
