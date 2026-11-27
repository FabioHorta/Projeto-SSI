"""Guard HTTP-only legacy tools before they mutate an active TLS deployment."""
from pathlib import Path
import subprocess


def require_http_development():
    """Refuse legacy mutations when MinIO uses TLS or its transport mode is unknown."""
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(['docker', 'compose', '-f', str(root / 'compose.yaml'),
                             'exec', '-T', 'minio', 'sh', '-c',
                             'if test -f /run/minio-tls/public.crt; then exit 0; else exit 3; fi'],
                            capture_output=True, cwd=root, timeout=20)
    if result.returncode == 0:
        raise RuntimeError('This legacy HTTP tool is disabled while MinIO TLS is active. See infra/MINIO-TLS.md.')
    if result.returncode != 3:
        raise RuntimeError('Cannot establish MinIO transport mode; refusing legacy tool execution.')
