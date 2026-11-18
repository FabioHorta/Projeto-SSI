"""Local demo smoke check. Run with Python 3 from the repository root.

Creates synthetic evidence, recreates only this project's containers while
preserving volumes, and verifies the evidence. Does not print credentials.
"""

import subprocess
import uuid
import hashlib


def compose(*args, input=None):
    result = subprocess.run(
        ["docker", "compose", *args], input=input, text=True,
        capture_output=True, check=True,
    )
    return result.stdout.strip()


def sql(statement):
    return compose(
        "exec", "-T", "postgres", "sh", "-c",
        'exec psql -v ON_ERROR_STOP=1 -At -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
        input=statement,
    )


def s3(method, path, payload=None):
    # Credentials are expanded inside the container, never in host arguments.
    command = (
        'exec curl --silent --show-error --fail '
        '--aws-sigv4 "aws:amz:us-east-1:s3" '
        '--user "$MINIO_ROOT_USER:$MINIO_ROOT_PASSWORD" '
        f'--request {method} '
    )
    if payload is not None:
        digest = hashlib.sha256(payload.encode()).hexdigest()
        command += f'--header "x-amz-content-sha256: {digest}" --data-binary @- '
    command += f'"http://127.0.0.1:9000/{path}"'
    return compose("exec", "-T", "minio", "sh", "-c", command, input=payload)


def main():
    token = uuid.uuid4().hex
    bucket = "infra-check-" + token
    payload = "Synthetic infrastructure persistence evidence: " + token
    sql("CREATE SCHEMA IF NOT EXISTS infra_validation; "
        "CREATE TABLE IF NOT EXISTS infra_validation.persistence "
        "(token text PRIMARY KEY); "
        f"INSERT INTO infra_validation.persistence VALUES ('{token}');")
    s3("PUT", bucket)
    s3("PUT", bucket + "/evidence.txt", payload)
    assert s3("GET", bucket + "/evidence.txt") == payload
    print("PASS: database write and authenticated S3 upload/download")
    compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "180")
    assert sql(f"SELECT token FROM infra_validation.persistence WHERE token='{token}';") == token
    assert s3("GET", bucket + "/evidence.txt") == payload
    print("PASS: database record and S3 object survived container recreation")
    print("Synthetic evidence retained in schema infra_validation and bucket " + bucket)


if __name__ == "__main__":
    main()
